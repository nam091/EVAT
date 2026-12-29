from __future__ import annotations
import hashlib, json, os, time, urllib.parse, urllib.request
from pathlib import Path
import httpx
import psycopg2

BASE = "http://localhost:18080"
API = BASE + "/api/v1"
TOKEN_FILE = Path("/tmp/sac_bench_tokens.json")
ROOT = Path(__file__).resolve().parents[2]
PROJECT_TABLES = [
    "finding_affected_assets", "assumptions", "assessment_snapshots", "diagram_risks",
    "attack_scenarios", "ingest_jobs", "net_links", "net_nodes", "cloud_relations", "cloud_resources", "ad_relations", "ad_principals", "ai_advisory_proposals", "unmapped_va_queue",
    "findings", "flows", "assets", "diagrams", "project_memberships", "projects",
]

def _env():
    env = {}
    for line in (ROOT / "deploy/.env").read_text().splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env

def db_connect():
    env = _env()
    return psycopg2.connect(
        host=os.environ.get("SAC_BENCH_DB_HOST", "172.18.0.2"),
        port=int(os.environ.get("SAC_BENCH_DB_PORT", "5432")),
        dbname=env.get("SAC_DB_NAME", "sac_tm"),
        user=env.get("SAC_DB_SUPERUSER", "postgres"),
        password=env.get("SAC_DB_SUPERUSER_PASSWORD", ""),
    )

class SacApi:
    def __init__(self):
        self.tokens = json.loads(TOKEN_FILE.read_text())
        self.client = httpx.Client(timeout=httpx.Timeout(900.0, connect=30.0), follow_redirects=True)
        self._refresh_if_needed()

    def _refresh_if_needed(self, force=False):
        if not force and self.tokens.get("expires_at", 0) > time.time() * 1000 + 120_000:
            return
        data = urllib.parse.urlencode({
            "grant_type": "refresh_token",
            "client_id": "sac-tm-frontend",
            "refresh_token": self.tokens.get("refresh_token", ""),
        }).encode()
        req = urllib.request.Request(
            "http://localhost:18081/realms/sac-tm/protocol/openid-connect/token",
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            new = json.load(resp)
        self.tokens.update(new)
        self.tokens["expires_at"] = int(time.time() * 1000) + int(new.get("expires_in", 900)) * 1000
        TOKEN_FILE.write_text(json.dumps(self.tokens, indent=2))

    def request(self, method, path, *, json_body=None, files=None, data=None, content=None, headers=None, timeout=None):
        self._refresh_if_needed()
        h = {"Authorization": "Bearer " + self.tokens["access_token"]}
        if headers:
            h.update(headers)
        kwargs = {"headers": h}
        if json_body is not None:
            kwargs["json"] = json_body
        if files is not None:
            kwargs["files"] = files
        if data is not None:
            kwargs["data"] = data
        if content is not None:
            kwargs["content"] = content
        if timeout is not None:
            kwargs["timeout"] = timeout
        r = self.client.request(method, API + path, **kwargs)
        ct = r.headers.get("content-type", "")
        body = r.json() if "application/json" in ct else r.text
        return r.status_code, body, r

    def create_project(self, name, ai_policy="DISABLED"):
        status, body, _ = self.request("POST", "/projects", json_body={"name": name, "ai_policy": ai_policy})
        if status != 201:
            raise RuntimeError(f"create_project failed {status}: {body}")
        return body["project_id"]

    def upload_va(self, pid, path, filename=None):
        path = Path(path)
        with path.open("rb") as f:
            files = {"file": (filename or path.name, f, "application/octet-stream")}
            return self.request("POST", f"/projects/{pid}/ingest/va/upload", files=files, timeout=httpx.Timeout(900.0, connect=30.0))

    def ingest_va_text(self, pid, text, filename="input.csv"):
        files = {"file": (filename, text.encode("utf-8"), "text/csv")}
        return self.request("POST", f"/projects/{pid}/ingest/va/upload", files=files, timeout=httpx.Timeout(300.0, connect=30.0))

    def ingest_k8s(self, pid, payload):
        return self.request("POST", f"/projects/{pid}/ingest/k8s", json_body=payload)

    def import_yaml(self, pid, yaml_text, mode="replace"):
        return self.request("POST", f"/projects/{pid}/architecture/import-yaml?mode={mode}", content=yaml_text.encode("utf-8"), headers={"Content-Type": "application/yaml"})

    def close(self):
        self.client.close()

def cleanup_projects(project_ids):
    ids = [str(x) for x in project_ids if x]
    if not ids:
        return
    conn = db_connect()
    try:
        with conn.cursor() as cur:
            for table in PROJECT_TABLES:
                cur.execute(f"DELETE FROM {table} WHERE project_id = ANY(%s::uuid[])", (ids,))
        conn.commit()
    finally:
        conn.close()

def project_db_hash(pid):
    conn = db_connect()
    try:
        parts = {}
        with conn.cursor() as cur:
            for table in PROJECT_TABLES:
                cur.execute(
                    f"SELECT md5(coalesce(string_agg(row_to_json(t)::text, '|' ORDER BY row_to_json(t)::text), '')) "
                    f"FROM {table} t WHERE project_id = %s",
                    (str(pid),),
                )
                parts[table] = cur.fetchone()[0]
        blob = json.dumps(parts, sort_keys=True).encode()
        return hashlib.sha256(blob).hexdigest(), parts
    finally:
        conn.close()
