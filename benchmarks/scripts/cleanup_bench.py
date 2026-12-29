from __future__ import annotations
import shutil, subprocess, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sac_api import db_connect, cleanup_projects, ROOT

def main():
    conn = db_connect()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT project_id, name FROM projects WHERE name LIKE 'Bench %'")
            rows = cur.fetchall()
    finally:
        conn.close()
    ids = [r[0] for r in rows]
    cleanup_projects(ids)
    for p in ["/tmp/sac_bench_s1", "/tmp/sac_bench_s4", "/tmp/aqagc_test"]:
        shutil.rmtree(p, ignore_errors=True)
    for f in ["/tmp/aqagc_drive.html", "/tmp/aqagc_list.json", "/tmp/aqagc_list.err"]:
        Path(f).unlink(missing_ok=True)
    temp = subprocess.run(["docker", "compose", "-f", str(ROOT / "deploy/docker-compose.yml"), "--env-file", str(ROOT / "deploy/.env"), "exec", "-T", "backend", "sh", "-lc", "ls -A /tmp/sac_va_ingest 2>/dev/null || true"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    conn = db_connect()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM projects WHERE name LIKE 'Bench %'")
            remaining = cur.fetchone()[0]
    finally:
        conn.close()
    print({"deleted_bench_projects": len(ids), "remaining_bench_projects": remaining, "backend_tmp_sac_va_ingest": temp})

if __name__ == "__main__":
    main()
