from __future__ import annotations
import json, re
from pathlib import Path
from typing import Any
import yaml

def load_dfd(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))

def load_rules(path: str | Path) -> dict[str, Any]:
    txt = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(txt)
    except json.JSONDecodeError:
        data = json.loads(re.sub(r",\s*([}\]])", r"\1", txt))
    return data.get("rules", {})

def safe_key(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", (name or "node").lower()).strip("-")
    return (cleaned[:80] or "node")

def _zone_and_type(item: dict[str, Any], external: bool) -> tuple[str, str, dict[str, Any]]:
    st = set(item.get("stereotypes") or [])
    if external:
        if "user_stereotype" in st:
            return "EXTERNAL", "people_actor", {"privilege_tier": "STANDARD_USER", "actor_label": item.get("name", "User")}
        return "EXTERNAL", "external_saas", {}
    if st & {"database", "external_database", "in_memory_data_store", "tokenstore"}:
        return "DATA", "database", {}
    if st & {"gateway", "entrypoint", "web_application", "web_server", "authorization_server"}:
        return "DMZ", "waf_proxy", {}
    return "APP", "service_api", {}

def to_sac_yaml(dfd: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    used: set[str] = set()
    key_by_name: dict[str, str] = {}
    assets = []
    for external, items in ((False, dfd.get("services") or []), (True, dfd.get("external_entities") or [])):
        for item in items:
            name = str(item.get("name") or "node")
            key = safe_key(name)
            base = key; i = 2
            while key in used:
                key = f"{base[:90]}-{i}"; i += 1
            used.add(key); key_by_name[name] = key
            zone, ctype, extra = _zone_and_type(item, external)
            asset = {
                "asset_key": key,
                "name": name,
                "zone": zone,
                "component_type": ctype,
                "owner_team": "Bench-MicroSecEnD",
                "lifecycle": "ACTIVE",
                "exposure_flags": {},
                "selectors": {},
            }
            asset.update(extra)
            assets.append(asset)
    flows = []
    seen = set()
    for fl in dfd.get("information_flows") or []:
        src = key_by_name.get(str(fl.get("sender") or ""))
        dst = key_by_name.get(str(fl.get("receiver") or ""))
        if not src or not dst:
            continue
        st = set(fl.get("stereotypes") or [])
        tagged = fl.get("tagged_values") or {}
        proto_tag = str(tagged.get("Protocol") or "").lower()
        if "plaintext_credentials_link" in st:
            protocol = "http"
        elif "jdbc" in st:
            protocol = "postgres-tls"
        elif any(x.startswith("message_") for x in st):
            protocol = "amqp"
        elif proto_tag in ("https", "http", "grpc", "amqp", "postgres-tls", "ssh"):
            protocol = proto_tag
        else:
            protocol = "https"
        if st & {"authenticated", "authorized", "authenticated_request", "auth_provider"}:
            auth_mode = "JWT"
        elif "encrypted" in st:
            auth_mode = "MTLS"
        else:
            auth_mode = "NONE"
        data_class = ["AUTH_TOKEN"] if "plaintext_credentials_link" in st else ["INTERNAL"]
        flow_key = f"{src}->{dst}:{protocol}"
        if flow_key in seen:
            continue
        seen.add(flow_key)
        flows.append({
            "source": src, "target": dst, "protocol": protocol, "port": 443 if protocol in ("https", "grpc") else (5432 if protocol == "postgres-tls" else (5672 if protocol == "amqp" else 80)),
            "auth_mode": auth_mode, "data_classification": data_class, "verified": False, "op_type": "WRITE",
        })
    data = {"version": "1", "assets": assets, "flows": flows}
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True), {"key_by_name": key_by_name, "assets": assets, "flows": flows}

def cleartext_flows(flows: list[dict[str, Any]]) -> list[str]:
    return [f"{f['source']}->{f['target']}:{f['protocol']}" for f in flows if f.get("protocol") in {"http", "ldap", "ftp", "telnet", "smb"}]
