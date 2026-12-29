from __future__ import annotations
import copy, hashlib, re
from pathlib import Path
from typing import Any
import yaml

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "CronJob", "Pod"}
RBAC_ROLE_KINDS = {"Role", "ClusterRole"}
RBAC_BINDING_KINDS = {"ClusterRoleBinding"}

CATEGORY_RULES = [
    ("RBAC", "RBAC"),
    ("RES", "Resource Management"),
    ("SC", "Supply Chain"),
    ("REL", "Infrastructure"),
    ("PSA", "Pod Security Standards"),
    ("NS", "Namespaces"),
    ("WL", "Workload Types"),
    ("CM", "Secrets & ConfigMaps"),
]

def load_docs(path: str | Path) -> list[dict[str, Any]]:
    docs = []
    for doc in yaml.safe_load_all(Path(path).read_text(encoding="utf-8")):
        if isinstance(doc, dict):
            docs.append(doc)
    return docs

def split_payload(docs: list[dict[str, Any]]) -> dict[str, Any]:
    sanitized, crb, roles = [], [], []
    for doc in docs:
        kind = doc.get("kind")
        if kind in RBAC_ROLE_KINDS:
            roles.append(doc)
        elif kind in RBAC_BINDING_KINDS:
            crb.append(doc)
        else:
            sanitized.append(doc)
    return {"sanitized": sanitized, "clusterrolebindings": crb, "rbac_roles": roles}

def workload_docs(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [d for d in docs if d.get("kind") in WORKLOAD_KINDS]

def safe_key(name: str, prefix: str = "k") -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", (name or "unnamed").lower()).strip("-")
    cleaned = cleaned[:80] or "unnamed"
    return f"{prefix}-{cleaned}"

def asset_key_for_workload(doc: dict[str, Any], used: set[str]) -> str:
    name = str((doc.get("metadata") or {}).get("name") or "workload")
    base = safe_key(name, "k")
    key = base
    i = 2
    while key in used:
        key = f"{base[:90]}-{i}"
        i += 1
    used.add(key)
    return key

def assets_yaml_for_workloads(docs: list[dict[str, Any]]) -> tuple[str, dict[str, str]]:
    used: set[str] = set()
    mapping: dict[str, str] = {}
    assets = []
    for doc in workload_docs(docs):
        name = str((doc.get("metadata") or {}).get("name") or "workload")
        key = asset_key_for_workload(doc, used)
        mapping[name] = key
        assets.append({
            "asset_key": key,
            "zone": "APP",
            "component_type": "service_api",
            "owner_team": "Bench-Kalm",
            "lifecycle": "ACTIVE",
            "exposure_flags": {},
            "selectors": {"k8s_workload": name},
        })
    data = {"version": "1", "assets": assets, "flows": []}
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True), mapping

def expected_for_docs(docs: list[dict[str, Any]]) -> str | None:
    vals = []
    for doc in docs:
        ann = ((doc.get("metadata") or {}).get("annotations") or {})
        exp = ann.get("expected")
        if exp in ("alert", "pass"):
            vals.append(exp)
    if "alert" in vals:
        return "alert"
    if "pass" in vals:
        return "pass"
    return None

def check_id_for_docs(docs: list[dict[str, Any]]) -> str:
    for doc in docs:
        labels = ((doc.get("metadata") or {}).get("labels") or {})
        if labels.get("check"):
            return str(labels["check"])
    for doc in docs:
        ann = ((doc.get("metadata") or {}).get("annotations") or {})
        if ann.get("check_id"):
            return str(ann["check_id"])
    return ""

def category_for(check_id: str, name: str = "") -> str:
    prefix = check_id.split("-")[0].upper() if check_id else ""
    if prefix == "POD":
        low = (name or "").lower()
        container_tokens = ("capability", "securitycontext", "privileged", "root", "readonly", "seccomp", "hostpath", "hostnetwork", "hostpid", "hostipc", "procmount", "allowprivilegeescalation", "runas", "gid", "uid")
        return "Container Security" if any(tok in low for tok in container_tokens) else "Pod Security"
    if prefix == "NP":
        return "Network Policies" if check_id.upper().startswith(("NP-001", "NP-002")) else "Network Security"
    for p, label in CATEGORY_RULES:
        if prefix == p:
            return label
    return "Uncategorized"

def blind_rename_docs(docs: list[dict[str, Any]], seed: int) -> list[dict[str, Any]]:
    out = copy.deepcopy(docs)
    rng = __import__("random").Random(seed)
    ns_map: dict[str, str] = {}
    wl_map: dict[str, str] = {}
    for doc in out:
        md = doc.get("metadata") or {}
        old_ns = md.get("namespace")
        if old_ns:
            if old_ns not in ns_map:
                ns_map[old_ns] = f"renamed-ns-{rng.randint(1000, 9999)}-{len(ns_map)}"
            md["namespace"] = ns_map[old_ns]
        if doc.get("kind") in WORKLOAD_KINDS and md.get("name"):
            old_name = md["name"]
            if old_name not in wl_map:
                wl_map[old_name] = f"renamed-wl-{rng.randint(1000, 9999)}-{len(wl_map)}"
            md["name"] = wl_map[old_name]
    for doc in out:
        if doc.get("kind") in ("RoleBinding", "ClusterRoleBinding"):
            for subj in doc.get("subjects") or []:
                if isinstance(subj, dict) and subj.get("namespace") in ns_map:
                    subj["namespace"] = ns_map[subj["namespace"]]
    return out
