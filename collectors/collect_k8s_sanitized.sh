#!/usr/bin/env bash
# ==============================================================================
# Phase 0 - Read-Only K8s Sanitized Collector v1.1 (Zero External Dependencies)
# - Strictly scoped to a single target namespace (NO --all-namespaces / -A)
# - Strips kubectl.kubernetes.io/last-applied-configuration & managedFields in RAM
# - Strips ALL env[].value in RAM; sets had_sensitive_plaintext_value=true ONLY
#   when env[].name matches sensitive keywords (PASS|PWD|SECRET|TOKEN|KEY|AUTH|CRED|DSN|CONN)
# - Redacts sensitive patterns inside containers[].args and command in RAM:
#   * Inline forms (--db-password=xxx, --token:xxx, proto://user:pass@host)
#   * Split 2-element forms (["--db-password", "SuperSecret123"])
# - Collects namespace Roles + referenced ClusterRoles (from both ClusterRoleBindings
#   and namespace RoleBindings) so Rule R7 inspects actual RBAC rules (wildcards/secrets)
# ==============================================================================
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <target-namespace> [output-dir]" >&2
  exit 1
fi

TARGET_NS="$1"
OUT_DIR="${2:-./k8s_export_${TARGET_NS}}"
mkdir -p "$OUT_DIR"

echo "[*] Collecting sanitized K8s resources for namespace: ${TARGET_NS}"

# 1. Collect namespaced workloads, networking, SA, RoleBindings, Roles, NetworkPolicies
kubectl get ingress,svc,deploy,sts,ds,cronjob,sa,rolebinding,role,networkpolicy \
  -n "$TARGET_NS" -o json | python3 -c '
import json, re, sys

SENSITIVE_ENV_RE = re.compile(r"(PASS|PWD|SECRET|TOKEN|KEY|AUTH|CRED|DSN|CONN)", re.IGNORECASE)
SENSITIVE_ARG_INLINE_RE = re.compile(
    r"((?:--?[a-zA-Z0-9_.-]*(?:pass(?:word)?|pwd|token|secret|key|auth|cred|dsn|conn)[a-zA-Z0-9_.-]*\s*[:=]\s*)\S+)"
    r"|((?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^/\s:@]+:[^/\s@]+@)",
    re.IGNORECASE,
)
SENSITIVE_FLAG_ONLY_RE = re.compile(
    r"^--?[a-zA-Z0-9_.-]*(?:pass(?:word)?|pwd|token|secret|key|auth|cred|dsn|conn)[a-zA-Z0-9_.-]*$",
    re.IGNORECASE,
)
BOOLEAN_FLAG_PREFIX_RE = re.compile(
    r"^--?(?:enable|disable|use|with|without|no|allow|require|skip|force)[_-]",
    re.IGNORECASE,
)

def strip_meta(meta):
    if not isinstance(meta, dict):
        return
    meta.pop("managedFields", None)
    ann = meta.get("annotations")
    if isinstance(ann, dict):
        ann.pop("kubectl.kubernetes.io/last-applied-configuration", None)

def sanitize_cli_list(vals):
    cleaned = []
    flagged = False
    i = 0
    n = len(vals)
    while i < n:
        s = str(vals[i])
        if SENSITIVE_ARG_INLINE_RE.search(s):
            flagged = True
            cleaned.append(SENSITIVE_ARG_INLINE_RE.sub(lambda m: "<REDACTED_CRED_ARG>", s))
            i += 1
        elif (
            SENSITIVE_FLAG_ONLY_RE.match(s)
            and not BOOLEAN_FLAG_PREFIX_RE.match(s)
            and (i + 1) < n
        ):
            # Split 2-element flag + value: ["--db-password", "SuperSecret123"]
            flagged = True
            cleaned.append(s)
            cleaned.append("<REDACTED_CRED_ARG>")
            i += 2
        else:
            cleaned.append(s)
            i += 1
    return cleaned, flagged

def sanitize_pod_spec(pod_spec):
    if not isinstance(pod_spec, dict):
        return
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for c in pod_spec.get(key, []) or []:
            # Strip ALL env[].value; flag ONLY sensitive env names
            for e in c.get("env", []) or []:
                if "value" in e:
                    e.pop("value", None)
                    env_name = str(e.get("name", ""))
                    if SENSITIVE_ENV_RE.search(env_name):
                        e["had_sensitive_plaintext_value"] = True
            # Redact sensitive inline & split-element credentials in args / command
            for field in ("args", "command"):
                vals = c.get(field)
                if isinstance(vals, list):
                    cleaned, flagged = sanitize_cli_list(vals)
                    c[field] = cleaned
                    if flagged:
                        c["had_sensitive_cli_arg"] = True

data = json.load(sys.stdin)
for item in data.get("items", []):
    strip_meta(item.get("metadata"))
    kind = item.get("kind", "")
    spec = item.get("spec", {}) or {}
    if kind == "CronJob":
        jt = spec.get("jobTemplate", {}) or {}
        strip_meta(jt.get("metadata"))
        tpl = (jt.get("spec", {}) or {}).get("template", {}) or {}
        strip_meta(tpl.get("metadata"))
        sanitize_pod_spec(tpl.get("spec"))
    elif kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"):
        tpl = spec.get("template", {}) or {}
        strip_meta(tpl.get("metadata"))
        sanitize_pod_spec(tpl.get("spec"))

json.dump(data, sys.stdout, indent=2)
' > "${OUT_DIR}/k8s_${TARGET_NS}_sanitized.json"

# 2. Collect ClusterRoleBindings referencing subjects in TARGET_NS (sanitized in RAM)
kubectl get clusterrolebinding -o json | python3 -c '
import json, sys

ns = sys.argv[1]
data = json.load(sys.stdin)
matched = []
for item in data.get("items", []):
    subjects = item.get("subjects", []) or []
    hit = False
    for s in subjects:
        s_ns = s.get("namespace", "")
        s_name = s.get("name", "")
        if s_ns == ns or s_name == f"system:serviceaccounts:{ns}" or s_name.startswith(f"system:serviceaccount:{ns}:"):
            hit = True
            break
    if hit:
        meta = item.get("metadata", {}) or {}
        meta.pop("managedFields", None)
        ann = meta.get("annotations")
        if isinstance(ann, dict):
            ann.pop("kubectl.kubernetes.io/last-applied-configuration", None)
        matched.append(item)

json.dump({"apiVersion": "v1", "kind": "List", "items": matched}, sys.stdout, indent=2)
' "$TARGET_NS" > "${OUT_DIR}/k8s_${TARGET_NS}_clusterrolebindings.json"

# 3. Extract referenced ClusterRole names (from BOTH ClusterRoleBindings AND namespace RoleBindings)
REF_CLUSTERROLES=$(python3 -c '
import json, sys

sanitized_path, crb_path = sys.argv[1], sys.argv[2]
refs = set()
with open(crb_path, "r", encoding="utf-8") as f:
    for item in json.load(f).get("items", []):
        rr = item.get("roleRef", {}) or {}
        if rr.get("kind") == "ClusterRole" and rr.get("name"):
            refs.add(rr["name"])
with open(sanitized_path, "r", encoding="utf-8") as f:
    for item in json.load(f).get("items", []):
        if item.get("kind") == "RoleBinding":
            rr = item.get("roleRef", {}) or {}
            if rr.get("kind") == "ClusterRole" and rr.get("name"):
                refs.add(rr["name"])
print("\n".join(sorted(refs)))
' "${OUT_DIR}/k8s_${TARGET_NS}_sanitized.json" "${OUT_DIR}/k8s_${TARGET_NS}_clusterrolebindings.json")

# 4. Fetch ONLY the referenced ClusterRoles (sanitized in RAM) + bundle with namespace Roles
kubectl get clusterrole -o json | python3 -c '
import json, sys

sanitized_path = sys.argv[1]
ref_names = set(x.strip() for x in sys.argv[2].splitlines() if x.strip())

# Include namespace Roles already collected
roles_bundle = []
with open(sanitized_path, "r", encoding="utf-8") as f:
    for item in json.load(f).get("items", []):
        if item.get("kind") == "Role":
            roles_bundle.append(item)

# Filter ClusterRoles strictly to referenced names
cr_data = json.load(sys.stdin)
for item in cr_data.get("items", []):
    name = (item.get("metadata", {}) or {}).get("name", "")
    if name in ref_names:
        meta = item.get("metadata", {}) or {}
        meta.pop("managedFields", None)
        ann = meta.get("annotations")
        if isinstance(ann, dict):
            ann.pop("kubectl.kubernetes.io/last-applied-configuration", None)
        roles_bundle.append(item)

json.dump({"apiVersion": "v1", "kind": "List", "items": roles_bundle}, sys.stdout, indent=2)
' "${OUT_DIR}/k8s_${TARGET_NS}_sanitized.json" "$REF_CLUSTERROLES" > "${OUT_DIR}/k8s_${TARGET_NS}_rbac_roles.json"

echo "[+] Done! Output files in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
