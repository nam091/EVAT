"""K8s Real-Link Tracer, Flag Extractor, NetworkPolicy Analyzer & Deep RBAC (pure domain core).

Ported from Phase 0 v1.1 and upgraded for Phase 1:
- Real-link tracing: Ingress -> Service.spec.selector -> Workload (Deployment/StatefulSet/DaemonSet/CronJob).
- 5-tier asset matching: k8s_workload -> k8s_service -> k8s_labels -> unique non-shared image_repos -> fqdns.
- Security annotation allowlist: only normalized boolean flags are exported (never raw annotation strings).
- NetworkPolicy: full matchLabels + matchExpressions (In/NotIn/Exists/DoesNotExist) AND detection of
  overly permissive rules (ingress: [{}] / egress: [{}]) -> has_overly_permissive_netpol = True.
- Deep RBAC (R7): inspects Role/ClusterRole rules (cluster-admin, wildcard, secrets, pods/exec, escalate/bind/impersonate).
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Iterable, Mapping

from app.engines.common import strip_image_tag
from app.engines.defaults import normalize_ownership_rules

SENSITIVE_RBAC_RESOURCES = {"secrets", "pods/exec", "clusterroles", "clusterrolebindings", "roles", "rolebindings"}
SENSITIVE_RBAC_VERBS = {"get", "list", "watch", "create", "update", "patch", "escalate", "bind", "impersonate", "*"}

EXPOSURE_FLAG_KEYS = (
    "is_public_ingress",
    "has_custom_nginx_snippet",
    "has_cloud_iam_role",
    "runs_as_root_or_privileged",
    "mounts_host_path",
    "has_sensitive_plaintext_env",
    "has_sensitive_cli_arg",
    "has_network_policy_ingress",
    "has_network_policy_egress",
    "has_overly_permissive_netpol",
    "has_mfa",
    "has_pam_jit",
    "endpoint_edr",
    "has_host_firewall",
    "has_weak_tls_or_cleartext",
    "has_host_network",
    "has_host_pid",
    "has_host_ipc",
    "has_dangerous_capabilities",
)

_DANGEROUS_CAPABILITIES = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_OVERRIDE",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SETUID",
    "SETGID",
    "CAP_SYS_ADMIN",
    "CAP_NET_ADMIN",
    "CAP_SYS_PTRACE",
}
_RESOURCE_ALIASES = {
    "pod": "pods",
    "secret": "secrets",
    "role": "roles",
    "clusterrole": "clusterroles",
    "rolebinding": "rolebindings",
    "clusterrolebinding": "clusterrolebindings",
    "networkpolicy": "networkpolicies",
    "persistentvolume": "persistentvolumes",
    "configmap": "configmaps",
    "event": "events",
    "serviceaccount": "serviceaccounts",
    "user": "users",
    "group": "groups",
    "node": "nodes",
}
_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential|bearer|jwt|auth|aws_access_key_id|aws_secret_access_key|azure_.*key|client_secret)",
    re.IGNORECASE,
)
_SENSITIVE_VALUE_RE = re.compile(
    r"(PRIVATE KEY|BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]{10,}|Bearer\s+\S+|AKIA[0-9A-Z]{16}|password\s*[:=]|secret\s*[:=]|token\s*[:=])",
    re.IGNORECASE,
)


def labels_match(selector: Mapping[str, Any] | None, labels: Mapping[str, Any] | None) -> bool:
    if not selector:
        return True
    if not labels:
        return False
    return all(labels.get(k) == v for k, v in selector.items())


def pod_selector_matches(pod_selector: Mapping[str, Any] | None, pod_labels: Mapping[str, Any] | None) -> bool:
    """Evaluate a full K8s LabelSelector (matchLabels + matchExpressions).

    Only matches all pods in the namespace when BOTH matchLabels and matchExpressions are empty.
    Unknown operators fail closed (never falsely mark a pod as protected).
    """
    if not isinstance(pod_selector, Mapping) or not pod_selector:
        return True
    match_labels = pod_selector.get("matchLabels") or {}
    match_exprs = pod_selector.get("matchExpressions") or []
    if not match_labels and not match_exprs:
        return True

    labels = pod_labels or {}
    if match_labels and not all(labels.get(k) == v for k, v in match_labels.items()):
        return False

    for expr in match_exprs:
        key = expr.get("key")
        op = expr.get("operator")
        values = expr.get("values") or []
        if op == "In":
            if key not in labels or labels[key] not in values:
                return False
        elif op == "NotIn":
            if key in labels and labels[key] in values:
                return False
        elif op == "Exists":
            if key not in labels:
                return False
        elif op == "DoesNotExist":
            if key in labels:
                return False
        else:
            return False
    return True


def _rule_allows_all(rule: Any, direction: str) -> bool:
    """An empty rule {} (or one with no peers and no ports) allows all traffic in that direction."""
    if not isinstance(rule, Mapping):
        return False
    peers = rule.get("from" if direction == "ingress" else "to")
    ports = rule.get("ports")
    return not peers and not ports


def _port_matches(ports: Any, target: int) -> bool:
    if not ports:
        return True
    for port in ports:
        if not isinstance(port, Mapping):
            continue
        value = port.get("port")
        if value is None:
            return True
        try:
            if int(value) == target:
                return True
        except (TypeError, ValueError):
            continue
    return False


def _cidr_allows_metadata(cidr: Any) -> bool:
    text = str(cidr or "").strip()
    if not text:
        return False
    if text in ("0.0.0.0/0", "::/0"):
        return True
    return text.startswith("169.254.")


def _cidr_allows_all(cidr: Any) -> bool:
    return str(cidr or "").strip() in ("0.0.0.0/0", "::/0")


def _peer_allows_kubelet(peer: Any) -> bool:
    if not isinstance(peer, Mapping):
        return False
    if peer.get("namespaceSelector") == {} or peer.get("podSelector") == {}:
        return True
    ip_block = peer.get("ipBlock")
    if isinstance(ip_block, Mapping) and _cidr_allows_all(ip_block.get("cidr")):
        return True
    return False


def evaluate_network_policies(netpols: Iterable[Mapping[str, Any]], pod_labels: Mapping[str, Any]) -> dict[str, bool]:
    has_in = False
    has_out = False
    permissive_in = False
    permissive_out = False
    allows_metadata_egress = False
    allows_kubelet_egress = False
    for np in netpols:
        spec = np.get("spec") or {}
        if not pod_selector_matches(spec.get("podSelector") or {}, pod_labels):
            continue
        policy_types = spec.get("policyTypes") or []
        ingress_rules = spec.get("ingress")
        egress_rules = spec.get("egress")
        applies_in = ("Ingress" in policy_types) if policy_types else True
        applies_out = ("Egress" in policy_types) if policy_types else ("egress" in spec)
        if applies_in:
            has_in = True
            if isinstance(ingress_rules, list) and any(_rule_allows_all(rule, "ingress") for rule in ingress_rules):
                permissive_in = True
        if applies_out:
            has_out = True
            if isinstance(egress_rules, list):
                for rule in egress_rules:
                    if not isinstance(rule, Mapping):
                        continue
                    if _rule_allows_all(rule, "egress"):
                        permissive_out = True
                    ports = rule.get("ports")
                    peers = rule.get("to")
                    if not peers:
                        if _port_matches(ports, 80) or _port_matches(ports, 443):
                            allows_metadata_egress = True
                        if _port_matches(ports, 10250):
                            allows_kubelet_egress = True
                        continue
                    for peer in peers:
                        if not isinstance(peer, Mapping):
                            continue
                        ip_block = peer.get("ipBlock")
                        if isinstance(ip_block, Mapping) and _cidr_allows_metadata(ip_block.get("cidr")):
                            if _port_matches(ports, 80) or _port_matches(ports, 443):
                                allows_metadata_egress = True
                        if _peer_allows_kubelet(peer) and _port_matches(ports, 10250):
                            allows_kubelet_egress = True
    return {
        "has_network_policy_ingress": has_in,
        "has_network_policy_egress": has_out,
        "has_overly_permissive_netpol": permissive_in or permissive_out or allows_metadata_egress or allows_kubelet_egress,
        "overly_permissive_ingress": permissive_in,
        "overly_permissive_egress": permissive_out,
        "allows_metadata_egress": allows_metadata_egress,
        "allows_kubelet_egress": allows_kubelet_egress,
    }


def _match_ingress_to_asset(ing_name: str, ing_hosts: list[str], assets_by_key: Mapping[str, Any]) -> str:
    host_set = {h.lower() for h in (ing_hosts or [])}
    for ak, asset in assets_by_key.items():
        sel = asset.get("selectors") or {}
        if sel.get("k8s_ingress") and sel["k8s_ingress"] == ing_name:
            return ak
    for ak, asset in assets_by_key.items():
        sel = asset.get("selectors") or {}
        cfg_hosts = sel.get("fqdns") or []
        if isinstance(cfg_hosts, str):
            cfg_hosts = [cfg_hosts]
        if host_set.intersection({h.lower() for h in cfg_hosts}):
            return ak
    return f"k8s-ing-{ing_name}"


def _extract_ingress_services(ing: Mapping[str, Any]) -> set[str]:
    svcs: set[str] = set()
    spec = ing.get("spec") or {}
    default_be = spec.get("defaultBackend") or {}
    if (default_be.get("service") or {}).get("name"):
        svcs.add(default_be["service"]["name"])
    for rule in spec.get("rules") or []:
        http = rule.get("http") or {}
        for path in http.get("paths") or []:
            be = path.get("backend") or {}
            svc_name = (be.get("service") or {}).get("name") or be.get("serviceName")
            if svc_name:
                svcs.add(svc_name)
    return svcs


def _extract_ingress_hosts(ing: Mapping[str, Any]) -> list[str]:
    hosts = []
    for rule in (ing.get("spec") or {}).get("rules") or []:
        if rule.get("host"):
            hosts.append(rule["host"].lower())
    return hosts


def _is_public_ingress(ing: Mapping[str, Any]) -> bool:
    ann = (ing.get("metadata") or {}).get("annotations") or {}
    scheme = str(ann.get("alb.ingress.kubernetes.io/scheme", "")).lower()
    if scheme == "internet-facing":
        return True
    if scheme == "internal":
        return False
    cls = str((ing.get("spec") or {}).get("ingressClassName", "") or ann.get("kubernetes.io/ingress.class", "")).lower()
    if any(k in cls for k in ("nginx", "alb", "public", "external", "kong", "traefik")):
        return True
    return bool(_extract_ingress_hosts(ing))


def _has_nginx_snippet(ing: Mapping[str, Any]) -> bool:
    ann = (ing.get("metadata") or {}).get("annotations") or {}
    return any(
        k in ann
        for k in (
            "nginx.ingress.kubernetes.io/configuration-snippet",
            "nginx.ingress.kubernetes.io/server-snippet",
            "nginx.ingress.kubernetes.io/stream-snippet",
        )
    )


def _match_workload_to_asset(
    wl_name: str,
    pod_labels: Mapping[str, Any],
    matched_svcs: list[str],
    containers_info: list[dict],
    ing_hosts: set[str],
    assets_by_key: Mapping[str, Any],
    shared_base_repos: set[str] | None = None,
) -> str | None:
    shared_base_repos = shared_base_repos or set()
    app_repos = {
        c["image_repo"]
        for c in containers_info
        if not c["is_sidecar"] and c["image_repo"] and c["image_repo"] not in shared_base_repos
    }
    for ak, asset in assets_by_key.items():
        sel = asset.get("selectors") or {}
        if sel.get("k8s_workload") and sel["k8s_workload"] == wl_name:
            return ak
    for ak, asset in assets_by_key.items():
        sel = asset.get("selectors") or {}
        if sel.get("k8s_service") and sel["k8s_service"] in matched_svcs:
            return ak
    for ak, asset in assets_by_key.items():
        sel = asset.get("selectors") or {}
        if sel.get("k8s_labels") and labels_match(sel["k8s_labels"], pod_labels):
            return ak
    for ak, asset in assets_by_key.items():
        sel = asset.get("selectors") or {}
        cfg_imgs = sel.get("image_repos") or []
        if isinstance(cfg_imgs, str):
            cfg_imgs = [cfg_imgs]
        if app_repos.intersection({strip_image_tag(x) for x in cfg_imgs}):
            return ak
    for ak, asset in assets_by_key.items():
        sel = asset.get("selectors") or {}
        cfg_hosts = sel.get("fqdns") or []
        if isinstance(cfg_hosts, str):
            cfg_hosts = [cfg_hosts]
        if ing_hosts.intersection({x.lower() for x in cfg_hosts}):
            return ak
    return None


def _normalize_resource(resource: Any) -> str:
    text = str(resource or "").strip().lower()
    return _RESOURCE_ALIASES.get(text, text)


def _analyze_role_rules(rules: Iterable[Mapping[str, Any]] | None) -> tuple[list[str], str | None]:
    reasons: set[str] = set()
    severity: str | None = None
    for rule in rules or []:
        if not isinstance(rule, Mapping):
            continue
        verbs = {str(v).lower() for v in (rule.get("verbs") or [])}
        resources = {_normalize_resource(r) for r in (rule.get("resources") or [])}
        api_groups = {str(g).lower() for g in (rule.get("apiGroups") or [])}
        if "*" in verbs or "*" in resources or "*" in api_groups:
            reasons.add(
                f"Wildcard rule (verbs={sorted(verbs)}, resources={sorted(resources)}, apiGroups={sorted(api_groups)})"
            )
            severity = "Critical"

        def hit(target_resources: set[str], target_verbs: set[str]) -> bool:
            return bool(resources & target_resources) and bool(verbs & target_verbs)

        if hit({"secrets"}, {"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "*"}):
            reasons.add(f"Access to secrets (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"pods/exec", "pods/attach", "pods/portforward"}, {"create", "get", "*"}):
            reasons.add(f"Interactive pod access (verbs={sorted(verbs)}, resources={sorted(resources & {'pods/exec', 'pods/attach', 'pods/portforward'})})")
            severity = severity or "High"
        if hit({"pods"}, {"create", "update", "patch", "delete", "deletecollection", "*"}):
            reasons.add(f"Can create/modify/delete pods (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"users", "groups", "serviceaccounts"}, {"impersonate", "*"}):
            reasons.add(f"Can impersonate identities (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"roles", "clusterroles", "rolebindings", "clusterrolebindings"}, {"bind", "escalate", "*"}):
            reasons.add(f"Can bind/escalate RBAC roles (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"roles", "clusterroles", "rolebindings", "clusterrolebindings"}, {"create", "update", "patch", "delete", "deletecollection", "*"}):
            reasons.add(f"Can modify RBAC resources (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"nodes/proxy"}, {"get", "create", "*"}):
            reasons.add("Can access nodes/proxy subresource")
            severity = severity or "High"
        if hit({"networkpolicies"}, {"create", "update", "patch", "delete", "deletecollection", "*"}):
            reasons.add(f"Can modify NetworkPolicies (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"persistentvolumes"}, {"create", "update", "patch", "delete", "deletecollection", "*"}):
            reasons.add(f"Can modify PersistentVolumes (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"configmaps"}, {"update", "patch", "delete", "deletecollection", "*"}):
            reasons.add(f"Can modify ConfigMaps (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"events"}, {"delete", "deletecollection", "*"}):
            reasons.add(f"Can delete Events (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"certificatesigningrequests/approval", "signers"}, {"approve", "update", "create", "*"}):
            reasons.add(f"Can approve/modify certificate signing requests (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"mutatingwebhookconfigurations", "validatingwebhookconfigurations"}, {"create", "update", "patch", "delete", "deletecollection", "*"}):
            reasons.add(f"Can modify admission webhook configurations (verbs={sorted(verbs)})")
            severity = severity or "High"
        if hit({"serviceaccounts/token"}, {"create", "*"}):
            reasons.add("Can create ServiceAccount tokens")
            severity = severity or "High"
    return sorted(reasons), severity


def _binding_extra_reasons(bindings: list[tuple[str, Mapping[str, Any]]]) -> dict[tuple[str, str], list[str]]:
    subject_counts: dict[tuple[str, str, str], int] = defaultdict(int)
    for _kind, binding in bindings:
        for subject in binding.get("subjects") or []:
            if not isinstance(subject, Mapping):
                continue
            key = (
                str(subject.get("kind") or ""),
                str(subject.get("name") or ""),
                str(subject.get("namespace") or ""),
            )
            subject_counts[key] += 1
    extras: dict[tuple[str, str], list[str]] = defaultdict(list)
    for kind, binding in bindings:
        name = str((binding.get("metadata") or {}).get("name") or "")
        key = (kind, name)
        role_ref = binding.get("roleRef") or {}
        ref_name = str(role_ref.get("name") or "")
        if ref_name in ("system:anonymous", "system:unauthenticated"):
            extras[key].append(f"Binds to {ref_name}")
        for subject in binding.get("subjects") or []:
            if not isinstance(subject, Mapping):
                continue
            subject_kind = str(subject.get("kind") or "")
            subject_name = str(subject.get("name") or "")
            if subject_kind == "ServiceAccount" and subject_name == "default":
                extras[key].append("Binds default ServiceAccount")
            if subject_name in ("system:anonymous", "system:unauthenticated"):
                extras[key].append(f"Binds subject {subject_name}")
            subject_key = (subject_kind, subject_name, str(subject.get("namespace") or ""))
            count = subject_counts.get(subject_key, 0)
            if count > 3:
                extras[key].append(f"Subject {subject_kind}/{subject_name} has {count} role bindings")
    return extras


def _configmap_sensitive_keys(configmap: Mapping[str, Any]) -> list[str]:
    sensitive: set[str] = set()
    for section in ("data", "stringData"):
        data = configmap.get(section)
        if not isinstance(data, Mapping):
            continue
        for key, value in data.items():
            key_text = str(key)
            value_text = str(value) if value is not None else ""
            if _SENSITIVE_KEY_RE.search(key_text) or _SENSITIVE_VALUE_RE.search(value_text):
                sensitive.add(key_text)
    return sorted(sensitive)


def analyze_k8s(
    sanitized_items: Iterable[Mapping[str, Any]],
    crb_items: Iterable[Mapping[str, Any]],
    role_items: Iterable[Mapping[str, Any]],
    assets_by_key: Mapping[str, Any],
    ownership_rules: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    rules = normalize_ownership_rules(ownership_rules)
    ingresses: list[Mapping[str, Any]] = []
    services: list[Mapping[str, Any]] = []
    workloads: list[Mapping[str, Any]] = []
    sas: dict[str, Mapping[str, Any]] = {}
    rolebindings: list[Mapping[str, Any]] = []
    netpols: list[Mapping[str, Any]] = []
    configmaps: list[Mapping[str, Any]] = []
    for item in sanitized_items or []:
        kind = item.get("kind", "")
        if kind == "Ingress":
            ingresses.append(item)
        elif kind == "Service":
            services.append(item)
        elif kind in ("Deployment", "StatefulSet", "DaemonSet", "CronJob", "Job", "Pod"):
            workloads.append(item)
        elif kind == "ServiceAccount":
            sas[(item.get("metadata") or {}).get("name", "")] = item
        elif kind == "RoleBinding":
            rolebindings.append(item)
        elif kind == "NetworkPolicy":
            netpols.append(item)
        elif kind == "ConfigMap":
            configmaps.append(item)

    roles_index: dict[tuple[str, str], Mapping[str, Any]] = {}
    for role in role_items or []:
        r_kind = role.get("kind", "")
        r_name = (role.get("metadata") or {}).get("name", "")
        if r_kind and r_name:
            roles_index[(r_kind, r_name)] = role

    svc_exposure: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"is_public_ingress": False, "has_custom_nginx_snippet": False, "hosts": set()}
    )
    ingress_records: list[dict[str, Any]] = []
    for ing in ingresses:
        ing_name = (ing.get("metadata") or {}).get("name", "")
        public = _is_public_ingress(ing)
        snippet = _has_nginx_snippet(ing)
        hosts = _extract_ingress_hosts(ing)
        svcs = sorted(_extract_ingress_services(ing))
        ing_asset = _match_ingress_to_asset(ing_name, hosts, assets_by_key)
        ingress_records.append(
            {
                "ingress_name": ing_name,
                "asset_key": ing_asset,
                "is_public_ingress": public,
                "has_custom_nginx_snippet": snippet,
                "hosts": hosts,
                "backend_services": svcs,
            }
        )
        for sname in svcs:
            svc_exposure[sname]["is_public_ingress"] = svc_exposure[sname]["is_public_ingress"] or public
            svc_exposure[sname]["has_custom_nginx_snippet"] = svc_exposure[sname]["has_custom_nginx_snippet"] or snippet
            svc_exposure[sname]["hosts"].update(hosts)

    sidecar_names = {str(x).lower() for x in (rules.get("sidecar_container_names") or [])}
    sidecar_images = [str(x).lower() for x in (rules.get("sidecar_images") or [])]
    explicit_shared_bases = {strip_image_tag(str(x)) for x in (rules.get("shared_base_images") or [])}

    workload_records: list[dict[str, Any]] = []
    image_to_workloads: dict[str, set[str]] = defaultdict(set)

    for wl in workloads:
        meta = wl.get("metadata") or {}
        wl_name = meta.get("name", "")
        wl_ns = meta.get("namespace", "")
        kind = wl.get("kind", "")
        spec = wl.get("spec") or {}
        if kind == "Pod":
            tpl = wl
        elif kind == "CronJob":
            tpl = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
        elif kind == "Job":
            tpl = spec.get("template") or {}
        else:
            tpl = spec.get("template") or {}
        pod_meta = tpl.get("metadata") or {}
        pod_labels = pod_meta.get("labels") or {}
        pod_ann = pod_meta.get("annotations") or {}
        pod_spec = tpl.get("spec") or {}
        sa_name = pod_spec.get("serviceAccountName") or pod_spec.get("serviceAccount") or "default"
        sa_ann = ((sas.get(sa_name) or {}).get("metadata") or {}).get("annotations") or {}

        matched_svcs: list[str] = []
        is_pub = False
        has_snip = False
        ing_hosts: set[str] = set()
        for svc in services:
            svc_name = (svc.get("metadata") or {}).get("name", "")
            svc_sel = (svc.get("spec") or {}).get("selector") or {}
            if svc_sel and labels_match(svc_sel, pod_labels):
                matched_svcs.append(svc_name)
                if svc_name in svc_exposure:
                    is_pub = is_pub or svc_exposure[svc_name]["is_public_ingress"]
                    has_snip = has_snip or svc_exposure[svc_name]["has_custom_nginx_snippet"]
                    ing_hosts.update(svc_exposure[svc_name]["hosts"])
                if (svc.get("spec") or {}).get("type") in ("LoadBalancer", "NodePort"):
                    is_pub = True

        netpol = evaluate_network_policies(netpols, pod_labels)

        has_cloud_iam = any(
            k in pod_ann or k in sa_ann
            for k in (
                "iam.amazonaws.com/role",
                "eks.amazonaws.com/role-arn",
                "azure.workload.identity/client-id",
                "iam.gke.io/gcp-service-account",
            )
        )
        runs_root_priv = False
        has_sens_env = False
        has_sens_arg = False
        has_dangerous_caps = False
        mounts_host = any(bool(v.get("hostPath")) for v in (pod_spec.get("volumes") or []))
        pod_sc = pod_spec.get("securityContext") or {}
        has_host_network = pod_spec.get("hostNetwork") is True
        has_host_pid = pod_spec.get("hostPID") is True
        has_host_ipc = pod_spec.get("hostIPC") is True

        containers_info: list[dict[str, Any]] = []
        for cgroup in ("containers", "initContainers"):
            for c in pod_spec.get(cgroup) or []:
                cname = (c.get("name") or "").lower()
                cimg_repo = strip_image_tag(c.get("image", ""))
                sc = c.get("securityContext") or {}
                if sc.get("privileged") is True or sc.get("runAsUser") == 0:
                    runs_root_priv = True
                elif sc.get("runAsNonRoot") is not True and pod_sc.get("runAsNonRoot") is not True:
                    runs_root_priv = True
                caps = sc.get("capabilities") or {}
                for cap in caps.get("add") or []:
                    if str(cap).upper() in _DANGEROUS_CAPABILITIES:
                        has_dangerous_caps = True
                for e in c.get("env") or []:
                    if e.get("had_sensitive_plaintext_value") is True:
                        has_sens_env = True
                if c.get("had_sensitive_cli_arg") is True:
                    has_sens_arg = True

                is_sidecar = (cname in sidecar_names) or any(pat in cimg_repo for pat in sidecar_images)
                containers_info.append(
                    {"name": c.get("name", ""), "image_repo": cimg_repo, "is_sidecar": is_sidecar}
                )
                if cimg_repo and not is_sidecar:
                    image_to_workloads[cimg_repo].add(wl_name)

        matched_asset = _match_workload_to_asset(
            wl_name, pod_labels, matched_svcs, containers_info, ing_hosts, assets_by_key, explicit_shared_bases
        )

        exposure_flags = {
            "is_public_ingress": is_pub,
            "has_custom_nginx_snippet": has_snip,
            "has_cloud_iam_role": has_cloud_iam,
            "runs_as_root_or_privileged": runs_root_priv,
            "mounts_host_path": mounts_host,
            "has_sensitive_plaintext_env": has_sens_env,
            "has_sensitive_cli_arg": has_sens_arg,
            "has_network_policy_ingress": netpol["has_network_policy_ingress"],
            "has_network_policy_egress": netpol["has_network_policy_egress"],
            "has_overly_permissive_netpol": netpol["has_overly_permissive_netpol"],
            "has_host_network": has_host_network,
            "has_host_pid": has_host_pid,
            "has_host_ipc": has_host_ipc,
            "has_dangerous_capabilities": has_dangerous_caps,
        }
        workload_records.append(
            {
                "kind": kind,
                "name": wl_name,
                "namespace": wl_ns,
                "service_account": sa_name,
                "asset_key": matched_asset,
                "services": matched_svcs,
                "ingress_hosts": sorted(ing_hosts),
                "containers": containers_info,
                "exposure_flags": exposure_flags,
                "netpol_details": {
                    "overly_permissive_ingress": netpol["overly_permissive_ingress"],
                    "overly_permissive_egress": netpol["overly_permissive_egress"],
                    "allows_metadata_egress": netpol["allows_metadata_egress"],
                    "allows_kubelet_egress": netpol["allows_kubelet_egress"],
                },
            }
        )

    shared_base_repos: set[str] = set(explicit_shared_bases)
    for img_repo, wls in image_to_workloads.items():
        if len(wls) >= 2:
            shared_base_repos.add(img_repo)

    rbac_findings: list[dict[str, Any]] = []
    all_bindings = [("ClusterRoleBinding", b) for b in (crb_items or [])] + [("RoleBinding", b) for b in rolebindings]
    binding_extras = _binding_extra_reasons(all_bindings)
    matched_binding_keys: set[tuple[str, str]] = set()
    for wl in workload_records:
        sa = wl["service_account"]
        ns = wl["namespace"]
        for b_kind, binding in all_bindings:
            matched_subj = False
            for s in binding.get("subjects") or []:
                if s.get("kind") == "ServiceAccount" and s.get("name") == sa and (s.get("namespace") in (None, "", ns)):
                    matched_subj = True
                elif s.get("kind") == "Group" and s.get("name") == f"system:serviceaccounts:{ns}":
                    matched_subj = True
                elif s.get("name") == f"system:serviceaccount:{ns}:{sa}":
                    matched_subj = True
            if not matched_subj:
                continue

            binding_name = str((binding.get("metadata") or {}).get("name") or "")
            binding_key = (b_kind, binding_name)
            matched_binding_keys.add(binding_key)
            rr = binding.get("roleRef") or {}
            ref_kind = rr.get("kind", "")
            ref_name = rr.get("name", "")
            role_obj = roles_index.get((ref_kind, ref_name))
            reasons: set[str] = set(binding_extras.get(binding_key, []))
            severity: str | None = None

            if ref_name == "cluster-admin":
                reasons.add("Bound directly to cluster-admin")
                severity = "Critical"
            elif role_obj is not None:
                role_reasons, role_severity = _analyze_role_rules(role_obj.get("rules"))
                reasons.update(role_reasons)
                if role_severity:
                    severity = role_severity
            else:
                reasons.add(f"Referenced {ref_kind}/{ref_name} missing from rbac_roles export (manual review needed)")
                severity = "Medium"

            if reasons:
                if b_kind == "ClusterRoleBinding" and severity in (None, "High"):
                    severity = "Critical"
                elif severity is None:
                    severity = "High"
                rbac_findings.append(
                    {
                        "asset_key": wl["asset_key"] or f"k8s-wl-{wl['name']}",
                        "workload": wl["name"],
                        "service_account": sa,
                        "binding": f"{b_kind}/{binding_name}",
                        "role_ref": f"{ref_kind}/{ref_name}",
                        "severity": severity,
                        "reasons": "; ".join(sorted(reasons)),
                    }
                )

    for b_kind, binding in all_bindings:
        binding_name = str((binding.get("metadata") or {}).get("name") or "")
        binding_key = (b_kind, binding_name)
        if binding_key in matched_binding_keys:
            continue
        rr = binding.get("roleRef") or {}
        ref_kind = rr.get("kind", "")
        ref_name = rr.get("name", "")
        role_obj = roles_index.get((ref_kind, ref_name))
        reasons = set(binding_extras.get(binding_key, []))
        severity: str | None = None
        if ref_name == "cluster-admin":
            reasons.add("Bound directly to cluster-admin")
            severity = "Critical"
        elif ref_name in ("system:anonymous", "system:unauthenticated"):
            reasons.add(f"Binds to {ref_name}")
            severity = "High"
        elif role_obj is not None:
            role_reasons, role_severity = _analyze_role_rules(role_obj.get("rules"))
            reasons.update(role_reasons)
            if role_severity:
                severity = role_severity
        if reasons:
            if b_kind == "ClusterRoleBinding" and severity in (None, "High"):
                severity = "Critical"
            elif severity is None:
                severity = "High"
            subject_names = sorted(
                {
                    str(s.get("name") or "")
                    for s in binding.get("subjects") or []
                    if isinstance(s, Mapping) and s.get("name")
                }
            )
            rbac_findings.append(
                {
                    "asset_key": f"k8s-rbac-{b_kind.lower()}-{binding_name}",
                    "workload": "",
                    "service_account": subject_names[0] if len(subject_names) == 1 else "",
                    "binding": f"{b_kind}/{binding_name}",
                    "role_ref": f"{ref_kind}/{ref_name}",
                    "severity": severity,
                    "reasons": "; ".join(sorted(reasons)),
                }
            )

    referenced_roles: set[tuple[str, str]] = set()
    for _b_kind, binding in all_bindings:
        rr = binding.get("roleRef") or {}
        referenced_roles.add((str(rr.get("kind") or ""), str(rr.get("name") or "")))
    for (r_kind, r_name), role in sorted(roles_index.items()):
        if (r_kind, r_name) in referenced_roles:
            continue
        role_reasons, role_severity = _analyze_role_rules(role.get("rules"))
        if not role_reasons:
            continue
        rbac_findings.append(
            {
                "asset_key": f"k8s-rbac-{r_kind.lower()}-{r_name}",
                "workload": "",
                "service_account": "",
                "binding": f"{r_kind}/{r_name}",
                "role_ref": f"{r_kind}/{r_name}",
                "severity": role_severity or "High",
                "reasons": "; ".join(role_reasons),
            }
        )

    referenced_sa: set[str] = set()
    for wl in workload_records:
        if wl.get("service_account"):
            referenced_sa.add(str(wl["service_account"]))
    for _b_kind, binding in all_bindings:
        for subject in binding.get("subjects") or []:
            if isinstance(subject, Mapping) and subject.get("kind") == "ServiceAccount" and subject.get("name"):
                referenced_sa.add(str(subject["name"]))
    for sa_name in sorted(sas):
        if not sa_name or sa_name in referenced_sa:
            continue
        rbac_findings.append(
            {
                "asset_key": f"k8s-sa-{sa_name}",
                "workload": "",
                "service_account": sa_name,
                "binding": "",
                "role_ref": "",
                "severity": "Medium",
                "reasons": "ServiceAccount is not bound to any workload or RoleBinding",
            }
        )

    configmap_findings: list[dict[str, Any]] = []
    for cm in configmaps:
        meta = cm.get("metadata") or {}
        cm_name = str(meta.get("name") or "")
        sensitive_keys = _configmap_sensitive_keys(cm)
        if not sensitive_keys:
            continue
        configmap_findings.append(
            {
                "asset_key": f"k8s-cm-{cm_name}",
                "configmap": cm_name,
                "namespace": str(meta.get("namespace") or ""),
                "sensitive_keys": sensitive_keys,
                "severity": "High",
                "reasons": f"Sensitive keys/values in ConfigMap: {', '.join(sensitive_keys)}",
            }
        )

    return {
        "workloads": workload_records,
        "ingresses": ingress_records,
        "shared_base_repos": shared_base_repos,
        "rbac_findings": rbac_findings,
        "configmap_findings": configmap_findings,
    }
