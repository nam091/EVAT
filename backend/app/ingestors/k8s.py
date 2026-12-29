from __future__ import annotations

import json
import re
from typing import Any

import yaml

from app.core.errors import ApiError
from app.engines.sanitizer import REDACTED, is_sensitive_key, is_zip_payload, safe_read_zip, sanitize_k8s_object
from app.engines.stride import evidence_hint_for, map_rule_stride
from app.services.graph_store import IngestWriter

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob"}
SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}
TLS_PORTS = {443, 8443, 636, 990, 9443}
EXTERNAL_NODE_KEY = "ext:internet"


def _looks_like_helm_template(data: bytes) -> bool:
    return b"{{" in data and b"}}" in data


def _parse_yaml_or_json(payload: bytes, filename: str) -> list[dict[str, Any]]:
    if not payload or not payload.strip():
        raise ApiError(422, "EMPTY_FILE", "Tệp rỗng, không có dữ liệu Kubernetes để nạp.")
    if _looks_like_helm_template(payload):
        raise ApiError(
            422,
            "HELM_TEMPLATE_UNRENDERED",
            "Phát hiện Helm template thô chưa render ({{ ... }}). Hãy chạy `helm template` rồi nạp manifest đã render.",
        )
    text = payload.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    docs: list[Any] = []
    lower_name = filename.lower()
    if lower_name.endswith(".json") or stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ApiError(422, "INVALID_JSON", "Không thể phân tích tệp JSON Kubernetes.") from exc
        if isinstance(parsed, dict) and isinstance(parsed.get("items"), list):
            docs = list(parsed["items"])
        elif isinstance(parsed, list):
            docs = parsed
        else:
            docs = [parsed]
    else:
        try:
            docs = list(yaml.safe_load_all(text))
        except yaml.YAMLError as exc:
            raise ApiError(422, "INVALID_YAML", "Không thể phân tích tệp YAML Kubernetes.") from exc
    result: list[dict[str, Any]] = []
    for doc in docs:
        if doc is None:
            continue
        if isinstance(doc, dict) and isinstance(doc.get("items"), list) and str(doc.get("kind", "")) == "List":
            result.extend(item for item in doc["items"] if isinstance(item, dict))
            continue
        if isinstance(doc, dict):
            if str(doc.get("kind", "")) == "List" and isinstance(doc.get("items"), list):
                result.extend(item for item in doc["items"] if isinstance(item, dict))
                continue
            result.append(doc)
    return result


def _load_manifests(data: bytes, filename: str) -> list[dict[str, Any]]:
    if not data or not data.strip():
        raise ApiError(422, "EMPTY_FILE", "Tệp rỗng, không có dữ liệu Kubernetes để nạp.")
    lower = filename.lower()
    if lower.endswith("chart.yaml"):
        raise ApiError(
            422,
            "HELM_TEMPLATE_UNRENDERED",
            "Phát hiện Chart.yaml (Helm chart chưa render). Hãy chạy `helm template` rồi nạp manifest đã render.",
        )
    if is_zip_payload(data, filename):
        entries = safe_read_zip(data, filename)
        docs: list[dict[str, Any]] = []
        manifest_found = False
        for name, payload in entries:
            base = name.rsplit("/", 1)[-1].lower()
            if base == "chart.yaml":
                raise ApiError(
                    422,
                    "HELM_TEMPLATE_UNRENDERED",
                    "Gói ZIP chứa Chart.yaml (Helm chart chưa render). Hãy chạy `helm template` trước khi nạp.",
                )
            if base in {"values.yaml", "values.yml", "readme.md"} or base.startswith("."):
                continue
            if not (base.endswith((".yaml", ".yml", ".json"))):
                continue
            if _looks_like_helm_template(payload):
                raise ApiError(
                    422,
                    "HELM_TEMPLATE_UNRENDERED",
                    f"Tệp {name} chứa Helm template thô chưa render ({{{{ ... }}}}).",
                )
            parsed = _parse_yaml_or_json(payload, name)
            manifest_docs = [d for d in parsed if isinstance(d.get("kind"), str)]
            if manifest_docs:
                manifest_found = True
                docs.extend(manifest_docs)
        if not manifest_found:
            raise ApiError(422, "NO_MANIFEST", "Gói ZIP không chứa manifest Kubernetes hợp lệ (thiếu trường kind).")
        return docs
    docs = _parse_yaml_or_json(data, filename)
    manifests = [d for d in docs if isinstance(d.get("kind"), str)]
    if not manifests:
        if any(isinstance(d, dict) and "apiVersion" in d and "version" in d for d in docs):
            raise ApiError(
                422,
                "HELM_TEMPLATE_UNRENDERED",
                "Tệp giống Chart.yaml (Helm chart chưa render). Hãy chạy `helm template` trước khi nạp.",
            )
        raise ApiError(422, "INVALID_MANIFEST", "Không tìm thấy tài nguyên Kubernetes hợp lệ (thiếu trường kind).")
    return manifests


def _detect_live_snapshot(docs: list[dict[str, Any]]) -> bool:
    for doc in docs:
        metadata = doc.get("metadata") or {}
        if metadata.get("resourceVersion") or metadata.get("managedFields"):
            return True
        if doc.get("status") and str(doc.get("kind")) in {"Node", "Pod", "Deployment", "Service", "StatefulSet", "DaemonSet"}:
            return True
    return False


def _pod_spec(doc: dict[str, Any]) -> dict[str, Any]:
    kind = str(doc.get("kind"))
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec if isinstance(spec, dict) else {}
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
    template = spec.get("template") if isinstance(spec, dict) else None
    if isinstance(template, dict):
        return template.get("spec") or {}
    return {}


def _pod_labels(doc: dict[str, Any]) -> dict[str, str]:
    kind = str(doc.get("kind"))
    if kind == "Pod":
        labels = (doc.get("metadata") or {}).get("labels") or {}
        return {str(k): str(v) for k, v in labels.items()}
    spec = doc.get("spec") or {}
    template = spec.get("template") if isinstance(spec, dict) else {}
    labels = ((template or {}).get("metadata") or {}).get("labels") or {}
    merged = dict((doc.get("metadata") or {}).get("labels") or {})
    merged.update(labels)
    return {str(k): str(v) for k, v in merged.items()}


def infer_role_tech(labels: dict[str, str], name: str, kind: str) -> str:
    component = (
        labels.get("app.kubernetes.io/component")
        or labels.get("component")
        or labels.get("tier")
        or labels.get("role")
        or labels.get("app.kubernetes.io/name")
        or labels.get("app")
        or ""
    )
    joined = f"{component} {name}".lower()
    if any(token in joined for token in ("web", "frontend", "front-end", "nginx", "apache", "httpd", "gateway", "proxy")):
        return "Web Server"
    if any(token in joined for token in ("database", "postgres", "mysql", "mariadb", "mongo", "oracle", "mssql", "db")):
        return "Database"
    if any(token in joined for token in ("redis", "memcached", "cache")):
        return "Cache"
    if any(token in joined for token in ("queue", "kafka", "rabbit", "worker", "consumer")):
        return "Worker"
    if any(token in joined for token in ("auth", "keycloak", "identity", "sso")):
        return "Identity Service"
    if any(token in joined for token in ("api", "backend", "back-end", "server", "service", "app")):
        return "Core API"
    if component:
        return component[:1].upper() + component[1:]
    return f"{kind} Workload"


def _iter_containers(pod_spec: dict[str, Any]) -> list[dict[str, Any]]:
    containers: list[dict[str, Any]] = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        values = pod_spec.get(key) or []
        if isinstance(values, list):
            containers.extend(c for c in values if isinstance(c, dict))
    return containers


def _sensitive_env_names(raw_doc: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for container in _iter_containers(_pod_spec(raw_doc)):
        env = container.get("env") or []
        if not isinstance(env, list):
            continue
        for entry in env:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "")
            value = entry.get("value")
            if value not in (None, "") and is_sensitive_key(name) and name not in names:
                names.append(name)
    return names


def _image_is_latest(image: str) -> bool:
    if not image or "@sha256:" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return True
    return last.rsplit(":", 1)[-1].lower() == "latest"


def _labels_match(selector: dict[str, Any], labels: dict[str, str]) -> bool:
    if not selector:
        return False
    for key, value in selector.items():
        if str(labels.get(str(key), "")) != str(value):
            return False
    return True


def _ensure_external(writer: IngestWriter, source_domain: str) -> str:
    return writer.upsert_node(
        {
            "node_key": EXTERNAL_NODE_KEY,
            "layer": "NETWORK",
            "kind": "EXTERNAL_ENTITY",
            "name": "Internet / WAN",
            "role_tech": "External Entity",
            "zone": "EXTERNAL",
            "trust_boundary": "External",
            "machine_segregation": "EXTERNAL",
            "source_domain": source_domain,
            "attributes": {
                "is_external": True,
                "identifiers": [{"type": "name", "value": "internet"}],
            },
        }
    )


def _add_rule_finding(
    writer: IngestWriter,
    *,
    asset_key: str,
    rule_code: str,
    title: str,
    description: str,
    recommendation: str,
    severity: str,
    flags: dict[str, Any] | None = None,
    evidence: dict[str, Any] | None = None,
    vuln_suffix: str | None = None,
) -> str:
    vuln_id = f"{rule_code}:{vuln_suffix}" if vuln_suffix else rule_code
    return writer.upsert_finding(
        {
            "source_domain": "K8S",
            "vuln_id": vuln_id,
            "cve": None,
            "cwe": [],
            "title": title,
            "description": description,
            "recommendation": recommendation,
            "severity": severity,
            "stride_labels": map_rule_stride(rule_code),
            "stride_unmapped": not map_rule_stride(rule_code),
            "structured_flags": flags or {},
            "evidence": evidence or {},
            "required_evidence_hint": evidence_hint_for("K8S", rule_code),
        },
        asset_key,
    )


def ingest_k8s(writer: IngestWriter, data: bytes, filename: str, requested_mode: str = "auto") -> dict[str, Any]:
    docs = _load_manifests(data, filename)
    live_detected = _detect_live_snapshot(docs)
    requested = (requested_mode or "auto").strip().upper()
    if requested in {"LIVE_SNAPSHOT", "STATIC_MANIFEST"}:
        source_mode = requested
    else:
        source_mode = "LIVE_SNAPSHOT" if live_detected else "STATIC_MANIFEST"
    writer.batch.source_mode = source_mode
    if source_mode == "STATIC_MANIFEST":
        writer.add_warning(
            "STATIC_MANIFEST_DRIFT",
            "STATIC_MANIFEST: nguồn tĩnh từ manifest — cần đối chiếu drift với cluster đang chạy thật.",
        )

    raw_sensitive_env: dict[tuple[str, str, str], list[str]] = {}
    raw_pod_ips: dict[tuple[str, str, str], list[str]] = {}
    raw_node_ips: dict[str, list[str]] = {}
    sanitized_docs: list[dict[str, Any]] = []
    for doc in docs:
        kind = str(doc.get("kind"))
        metadata = doc.get("metadata") or {}
        ns = str(metadata.get("namespace") or "default")
        name = str(metadata.get("name") or "")
        if kind in WORKLOAD_KINDS:
            env_names = _sensitive_env_names(doc)
            if env_names:
                raw_sensitive_env[(kind, ns, name)] = env_names
            status = doc.get("status") or {}
            ips: list[str] = []
            if status.get("podIP"):
                ips.append(str(status["podIP"]))
            for entry in status.get("podIPs") or []:
                if isinstance(entry, dict) and entry.get("ip"):
                    ips.append(str(entry["ip"]))
            if ips:
                raw_pod_ips[(kind, ns, name)] = sorted(set(ips))
        elif kind == "Node":
            addresses = (doc.get("status") or {}).get("addresses") or []
            raw_node_ips[name] = [str(a.get("address")) for a in addresses if isinstance(a, dict) and str(a.get("type")) == "InternalIP"]
        clean, count = sanitize_k8s_object(doc)
        writer.stats["redactions"] += count
        if isinstance(clean, dict) and isinstance(clean.get("kind"), str):
            sanitized_docs.append(clean)

    services: list[dict[str, Any]] = []
    ingresses: list[dict[str, Any]] = []
    workloads: list[dict[str, Any]] = []
    node_names: dict[str, str] = {}
    sa_automount: dict[tuple[str, str], bool] = {}
    netpol_by_ns: dict[str, list[dict[str, Any]]] = {}
    role_rules: dict[tuple[str, str], list[dict[str, Any]]] = {}
    bindings: list[dict[str, Any]] = []
    namespaces_seen: set[str] = set()

    for doc in sanitized_docs:
        kind = str(doc.get("kind"))
        metadata = doc.get("metadata") or {}
        name = str(metadata.get("name") or "")
        ns = str(metadata.get("namespace") or "default")
        labels = {str(k): str(v) for k, v in ((metadata.get("labels") or {}).items())}
        if kind == "Namespace":
            namespaces_seen.add(name or "default")
        elif kind == "Node":
            node_labels = labels
            control_plane = any("control-plane" in k or k.endswith("/master") for k in node_labels) or "node-role.kubernetes.io/control-plane" in node_labels
            status = doc.get("status") or {}
            ips = list(raw_node_ips.get(name, []))
            identifiers = [{"type": "hostname", "value": name.lower()}] + [{"type": "ip", "value": ip} for ip in ips]
            node_key = writer.upsert_node(
                {
                    "node_key": f"k8s:node:{name}",
                    "layer": "APP_K8S",
                    "kind": "NODE",
                    "name": name,
                    "role_tech": "Control Plane Node" if control_plane else "Worker Node",
                    "zone": "CLUSTER",
                    "trust_boundary": "Cluster Nodes",
                    "machine_segregation": "CONTROL_PLANE" if control_plane else "WORKER_NODE",
                    "source_domain": "K8S",
                    "attributes": {
                        "identifiers": identifiers,
                        "hostname": name.lower(),
                        "ips": ips,
                        "labels": node_labels,
                        "kubelet_version": str((status.get("nodeInfo") or {}).get("kubeletVersion") or ""),
                    },
                }
            )
            node_names[name] = node_key
        elif kind in WORKLOAD_KINDS:
            pod_spec = _pod_spec(doc)
            pod_labels = _pod_labels(doc)
            containers = _iter_containers(pod_spec)
            container_names = [str(c.get("name") or "container") for c in containers]
            images = [str(c.get("image") or "") for c in containers if c.get("image")]
            security_contexts = [c.get("securityContext") or {} for c in containers]
            pod_sc = pod_spec.get("securityContext") or {}
            privileged = any(bool(sc.get("privileged")) for sc in security_contexts)
            host_network = pod_spec.get("hostNetwork") is True
            host_pid = pod_spec.get("hostPID") is True
            host_ipc = pod_spec.get("hostIPC") is True
            host_path = any(isinstance(v, dict) and v.get("hostPath") for v in (pod_spec.get("volumes") or []))
            host_ports: list[int] = []
            for c in containers:
                for p in c.get("ports") or []:
                    if isinstance(p, dict) and p.get("hostPort"):
                        try:
                            host_ports.append(int(p["hostPort"]))
                        except (TypeError, ValueError):
                            pass
            allow_privilege_escalation = any(sc.get("allowPrivilegeEscalation") is not False for sc in security_contexts) if containers else False
            run_as_non_root = pod_sc.get("runAsNonRoot") is True or (
                bool(containers) and all(sc.get("runAsNonRoot") is True for sc in security_contexts)
            )
            run_as_root = (pod_sc.get("runAsUser") == 0) or any(sc.get("runAsUser") == 0 for sc in security_contexts)
            read_only_root = bool(containers) and all(sc.get("readOnlyRootFilesystem") is True for sc in security_contexts)
            sa_name = str(pod_spec.get("serviceAccountName") or pod_spec.get("serviceAccount") or "default")
            automount = pod_spec.get("automountServiceAccountToken")
            if automount is None:
                automount = sa_automount.get((ns, sa_name), True)
            automount = bool(automount)
            limits_missing = any(
                not isinstance(((c.get("resources") or {}).get("limits")), dict)
                or not ((c.get("resources") or {}).get("limits") or {}).get("cpu")
                or not ((c.get("resources") or {}).get("limits") or {}).get("memory")
                for c in containers
            ) if containers else False
            image_latest = any(_image_is_latest(image) for image in images)
            role_tech = infer_role_tech(pod_labels, name, kind)
            if ns in SYSTEM_NAMESPACES:
                segregation = "CONTROL_PLANE"
            elif host_network or host_pid or host_ipc or host_path:
                segregation = "HOST_NAMESPACE"
            else:
                segregation = "WORKER_NODE"
            pod_ips: list[str] = list(raw_pod_ips.get((kind, ns, name), []))
            identifiers = [{"type": "namespace_service", "value": f"{ns}/{name}".lower()}]
            for ip in pod_ips:
                identifiers.append({"type": "ip", "value": ip})
            env_names = raw_sensitive_env.get((kind, ns, name), [])
            attrs = {
                "identifiers": identifiers,
                "namespace": ns,
                "workload_kind": kind,
                "name": name,
                "pod_ips": sorted(set(pod_ips)),
                "ips": sorted(set(pod_ips)),
                "service_account": sa_name,
                "labels": pod_labels,
                "images": images,
                "privileged": privileged,
                "host_network": host_network,
                "host_pid": host_pid,
                "host_ipc": host_ipc,
                "host_path": host_path,
                "host_ports": host_ports,
                "allow_privilege_escalation": allow_privilege_escalation,
                "run_as_root": run_as_root or not run_as_non_root,
                "read_only_root": read_only_root,
                "automount_token": automount,
                "limits_missing": limits_missing,
                "image_latest": image_latest,
                "sensitive_env_names": env_names,
                "cleartext_secret": bool(env_names),
            }
            is_crown = str(pod_labels.get("evat.io/crown-jewel", "")).lower() == "true" or str(pod_labels.get("data-tier", "")).lower() == "critical"
            if is_crown:
                attrs["is_crown_jewel"] = True
                attrs["crown_jewel_reason"] = "Nhãn workload chỉ định Crown Jewel"
            node_key = writer.upsert_node(
                {
                    "node_key": f"k8s:{kind.lower()}:{ns}/{name}",
                    "layer": "APP_K8S",
                    "kind": "WORKLOAD" if kind != "Pod" else "POD",
                    "name": name,
                    "role_tech": role_tech,
                    "zone": ns,
                    "trust_boundary": ns,
                    "machine_segregation": segregation,
                    "source_domain": "K8S",
                    "attributes": attrs,
                }
            )
            workloads.append(
                {
                    "key": node_key,
                    "kind": kind,
                    "ns": ns,
                    "name": name,
                    "labels": pod_labels,
                    "role_tech": role_tech,
                    "sa_name": sa_name,
                    "containers": container_names,
                    "raw_env_names": env_names,
                    "env_values": [str(env.get("value")) for c in containers for env in (c.get("env") or []) if isinstance(env, dict) and env.get("value") not in (None, "", REDACTED)],
                    "args": [str(a) for c in containers for a in (c.get("args") or []) + (c.get("command") or []) if isinstance(a, (str, int, float))],
                    "images": images,
                    "privileged": privileged,
                    "host_network": host_network,
                    "host_pid": host_pid,
                    "host_ipc": host_ipc,
                    "host_path": host_path,
                    "host_ports": host_ports,
                    "allow_privilege_escalation": allow_privilege_escalation,
                    "run_as_root": attrs["run_as_root"],
                    "read_only_root": read_only_root,
                    "automount": automount,
                    "limits_missing": limits_missing,
                    "image_latest": image_latest,
                }
            )
        elif kind == "Service":
            spec = doc.get("spec") or {}
            svc_type = str(spec.get("type") or "ClusterIP")
            ports = []
            for p in spec.get("ports") or []:
                if not isinstance(p, dict):
                    continue
                ports.append(
                    {
                        "port": int(p.get("port") or 0),
                        "target_port": p.get("targetPort"),
                        "protocol": str(p.get("protocol") or "TCP").lower(),
                        "node_port": p.get("nodePort"),
                    }
                )
            selector = {str(k): str(v) for k, v in ((spec.get("selector") or {}).items())}
            identifiers = [
                {"type": "namespace_service", "value": f"{ns}/{name}".lower()},
                {"type": "service", "value": name.lower()},
            ]
            external = svc_type in {"NodePort", "LoadBalancer"}
            node_key = writer.upsert_node(
                {
                    "node_key": f"k8s:service:{ns}/{name}",
                    "layer": "APP_K8S",
                    "kind": "SERVICE",
                    "name": name,
                    "role_tech": "Ingress Service" if external else "Cluster Service",
                    "zone": ns,
                    "trust_boundary": ns,
                    "machine_segregation": "WORKER_NODE",
                    "source_domain": "K8S",
                    "attributes": {
                        "identifiers": identifiers,
                        "namespace": ns,
                        "service_name": name,
                        "service_type": svc_type,
                        "ports": ports,
                        "exposed_ports": [p["port"] for p in ports],
                        "selector": selector,
                        "is_external": external,
                    },
                }
            )
            services.append({"key": node_key, "ns": ns, "name": name, "type": svc_type, "selector": selector, "ports": ports, "external": external})
        elif kind == "Ingress":
            spec = doc.get("spec") or {}
            annotations = {str(k): str(v) for k, v in ((metadata.get("annotations") or {}).items())}
            tls = bool(spec.get("tls"))
            has_auth = any("auth" in key.lower() for key in annotations)
            backends: list[dict[str, Any]] = []
            hosts: list[str] = []
            for rule in spec.get("rules") or []:
                if not isinstance(rule, dict):
                    continue
                if rule.get("host"):
                    hosts.append(str(rule["host"]))
                for path in ((rule.get("http") or {}).get("paths") or []):
                    if not isinstance(path, dict):
                        continue
                    backend = path.get("backend") or {}
                    svc = backend.get("service") or {}
                    svc_name = svc.get("name") or (backend.get("serviceName") if isinstance(backend.get("serviceName"), str) else "")
                    svc_port = ((svc.get("port") or {}).get("number") if isinstance(svc.get("port"), dict) else None) or backend.get("servicePort") or 443
                    if svc_name:
                        backends.append({"service": str(svc_name), "port": int(svc_port)})
            default_backend = spec.get("defaultBackend") or spec.get("backend") or {}
            svc = default_backend.get("service") or {}
            if svc.get("name"):
                svc_port = ((svc.get("port") or {}).get("number") if isinstance(svc.get("port"), dict) else None) or 443
                backends.append({"service": str(svc["name"]), "port": int(svc_port)})
            node_key = writer.upsert_node(
                {
                    "node_key": f"k8s:ingress:{ns}/{name}",
                    "layer": "APP_K8S",
                    "kind": "INGRESS",
                    "name": name,
                    "role_tech": "Ingress",
                    "zone": ns,
                    "trust_boundary": ns,
                    "machine_segregation": "WORKER_NODE",
                    "source_domain": "K8S",
                    "attributes": {
                        "identifiers": [{"type": "namespace_service", "value": f"{ns}/{name}".lower()}],
                        "namespace": ns,
                        "hosts": hosts,
                        "tls": tls,
                        "has_auth": has_auth,
                        "backends": backends,
                    },
                }
            )
            ingresses.append({"key": node_key, "ns": ns, "name": name, "tls": tls, "has_auth": has_auth, "backends": backends, "hosts": hosts})
        elif kind == "NetworkPolicy":
            spec = doc.get("spec") or {}
            selector = spec.get("podSelector") or {}
            netpol_by_ns.setdefault(ns, []).append(selector.get("matchLabels") or {})
        elif kind == "ServiceAccount":
            automount = doc.get("automountServiceAccountToken")
            if automount is None:
                automount = metadata.get("automountServiceAccountToken")
            sa_automount[(ns, name)] = True if automount is None else bool(automount)
        elif kind in {"Role", "ClusterRole"}:
            scope = "ClusterRole" if kind == "ClusterRole" else ns
            role_rules[(scope, name)] = list(doc.get("rules") or [])
        elif kind in {"RoleBinding", "ClusterRoleBinding"}:
            bindings.append(
                {
                    "kind": kind,
                    "ns": ns,
                    "name": name,
                    "role_ref": doc.get("roleRef") or {},
                    "subjects": doc.get("subjects") or [],
                }
            )

    # Recompute automount for workloads now that all ServiceAccounts are known.
    for workload in workloads:
        explicit = sa_automount.get((workload["ns"], workload["sa_name"]))
        if explicit is not None and explicit is False:
            workload["automount"] = False
            node = writer.get_node(workload["key"])
            if node is not None:
                attrs = dict(node.attributes or {})
                attrs["automount_token"] = False
                node.attributes = attrs

    # NetworkPolicy coverage
    for workload in workloads:
        policies = netpol_by_ns.get(workload["ns"], [])
        covered = any((not selector) or _labels_match(selector, workload["labels"]) for selector in policies)
        workload["netpol_covered"] = covered
        node = writer.get_node(workload["key"])
        if node is not None:
            attrs = dict(node.attributes or {})
            attrs["has_network_policy"] = covered
            node.attributes = attrs

    # Service -> Workload edges + external exposure
    external_key: str | None = None
    for svc in services:
        matched_workloads = [
            w for w in workloads if w["ns"] == svc["ns"] and _labels_match(svc["selector"], w["labels"])
        ]
        svc_node = writer.get_node(svc["key"])
        first_port = svc["ports"][0] if svc["ports"] else {"port": 80, "protocol": "tcp", "node_port": None}
        port = int(first_port.get("port") or 80)
        proto = str(first_port.get("protocol") or "tcp").upper()
        label = f"{proto}/{port}"
        has_tls = port in TLS_PORTS
        for workload in matched_workloads:
            writer.upsert_edge(
                {
                    "source_key": svc["key"],
                    "target_key": workload["key"],
                    "layer": "APP_K8S",
                    "kind": "EXPOSE",
                    "protocol": proto.lower(),
                    "port": port,
                    "label": label,
                    "provenance": "OBSERVED",
                    "has_tls": has_tls,
                    "has_auth": False,
                    "attributes": {"service": svc["name"], "namespace": svc["ns"]},
                }
            )
        if svc["external"]:
            if external_key is None:
                external_key = _ensure_external(writer, "K8S")
            node_port = first_port.get("node_port") or port
            writer.upsert_edge(
                {
                    "source_key": external_key,
                    "target_key": svc["key"],
                    "layer": "APP_K8S",
                    "kind": "EXPOSE",
                    "protocol": proto.lower(),
                    "port": int(node_port),
                    "label": f"{proto}/{node_port}",
                    "provenance": "OBSERVED",
                    "has_tls": has_tls,
                    "has_auth": False,
                    "attributes": {"service": svc["name"], "service_type": svc["type"]},
                }
            )
            _add_rule_finding(
                writer,
                asset_key=svc["key"],
                rule_code="EVAT-K8S-007",
                title="Service phơi nhiễm ra ngoài cluster (NodePort/LoadBalancer)",
                description=f"Service {svc['ns']}/{svc['name']} kiểu {svc['type']} mở cổng {node_port}/{proto} ra ngoài cluster.",
                recommendation="Hạn chế dùng NodePort/LoadBalancer công khai; đặt sau Ingress có TLS và xác thực, giới hạn source IP.",
                severity="MEDIUM",
                flags={},
                evidence={"namespace": svc["ns"], "service": svc["name"], "service_type": svc["type"], "ports": svc["ports"], "has_tls": has_tls},
            )
            if svc_node is not None:
                attrs = dict(svc_node.attributes or {})
                attrs["is_external"] = True
                svc_node.attributes = attrs

    # Ingress wiring + TLS finding
    for ingress in ingresses:
        if external_key is None:
            external_key = _ensure_external(writer, "K8S")
        scheme_port = 443 if ingress["tls"] else 80
        label = f"{'HTTPS' if ingress['tls'] else 'HTTP'}/{scheme_port}"
        writer.upsert_edge(
            {
                "source_key": external_key,
                "target_key": ingress["key"],
                "layer": "APP_K8S",
                "kind": "EXPOSE",
                "protocol": "tcp",
                "port": scheme_port,
                "label": label,
                "provenance": "OBSERVED",
                "has_tls": ingress["tls"],
                "has_auth": ingress["has_auth"],
                "attributes": {"hosts": ingress["hosts"], "namespace": ingress["ns"]},
            }
        )
        seen_services: set[tuple[str, int]] = set()
        for backend in ingress["backends"]:
            target = next((s for s in services if s["ns"] == ingress["ns"] and s["name"] == backend["service"]), None)
            if target is None or (target["name"], backend["port"]) in seen_services:
                continue
            seen_services.add((target["name"], backend["port"]))
            writer.upsert_edge(
                {
                    "source_key": ingress["key"],
                    "target_key": target["key"],
                    "layer": "APP_K8S",
                    "kind": "EXPOSE",
                    "protocol": "tcp",
                    "port": backend["port"],
                    "label": f"TCP/{backend['port']}",
                    "provenance": "OBSERVED",
                    "has_tls": ingress["tls"],
                    "has_auth": ingress["has_auth"],
                    "attributes": {"hosts": ingress["hosts"], "namespace": ingress["ns"]},
                }
            )
        if not ingress["tls"]:
            _add_rule_finding(
                writer,
                asset_key=ingress["key"],
                rule_code="EVAT-K8S-014",
                title="Ingress không cấu hình TLS",
                description=f"Ingress {ingress['ns']}/{ingress['name']} không có khối `spec.tls`, lưu lượng từ ngoài vào có thể truyền ở dạng rõ.",
                recommendation="Cấu hình `spec.tls` với chứng chỉ hợp lệ và chuyển hướng HTTP sang HTTPS.",
                severity="MEDIUM",
                flags={"cleartext_transport": True},
                evidence={"namespace": ingress["ns"], "ingress": ingress["name"], "hosts": ingress["hosts"]},
            )

    # Inferred workload -> service calls from env/args
    for workload in workloads:
        strings = " ".join(workload["env_values"] + workload["args"])
        if not strings.strip():
            continue
        for svc in services:
            same_ns = svc["ns"] == workload["ns"]
            pattern = re.compile(rf"(?<![\w-]){re.escape(svc['name'])}(?:\.{re.escape(svc['ns'])})?(?![\w-])", re.IGNORECASE)
            if not pattern.search(strings):
                continue
            if svc["ns"] != workload["ns"] and not re.search(rf"{re.escape(svc['name'])}\.{re.escape(svc['ns'])}", strings, re.IGNORECASE):
                continue
            # Skip when the workload is the direct backend of that service (selector match).
            if same_ns and _labels_match(svc["selector"], workload["labels"]):
                continue
            https = bool(re.search(rf"https://{re.escape(svc['name'])}", strings, re.IGNORECASE))
            port = 443 if https else 80
            writer.upsert_edge(
                {
                    "source_key": workload["key"],
                    "target_key": svc["key"],
                    "layer": "APP_K8S",
                    "kind": "FLOW",
                    "protocol": "tcp",
                    "port": port,
                    "label": f"{'HTTPS' if https else 'HTTP'}/{port}",
                    "provenance": "INFERRED",
                    "has_tls": https,
                    "has_auth": False,
                    "attributes": {"inferred_from": "env/args reference", "service": svc["name"], "namespace": svc["ns"]},
                }
            )

    # RBAC wildcard bindings
    for binding in bindings:
        role_ref = binding["role_ref"] or {}
        role_name = str(role_ref.get("name") or "")
        role_kind = str(role_ref.get("kind") or "Role")
        scope = "ClusterRole" if role_kind == "ClusterRole" else binding["ns"]
        rules = role_rules.get((scope, role_name), [])
        wildcard = role_name == "cluster-admin" or any(
            "*" in (rule.get("verbs") or []) or "*" in (rule.get("resources") or []) or "*" in (rule.get("apiGroups") or [])
            for rule in rules
            if isinstance(rule, dict)
        )
        if not wildcard:
            continue
        for subject in binding["subjects"]:
            if not isinstance(subject, dict):
                continue
            if str(subject.get("kind")) != "ServiceAccount":
                continue
            sa_ns = str(subject.get("namespace") or binding["ns"])
            sa_name = str(subject.get("name") or "")
            if not sa_name:
                continue
            targets = [w for w in workloads if w["ns"] == sa_ns and w["sa_name"] == sa_name]
            if not targets:
                sa_key = writer.upsert_node(
                    {
                        "node_key": f"k8s:sa:{sa_ns}/{sa_name}",
                        "layer": "APP_K8S",
                        "kind": "PROCESS",
                        "name": sa_name,
                        "role_tech": "ServiceAccount",
                        "zone": sa_ns,
                        "trust_boundary": sa_ns,
                        "machine_segregation": "WORKER_NODE",
                        "source_domain": "K8S",
                        "attributes": {
                            "identifiers": [{"type": "namespace_service", "value": f"{sa_ns}/{sa_name}".lower()}],
                            "namespace": sa_ns,
                            "rbac_wildcard": True,
                        },
                    }
                )
                targets = [{"key": sa_key, "ns": sa_ns, "name": sa_name}]
            for target in targets:
                _add_rule_finding(
                    writer,
                    asset_key=target["key"],
                    rule_code="EVAT-K8S-009",
                    title="Phân quyền RBAC quá rộng (wildcard/cluster-admin)",
                    description=f"ServiceAccount {sa_ns}/{sa_name} được gán {role_kind} {role_name} có quyền wildcard hoặc cluster-admin.",
                    recommendation="Thu hẹp verbs/resources theo nguyên tắc tối thiểu; tránh gán cluster-admin cho ServiceAccount ứng dụng.",
                    severity="HIGH",
                    flags={"privileged": True},
                    evidence={"binding": binding["name"], "binding_kind": binding["kind"], "role": role_name, "service_account": f"{sa_ns}/{sa_name}"},
                    vuln_suffix=f"{sa_ns}/{sa_name}/{binding['name']}",
                )
                node = writer.get_node(target["key"])
                if node is not None:
                    attrs = dict(node.attributes or {})
                    attrs["privileged"] = True
                    attrs["rbac_wildcard"] = True
                    node.attributes = attrs

    # Per-workload posture findings
    for workload in workloads:
        key = workload["key"]
        base_evidence = {
            "namespace": workload["ns"],
            "workload": workload["name"],
            "workload_kind": workload["kind"],
            "containers": workload["containers"],
            "images": workload["images"],
        }
        if workload["privileged"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-001", title="Container chạy ở chế độ privileged",
                description=f"Workload {workload['ns']}/{workload['name']} bật `securityContext.privileged: true`, gần như có toàn quyền trên node.",
                recommendation="Tắt privileged; dùng capabilities tối thiểu và Pod Security Admission ở mức restricted/baseline.",
                severity="HIGH", flags={"privileged": True}, evidence=base_evidence)
        if workload["host_network"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-002", title="Workload dùng hostNetwork",
                description=f"Workload {workload['ns']}/{workload['name']} dùng `hostNetwork: true`, phơi nhiễm cổng và dịch vụ của node.",
                recommendation="Tắt hostNetwork trừ thành phần hạ tầng đặc biệt; dùng Service/Ingress thay thế.",
                severity="HIGH", flags={"host_network": True}, evidence=base_evidence)
        if workload["host_pid"] or workload["host_ipc"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-003", title="Workload chia sẻ host PID/IPC namespace",
                description=f"Workload {workload['ns']}/{workload['name']} dùng hostPID/hostIPC, có thể quan sát hoặc can thiệp tiến trình node.",
                recommendation="Tắt hostPID và hostIPC cho workload ứng dụng.",
                severity="HIGH", flags={}, evidence={**base_evidence, "host_pid": workload["host_pid"], "host_ipc": workload["host_ipc"]})
        if workload["allow_privilege_escalation"] or workload["run_as_root"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-004", title="Container có thể leo thang đặc quyền hoặc chạy root",
                description=f"Workload {workload['ns']}/{workload['name']} chưa tắt allowPrivilegeEscalation hoặc chưa ép runAsNonRoot.",
                recommendation="Đặt `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `runAsUser` khác 0.",
                severity="MEDIUM", flags={}, evidence={**base_evidence, "allow_privilege_escalation": workload["allow_privilege_escalation"], "run_as_root": workload["run_as_root"]})
        if not workload["read_only_root"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-005", title="Root filesystem có thể ghi",
                description=f"Workload {workload['ns']}/{workload['name']} không đặt `readOnlyRootFilesystem: true`.",
                recommendation="Đặt readOnlyRootFilesystem: true và dùng volume tạm cho dữ liệu cần ghi.",
                severity="LOW", flags={}, evidence=base_evidence)
        if workload["host_path"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-006", title="Mount hostPath từ node",
                description=f"Workload {workload['ns']}/{workload['name']} mount thư mục/tệp từ host qua hostPath.",
                recommendation="Loại bỏ hostPath; dùng CSI volume hoặc emptyDir với phạm vi hẹp.",
                severity="HIGH", flags={"host_path": True}, evidence=base_evidence)
        if workload["host_ports"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-016", title="Container dùng hostPort",
                description=f"Workload {workload['ns']}/{workload['name']} mở hostPort {workload['host_ports']} trực tiếp trên node.",
                recommendation="Bỏ hostPort, sử dụng Service/Ingress để kiểm soát điểm vào.",
                severity="MEDIUM", flags={}, evidence={**base_evidence, "host_ports": workload["host_ports"]})
        if workload["automount"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-011", title="ServiceAccount token tự động mount",
                description=f"Workload {workload['ns']}/{workload['name']} tự động mount token của ServiceAccount `{workload['sa_name']}`.",
                recommendation="Đặt `automountServiceAccountToken: false` nếu workload không gọi Kubernetes API.",
                severity="LOW", flags={}, evidence={**base_evidence, "service_account": workload["sa_name"]})
        if workload["image_latest"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-012", title="Image dùng tag động (latest/không tag)",
                description=f"Workload {workload['ns']}/{workload['name']} dùng image không ghim phiên bản hoặc digest.",
                recommendation="Ghim image theo tag bất biến hoặc digest sha256.",
                severity="LOW", flags={}, evidence={**base_evidence, "images": workload["images"]})
        if workload["limits_missing"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-013", title="Thiếu resource limits",
                description=f"Workload {workload['ns']}/{workload['name']} chưa đặt đầy đủ CPU/memory limits.",
                recommendation="Đặt requests/limits cho mọi container và cân nhắc LimitRange/ResourceQuota.",
                severity="LOW", flags={}, evidence=base_evidence)
        if workload["raw_env_names"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-010", title="Bí mật hardcode trong biến môi trường",
                description=f"Workload {workload['ns']}/{workload['name']} có biến môi trường chứa giá trị bí mật dạng rõ: {', '.join(workload['raw_env_names'])}.",
                recommendation="Chuyển sang Kubernetes Secret hoặc secret manager; giá trị đã được che trong dữ liệu lưu trữ.",
                severity="MEDIUM", flags={"cleartext_secret": True}, evidence={**base_evidence, "env_names": workload["raw_env_names"], "value": REDACTED})
        if workload["ns"] == "default":
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-015", title="Workload triển khai trong namespace default",
                description=f"Workload {workload['ns']}/{workload['name']} nằm trong namespace `default` thay vì namespace tách biệt theo miền tin cậy.",
                recommendation="Tách workload sang namespace riêng theo ranh giới tin cậy và áp NetworkPolicy/RBAC tương ứng.",
                severity="LOW", flags={}, evidence=base_evidence)
        if not workload["netpol_covered"]:
            _add_rule_finding(writer, asset_key=key, rule_code="EVAT-K8S-008", title="Namespace chưa có NetworkPolicy bao phủ workload",
                description=f"Workload {workload['ns']}/{workload['name']} không được NetworkPolicy nào chọn, mặc định cho phép mọi luồng Đông-Tây.",
                recommendation="Tạo default-deny NetworkPolicy và chỉ mở các luồng cần thiết giữa các workload.",
                severity="MEDIUM", flags={}, evidence={**base_evidence, "network_policy_count": len(netpol_by_ns.get(workload["ns"], []))})

    writer.deactivate_missing_findings("K8S", scope_assets=None)
    return {
        "source_mode": source_mode,
        "documents": len(docs),
        "workloads": len(workloads),
        "services": len(services),
        "ingresses": len(ingresses),
        "namespaces": sorted({w["ns"] for w in workloads} | namespaces_seen),
    }


def detect(data: bytes, filename: str) -> bool:
    lower = str(filename or "").lower()
    if lower.endswith((".yaml", ".yml", ".json")):
        text = (data or b"")[:6000].decode("utf-8", errors="ignore")
        return any(token in text for token in ("apiVersion:", '"apiVersion"', "kind: Deployment", "kind: Pod", "kind: Service"))
    return False


def ingest(data: bytes, filename: str, writer) -> dict[str, Any]:
    return ingest_k8s(writer, data, filename, getattr(writer, "requested_source_mode", "auto") or "auto")
