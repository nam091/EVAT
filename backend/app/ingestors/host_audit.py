from __future__ import annotations

import csv
import hashlib
import io
import json
from typing import Any

from defusedxml.ElementTree import fromstring as safe_fromstring
from defusedxml.common import DefusedXmlException

from app.core.errors import ApiError
from app.engines.common import STRIDE_ORDER, norm_severity, slug_token
from app.engines.sanitizer import is_zip_payload, safe_read_zip
from app.services.graph_store import IngestWriter

FAIL_TOKENS = {
    "fail",
    "failed",
    "false",
    "0",
    "non-compliant",
    "noncompliant",
    "non compliant",
    "error",
    "vulnerable",
    "unsafe",
    "missing",
    "disabled",
    "no",
    "off",
    "warning",
    "warn",
}
PASS_TOKENS = {
    "pass",
    "passed",
    "true",
    "1",
    "compliant",
    "ok",
    "success",
    "not applicable",
    "n/a",
    "na",
    "notapplicable",
    "ignored",
    "skipped",
    "none",
}
SEVERITY_TOKENS = {
    "critical": "CRITICAL",
    "nghiêm trọng": "CRITICAL",
    "4": "CRITICAL",
    "high": "HIGH",
    "cao": "HIGH",
    "3": "HIGH",
    "medium": "MEDIUM",
    "trung bình": "MEDIUM",
    "2": "MEDIUM",
    "low": "LOW",
    "thấp": "LOW",
    "1": "LOW",
    "info": "INFO",
    "informational": "INFO",
    "thông tin": "INFO",
    "0": "INFO",
}
AUTH_KEYWORDS = (
    "account",
    "tài khoản",
    "mfa",
    "multi-factor",
    "multifactor",
    "2fa",
    "two-factor",
    "authentication",
    "xác thực",
    "password",
    "mật khẩu",
    "passwd",
    "credential",
    "logon",
    "login",
    "kerberos",
    "nla",
    "guest",
    "ssh",
    "authorized key",
    "root login",
    "pam",
    "lockout",
    "expire",
    "empty password",
    "anonymous",
    "basic auth",
    "ldap",
)
AUDIT_KEYWORDS = (
    "audit",
    "auditd",
    "audit policy",
    "sysmon",
    "event log",
    "eventlog",
    "central log",
    "centralized log",
    "remote log",
    "log forwarding",
    "log retention",
    "logging",
    "log ",
    "logs",
    "rsyslog",
    "journald",
    "siem",
    "giám sát",
    "lưu vết",
    "repudiation",
)
PRIV_KEYWORDS = ("privilege", "privileged", "root", "sudo", "admin", "ownership", "permission", "setuid", "suid", "wheel", "đặc quyền")
INFO_KEYWORDS = ("tls", "ssl", "encrypt", "mã hóa", "bitlocker", "cleartext", "plaintext", "secret", "token", "exposure", "disclosure")
INTEGRITY_KEYWORDS = ("integrity", "checksum", "patch", "update", "signature", "secure boot", "hash", "tamper", "cấu hình")
DOS_KEYWORDS = ("denial", "dos", "rate limit", "timeout", "resource", "max", "limit")


def _ordered(labels: set[str]) -> list[str]:
    return [cat for cat in STRIDE_ORDER if cat in labels]


def map_host_audit_stride(*, title: str, category: str = "", description: str = "", hint: Any = None) -> list[str]:
    labels: set[str] = set()
    if isinstance(hint, str):
        for token in hint.replace(",", " ").split():
            upper = token.strip().upper()
            if upper in STRIDE_ORDER:
                labels.add(upper)
    elif isinstance(hint, list):
        for token in hint:
            upper = str(token).strip().upper()
            if upper in STRIDE_ORDER:
                labels.add(upper)
    text = f"{category} {title} {description}".lower()
    if any(token in text for token in AUTH_KEYWORDS):
        labels.add("S")
    if any(token in text for token in AUDIT_KEYWORDS):
        labels.add("R")
    if any(token in text for token in PRIV_KEYWORDS):
        labels.add("E")
    if any(token in text for token in INFO_KEYWORDS):
        labels.add("I")
    if any(token in text for token in INTEGRITY_KEYWORDS):
        labels.add("T")
    if any(token in text for token in DOS_KEYWORDS):
        labels.add("D")
    if not labels:
        labels.add("T")
    return _ordered(labels)


def _norm_key(key: str) -> str:
    return str(key or "").strip().lower().replace(" ", "_").replace("-", "_")


def _pick(row: dict[str, Any], *keys: str, default: Any = None) -> Any:
    lowered = {_norm_key(k): v for k, v in row.items()}
    for key in keys:
        k = _norm_key(key)
        if k in lowered and lowered[k] not in (None, ""):
            return lowered[k]
    return default


def _status_failed(value: Any) -> bool:
    if isinstance(value, bool):
        return value is False
    if value is None:
        return False
    text = str(value).strip().lower()
    if text in PASS_TOKENS:
        return False
    if text in FAIL_TOKENS:
        return True
    if text.startswith(("fail", "non-compliant", "noncompliant", "error", "warn")):
        return True
    if text.startswith(("pass", "compliant", "ok", "not applicable", "ignored", "skip")):
        return False
    return False


def _severity_of(row: dict[str, Any], default: str = "MEDIUM") -> str:
    raw = _pick(row, "severity", "risk", "risk_level", "level", "impact", default=None)
    if raw is None:
        return default
    text = str(raw).strip().lower()
    if text in SEVERITY_TOKENS:
        return SEVERITY_TOKENS[text]
    if text.isdigit():
        return SEVERITY_TOKENS.get(text, default)
    return norm_severity(raw) if norm_severity(raw) != "INFO" else default


def _host_info(row: dict[str, Any], root: dict[str, Any] | None = None) -> dict[str, Any]:
    root = root or {}
    hostname = str(_pick(row, "hostname", "host_name", "computer_name", "computer", "host", default=_pick(root, "hostname", "host_name", "computer_name", "computer", "host", default="")) or "").strip()
    fqdn = str(_pick(row, "fqdn", "host_fqdn", "dns_name", default=_pick(root, "fqdn", "host_fqdn", default="")) or "").strip()
    ip = str(_pick(row, "ip", "ip_address", "host_ip", default=_pick(root, "ip", "ip_address", "host_ip", default="")) or "").strip()
    os_name = str(_pick(row, "os", "operating_system", "os_name", default=_pick(root, "os", "operating_system", default="")) or "").strip()
    if not hostname and fqdn:
        hostname = fqdn.split(".", 1)[0]
    if not hostname and ip:
        hostname = ip
    if not hostname:
        hostname = "host-audit"
    return {"hostname": hostname.lower(), "display": hostname, "fqdn": fqdn.lower() or None, "ip": ip or None, "os": os_name or None}


def _check_record(row: dict[str, Any], host: dict[str, Any], index: int, *, source: str) -> dict[str, Any] | None:
    raw_status = _pick(row, "result", "status", "state", "passed", "compliant", "compliance_result", "outcome")
    if raw_status is None:
        if _pick(row, "failed", "is_failed") is not None:
            raw_status = _pick(row, "failed", "is_failed")
        else:
            return None
    if not _status_failed(raw_status):
        return None
    check_id = str(_pick(row, "id", "check_id", "rule_id", "control_id", "code", default=f"CHECK-{index}") or f"CHECK-{index}")
    title = str(_pick(row, "name", "title", "check", "control", "description", "rule", default=check_id) or check_id).strip()
    category = str(_pick(row, "category", "group", "section", "type", default="") or "").strip()
    description = str(_pick(row, "description", "details", "info", "evidence", "actual", "message", default="") or "").strip()
    recommendation = str(_pick(row, "recommendation", "remediation", "solution", "fix", "advice", default="") or "").strip()
    severity = _severity_of(row)
    if str(raw_status).strip().lower() in {"warning", "warn"} and not _pick(row, "severity", "risk", "risk_level", "level", "impact"):
        severity = "MEDIUM"
    stride = map_host_audit_stride(
        title=title,
        category=category,
        description=description,
        hint=_pick(row, "stride", "stride_labels", "stride_category"),
    )
    evidence: dict[str, Any] = {
        "source": source,
        "check_id": check_id,
        "category": category or None,
        "result": str(raw_status),
        "hostname": host["display"],
        "fqdn": host.get("fqdn"),
        "raw": {k: v for k, v in row.items() if not isinstance(v, (dict, list))},
    }
    raw_evidence = _pick(row, "evidence", "actual", "detail", "details")
    if raw_evidence is not None:
        evidence["detail"] = raw_evidence if isinstance(raw_evidence, (dict, list)) else str(raw_evidence)[:1500]
    vuln_token = slug_token(check_id).upper()[:40]
    return {
        "host": host,
        "vuln_id": f"AUDIT-{source}-{vuln_token}"[:80],
        "title": title[:300],
        "description": description or title,
        "recommendation": recommendation or "Áp dụng cấu hình an toàn theo khuyến nghị của khung kiểm tra và xác minh lại.",
        "severity": severity,
        "category": category,
        "stride_labels": stride,
        "evidence": evidence,
    }


def _rows_from_json(parsed: Any, default_host: str = "host-audit") -> tuple[list[dict[str, Any]], dict[str, Any]]:
    root = parsed if isinstance(parsed, dict) else {}
    rows: list[dict[str, Any]] = []
    if isinstance(parsed, list):
        rows = [r for r in parsed if isinstance(r, dict)]
    elif isinstance(parsed, dict):
        for key in ("checks", "results", "findings", "items", "tests", "report"):
            value = parsed.get(key)
            if isinstance(value, list):
                rows = [r for r in value if isinstance(r, dict)]
                break
        if not rows:
            warnings = parsed.get("warnings")
            suggestions = parsed.get("suggestions")
            for idx, item in enumerate(warnings or [], start=1):
                if isinstance(item, str):
                    rows.append({"id": f"LYNIS-WARN-{idx}", "title": item, "result": "failed", "severity": "HIGH", "category": "Lynis Warning"})
                elif isinstance(item, dict):
                    rows.append({**item, "id": item.get("id") or f"LYNIS-WARN-{idx}", "result": item.get("result", "failed"), "severity": item.get("severity", "HIGH"), "category": item.get("category", "Lynis Warning")})
            for idx, item in enumerate(suggestions or [], start=1):
                if isinstance(item, str):
                    rows.append({"id": f"LYNIS-SUG-{idx}", "title": item, "result": "failed", "severity": "MEDIUM", "category": "Lynis Suggestion"})
                elif isinstance(item, dict):
                    rows.append({**item, "id": item.get("id") or f"LYNIS-SUG-{idx}", "result": item.get("result", "failed"), "severity": item.get("severity", "MEDIUM"), "category": item.get("category", "Lynis Suggestion")})
        if not rows and any(_norm_key(k) in {"result", "status", "title", "name", "check_id"} for k in parsed.keys()):
            rows = [parsed]
    host = _host_info({}, root)
    if host["display"] == "host-audit" and default_host:
        host = _host_info({"hostname": default_host}, root)
    return rows, host


def _parse_csv_text(text: str) -> list[dict[str, Any]]:
    stripped = text.lstrip("\ufeff")
    first_line = stripped.splitlines()[0] if stripped.splitlines() else ""
    delimiter = ";" if first_line.count(";") > first_line.count(",") else ","
    reader = csv.DictReader(io.StringIO(stripped), delimiter=delimiter)
    return [dict(row) for row in reader]


def parse_host_audit(data: bytes, filename: str, *, default_host: str | None = None) -> dict[str, Any]:
    if not data or not data.strip():
        raise ApiError(422, "EMPTY_FILE", "Tệp host audit rỗng, không có dữ liệu để nạp.")
    lower = filename.lower()
    if is_zip_payload(data, filename):
        entries = safe_read_zip(data, filename)
        records: list[dict[str, Any]] = []
        hosts: dict[str, dict[str, Any]] = {}
        for name, payload in entries:
            if not name.lower().endswith((".json", ".csv")):
                continue
            sub = parse_host_audit(payload, name, default_host=default_host)
            records.extend(sub["findings"])
            hosts.update({h["hostname"]: h for h in sub["hosts"]})
        return {"hosts": list(hosts.values()), "findings": records}
    text = data.decode("utf-8", errors="replace")
    source = "HOST_AUDIT"
    rows: list[dict[str, Any]] = []
    root_host: dict[str, Any] | None = None
    if lower.endswith(".csv") or ("," in text.splitlines()[0] if text.splitlines() else False or ";" in (text.splitlines()[0] if text.splitlines() else "")):
        if lower.endswith(".csv") or not text.lstrip().startswith(("{", "[")):
            try:
                rows = _parse_csv_text(text)
                source = "CSV"
            except Exception:
                rows = []
    if not rows:
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ApiError(422, "INVALID_HOST_AUDIT", "Không thể phân tích tệp host audit (cần JSON hoặc CSV hợp lệ).") from exc
        rows, root_host = _rows_from_json(parsed, default_host or (filename.rsplit(".", 1)[0] if filename else "host-audit"))
        if root_host and root_host["display"] != "host-audit":
            source = "JSON"
        elif isinstance(parsed, dict) and any(k in parsed for k in ("warnings", "suggestions", "tests")):
            source = "LYNIS"
        else:
            source = "JSON"
    if not rows:
        raise ApiError(422, "INVALID_HOST_AUDIT", "Tệp host audit không chứa bản ghi kiểm tra nào.")

    findings: list[dict[str, Any]] = []
    hosts: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(rows, start=1):
        host = _host_info(row, root_host) if root_host is not None else _host_info(row, None)
        if host["display"] == "host-audit" and default_host:
            host = _host_info({"hostname": default_host}, root_host)
        if host["display"] == "host-audit" and not _pick(row, "hostname", "host", "computer_name", "computer"):
            host = _host_info({"hostname": filename.rsplit(".", 1)[0] if filename else "host-audit"}, root_host)
        hosts[host["hostname"]] = host
        record = _check_record(row, host, index, source=source)
        if record:
            findings.append(record)
    if not findings:
        raise ApiError(422, "NO_FAILED_CHECKS", "Tệp host audit không có kiểm tra nào ở trạng thái lỗi/không đạt.")
    return {"hosts": list(hosts.values()), "findings": findings}


def ingest_host_audit(writer: IngestWriter, data: bytes, filename: str) -> dict[str, Any]:
    writer.batch.source_mode = "HOST_AUDIT"
    parsed = parse_host_audit(data, filename)
    host_keys: dict[str, str] = {}
    touched: set[str] = set()
    for host in parsed["hosts"]:
        identifiers = [{"type": "hostname", "value": host["hostname"]}]
        if host.get("fqdn"):
            identifiers.append({"type": "fqdn", "value": host["fqdn"]})
        if host.get("ip"):
            identifiers.append({"type": "ip", "value": host["ip"]})
        node_key = writer.upsert_node(
            {
                "node_key": f"host:{host['ip']}" if host.get("ip") else f"host:{(host.get('fqdn') or host['hostname']).lower()}",
                "layer": "NETWORK",
                "kind": "HOST",
                "name": host["display"],
                "role_tech": "Máy chủ",
                "zone": "INTERNAL",
                "trust_boundary": "Mạng nội bộ",
                "machine_segregation": "INTERNAL",
                "source_domain": "HOST_AUDIT",
                "attributes": {
                    "identifiers": identifiers,
                    "hostname": host["hostname"],
                    "fqdn": host.get("fqdn"),
                    "ip": host.get("ip"),
                    "ips": [host["ip"]] if host.get("ip") else [],
                    "os": host.get("os"),
                    "audit_source": True,
                },
            }
        )
        host_keys[host["hostname"]] = node_key
        touched.add(node_key)
        writer.touched_assets.add(node_key)
    count = 0
    for record in parsed["findings"]:
        host_key = host_keys.get(record["host"]["hostname"])
        if not host_key:
            continue
        writer.upsert_finding(
            {
                "source_domain": "HOST_AUDIT",
                "vuln_id": record["vuln_id"],
                "cve": None,
                "cwe": [],
                "title": record["title"],
                "description": record["description"],
                "recommendation": record["recommendation"],
                "severity": record["severity"],
                "stride_labels": record["stride_labels"],
                "stride_unmapped": not record["stride_labels"],
                "structured_flags": {},
                "evidence": record["evidence"],
                "required_evidence_hint": "Xuất kết quả kiểm tra cấu hình hiện tại (ảnh/log lệnh) và đối chiếu tiêu chuẩn hardening trước khi kết luận.",
            },
            host_key,
        )
        count += 1
    writer.deactivate_missing_findings("HOST_AUDIT", scope_assets=touched)
    return {"source_mode": "HOST_AUDIT", "hosts": len(parsed["hosts"]), "failed_checks": count, "findings_created": count}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _child_text(elem: Any, local_name: str) -> str:
    for child in elem:
        if _local(child.tag) == local_name:
            return (child.text or "").strip()
    return ""


def parse_nessus_compliance(data: bytes) -> list[dict[str, Any]]:
    if not data or not data.strip():
        return []
    try:
        root = safe_fromstring(data)
    except (DefusedXmlException, Exception):
        return []
    records: list[dict[str, Any]] = []
    for host in root.iter():
        if _local(host.tag) != "ReportHost":
            continue
        tags: dict[str, str] = {}
        for elem in host.iter():
            if _local(elem.tag) == "tag":
                name = elem.attrib.get("name", "").strip().lower()
                if name:
                    tags[name] = (elem.text or "").strip()
        hostname = tags.get("hostname") or tags.get("netbios-name") or host.attrib.get("name", "") or tags.get("host-ip", "")
        host_info = {
            "hostname": hostname.lower() if hostname else "host-audit",
            "display": hostname or "host-audit",
            "fqdn": (tags.get("host-fqdn") or "").lower() or None,
            "ip": tags.get("host-ip") or None,
            "os": tags.get("operating-system") or None,
        }
        for item in host:
            if _local(item.tag) != "ReportItem":
                continue
            check_name = _child_text(item, "compliance-check-name")
            if not check_name:
                continue
            result = _child_text(item, "compliance-result") or _child_text(item, "compliance-result-raw")
            result_lower = result.strip().lower()
            if not result_lower or result_lower in {"passed", "pass", "ok", "not applicable", "n/a", "not_applicable"}:
                continue
            if result_lower not in FAIL_TOKENS and not any(token in result_lower for token in ("fail", "non-compliant", "noncompliant", "error", "warn")):
                continue
            severity_raw = _child_text(item, "compliance-severity") or item.attrib.get("severity", "")
            severity = SEVERITY_TOKENS.get(severity_raw.strip().lower()) or norm_severity(severity_raw)
            if severity == "INFO" and item.attrib.get("severity", "") in {"3", "4"}:
                severity = "HIGH" if item.attrib.get("severity") == "3" else "CRITICAL"
            check_id = _child_text(item, "compliance-check-id") or item.attrib.get("pluginID", "") or hashlib.sha1(check_name.encode("utf-8")).hexdigest()[:8]
            category = _child_text(item, "compliance-audit-file") or item.attrib.get("pluginFamily", "") or "Nessus Compliance"
            info = _child_text(item, "compliance-info")
            solution = _child_text(item, "compliance-solution")
            description = info or f"Kiểm tra tuân thủ '{check_name}' không đạt: {result or 'FAILED'}."
            recommendation = solution or "Khắc phục cấu hình theo khuyến nghị của chính sách tuân thủ và chạy lại kiểm tra."
            stride = map_host_audit_stride(title=check_name, category=category, description=description)
            vuln_id = f"AUDIT-NESSUS-{slug_token(str(check_id)).upper()[:40]}"[:80]
            records.append(
                {
                    "host": host_info,
                    "vuln_id": vuln_id,
                    "title": check_name[:300],
                    "description": description,
                    "recommendation": recommendation,
                    "severity": severity,
                    "category": category,
                    "stride_labels": stride,
                    "evidence": {
                        "source": "NESSUS_COMPLIANCE",
                        "check_id": str(check_id),
                        "check_name": check_name,
                        "result": result or "FAILED",
                        "audit_file": category,
                        "plugin_id": item.attrib.get("pluginID"),
                        "plugin_name": item.attrib.get("pluginName") or _child_text(item, "plugin_name"),
                        "host_ip": host_info.get("ip"),
                        "fqdn": host_info.get("fqdn"),
                    },
                }
            )
    return records


def ingest_nessus_compliance(writer: IngestWriter, data: bytes) -> dict[str, Any]:
    records = parse_nessus_compliance(data)
    if not records:
        return {"compliance_findings": 0}
    host_keys: dict[str, str] = {}
    touched: set[str] = set()
    for record in records:
        host = record["host"]
        if host["hostname"] in host_keys:
            continue
        identifiers = [{"type": "hostname", "value": host["hostname"]}]
        if host.get("fqdn"):
            identifiers.append({"type": "fqdn", "value": host["fqdn"]})
        if host.get("ip"):
            identifiers.append({"type": "ip", "value": host["ip"]})
        node_key = writer.upsert_node(
            {
                "node_key": f"host:{host['ip']}" if host.get("ip") else f"host:{(host.get('fqdn') or host['hostname']).lower()}",
                "layer": "NETWORK",
                "kind": "HOST",
                "name": host["display"],
                "role_tech": "Máy chủ",
                "zone": "INTERNAL",
                "trust_boundary": "Mạng nội bộ",
                "machine_segregation": "INTERNAL",
                "source_domain": "HOST_AUDIT",
                "attributes": {
                    "identifiers": identifiers,
                    "hostname": host["hostname"],
                    "fqdn": host.get("fqdn"),
                    "ip": host.get("ip"),
                    "ips": [host["ip"]] if host.get("ip") else [],
                    "os": host.get("os"),
                    "audit_source": True,
                },
            }
        )
        host_keys[host["hostname"]] = node_key
        touched.add(node_key)
        writer.touched_assets.add(node_key)
    count = 0
    for record in records:
        host_key = host_keys.get(record["host"]["hostname"])
        if not host_key:
            continue
        writer.upsert_finding(
            {
                "source_domain": "HOST_AUDIT",
                "vuln_id": record["vuln_id"],
                "cve": None,
                "cwe": [],
                "title": record["title"],
                "description": record["description"],
                "recommendation": record["recommendation"],
                "severity": record["severity"],
                "stride_labels": record["stride_labels"],
                "stride_unmapped": not record["stride_labels"],
                "structured_flags": {},
                "evidence": record["evidence"],
                "required_evidence_hint": "Xuất kết quả kiểm tra tuân thủ Nessus và cấu hình hiện tại của máy chủ để xác minh.",
            },
            host_key,
        )
        count += 1
    writer.deactivate_missing_findings("HOST_AUDIT", scope_assets=touched)
    return {"compliance_findings": count}


def detect(data: bytes, filename: str) -> bool:
    lower = str(filename or "").lower()
    if lower.endswith(".nessus"):
        text = (data or b"")[:8000].decode("utf-8", errors="ignore")
        return "compliance-check-name" in text or "compliance-result" in text
    if lower.endswith(".csv"):
        text = (data or b"")[:3000].decode("utf-8", errors="ignore").lower()
        return any(token in text for token in ("check", "result", "status", "finding", "severity", "hardeningkitty", "lynis"))
    if lower.endswith(".json"):
        text = (data or b"")[:4000].decode("utf-8", errors="ignore")
        return any(token in text for token in ('"checks"', '"results"', '"findings"', '"items"', '"tests"', '"HardeningKitty"', '"lynis"')) and '"apiVersion"' not in text
    return False


def ingest(data: bytes, filename: str, writer) -> dict[str, Any]:
    if str(filename or "").lower().endswith(".nessus"):
        result = ingest_nessus_compliance(writer, data)
        if not result.get("compliance_findings"):
            raise ApiError(422, "NO_FAILED_CHECKS", "Tệp Nessus compliance không có kiểm tra nào ở trạng thái lỗi/không đạt.")
        return result
    return ingest_host_audit(writer, data, filename)
