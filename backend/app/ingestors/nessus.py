from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from defusedxml.ElementTree import fromstring as safe_fromstring
from defusedxml.common import DefusedXmlException

from app.core.errors import ApiError
from app.engines.common import ADMIN_PORTS, norm_severity
from app.engines.stride import evidence_hint_for, map_nessus_stride

SEVERITY_MAP = {"4": "CRITICAL", "3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
RISK_FACTOR_MAP = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "none": "INFO"}
CLEARTEXT_TOKENS = ("cleartext", "clear text", "plaintext", "plain text", "unencrypted", "telnet")


@dataclass
class ParsedNessus:
    hosts: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    info_skipped: int = 0


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _child_text(elem: Any, name: str) -> str:
    for child in elem:
        if _local(child.tag) == name:
            return (child.text or "").strip()
    return ""


def _child_texts(elem: Any, name: str) -> list[str]:
    values = []
    for child in elem:
        if _local(child.tag) == name:
            text = (child.text or "").strip()
            if text:
                values.append(text)
    return values


def _safe_float(value: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _clean_cwe(values: list[str]) -> list[str]:
    result = []
    for value in values:
        for part in value.replace(";", ",").split(","):
            token = part.strip().upper()
            if not token:
                continue
            if token.isdigit():
                token = f"CWE-{token}"
            if token not in result:
                result.append(token)
    return result


def parse_nessus(data: bytes, *, cve_cwe_override: dict | None = None) -> ParsedNessus:
    if not data or not data.strip():
        raise ApiError(422, "EMPTY_FILE", "Tệp Nessus rỗng, không có dữ liệu để nạp.")
    try:
        root = safe_fromstring(data)
    except DefusedXmlException as exc:
        raise ApiError(422, "INVALID_XML", "Tệp XML chứa thực thể không an toàn (XXE/DTD).") from exc
    except Exception as exc:  # noqa: BLE001
        raise ApiError(422, "INVALID_XML", "Không thể phân tích tệp XML Nessus.") from exc

    root_name = _local(root.tag)
    if root_name not in {"NessusClientData_v2", "NessusClientData_v3", "Report"}:
        raise ApiError(422, "INVALID_NESSUS", "Tệp không phải định dạng Nessus (.nessus / Report XML).")

    report_hosts = [elem for elem in root.iter() if _local(elem.tag) == "ReportHost"]
    if root_name == "Report" and not report_hosts:
        report_hosts = [elem for elem in root if _local(elem.tag) == "ReportHost"]
    if not report_hosts:
        raise ApiError(422, "NO_REPORT_HOSTS", "Tệp Nessus không chứa bản ghi ReportHost nào.")

    parsed = ParsedNessus()
    for host in report_hosts:
        host_name_attr = host.attrib.get("name", "").strip()
        tags: dict[str, str] = {}
        for elem in host.iter():
            if _local(elem.tag) == "tag":
                tag_name = elem.attrib.get("name", "").strip().lower()
                text = (elem.text or "").strip()
                if tag_name and text:
                    tags[tag_name] = text
        ip = tags.get("host-ip", "").strip()
        fqdn = tags.get("host-fqdn", "").strip()
        hostname = tags.get("hostname", "").strip() or tags.get("netbios-name", "").strip()
        os_name = tags.get("operating-system", "").strip()
        mac = tags.get("mac-address", "").strip()
        if not (ip or fqdn or hostname or host_name_attr):
            continue
        display = fqdn or hostname or host_name_attr or ip
        identifiers: list[dict[str, str]] = []
        if ip:
            identifiers.append({"type": "ip", "value": ip})
        if fqdn:
            identifiers.append({"type": "fqdn", "value": fqdn.lower()})
            parts = fqdn.lower().split(".")
            if len(parts) >= 5 and parts[2] == "svc" and parts[3] == "cluster":
                identifiers.append({"type": "namespace_service", "value": f"{parts[1]}/{parts[0]}"})
        if hostname:
            identifiers.append({"type": "hostname", "value": hostname.lower()})
        if host_name_attr and host_name_attr.lower() not in {hostname.lower(), fqdn.lower(), ip}:
            identifiers.append({"type": "hostname", "value": host_name_attr.lower()})
        default_key = f"host:{ip}" if ip else f"host:{(fqdn or hostname or host_name_attr).lower()}"
        host_record = {
            "node_key": default_key,
            "layer": "NETWORK",
            "kind": "HOST",
            "name": display,
            "role_tech": "Máy chủ",
            "zone": "INTERNAL",
            "trust_boundary": "Mạng nội bộ",
            "machine_segregation": "INTERNAL",
            "source_domain": "VA",
            "attributes": {
                "identifiers": identifiers,
                "ip": ip or None,
                "ips": [ip] if ip else [],
                "fqdn": fqdn or None,
                "hostname": hostname or None,
                "os": os_name or None,
                "mac": mac or None,
                "scan_source": "nessus",
            },
        }
        parsed.hosts.append(host_record)

        for item in host:
            if _local(item.tag) != "ReportItem":
                continue
            severity_raw = item.attrib.get("severity", "").strip()
            risk_factor = _child_text(item, "risk_factor")
            severity = SEVERITY_MAP.get(severity_raw) or RISK_FACTOR_MAP.get(risk_factor.lower()) or "INFO"
            if severity == "INFO":
                parsed.info_skipped += 1
                continue
            plugin_id = item.attrib.get("pluginID", "").strip()
            plugin_name = _child_text(item, "plugin_name") or item.attrib.get("pluginName", "").strip() or f"Plugin {plugin_id}"
            plugin_family = item.attrib.get("pluginFamily", "").strip()
            port_raw = item.attrib.get("port", "").strip()
            try:
                port = int(port_raw) if port_raw else None
            except ValueError:
                port = None
            protocol = (item.attrib.get("protocol", "").strip().lower() or None)
            svc_name = item.attrib.get("svc_name", "").strip()
            cves = sorted({c.strip().upper() for c in _child_texts(item, "cve") if c.strip()})
            cwe = _clean_cwe(_child_texts(item, "cwe"))
            cvss3_score = _safe_float(_child_text(item, "cvss3_base_score"))
            cvss3_vector = _child_text(item, "cvss3_vector") or None
            cvss2_score = _safe_float(_child_text(item, "cvss_base_score"))
            cvss2_vector = _child_text(item, "cvss_vector") or None
            description = _child_text(item, "description")
            synopsis = _child_text(item, "synopsis")
            solution = _child_text(item, "solution")
            plugin_output = _child_text(item, "plugin_output")[:1500]
            cve = cves[0] if cves else None
            stride_labels, tier = map_nessus_stride(
                cwe=cwe,
                cve=",".join(cves) if cves else None,
                cvss_vector=cvss3_vector or cvss2_vector,
                plugin_family=plugin_family,
                title=plugin_name,
                description=f"{synopsis} {description}",
                cve_cwe_override=cve_cwe_override,
            )
            title_lower = plugin_name.lower()
            flags = {
                "critical_cve": severity == "CRITICAL" and bool(cve),
                "exposed_admin_port": port in ADMIN_PORTS and severity in {"HIGH", "CRITICAL"},
                "cleartext_secret": port == 23 or any(token in title_lower for token in CLEARTEXT_TOKENS),
            }
            parsed.findings.append(
                {
                    "source_domain": "VA",
                    "asset_default_key": default_key,
                    "vuln_id": f"NESSUS-{plugin_id}" if plugin_id else f"NESSUS-{hashlib.sha1(plugin_name.encode('utf-8')).hexdigest()[:8].upper()}",
                    "cve": cve,
                    "cwe": cwe,
                    "title": plugin_name,
                    "description": description or synopsis,
                    "recommendation": solution,
                    "severity": severity,
                    "cvss_score": cvss3_score if cvss3_score is not None else cvss2_score,
                    "cvss_vector": cvss3_vector or cvss2_vector,
                    "port": port,
                    "protocol": protocol,
                    "stride_labels": stride_labels,
                    "stride_unmapped": tier == "UNMAPPED",
                    "structured_flags": flags,
                    "evidence": {
                        "plugin_id": plugin_id,
                        "plugin_family": plugin_family,
                        "port": port,
                        "protocol": protocol,
                        "service": svc_name or None,
                        "cves": cves,
                        "cwe": cwe,
                        "cvss_score": cvss3_score if cvss3_score is not None else cvss2_score,
                        "cvss_vector": cvss3_vector or cvss2_vector,
                        "risk_factor": risk_factor or None,
                        "host_ip": ip or None,
                        "fqdn": fqdn or None,
                        "plugin_output": plugin_output,
                        "stride_tier": tier,
                    },
                    "required_evidence_hint": evidence_hint_for("VA"),
                }
            )
    if not parsed.hosts:
        raise ApiError(422, "NO_REPORT_HOSTS", "Tệp Nessus không chứa máy chủ hợp lệ nào.")
    return parsed


def detect_nessus(data: bytes, filename: str) -> bool:
    lower = str(filename or "").lower()
    if lower.endswith(".nessus"):
        return True
    head = (data or b"")[:4000]
    return b"NessusClientData" in head or b"<ReportHost" in head


def ingest_nessus(writer, data: bytes, filename: str) -> dict[str, Any]:
    writer.batch.source_mode = "NESSUS"
    parsed = parse_nessus(data, cve_cwe_override=getattr(writer, "cve_cwe_override", None))
    host_keys: dict[str, str] = {}
    for host in parsed.hosts:
        resolved_key = writer.upsert_node(host)
        host_keys[host["node_key"]] = resolved_key
        writer.touched_assets.add(resolved_key)
    for finding in parsed.findings:
        asset_key = host_keys.get(finding["asset_default_key"])
        if not asset_key:
            continue
        candidate = {k: v for k, v in finding.items() if k != "asset_default_key"}
        writer.upsert_finding(candidate, asset_key)
    writer.stats["info_skipped"] += parsed.info_skipped
    writer.deactivate_missing_findings("VA", scope_assets=set(writer.touched_assets))
    from app.ingestors.host_audit import ingest_nessus_compliance

    compliance_extra = ingest_nessus_compliance(writer, data)
    return {"hosts": len(parsed.hosts), "info_skipped": parsed.info_skipped, **compliance_extra}


def detect(data: bytes, filename: str) -> bool:
    return detect_nessus(data, filename)


def ingest(data: bytes, filename: str, writer) -> dict[str, Any]:
    return ingest_nessus(writer, data, filename)
