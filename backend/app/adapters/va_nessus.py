from __future__ import annotations

import io
import xml.etree.ElementTree as ET
from dataclasses import replace
from typing import Any, BinaryIO, Iterator

from app.ports.va_ingestor import IVaIngestor, VaRecord

_SEVERITY = {"1": "Low", "2": "Medium", "3": "High", "4": "Critical"}
_CM_NS = "http://www.nessus.org/cm"
_FORBIDDEN_TOKENS = (b"<!DOCTYPE", b"<!ENTITY")
_CVSS_AV = {"N", "A", "L", "P"}
_CVSS_PR = {"N", "L", "H"}
_V2_AUTH_TO_PR = {"N": "N", "S": "L", "M": "H"}
_TRUE_VALUES = {"true", "yes", "1", "y"}
_FALSE_VALUES = {"false", "no", "0", "n"}


def _child_text(element: ET.Element, name: str) -> str:
    for child in element:
        if child.tag == name or child.tag == f"{{{_CM_NS}}}{name}":
            return (child.text or "").strip()
    return ""


def _parse_bool(value: str) -> bool | None:
    cleaned = (value or "").strip().lower()
    if cleaned in _TRUE_VALUES:
        return True
    if cleaned in _FALSE_VALUES:
        return False
    return None


def _parse_float(value: str) -> float | None:
    cleaned = (value or "").strip()
    if not cleaned:
        return None
    try:
        return float(cleaned)
    except ValueError:
        return None


def _parse_cvss_vector(vector: str) -> tuple[str | None, str | None]:
    """Extract AV (N/A/L/P) and PR (N/L/H) from CVSS v3 or v2 vector; never guess from port/plugin_type."""
    metrics: dict[str, str] = {}
    for part in (vector or "").replace("#", "/").split("/"):
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        metrics[key.strip().upper()] = value.strip().upper()
    attack_vector = metrics.get("AV") if metrics.get("AV") in _CVSS_AV else None
    privileges = metrics.get("PR") if metrics.get("PR") in _CVSS_PR else None
    if privileges is None and metrics.get("AU") in _V2_AUTH_TO_PR:
        privileges = _V2_AUTH_TO_PR[metrics["AU"]]
    return attack_vector, privileges


def _cvss_metadata(item: ET.Element) -> dict[str, Any]:
    cvss3_vector = _child_text(item, "cvss3_vector")
    cvss_vector = _child_text(item, "cvss_vector")
    vector = cvss3_vector or cvss_vector
    attack_vector, privileges_required = _parse_cvss_vector(vector)
    score_text = _child_text(item, "cvss3_base_score") or _child_text(item, "cvss_base_score")
    cisa_text = _child_text(item, "cisa-known-exploited") or _child_text(item, "cisa_known_exploited")
    return {
        "cvss3_vector": cvss3_vector or None,
        "cvss_vector": cvss_vector or None,
        "cvss3_base_score": _parse_float(score_text),
        "attack_vector": attack_vector,
        "privileges_required": privileges_required,
        "exploit_available": _parse_bool(_child_text(item, "exploit_available")),
        "cisa_known_exploited": _parse_bool(cisa_text),
        "cvss_source": "cvss3" if cvss3_vector else ("cvss2" if cvss_vector else None),
    }


def _signal_flags(
    *,
    compliance_result: str,
    check_name: str,
    plugin_name: str,
    severity: str,
) -> dict[str, bool]:
    """Derive VERIFIED_INGEST evidence flags from compliance results and explicit plugin signals."""
    flags: dict[str, bool] = {}
    name = f"{check_name} {plugin_name}".lower()
    result = (compliance_result or "").upper()
    if result in ("PASSED", "FAILED"):
        passed = result == "PASSED"
        is_firewall = any(token in name for token in ("tường lửa", "firewall", "ufw", "nftables", "iptables", "netpol"))
        is_log_only = any(token in name for token in ("ghi log", "logging", "log rule"))
        if is_firewall and not is_log_only and any(
            token in name for token in ("đang hoạt động", "active", "enabled", "mặc định chặn", "blocking")
        ):
            flags["has_host_firewall"] = passed
        if any(
            token in name
            for token in (
                "permitrootlogin",
                "root đăng nhập trực tiếp",
                "root login",
                "chạy bằng root",
                "runs as root",
                "privileged container",
                "nopasswd",
            )
        ):
            flags["runs_as_root_or_privileged"] = not passed
        if any(token in name for token in ("mfa", "multi-factor", "đa yếu tố")):
            flags["has_mfa"] = passed
        if any(
            token in name
            for token in ("edr", "antivirus", "phòng chống mã độc", "clamav", "defender", "hids", "fim")
        ):
            flags["endpoint_edr"] = passed
        if any(
            token in name
            for token in ("tls", "ssl", "cipher", "cleartext", "mã hóa kênh truyền", "giao thức/cipher")
        ):
            flags["has_weak_tls_or_cleartext"] = not passed
    if compliance_result == "WARNING":
        return flags
    if severity and severity != "0":
        if any(
            token in name
            for token in ("ssl certificate", "certificate cannot be trusted", "tls", "ssl", "cleartext", "weak cipher")
        ):
            flags["has_weak_tls_or_cleartext"] = True
        if any(token in name for token in ("firewall", "ufw", "nftables", "iptables", "netpol")) and "tường lửa" not in name:
            flags["has_host_firewall"] = False
        if any(token in name for token in ("runs as root", "running as root", "privileged container", "root privileges")):
            flags["runs_as_root_or_privileged"] = True
        if any(token in name for token in ("antivirus", "edr", "clamav", "defender")) and "not installed" in name:
            flags["endpoint_edr"] = False
    return flags


class _ForbiddenScanStream:
    """Stream wrapper that rejects DTD/ENTITY declarations before ElementTree sees them."""

    def __init__(self, stream: BinaryIO, chunk_size: int = 65536) -> None:
        self._stream = stream
        self._chunk_size = chunk_size
        self._tail = b""

    def read(self, size: int = -1) -> bytes:
        data = self._stream.read(size if size and size > 0 else self._chunk_size)
        if not data:
            return data
        probe = (self._tail + data).upper()
        if any(token in probe for token in _FORBIDDEN_TOKENS):
            raise ValueError("Nessus XML with DTD/ENTITY is not supported")
        self._tail = probe[-16:]
        return data


class NessusVaIngestor(IVaIngestor):
    """Streaming Nessus .nessus XML ingestor: CVEs, compliance checks and plugin findings."""

    @property
    def ingestor_name(self) -> str:
        return "nessus-xml"

    def parse(self, raw: bytes) -> list[VaRecord]:
        upper = raw.upper()
        if any(token in upper for token in _FORBIDDEN_TOKENS):
            raise ValueError("Nessus XML with DTD/ENTITY is not supported")
        return self.parse_stream(io.BytesIO(raw))

    def parse_stream(self, stream: BinaryIO) -> list[VaRecord]:
        return list(self.iter_stream(stream))

    def iter_stream(self, stream: BinaryIO) -> Iterator[VaRecord]:
        seen: set[tuple[str, str]] = set()
        root: ET.Element | None = None
        current_host = ""
        host_props: dict[str, str] = {}
        host_records: list[VaRecord] = []
        host_flags: dict[str, bool] = {}
        scanner = _ForbiddenScanStream(stream)
        try:
            for event, elem in ET.iterparse(scanner, events=("start", "end")):
                if event == "start":
                    if root is None:
                        root = elem
                        if elem.tag != "NessusClientData_v2":
                            raise ValueError("Unsupported XML root; expected NessusClientData_v2")
                    elif elem.tag == "ReportHost":
                        current_host = (elem.get("name") or "").strip()
                        host_props = {}
                        host_records = []
                        host_flags = {}
                    continue
                if elem.tag == "HostProperties" and current_host:
                    for tag in elem.findall("tag"):
                        name = tag.get("name")
                        if name:
                            host_props[name] = (tag.text or "").strip()
                    elem.clear()
                elif elem.tag == "ReportItem" and current_host:
                    host_value = host_props.get("host-ip") or host_props.get("host-fqdn") or current_host
                    item_records, item_flags = self._process_item(elem, host_value, seen)
                    host_records.extend(item_records)
                    host_flags.update(item_flags)
                    elem.clear()
                elif elem.tag == "ReportHost":
                    for record in host_records:
                        yield replace(record, evidence_flags=dict(host_flags))
                    current_host = ""
                    host_props = {}
                    host_records = []
                    host_flags = {}
                    elem.clear()
                    if root is not None:
                        root.clear()
        except ET.ParseError as exc:
            raise ValueError(f"Invalid Nessus XML: {exc}") from exc
        if root is None:
            raise ValueError("Invalid Nessus XML: empty document")

    def _process_item(
        self,
        item: ET.Element,
        host_value: str,
        seen: set[tuple[str, str]],
    ) -> tuple[list[VaRecord], dict[str, bool]]:
        severity = _SEVERITY.get((item.get("severity") or "").strip())
        plugin_id = (item.get("pluginID") or "unknown").strip()
        plugin_name = (item.get("pluginName") or "").strip()
        compliance_result = _child_text(item, "compliance-result").upper()
        check_name = _child_text(item, "compliance-check-name")
        check_id = _child_text(item, "compliance-check-id")
        functional_id = _child_text(item, "compliance-functional-id")
        flags = _signal_flags(
            compliance_result=compliance_result,
            check_name=check_name,
            plugin_name=plugin_name,
            severity=(item.get("severity") or "").strip(),
        )
        metadata: dict[str, Any] = {
            "source": "nessus",
            "plugin_id": plugin_id,
            "plugin_name": plugin_name,
            "plugin_type": _child_text(item, "plugin_type") or None,
            "port": item.get("port"),
            "protocol": item.get("protocol"),
            "risk_factor": _child_text(item, "risk_factor") or None,
            "compliance_result": compliance_result or None,
            "compliance_check_name": check_name or None,
            "compliance_check_id": check_id or None,
            "compliance_functional_id": functional_id or None,
            "compliance_audit_file": _child_text(item, "compliance-audit-file") or None,
            "compliance_benchmark_name": _child_text(item, "compliance-benchmark-name") or None,
            "compliance_control_id": _child_text(item, "compliance-control-id") or None,
            "compliance_info": (_child_text(item, "compliance-info") or "")[:1000] or None,
            "compliance_actual_value": (_child_text(item, "compliance-actual-value") or "")[:1000] or None,
            "compliance_policy_value": (_child_text(item, "compliance-policy-value") or "")[:1000] or None,
        }
        metadata.update(_cvss_metadata(item))

        if compliance_result:
            suffix = check_id[:12] or functional_id
            finding_id = f"NESSUS-{plugin_id}-{suffix}" if suffix else f"NESSUS-{plugin_id}"
            key = (host_value.lower(), finding_id)
            if key in seen:
                return [], flags
            seen.add(key)
            title = check_name or plugin_name or finding_id
            if compliance_result == "PASSED":
                return [
                    VaRecord(
                        cve_id="",
                        finding_id=finding_id,
                        severity="Low",
                        host=host_value,
                        title=title,
                        jira_tag="COMPLIANCE",
                        status="PASSED",
                        va_metadata=metadata,
                        evidence_only=True,
                    )
                ], flags
            if compliance_result == "FAILED":
                return [
                    VaRecord(
                        cve_id="",
                        finding_id=finding_id,
                        severity=severity or "Medium",
                        host=host_value,
                        title=title,
                        jira_tag="COMPLIANCE",
                        status="OPEN",
                        va_metadata=metadata,
                    )
                ], flags
            if compliance_result == "WARNING":
                return [
                    VaRecord(
                        cve_id="",
                        finding_id=finding_id,
                        severity="Low",
                        host=host_value,
                        title=title,
                        jira_tag="COMPLIANCE",
                        status="NEEDS_CHECK",
                        va_metadata=metadata,
                    )
                ], flags
            return [], flags

        if not severity:
            return [], flags

        cves = [c.text.strip() for c in item.findall("cve") if c.text and c.text.strip()]
        if cves:
            out: list[VaRecord] = []
            for cve in cves:
                key = (host_value.lower(), cve)
                if key in seen:
                    continue
                seen.add(key)
                out.append(
                    VaRecord(
                        cve_id=cve,
                        severity=severity,
                        host=host_value,
                        title=plugin_name or cve,
                        va_metadata=dict(metadata),
                    )
                )
            return out, flags

        suffix = check_id[:12] or functional_id
        finding_id = f"NESSUS-{plugin_id}-{suffix}" if suffix else f"NESSUS-{plugin_id}"
        key = (host_value.lower(), finding_id)
        if key in seen:
            return [], flags
        seen.add(key)
        return [
            VaRecord(
                cve_id="",
                finding_id=finding_id,
                severity=severity,
                host=host_value,
                title=check_name or plugin_name or finding_id,
                va_metadata=metadata,
            )
        ], flags
