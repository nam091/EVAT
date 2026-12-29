from __future__ import annotations

import codecs
import csv
import io
import re
from typing import Any, BinaryIO, Iterator

from app.adapters.va_nessus import _parse_bool, _parse_cvss_vector, _parse_float
from app.ports.va_ingestor import IVaIngestor, VaRecord

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

_IDENTIFIER_COLUMNS = ("cve_id", "finding_id", "cve", "definition.cve", "plugin id", "plugin", "definition.id")
_SEVERITY_COLUMNS = ("severity", "risk", "risk factor", "definition.severity")
_CVE_COLUMNS = ("cve", "definition.cve", "cves")
_PLUGIN_ID_COLUMNS = ("plugin id", "plugin", "definition.id")
_HOST_COLUMNS = (
    "host",
    "ip address",
    "ip_address",
    "fqdn",
    "dns name",
    "uri",
    "asset.display_ipv4_address",
    "asset.display_fqdn",
    "asset.host_name",
    "asset.name",
    "netbios name",
    "asset.netbios_name",
)
_TITLE_COLUMNS = ("name", "plugin name", "definition.name", "title", "synopsis")
_CVSS3_VECTOR_COLUMNS = ("cvss v3.0 vector", "cvss v3 vector", "cvss3 vector", "cvss v3.0 temporal vector", "definition.cvss3.base_vector")
_CVSS2_VECTOR_COLUMNS = ("cvss v2.0 vector", "cvss v2 vector", "cvss vector", "cvss2 vector", "cvss v2.0 temporal vector", "definition.cvss2.base_vector")
_CVSS3_SCORE_COLUMNS = ("cvss v3.0 base score", "cvss v3 base score", "cvss3 base score", "cvssv3", "definition.cvss3.base_score")
_CVSS2_SCORE_COLUMNS = ("cvss v2.0 base score", "cvss v2 base score", "cvss base score", "cvss2 base score", "cvss", "definition.cvss2.base_score")
_EXPLOIT_COLUMNS = ("exploit?", "exploit", "exploit available", "exploit_available", "metasploit", "definition.exploited_by_nessus", "definition.exploited_by_malware")


def _iter_decoded_lines(stream: BinaryIO, chunk_size: int = 65536) -> Iterator[str]:
    decoder = codecs.getincrementaldecoder("utf-8-sig")()
    buffer = ""
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            buffer += decoder.decode(b"", final=True)
            if buffer:
                yield buffer
            break
        buffer += decoder.decode(chunk)
        while True:
            newline_index = -1
            for index, char in enumerate(buffer):
                if char in "\r\n":
                    newline_index = index
                    break
            if newline_index < 0:
                break
            if buffer[newline_index] == "\r" and newline_index == len(buffer) - 1:
                break
            end = newline_index + 1
            if buffer[newline_index] == "\r" and buffer[newline_index + 1] == "\n":
                end = newline_index + 2
            yield buffer[:end]
            buffer = buffer[end:]


def _normalize_header(value: Any) -> str:
    return " ".join(str(value or "").replace("\ufeff", "").strip().lower().split())


def _detect_delimiter(header_line: str) -> str:
    counts = {delimiter: header_line.count(delimiter) for delimiter in (",", ";", "\t")}
    best = max(counts, key=counts.get)
    return best if counts[best] > 0 else ","


def _cell(row: dict[str, Any], columns: tuple[str, ...]) -> str:
    for column in columns:
        value = row.get(column)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _normalize_severity(value: str) -> str | None:
    cleaned = (value or "").strip().lower()
    if cleaned in ("", "0", "info", "informational", "none"):
        return None
    if cleaned in ("1", "low"):
        return "Low"
    if cleaned in ("2", "medium", "moderate"):
        return "Medium"
    if cleaned in ("3", "high"):
        return "High"
    if cleaned in ("4", "critical"):
        return "Critical"
    return cleaned.capitalize()


def _extract_cves(value: str) -> list[str]:
    if not value:
        return []
    matches = [match.group(0).upper() for match in _CVE_RE.finditer(value)]
    if matches:
        return list(dict.fromkeys(matches))
    return [part.strip() for part in re.split(r"[,;\s]+", value) if part.strip()]


class CsvVaIngestor(IVaIngestor):
    """CSV VA ingestor for SAC internal CSV and Tenable/Nessus/Nessus WAS exports."""

    @property
    def ingestor_name(self) -> str:
        return "csv-va"

    def parse(self, raw: bytes) -> list[VaRecord]:
        return list(self.iter_stream(io.BytesIO(raw)))

    def iter_stream(self, stream: BinaryIO) -> Iterator[VaRecord]:
        lines = _iter_decoded_lines(stream)
        header_line: str | None = None
        for line in lines:
            if line.strip():
                header_line = line
                break
        if header_line is None:
            raise ValueError("CSV is empty or missing header")
        delimiter = _detect_delimiter(header_line)

        def chained() -> Iterator[str]:
            yield header_line
            yield from lines

        reader = csv.DictReader(chained(), delimiter=delimiter)
        if not reader.fieldnames:
            raise ValueError("CSV is empty or missing header")
        reader.fieldnames = [_normalize_header(name) for name in reader.fieldnames]
        fieldnames = set(reader.fieldnames)
        has_identifier = any(column in fieldnames for column in _IDENTIFIER_COLUMNS)
        if not has_identifier:
            return
        is_tenable = any(
            column in fieldnames
            for column in ("plugin id", "plugin", "definition.id", "risk", "risk factor", "ip address", "definition.cve")
        )
        seen: set[tuple[str, str]] = set()
        for row in reader:
            if not any(isinstance(value, str) and value.strip() for value in row.values()):
                continue
            severity = _normalize_severity(_cell(row, _SEVERITY_COLUMNS))
            if severity is None:
                continue
            host = _cell(row, _HOST_COLUMNS)
            plugin_id = _cell(row, _PLUGIN_ID_COLUMNS)
            plugin_name = _cell(row, ("plugin name", "name", "definition.name"))
            raw_cve = _cell(row, _CVE_COLUMNS)
            cve_values = _extract_cves(raw_cve)
            explicit_cve_id = _cell(row, ("cve_id",))
            explicit_finding_id = _cell(row, ("finding_id",))
            if not explicit_cve_id and not cve_values and not explicit_finding_id and not plugin_id:
                continue
            identifiers: list[tuple[str, str]] = []
            if explicit_cve_id:
                identifiers.append(("cve", explicit_cve_id))
            elif cve_values:
                identifiers.extend(("cve", cve) for cve in cve_values)
            elif explicit_finding_id:
                identifiers.append(("finding", explicit_finding_id))
            else:
                identifiers.append(("finding", f"NESSUS-{plugin_id}"))
            title = _cell(row, _TITLE_COLUMNS) or plugin_name or (identifiers[0][1])
            v3_vector = _cell(row, _CVSS3_VECTOR_COLUMNS)
            v2_vector = _cell(row, _CVSS2_VECTOR_COLUMNS)
            vector = v3_vector or v2_vector
            attack_vector, privileges_required = _parse_cvss_vector(vector)
            score = _parse_float(_cell(row, _CVSS3_SCORE_COLUMNS) or _cell(row, _CVSS2_SCORE_COLUMNS))
            exploit_available = _parse_bool(_cell(row, _EXPLOIT_COLUMNS))
            metadata: dict[str, Any] = {
                "source": "tenable-csv" if is_tenable else "csv",
                "plugin_id": plugin_id or None,
                "plugin_name": plugin_name or None,
                "port": _cell(row, ("port",)) or None,
                "protocol": _cell(row, ("protocol",)) or None,
                "risk_factor": _cell(row, ("risk factor", "risk")) or None,
                "synopsis": _cell(row, ("synopsis", "definition.synopsis")) or None,
                "description": _cell(row, ("description", "definition.description")) or None,
                "solution": _cell(row, ("solution", "steps to remediate", "definition.solution")) or None,
                "plugin_output": _cell(row, ("plugin output", "plugin text", "output")) or None,
                "cvss3_vector": v3_vector or None,
                "cvss_vector": v2_vector or None,
                "cvss3_base_score": score,
                "attack_vector": attack_vector,
                "privileges_required": privileges_required,
                "exploit_available": exploit_available,
                "cvss_source": "cvss3" if v3_vector else ("cvss2" if v2_vector else None),
            }
            for kind, identifier in identifiers:
                key = (host.lower(), identifier)
                if key in seen:
                    continue
                seen.add(key)
                yield VaRecord(
                    cve_id=identifier if kind == "cve" else "",
                    finding_id=identifier if kind == "finding" else "",
                    severity=severity,
                    image_repo=_cell(row, ("image_repo", "image")),
                    host=host,
                    vex_status=_cell(row, ("vex_status",)) or "AFFECTED",
                    title=title,
                    va_metadata=dict(metadata),
                )
