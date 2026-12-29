from __future__ import annotations

from app.ingestors.network.builder import _add_net_finding, _parse_bundle, ingest_network
from app.ingestors.network.cisco import _parse_cisco
from app.ingestors.network.common import NetworkBundle
from app.ingestors.network.csv_rules import _parse_csv
from app.ingestors.network.fortigate import _parse_fortigate
from app.ingestors.network.paloalto import _parse_paloalto, _parse_paloalto_xml
from app.ingestors.network.structured import _parse_structured


def detect(data: bytes, filename: str) -> bool:
    lower = str(filename or "").lower()
    if lower.endswith((".cfg", ".conf", ".xml", ".csv", ".yaml", ".yml", ".json")):
        text = (data or b"")[:8000].decode("utf-8", errors="ignore")
        if any(token in text for token in ("firewall policy", "rulebase security", "access-list", "nameif", "hostname ", "address-group", "<config", "<devices", "firewall_rules")):
            return True
    return False


def ingest(data: bytes, filename: str, writer) -> dict:
    return ingest_network(writer, data, filename)


parse_network_bundle = _parse_bundle

__all__ = [
    "NetworkBundle",
    "detect",
    "ingest",
    "ingest_network",
    "parse_network_bundle",
    "_parse_bundle",
    "_parse_cisco",
    "_parse_csv",
    "_parse_fortigate",
    "_parse_paloalto",
    "_parse_paloalto_xml",
    "_parse_structured",
    "_add_net_finding",
]
