"""Backward-compatible facade for app.ingestors.network.

Implementation lives in the ``app.ingestors.network`` package (cisco, fortigate, paloalto,
structured, csv_rules, builder, common). Existing imports of ``app.ingestors.network.*``
continue to work via the package __init__ re-export.
"""
from app.ingestors.network import (
    NetworkBundle,
    _parse_bundle,
    _parse_cisco,
    _parse_csv,
    _parse_fortigate,
    _parse_paloalto,
    _parse_paloalto_xml,
    _parse_structured,
    detect,
    ingest,
    ingest_network,
    parse_network_bundle,
)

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
]
