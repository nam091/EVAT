"""Draw.io XML Linter (pure domain core, no adapter imports).

Supports both compressed (base64 + raw deflate + URL-encoded) and plain <mxGraphModel> diagrams.
Rejects: invalid asset_key/flow_key regex, duplicate keys (copy-paste), orphan assets, dangling
edges, missing flow_key between two known assets, unregistered flows, and FLOW_ENDPOINT_MISMATCH
(flow_key endpoints differ from the two nodes actually connected on the diagram).
"""
from __future__ import annotations

import base64
import re
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass, field
from pathlib import Path

ASSET_KEY_RE = re.compile(r"^[a-z0-9-]+$")
FLOW_KEY_RE = re.compile(r"^([a-z0-9-]+)->([a-z0-9-]+):([a-z0-9-]+)$")


@dataclass(frozen=True)
class LintError:
    code: str
    message: str
    cell_id: str | None = None

    def as_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "cell_id": self.cell_id}


@dataclass
class LintResult:
    errors: list[LintError] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    assets: dict[str, str] = field(default_factory=dict)
    flows: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.errors

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "errors": [e.as_dict() for e in self.errors],
            "warnings": list(self.warnings),
            "assets": dict(self.assets),
            "flows": dict(self.flows),
        }


def extract_mxgraph_roots(xml_bytes: bytes) -> list[ET.Element]:
    root = ET.fromstring(xml_bytes)
    graphs: list[ET.Element] = []
    if root.tag == "mxGraphModel":
        graphs.append(root)
        return graphs
    for diag in root.findall(".//diagram"):
        inner = diag.find("mxGraphModel")
        if inner is not None:
            graphs.append(inner)
        elif diag.text and diag.text.strip():
            raw = base64.b64decode(diag.text.strip())
            xml_bytes_inner = zlib.decompress(raw, -zlib.MAX_WBITS)
            xml_str = urllib.parse.unquote(xml_bytes_inner.decode("utf-8"))
            graphs.append(ET.fromstring(xml_str))
    return graphs


def lint_drawio(xml_bytes: bytes, assets_by_key: dict, flows_by_key: dict) -> LintResult:
    result = LintResult()
    try:
        graphs = extract_mxgraph_roots(xml_bytes)
    except ET.ParseError as exc:
        result.errors.append(LintError("INVALID_XML", f"Draw.io XML is not well-formed: {exc}"))
        return result
    except Exception as exc:  # malformed compressed payload
        result.errors.append(LintError("INVALID_XML", f"Draw.io XML could not be decoded: {exc}"))
        return result
    if not graphs:
        result.errors.append(LintError("NO_GRAPH", "Draw.io XML contains no <mxGraphModel> or <diagram> content."))
        return result

    cell_to_asset: dict[str, str] = {}
    all_edges: list[dict] = []

    for graph in graphs:
        root_elem = graph.find("root")
        if root_elem is None:
            continue
        for elem in list(root_elem):
            tag = elem.tag
            if tag in ("object", "UserObject"):
                cell = elem.find("mxCell")
                cell_id = elem.attrib.get("id") or (cell.attrib.get("id") if cell is not None else "")
                asset_key = (elem.attrib.get("asset_key") or "").strip()
                flow_key = (elem.attrib.get("flow_key") or "").strip()
                is_edge = cell is not None and cell.attrib.get("edge") == "1"
                src = cell.attrib.get("source") if cell is not None else None
                tgt = cell.attrib.get("target") if cell is not None else None
                label = elem.attrib.get("label", "")
            elif tag == "mxCell":
                cell_id = elem.attrib.get("id", "")
                asset_key = (elem.attrib.get("asset_key") or "").strip()
                flow_key = (elem.attrib.get("flow_key") or "").strip()
                is_edge = elem.attrib.get("edge") == "1"
                src = elem.attrib.get("source")
                tgt = elem.attrib.get("target")
                label = elem.attrib.get("value", "")
            else:
                continue

            if asset_key:
                if not ASSET_KEY_RE.match(asset_key):
                    result.errors.append(
                        LintError("BAD_ASSET_KEY", f"Invalid asset_key '{asset_key}' on cell '{cell_id}' (must match ^[a-z0-9-]+$)", cell_id)
                    )
                if asset_key in result.assets:
                    result.errors.append(
                        LintError(
                            "DUPLICATE_ASSET_KEY",
                            f"Duplicate asset_key '{asset_key}' (cells '{result.assets[asset_key]}' and '{cell_id}') - check copy-paste",
                            cell_id,
                        )
                    )
                else:
                    result.assets[asset_key] = cell_id
                if asset_key not in assets_by_key:
                    result.errors.append(
                        LintError("ORPHAN_ASSET", f"asset_key '{asset_key}' on Draw.io is NOT declared in assets registry", cell_id)
                    )
                cell_to_asset[cell_id] = asset_key

            if is_edge or flow_key:
                all_edges.append({"cell_id": cell_id, "flow_key": flow_key, "source": src, "target": tgt, "label": label})

    for edge in all_edges:
        cid = edge["cell_id"]
        fk = edge["flow_key"]
        src, tgt = edge["source"], edge["target"]
        if not src or not tgt:
            result.errors.append(
                LintError(
                    "DANGLING_EDGE",
                    f"Edge cell '{cid}' (flow_key='{fk}', label='{edge['label']}') is not connected at both ends",
                    cid,
                )
            )
        if fk:
            match = FLOW_KEY_RE.match(fk)
            if not match:
                result.errors.append(
                    LintError("BAD_FLOW_KEY", f"Invalid flow_key '{fk}' on edge '{cid}' (expected source->target:protocol)", cid)
                )
            else:
                f_src, f_tgt, _ = match.groups()
                if f_src not in assets_by_key or f_tgt not in assets_by_key:
                    result.errors.append(
                        LintError("FLOW_REF_MISSING", f"flow_key '{fk}' references asset not in assets registry", cid)
                    )
                if src and tgt:
                    actual_src = cell_to_asset.get(src)
                    actual_tgt = cell_to_asset.get(tgt)
                    if not actual_src or not actual_tgt:
                        result.errors.append(
                            LintError(
                                "FLOW_ENDPOINT_NO_ASSET_KEY",
                                f"Edge '{cid}' (flow_key='{fk}') connects cell(s) missing asset_key "
                                f"(source_cell='{src}' -> '{actual_src}', target_cell='{tgt}' -> '{actual_tgt}')",
                                cid,
                            )
                        )
                    elif actual_src != f_src or actual_tgt != f_tgt:
                        result.errors.append(
                            LintError(
                                "FLOW_ENDPOINT_MISMATCH",
                                f"Edge '{cid}' has flow_key='{fk}' ({f_src} -> {f_tgt}) but actually connects "
                                f"'{actual_src}' -> '{actual_tgt}' on diagram",
                                cid,
                            )
                        )
            if fk in result.flows:
                result.errors.append(LintError("DUPLICATE_FLOW_KEY", f"Duplicate flow_key '{fk}' on diagram", cid))
            else:
                result.flows[fk] = cid
            if fk not in flows_by_key:
                result.errors.append(
                    LintError("UNREGISTERED_FLOW", f"flow_key '{fk}' on Draw.io is NOT declared in flows registry", cid)
                )
        else:
            if src in cell_to_asset and tgt in cell_to_asset:
                result.errors.append(
                    LintError(
                        "MISSING_FLOW_KEY",
                        f"Edge '{cid}' between '{cell_to_asset[src]}' and '{cell_to_asset[tgt]}' is missing required flow_key attribute",
                        cid,
                    )
                )

    for ak in assets_by_key:
        if ak not in result.assets:
            result.warnings.append(f"[UNPLOTTED_ASSET] Declared asset '{ak}' not found on Draw.io diagram")
    for fk in flows_by_key:
        if fk not in result.flows:
            result.warnings.append(f"[UNPLOTTED_FLOW] Declared flow '{fk}' not found on Draw.io diagram")
    return result


def lint_drawio_file(path: str | Path, assets_by_key: dict, flows_by_key: dict) -> LintResult:
    return lint_drawio(Path(path).read_bytes(), assets_by_key, flows_by_key)
