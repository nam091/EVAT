from __future__ import annotations

from xml.sax.saxutils import escape, quoteattr

from sqlalchemy.orm import Session

from app.models import Project
from app.services.analysis_service import analyze_project


def build_drawio_xml(session: Session, project: Project) -> str:
    analysis = analyze_project(session, project)
    clusters = analysis["clusters"]
    edges = analysis["edges"]
    boundaries = analysis["boundaries"]
    path_pairs: set[tuple[str, str]] = set()
    for path in analysis["paths"]:
        keys = path["cluster_keys"]
        for idx in range(len(keys) - 1):
            path_pairs.add((keys[idx], keys[idx + 1]))

    boundary_index = {b["name"]: idx for idx, b in enumerate(boundaries)}
    positions: dict[str, tuple[float, float, float, float, int]] = {}
    row_counter: dict[str, int] = {}
    zone_cells: list[str] = []
    for b_idx, boundary in enumerate(boundaries):
        members = [c for c in clusters if c["trust_boundary"] == boundary["name"]]
        if not members:
            continue
        x = 40 + b_idx * 300
        y0 = 60
        zone_cells.append(f'<mxCell id="zone-{b_idx}" value={quoteattr(boundary["name"])} style="swimlane;whiteSpace=wrap;html=1;startSize=32;rounded=1;arcSize=6;fillColor=#f8fafc;strokeColor=#94a3b8;fontStyle=1;fontColor=#475569;fontSize=11;" vertex="1" parent="1"><mxGeometry x="{x}" y="{y0}" width="250" height="{60 + len(members) * 86}" as="geometry"/></mxCell>')
        for m_idx, cluster in enumerate(sorted(members, key=lambda c: (str(c["label"])))):
            nx = x + 20
            ny = y0 + 42 + m_idx * 86
            positions[cluster["id"]] = (nx, ny, 210, 64, b_idx)
        row_counter[boundary["name"]] = len(members)

    severity_stroke = {"CRITICAL": "#be123c", "HIGH": "#e11d48", "MEDIUM": "#d97706", "LOW": "#64748b", "INFO": "#64748b", "NONE": "#94a3b8"}
    node_cells: list[str] = []
    per_boundary_index: dict[str, int] = {}
    for boundary in boundaries:
        members = sorted([c for c in clusters if c["trust_boundary"] == boundary["name"]], key=lambda c: str(c["label"]))
        for idx, cluster in enumerate(members):
            per_boundary_index[cluster["id"]] = idx
    for cluster in clusters:
        if cluster["id"] not in positions:
            continue
        _, _, _, _, b_idx = positions[cluster["id"]]
        stroke = "#b45309" if cluster.get("is_crown_jewel") else severity_stroke.get(cluster["severity"], "#2563eb")
        fill = "#fffbeb" if cluster.get("is_crown_jewel") else "#ffffff"
        subtitle = f"{cluster['severity']} · {cluster['member_count']} thành phần"
        if cluster.get("outlier"):
            subtitle += " · Outlier"
        value = f"<b>{escape(cluster['label'])}</b><br><span style='font-size:10px;color:#475569'>{escape(subtitle)}</span>"
        style = f"rounded=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};strokeWidth=2;fontSize=12;fontColor=#0f172a;arcSize=12;"
        if cluster.get("outlier"):
            style += "dashed=1;"
        rel_y = 42 + per_boundary_index.get(cluster["id"], 0) * 86
        node_cells.append(
            f'<mxCell id={quoteattr("node-" + cluster["id"])} value={quoteattr(value)} style={quoteattr(style)} vertex="1" parent={quoteattr("zone-" + str(b_idx))}>'
            f'<mxGeometry x="20" y="{rel_y}" width="210" height="64" as="geometry"/></mxCell>'
        )

    edge_cells: list[str] = []
    for idx, edge in enumerate(edges):
        if edge["source"] not in positions or edge["target"] not in positions:
            continue
        on_path = (edge["source"], edge["target"]) in path_pairs
        style = "edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;html=1;endArrow=block;endFill=1;"
        style += f"strokeColor={'#e11d48' if on_path else '#475569'};strokeWidth={2.5 if on_path else 1.4};fontSize=9;labelBackgroundColor=#ffffff;"
        if edge["provenance"] == "INFERRED":
            style += "dashed=1;"
        edge_cells.append(
            f'<mxCell id={quoteattr("edge-" + edge["id"])} value={quoteattr(edge["label"])} style={quoteattr(style)} edge="1" parent="1" source={quoteattr("node-" + edge["source"])} target={quoteattr("node-" + edge["target"])}>'
            '<mxGeometry relative="1" as="geometry"/></mxCell>'
        )

    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<mxfile host="evat" agent="EVAT" version="24.0.0" type="device">\n'
        f'  <diagram id="evat-{escape(project.code)}" name={quoteattr(project.name[:60])}>\n'
        '    <mxGraphModel dx="1400" dy="900" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="1600" pageHeight="1000" math="0" shadow="0">\n'
        "      <root>\n"
        '        <mxCell id="0"/>\n'
        '        <mxCell id="1" parent="0"/>\n'
        + "".join(f"        {cell}\n" for cell in zone_cells)
        + "".join(f"        {cell}\n" for cell in node_cells)
        + "".join(f"        {cell}\n" for cell in edge_cells)
        + "      </root>\n"
        "    </mxGraphModel>\n"
        "  </diagram>\n"
        "</mxfile>\n"
    )
    return xml