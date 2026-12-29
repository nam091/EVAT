"""Deterministic compact Draw.io XML generator for architecture YAML imports.

Mirrors the frontend v4.2.3 compact layout/typography so an imported YAML diagram
opens cleanly in the offline Draw.io editor and passes the Draw.io linter.
"""
from __future__ import annotations

import html
import math
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from app.models import Asset, Flow

FONT = 'fontFamily="Inter Variable", Inter, system-ui, sans-serif;'
BOX_BASE = (
    "whiteSpace=wrap;html=1;spacing=6;align=center;verticalAlign=middle;"
    "fillColor=#ffffff;strokeColor=#334155;strokeWidth=2;fontColor=#0f172a;"
    f"fontSize=15;fontStyle=1;{FONT}"
)
BOX_BLUE = (
    "whiteSpace=wrap;html=1;spacing=6;align=center;verticalAlign=middle;"
    "fillColor=#ffffff;strokeColor=#2563eb;strokeWidth=2;fontColor=#0f172a;"
    f"fontSize=15;fontStyle=1;{FONT}"
)
NET_BASE = (
    "aspect=fixed;html=1;outlineConnect=0;gradientColor=none;"
    "verticalLabelPosition=bottom;verticalAlign=top;labelPosition=center;align=center;"
    "fillColor=#ffffff;strokeColor=#334155;strokeWidth=2;fontColor=#0f172a;"
    "fontSize=15;fontStyle=1;spacingTop=2;spacing=0;labelBackgroundColor=none;"
    f"absoluteArcSize=1;arcSize=8;{FONT}"
)
K8S_BASE = (
    "aspect=fixed;sketch=0;html=1;dashed=0;whitespace=wrap;"
    "verticalLabelPosition=bottom;verticalAlign=top;align=center;"
    "fillColor=#2563eb;strokeColor=#ffffff;fontColor=#0f172a;"
    "fontSize=15;fontStyle=1;spacingTop=2;spacing=0;labelBackgroundColor=none;"
    f"absoluteArcSize=1;arcSize=8;{FONT}"
)
CYLINDER = (
    "shape=cylinder3;whiteSpace=wrap;html=1;boundedLbl=1;size=10;spacingTop=0;"
    "spacingLeft=8;spacingRight=8;align=center;verticalAlign=middle;"
    "fillColor=#ffffff;strokeColor=#334155;strokeWidth=2;fontColor=#0f172a;"
    f"fontSize=15;fontStyle=1;{FONT}"
)
PEOPLE = (
    "shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;outlineConnect=0;"
    "fillColor=#ffffff;strokeColor=#334155;strokeWidth=2;fontColor=#0f172a;"
    f"fontSize=15;fontStyle=1;spacingTop=2;spacing=0;labelBackgroundColor=none;{FONT}"
)
IDENTITY = (
    "shape=hexagon;perimeter=hexagonPerimeter2;absoluteArcSize=1;arcSize=8;"
    f"{BOX_BASE}"
)
BOX_RADIUS = "rounded=1;absoluteArcSize=1;arcSize=8;"
SIDECAR_RADIUS = "rounded=1;absoluteArcSize=1;arcSize=12;double=1;"
ZONE_STYLE = (
    "rounded=1;absoluteArcSize=1;arcSize=10;whiteSpace=wrap;html=1;dashed=1;"
    "dashPattern=6 4;fillColor=#f8fafc;strokeColor=#94a3b8;verticalAlign=top;"
    "align=left;spacingLeft=12;spacingTop=8;fontStyle=1;fontSize=11;"
    f"fontColor=#475569;letterSpacing=0.06em;{FONT}"
)
EDGE_BASE = (
    "edgeStyle=orthogonalEdgeStyle;rounded=1;jettySize=auto;html=1;"
    "labelBackgroundColor=#ffffff;labelBorderColor=#cbd5e1;spacing=4;"
    f"fontSize=11;fontColor=#334155;fontStyle=0;{FONT}endArrow=block;endFill=1;"
)

ZONE_ORDER = ("EXTERNAL", "DMZ", "APP", "DATA")
COMPONENT_TYPES = (
    "people_actor",
    "external_user",
    "client_app",
    "external_saas",
    "firewall",
    "waf_proxy",
    "load_balancer",
    "ingress_gateway",
    "bastion_vpn",
    "web_app",
    "service_api",
    "k8s_workload",
    "sidecar_worker",
    "vm_host",
    "database",
    "cache",
    "message_queue",
    "storage_nas",
    "identity_sso",
    "vault_kms",
    "siem_logging",
)
COMPONENT_ALIASES = {
    "people": "people_actor",
    "actor": "people_actor",
    "user_account": "people_actor",
    "external_entity": "external_user",
    "firewall_waf": "firewall",
    "service_workload": "service_api",
    "data_store": "database",
    "identity_auth": "identity_sso",
}


@dataclass(frozen=True)
class ComponentMeta:
    value: str
    shape_kind: str
    label_below: bool
    min_width: int
    min_height: int
    drawio_style: str


def _meta(
    value: str,
    shape_kind: str,
    label_below: bool,
    min_width: int,
    min_height: int,
    drawio_style: str,
) -> ComponentMeta:
    return ComponentMeta(value, shape_kind, label_below, min_width, min_height, drawio_style)


COMPONENT_META: dict[str, ComponentMeta] = {
    "people_actor": _meta("people_actor", "person", True, 48, 48, PEOPLE),
    "external_user": _meta("external_user", "rect", False, 148, 54, f"shape=rectangle;rounded=0;{BOX_BASE}"),
    "client_app": _meta("client_app", "rect", False, 148, 54, f"shape=rectangle;rounded=0;{BOX_BASE}"),
    "external_saas": _meta("external_saas", "rect", False, 148, 54, f"shape=rectangle;rounded=0;{BOX_BASE}"),
    "firewall": _meta("firewall", "bevel", True, 48, 48, f"shape=mxgraph.networks.firewall;{NET_BASE}"),
    "waf_proxy": _meta("waf_proxy", "bevel", True, 48, 48, f"shape=mxgraph.networks.proxy_server;{NET_BASE}"),
    "load_balancer": _meta("load_balancer", "bevel", True, 48, 48, f"shape=mxgraph.networks.load_balancer;{NET_BASE}"),
    "ingress_gateway": _meta("ingress_gateway", "bevel", True, 48, 48, f"shape=mxgraph.kubernetes.icon2;prIcon=ing;{K8S_BASE}"),
    "bastion_vpn": _meta("bastion_vpn", "bevel", True, 48, 48, f"shape=mxgraph.kubernetes.icon2;prIcon=vpn_concentrator;{K8S_BASE}"),
    "web_app": _meta("web_app", "monitor", True, 48, 48, f"shape=mxgraph.networks.web_server;rounded=1;{NET_BASE}"),
    "service_api": _meta("service_api", "rounded", False, 148, 54, f"{BOX_RADIUS}{BOX_BLUE}"),
    "k8s_workload": _meta("k8s_workload", "rounded", True, 48, 48, f"shape=mxgraph.kubernetes.icon2;prIcon=deploy;rounded=1;{K8S_BASE}"),
    "sidecar_worker": _meta("sidecar_worker", "rounded", False, 148, 54, f"{SIDECAR_RADIUS}{BOX_BLUE}"),
    "vm_host": _meta("vm_host", "rounded", True, 48, 48, f"shape=mxgraph.networks.virtual_server;rounded=1;{NET_BASE}"),
    "database": _meta("database", "cylinder", False, 148, 68, CYLINDER),
    "cache": _meta("cache", "cache", False, 148, 54, f"{BOX_RADIUS}dashed=1;dashPattern=6 4;{BOX_BLUE}"),
    "message_queue": _meta("message_queue", "queue", False, 148, 54, f"shape=process;{BOX_RADIUS}{BOX_BLUE}"),
    "storage_nas": _meta("storage_nas", "cylinder", False, 148, 68, CYLINDER),
    "identity_sso": _meta("identity_sso", "bevel", False, 160, 54, IDENTITY),
    "vault_kms": _meta("vault_kms", "bevel", True, 48, 48, f"shape=mxgraph.kubernetes.icon2;prIcon=secret;{K8S_BASE}"),
    "siem_logging": _meta("siem_logging", "monitor", True, 48, 48, f"shape=mxgraph.kubernetes.icon2;prIcon=monitoring;{K8S_BASE}"),
}

PAD = 10
COL_W = 192
ZONE_GAP = 168
HEADER_H = 28
NODE_W = 184
BEVEL_NODE_W = 184
NODE_H = 56
ROW_GAP = 14
DRAWIO_ROW_GAP = 22
ZONE_TOP_BASE = 40
TOP_CORRIDOR_BASE = 16
TOP_CORRIDOR_STEP = 14
RIGHT_PAD = 16
FRAME_PAD_BOTTOM = 12
LABEL_RESERVE = 34
SAME_LANE_OFFSET = 56
SAME_LANE_STEP = 28
CROSS_LANE_OFFSET = 20
LABEL_HEIGHT = 18
LABEL_MARGIN = 4
LABEL_GAP_MARGIN = 8
PORT_MIN_GAP = 20
MAX_SAME_LANES_PER_SIDE = 4
LANE_LABEL_MARGIN = 32
NODE_NAME_MAX_LINE_CHARS = 16
NODE_ICON_WIDTH = 14
NODE_ICON_GAP = 6
NODE_MIN_H_PADDING = 16
NODE_MAX_W = 192
NODE_MIN_FONT_SIZE = 10.5


def _attr(value: Any) -> str:
    return (
        str(value)
        .replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _text(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _selectors(asset: Asset) -> dict[str, Any]:
    return asset.selectors if isinstance(asset.selectors, dict) else {}


def resolve_component_type(asset: Asset) -> str:
    explicit = _selectors(asset).get("component_type")
    if isinstance(explicit, str):
        normalized = COMPONENT_ALIASES.get(explicit.strip().lower(), explicit.strip().lower())
        if normalized in COMPONENT_TYPES:
            return normalized
    key = asset.asset_key.lower()
    zone = (asset.zone or "APP").upper()
    if zone == "EXTERNAL":
        if re.search(r"client|browser|mobile|spa", key):
            return "client_app"
        if re.search(r"saas|partner|third-party|3rd|internet", key):
            return "external_saas"
        return "external_user"
    if re.search(r"^people[-_]|people|actor|account|staff|employee|privileged-user|admin-user", key):
        return "people_actor"
    if re.search(r"firewall|fortigate|palo|\bfw\b|fw-", key):
        return "firewall"
    if re.search(r"waf|nginx|reverse-proxy|proxy", key):
        return "waf_proxy"
    if re.search(r"loadbalancer|load-balancer|\blb\b|haproxy", key):
        return "load_balancer"
    if re.search(r"ingress|gateway|api-gw|apigw|^ing-|\bing\b", key):
        return "ingress_gateway"
    if re.search(r"bastion|jump|vpn", key):
        return "bastion_vpn"
    if re.search(r"keycloak|identity|sso|iam|ldap|\bad\b|active-directory", key):
        return "identity_sso"
    if re.search(r"vault|kms|hsm", key):
        return "vault_kms"
    if re.search(r"siem|elk|splunk|logging|monitor|edr", key):
        return "siem_logging"
    if re.search(r"redis|cache|memcached", key):
        return "cache"
    if re.search(r"kafka|rabbit|\bmq\b|queue|broker|sqs", key):
        return "message_queue"
    if re.search(r"nas|s3|minio|storage|file-share|nfs", key):
        return "storage_nas"
    if re.search(r"db|database|postgres|mysql|oracle|mongo|sql", key):
        return "database"
    if re.search(r"esxi|hypervisor|vm-|virtual-machine|\bvm\b|host", key):
        return "vm_host"
    if re.search(r"k8s|deployment|statefulset|pod|replicaset|daemonset", key):
        return "k8s_workload"
    if re.search(r"sidecar|worker", key):
        return "sidecar_worker"
    if re.search(r"web-app|webapp|web-server|web-portal|^web-|frontend-app", key):
        return "web_app"
    if re.search(r"client|browser|mobile|spa", key):
        return "client_app"
    if re.search(r"saas|partner|third-party|3rd|internet", key):
        return "external_saas"
    if re.search(r"svc|service|api|backend|microservice", key):
        return "service_api"
    if zone == "DATA":
        return "database"
    if zone == "DMZ":
        return "firewall"
    return "service_api"


def _zone_order(assets: Iterable[Asset]) -> list[str]:
    present = {(asset.zone or "APP").upper() for asset in assets}
    ordered = list(ZONE_ORDER)
    for zone in present:
        if zone not in ordered:
            ordered.append(zone)
    return [zone for zone in ordered if zone in present]


def _is_break_char(char: str) -> bool:
    return char in "-_/ "


def _split_node_name(name: str, max_chars: int = NODE_NAME_MAX_LINE_CHARS) -> list[str]:
    trimmed = (name or "").strip()
    if len(trimmed) <= max_chars:
        return [trimmed]
    if len(trimmed) <= max_chars * 2:
        mid = math.ceil(len(trimmed) / 2)
        start = max(1, len(trimmed) - max_chars)
        end = min(max_chars, len(trimmed) - 1)
        best = mid
        best_score = math.inf
        for index in range(start, end + 1):
            score = abs(index - mid) + (0 if _is_break_char(trimmed[index - 1]) else 5)
            if score < best_score:
                best_score = score
                best = index
        return [trimmed[:best], trimmed[best:].lstrip()]
    lines: list[str] = []
    remaining = trimmed
    while len(remaining) > max_chars:
        window = remaining[: max_chars + 1]
        break_index = max(window.rfind("-"), window.rfind("_"), window.rfind("/"), window.rfind(" "))
        cut = break_index + 1 if break_index >= max_chars // 2 else max_chars
        lines.append(remaining[:cut])
        remaining = remaining[cut:].lstrip()
    if remaining:
        lines.append(remaining)
    return lines


def _char_width(char: str) -> float:
    if char == " ":
        return 4.8
    if char in "-_/.":
        return 6.5
    if char in "WM":
        return 14.0
    if "A" <= char <= "Z":
        return 11.0
    if "0" <= char <= "9":
        return 10.0
    return 9.4


def _estimate_node_text_width(text: str) -> float:
    return sum(_char_width(char) for char in text)


def _asset_display_name(asset: Asset, component_type: str) -> str:
    if component_type == "people_actor":
        actor_label = _selectors(asset).get("actor_label")
        if isinstance(actor_label, str) and actor_label.strip():
            return actor_label.strip()
    return asset.asset_key


def _node_text_layout(asset: Asset, component_type: str, meta: ComponentMeta) -> tuple[list[str], float, float]:
    lines = _split_node_name(_asset_display_name(asset, component_type))
    max_line_width = max((_estimate_node_text_width(line) for line in lines), default=1.0)
    if meta.label_below:
        width = float(meta.min_width)
        available = 192.0 - 2 * NODE_MIN_H_PADDING
    else:
        needed = max_line_width + 2 * NODE_MIN_H_PADDING
        width = float(max(meta.min_width, min(NODE_MAX_W, math.ceil(needed))))
        available = max(40.0, width - 2 * NODE_MIN_H_PADDING)
    font_size = min(15.0, max(NODE_MIN_FONT_SIZE, 15.0 * (available / max(max_line_width, 1.0))))
    return lines, round(font_size, 1), width


@dataclass
class NodeBox:
    asset_key: str
    x: float
    y: float
    width: float
    height: float
    zone: str
    column_index: int
    component_type: str


@dataclass
class ZoneBox:
    zone: str
    x: float
    y: float
    width: float
    height: float
    count: int


@dataclass
class Layout:
    width: float
    height: float
    active_zones: list[str]
    zone_column: dict[str, int]
    zone_boxes: list[ZoneBox]
    positions: dict[str, NodeBox]
    top_pad: float
    corridor_lane_by_flow: dict[str, int]
    sorted_assets: list[Asset]
    drawable_flows: list[Flow]


def layout_diagram(assets: list[Asset], flows: list[Flow]) -> Layout:
    sorted_assets = sorted(assets, key=lambda asset: asset.asset_key)
    active_zones = _zone_order(sorted_assets)
    zone_column = {zone: index for index, zone in enumerate(active_zones)}
    asset_by_key = {asset.asset_key: asset for asset in sorted_assets}
    zone_of = lambda key: (asset_by_key[key].zone or "APP").upper()
    drawable_flows = [
        flow for flow in flows if flow.source_asset_key in asset_by_key and flow.target_asset_key in asset_by_key
    ]
    corridor_flows = [
        flow
        for flow in drawable_flows
        if zone_column.get(zone_of(flow.target_asset_key), 0)
        not in (zone_column.get(zone_of(flow.source_asset_key), 0) + 1, zone_column.get(zone_of(flow.source_asset_key), 0))
    ]
    corridor_lane_by_flow = {flow.flow_key: lane for lane, flow in enumerate(corridor_flows)}
    top_pad = ZONE_TOP_BASE + len(corridor_flows) * TOP_CORRIDOR_STEP
    same_column_counts: dict[int, int] = {}
    for flow in drawable_flows:
        source_column = zone_column.get(zone_of(flow.source_asset_key), 0)
        target_column = zone_column.get(zone_of(flow.target_asset_key), 0)
        if source_column == target_column:
            same_column_counts[source_column] = same_column_counts.get(source_column, 0) + 1
    base_width = PAD * 2 + len(active_zones) * COL_W + max(0, len(active_zones) - 1) * ZONE_GAP + RIGHT_PAD
    left_pad = 0.0
    right_pad = 0.0
    for column_index, count in same_column_counts.items():
        lanes = min(MAX_SAME_LANES_PER_SIDE, max(1, math.ceil(count / 2)))
        offset = SAME_LANE_OFFSET + (lanes - 1) * SAME_LANE_STEP
        base_frame_x = PAD + column_index * (COL_W + ZONE_GAP)
        left_lane_min = base_frame_x - offset
        if left_lane_min < LANE_LABEL_MARGIN:
            left_pad = max(left_pad, LANE_LABEL_MARGIN - left_lane_min)
        right_lane_max = base_frame_x + COL_W + offset
        if right_lane_max + LANE_LABEL_MARGIN > base_width:
            right_pad = max(right_pad, right_lane_max + LANE_LABEL_MARGIN - base_width)
    positions: dict[str, NodeBox] = {}
    zone_boxes: list[ZoneBox] = []
    max_frame_bottom = top_pad + HEADER_H + NODE_H + FRAME_PAD_BOTTOM

    for column_index, zone in enumerate(active_zones):
        zone_assets = [asset for asset in sorted_assets if (asset.zone or "APP").upper() == zone]
        row_heights: list[float] = []
        for asset in zone_assets:
            component_type = resolve_component_type(asset)
            meta = COMPONENT_META[component_type]
            lines, _, _ = _node_text_layout(asset, component_type, meta)
            if meta.label_below:
                reserve = LABEL_RESERVE + 16 if meta.value == "people_actor" else LABEL_RESERVE
                extra_lines = max(0, len(lines) - 1) * 18
                row_heights.append(meta.min_height + reserve + extra_lines)
            else:
                row_heights.append(meta.min_height)
        rows_height = sum(row_heights) + max(0, len(zone_assets) - 1) * DRAWIO_ROW_GAP
        frame_x = PAD + left_pad + column_index * (COL_W + ZONE_GAP)
        frame_y = top_pad
        frame_h = HEADER_H + max(NODE_H, rows_height) + FRAME_PAD_BOTTOM
        zone_boxes.append(ZoneBox(zone, frame_x, frame_y, COL_W, frame_h, len(zone_assets)))
        max_frame_bottom = max(max_frame_bottom, frame_y + frame_h)
        cursor_y = frame_y + HEADER_H
        for row_index, asset in enumerate(zone_assets):
            component_type = resolve_component_type(asset)
            meta = COMPONENT_META[component_type]
            _, _, node_width = _node_text_layout(asset, component_type, meta)
            node_height = row_heights[row_index]
            positions[asset.asset_key] = NodeBox(
                asset_key=asset.asset_key,
                x=frame_x + (COL_W - node_width) / 2,
                y=cursor_y,
                width=node_width,
                height=node_height,
                zone=zone,
                column_index=column_index,
                component_type=component_type,
            )
            cursor_y += row_heights[row_index] + DRAWIO_ROW_GAP

    width = base_width + left_pad + right_pad
    height = max_frame_bottom + PAD
    return Layout(
        width=width,
        height=height,
        active_zones=active_zones,
        zone_column=zone_column,
        zone_boxes=zone_boxes,
        positions=positions,
        top_pad=top_pad,
        corridor_lane_by_flow=corridor_lane_by_flow,
        sorted_assets=sorted_assets,
        drawable_flows=drawable_flows,
    )


def _center_y(node: NodeBox) -> float:
    return node.y + node.height / 2


def _port_fractions(count: int, height: float, port_min_gap: float) -> list[float]:
    if count <= 1:
        return [0.5]
    span = min(0.84, max(0.36, ((count - 1) * port_min_gap) / height))
    return [0.5 - span / 2 + (span * index) / (count - 1) for index in range(count)]


def _estimate_label_width(label: str) -> float:
    return min(220.0, max(48.0, len(label) * 6.0 + 14.0))


@dataclass
class RoutedEdge:
    flow: Flow
    index: int
    kind: str
    source: NodeBox
    target: NodeBox
    label: str
    stroke: str
    stroke_width: str
    exit_x: float
    exit_y: float
    entry_x: float
    entry_y: float
    points: list[tuple[float, float]] = field(default_factory=list)
    label_x: float = 0.0
    label_y: float = 0.0
    label_width: float = 0.0
    label_max_width: float = 0.0
    label_min_y: float = 0.0
    label_max_y: float = 0.0
    label_fraction: float = 0.0
    path_h1: float = 0.0
    path_total: float = 0.0
    path_start_y: float = 0.0
    trunk_x: float | None = None


def route_diagram(layout: Layout) -> list[RoutedEdge]:
    zone_box = {box.zone: box for box in layout.zone_boxes}
    items: list[dict[str, Any]] = []
    for index, flow in enumerate(layout.drawable_flows):
        source = layout.positions.get(flow.source_asset_key)
        target = layout.positions.get(flow.target_asset_key)
        if not source or not target:
            continue
        source_column = layout.zone_column.get(source.zone, 0)
        target_column = layout.zone_column.get(target.zone, 0)
        kind = "forward" if target_column == source_column + 1 else "same" if target_column == source_column else "corridor"
        items.append(
            {
                "flow": flow,
                "index": index,
                "source": source,
                "target": target,
                "source_column": source_column,
                "target_column": target_column,
                "kind": kind,
            }
        )

    forward_labels_by_gap: dict[int, list[float]] = {}
    for item in items:
        if item["kind"] != "forward":
            continue
        label_y = (_center_y(item["source"]) + _center_y(item["target"])) / 2
        forward_labels_by_gap.setdefault(item["source_column"], []).append(label_y)

    same_lane_plan: dict[str, dict[str, Any]] = {}
    same_labels_by_gap: dict[int, list[float]] = {}
    same_by_column: dict[int, list[dict[str, Any]]] = {}
    for item in items:
        if item["kind"] == "same":
            same_by_column.setdefault(item["source_column"], []).append(item)
    for column_index, column_flows in same_by_column.items():
        frame_x = layout.zone_boxes[column_index].x if column_index < len(layout.zone_boxes) else 0
        sorted_flows = sorted(
            column_flows,
            key=lambda item: abs(_center_y(item["source"]) - _center_y(item["target"])),
        )
        side_counts = {"left": 0, "right": 0}
        for item in sorted_flows:
            label_y = (_center_y(item["source"]) + _center_y(item["target"])) / 2
            candidates: list[str] = ["right", "left"]

            def side_score(side: str) -> float:
                gap_index = column_index if side == "right" else column_index - 1
                cross = forward_labels_by_gap.get(gap_index, [])
                same = same_labels_by_gap.get(gap_index, [])
                cross_collisions = sum(1 for y in cross if abs(y - label_y) < 28)
                same_collisions = sum(1 for y in same if abs(y - label_y) < 28)
                return cross_collisions * 100 + same_collisions * 10 + side_counts[side] + (0 if side == "right" else 0.5)

            available = [side for side in candidates if side_counts[side] < MAX_SAME_LANES_PER_SIDE]
            pool = available or candidates
            side = sorted(pool, key=side_score)[0]
            lane_index = side_counts[side] % MAX_SAME_LANES_PER_SIDE
            side_counts[side] += 1
            lane_x = (
                frame_x + COL_W + SAME_LANE_OFFSET + lane_index * SAME_LANE_STEP
                if side == "right"
                else frame_x - SAME_LANE_OFFSET - lane_index * SAME_LANE_STEP
            )
            same_lane_plan[item["flow"].flow_key] = {"side": side, "lane_x": lane_x, "lane_index": lane_index}
            gap_index = column_index if side == "right" else column_index - 1
            same_labels_by_gap.setdefault(gap_index, []).append(label_y)

    forward_groups: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        if item["kind"] != "forward":
            continue
        key = f"{item['source'].asset_key}:{item['target_column']}"
        forward_groups.setdefault(key, []).append(item)
    fanout_groups: dict[str, float] = {}
    for key, group in forward_groups.items():
        if len(group) <= 6:
            continue
        source_zone = zone_box.get(group[0]["source"].zone)
        target_zone = zone_box.get(group[0]["target"].zone)
        if not source_zone or not target_zone:
            continue
        gap_left = source_zone.x + source_zone.width
        gap_right = target_zone.x
        fanout_groups[key] = gap_left + min(24.0, max(12.0, (gap_right - gap_left) * 0.2))

    port_requests: dict[str, list[dict[str, Any]]] = {}

    def add_port_request(asset_key: str, side: str, request: dict[str, Any]) -> None:
        port_requests.setdefault(f"{asset_key}:{side}", []).append(request)

    for item in items:
        lane = same_lane_plan.get(item["flow"].flow_key) if item["kind"] == "same" else None
        fanout = fanout_groups.get(f"{item['source'].asset_key}:{item['target_column']}") if item["kind"] == "forward" else None
        source_side = (lane["side"] if lane else "right") if item["kind"] == "same" else "right"
        target_side = "left" if item["kind"] == "forward" else (lane["side"] if lane else "right") if item["kind"] == "same" else "right"
        if fanout is None:
            add_port_request(
                item["source"].asset_key,
                source_side,
                {"flow_key": item["flow"].flow_key, "role": "exit", "other_center_y": _center_y(item["target"]), "index": item["index"]},
            )
        add_port_request(
            item["target"].asset_key,
            target_side,
            {"flow_key": item["flow"].flow_key, "role": "entry", "other_center_y": _center_y(item["source"]), "index": item["index"]},
        )
    exit_fractions: dict[str, float] = {}
    entry_fractions: dict[str, float] = {}
    for key, requests in port_requests.items():
        asset_key = key.split(":", 1)[0]
        node = layout.positions.get(asset_key)
        if not node:
            continue
        sorted_requests = sorted(
            requests,
            key=lambda request: (request["other_center_y"], request["index"], request["role"]),
        )
        fractions = _port_fractions(len(sorted_requests), node.height, PORT_MIN_GAP)
        for index, request in enumerate(sorted_requests):
            if request["role"] == "exit":
                exit_fractions[request["flow_key"]] = fractions[index]
            else:
                entry_fractions[request["flow_key"]] = fractions[index]
    for key, group in forward_groups.items():
        if key not in fanout_groups:
            continue
        for item in group:
            exit_fractions[item["flow"].flow_key] = 0.5

    plans: list[RoutedEdge] = []
    for item in items:
        flow: Flow = item["flow"]
        source: NodeBox = item["source"]
        target: NodeBox = item["target"]
        source_column: int = item["source_column"]
        target_column: int = item["target_column"]
        kind: str = item["kind"]
        protocol = flow.flow_key.split(":", 1)[1] if ":" in flow.flow_key else "https"
        label = f"{protocol} · {flow.auth_mode}"
        stroke = "#2563eb" if flow.crosses_trust_boundary else "#475569"
        stroke_width = "1.75" if flow.crosses_trust_boundary else "1.5"
        exit_fraction = exit_fractions.get(flow.flow_key, 0.5)
        entry_fraction = entry_fractions.get(flow.flow_key, 0.5)
        exit_x = 1.0
        entry_x = 0.0
        points: list[tuple[float, float]] = []
        label_x = label_y = label_width = label_max_width = label_min_y = label_max_y = label_fraction = 0.0
        path_h1 = path_total = path_start_y = 0.0
        trunk_x: float | None = None

        if kind == "forward":
            source_zone = zone_box.get(source.zone)
            target_zone = zone_box.get(target.zone)
            if not source_zone or not target_zone:
                continue
            gap_left = source_zone.x + source_zone.width
            gap_right = target_zone.x
            gap_mid_x = (gap_left + gap_right) / 2
            fanout_trunk = fanout_groups.get(f"{source.asset_key}:{target_column}")
            sy = source.y + source.height * exit_fraction
            ty = target.y + target.height * entry_fraction
            label_x = gap_mid_x
            label_max_width = max(48.0, ZONE_GAP - 2 * LABEL_GAP_MARGIN)
            label_width = min(_estimate_label_width(label), label_max_width)
            if fanout_trunk is not None:
                trunk_x = fanout_trunk
                label_y = ty
                h1 = abs(trunk_x - (source.x + source.width))
                h2 = abs(target.x - trunk_x)
                vertical = abs(ty - sy)
                path_h1 = h1
                path_total = h1 + vertical + h2
                path_start_y = sy
                label_min_y = ty
                label_max_y = ty
                label_distance = h1 + vertical + abs(gap_mid_x - trunk_x)
                label_fraction = 2 * (label_distance / path_total) - 1 if path_total > 0 else 0
                points = [(trunk_x, sy), (trunk_x, ty)]
            else:
                label_y = (sy + ty) / 2
                h1 = abs(gap_mid_x - (source.x + source.width))
                h2 = abs(target.x - gap_mid_x)
                vertical = abs(ty - sy)
                path_h1 = h1
                path_total = h1 + vertical + h2
                path_start_y = sy
                label_min_y = min(sy, ty) + 12 if vertical >= 24 else label_y
                label_max_y = max(sy, ty) - 12 if vertical >= 24 else label_y
                label_fraction = 2 * ((h1 + vertical / 2) / path_total) - 1 if path_total > 0 else 0
            exit_x = 1.0
            entry_x = 0.0
        elif kind == "same":
            lane = same_lane_plan.get(flow.flow_key)
            if not lane:
                continue
            lane_x = lane["lane_x"]
            side = lane["side"]
            gap_index = source_column if side == "right" else source_column - 1
            if gap_index < 0:
                gap_left = 0.0
                gap_right = layout.zone_boxes[0].x if layout.zone_boxes else float(ZONE_GAP)
            elif gap_index + 1 >= len(layout.zone_boxes):
                gap_left = layout.zone_boxes[gap_index].x + COL_W
                gap_right = layout.width
            else:
                gap_left = layout.zone_boxes[gap_index].x + COL_W
                gap_right = layout.zone_boxes[gap_index + 1].x
            exit_y = source.y + source.height * exit_fraction
            entry_y = target.y + target.height * entry_fraction
            source_side_x = source.x + source.width if side == "right" else source.x
            target_side_x = target.x + target.width if side == "right" else target.x
            h1 = abs(lane_x - source_side_x)
            vertical = abs(entry_y - exit_y)
            h2 = abs(lane_x - target_side_x)
            path_h1 = h1
            path_total = h1 + vertical + h2
            path_start_y = exit_y
            label_x = lane_x
            label_y = (exit_y + entry_y) / 2
            label_max_width = max(48.0, 2 * min(lane_x - gap_left, gap_right - lane_x) - 16)
            label_width = min(_estimate_label_width(label), label_max_width)
            label_min_y = min(exit_y, entry_y) + 12 if vertical >= 24 else label_y
            label_max_y = max(exit_y, entry_y) - 12 if vertical >= 24 else label_y
            label_fraction = 2 * ((h1 + vertical / 2) / path_total) - 1 if path_total > 0 else 0
            exit_x = 1.0 if side == "right" else 0.0
            entry_x = exit_x
            points = [(lane_x, exit_y), (lane_x, entry_y)]
        else:
            lane = layout.corridor_lane_by_flow.get(flow.flow_key, 0)
            lane_y = TOP_CORRIDOR_BASE + lane * TOP_CORRIDOR_STEP
            source_zone = zone_box.get(source.zone)
            target_zone = zone_box.get(target.zone)
            if not source_zone or not target_zone:
                continue
            source_lane_x = source_zone.x + COL_W + CROSS_LANE_OFFSET
            target_lane_x = target_zone.x + COL_W + CROSS_LANE_OFFSET
            source_y = source.y + source.height * exit_fraction
            target_y = target.y + target.height * entry_fraction
            source_right = source.x + source.width
            target_right = target.x + target.width
            h1 = abs(source_lane_x - source_right)
            v1 = abs(source_y - lane_y)
            h2 = abs(target_lane_x - source_lane_x)
            v2 = abs(target_y - lane_y)
            h3 = abs(target_lane_x - target_right)
            path_h1 = h1
            path_total = h1 + v1 + h2 + v2 + h3
            path_start_y = source_y
            label_x = (source_lane_x + target_lane_x) / 2
            label_y = lane_y
            label_max_width = max(48.0, min(220.0, abs(target_lane_x - source_lane_x) - 16))
            label_width = min(_estimate_label_width(label), label_max_width)
            label_min_y = lane_y
            label_max_y = lane_y
            label_fraction = 2 * ((h1 + v1 + h2 / 2) / path_total) - 1 if path_total > 0 else 0
            exit_x = 1.0
            entry_x = 1.0
            points = [
                (source_lane_x, source_y),
                (source_lane_x, lane_y),
                (target_lane_x, lane_y),
                (target_lane_x, target_y),
            ]

        plans.append(
            RoutedEdge(
                flow=flow,
                index=item["index"],
                kind=kind,
                source=source,
                target=target,
                label=label,
                stroke=stroke,
                stroke_width=stroke_width,
                exit_x=exit_x,
                exit_y=exit_fraction,
                entry_x=entry_x,
                entry_y=entry_fraction,
                points=points,
                label_x=label_x,
                label_y=label_y,
                label_width=label_width,
                label_max_width=label_max_width,
                label_min_y=label_min_y,
                label_max_y=label_max_y,
                label_fraction=label_fraction,
                path_h1=path_h1,
                path_total=path_total,
                path_start_y=path_start_y,
                trunk_x=trunk_x,
            )
        )

    placed: list[tuple[float, float, float, float]] = []
    ordered = sorted(plans, key=lambda plan: ({"corridor": 0, "forward": 1, "same": 2}[plan.kind], plan.index))
    for plan in ordered:
        shifts = [0, 24, -24, 48, -48, 72, -72]
        chosen_y = plan.label_y
        best_overlap = math.inf
        for shift in shifts:
            y = min(plan.label_max_y, max(plan.label_min_y, plan.label_y + shift))
            overlap_count = sum(
                1
                for box_x, box_y, box_w, box_h in placed
                if abs(box_x - plan.label_x) < (box_w + plan.label_width) / 2 + LABEL_MARGIN
                and abs(box_y - y) < (box_h + LABEL_HEIGHT) / 2 + LABEL_MARGIN
            )
            if overlap_count == 0:
                chosen_y = y
                best_overlap = 0
                break
            if overlap_count < best_overlap:
                best_overlap = overlap_count
                chosen_y = y
        plan.label_y = chosen_y
        if plan.kind != "corridor" and plan.trunk_x is None and plan.path_total > 0:
            distance = abs(chosen_y - plan.path_start_y)
            plan.label_fraction = 2 * ((plan.path_h1 + distance) / plan.path_total) - 1
        placed.append((plan.label_x, plan.label_y, plan.label_width, LABEL_HEIGHT))
    return plans


def _zone_label_html(zone: str, count: int) -> str:
    return (
        f'<span style="font-family:Inter Variable, Inter, system-ui, sans-serif;font-size:11px;font-weight:700;'
        f'letter-spacing:0.06em;color:#475569">{_text(zone)}</span>'
        f'<span style="font-family:Inter Variable, Inter, system-ui, sans-serif;font-size:10px;font-weight:600;'
        f'color:#64748b">\u00a0·\u00a0{count}</span>'
    )


def _lifecycle_label(asset: Asset) -> str | None:
    status = (asset.lifecycle_status or "").upper()
    if status == "PENDING_DECOMMISSION":
        return "Sắp ngừng dùng"
    if status in ("OBSOLETE", "LEGACY"):
        return "Legacy"
    return None


def _asset_label_html(asset: Asset, component_type: str, lines: list[str], font_size: float) -> str:
    selectors = _selectors(asset)
    is_people = component_type == "people_actor"
    main_html = (
        f'<span style="font-family:Inter Variable, Inter, system-ui, sans-serif;font-size:{font_size:g}px;font-weight:700;'
        f'color:#0f172a">{"<br>".join(_text(line) for line in lines)}</span>'
    )
    if is_people:
        privilege = str(selectors.get("privilege_tier") or "STANDARD_USER")
        labels = {
            "ANONYMOUS": "Ẩn danh",
            "STANDARD_USER": "Người dùng thường",
            "OPERATOR": "Vận hành",
            "PRIVILEGED_ADMIN": "Quản trị đặc quyền",
        }
        return (
            f"{main_html}<br>"
            f'<span style="font-family:Inter Variable, Inter, system-ui, sans-serif;font-size:12.5px;font-weight:500;'
            f'color:#475569">{_text(labels.get(privilege, "Người dùng thường"))}</span>'
        )
    lifecycle = _lifecycle_label(asset)
    if lifecycle:
        return (
            f"{main_html}<br>"
            f'<span style="font-family:Inter Variable, Inter, system-ui, sans-serif;font-size:11px;font-weight:600;'
            f'color:#92400e">{_text(lifecycle)}</span>'
        )
    return main_html


def build_architecture_diagram_xml(assets: list[Asset], flows: list[Flow]) -> str:
    layout = layout_diagram(assets, flows)
    edges = route_diagram(layout)
    cells: list[str] = []
    for zone_box in layout.zone_boxes:
        label = _zone_label_html(zone_box.zone, zone_box.count)
        cells.append(
            f'<mxCell id="zone-{_attr(zone_box.zone)}" value="{_attr(label)}" style="{_attr(ZONE_STYLE)}" '
            f'vertex="1" parent="1"><mxGeometry x="{zone_box.x:g}" y="{zone_box.y:g}" '
            f'width="{zone_box.width:g}" height="{zone_box.height:g}" as="geometry"/></mxCell>'
        )
    for asset in layout.sorted_assets:
        position = layout.positions.get(asset.asset_key)
        if not position:
            continue
        meta = COMPONENT_META[position.component_type]
        lines, font_size, _ = _node_text_layout(asset, position.component_type, meta)
        label = _asset_label_html(asset, position.component_type, lines, font_size)
        style = meta.drawio_style.replace("fontSize=15", f"fontSize={font_size:g}")
        cells.append(
            f'<object label="{_attr(label)}" asset_key="{_attr(asset.asset_key)}" '
            f'component_type="{_attr(position.component_type)}" id="asset-{_attr(asset.asset_key)}">'
            f'<mxCell style="{_attr(style)}" vertex="1" parent="1">'
            f'<mxGeometry x="{position.x:g}" y="{position.y:g}" width="{position.width:g}" '
            f'height="{position.height:g}" as="geometry"/></mxCell></object>'
        )
    for edge in edges:
        style = (
            f"{EDGE_BASE}strokeWidth={edge.stroke_width};strokeColor={edge.stroke};"
            f"exitX={edge.exit_x:g};exitY={edge.exit_y:.4f};entryX={edge.entry_x:g};entryY={edge.entry_y:.4f};"
        )
        points_xml = "".join(f'<mxPoint x="{x:g}" y="{y:g}"/>' for x, y in edge.points)
        if edge.points:
            geometry = (
                f'<mxGeometry x="{edge.label_fraction:.4f}" relative="1" as="geometry">'
                f'<Array as="points">{points_xml}</Array></mxGeometry>'
            )
        else:
            geometry = f'<mxGeometry x="{edge.label_fraction:.4f}" relative="1" as="geometry"/>'
        cells.append(
            f'<object label="{_attr(edge.label)}" flow_key="{_attr(edge.flow.flow_key)}" id="flow-{edge.index}">'
            f'<mxCell style="{_attr(style)}" edge="1" parent="1" source="asset-{_attr(edge.flow.source_asset_key)}" '
            f'target="asset-{_attr(edge.flow.target_asset_key)}">{geometry}</mxCell></object>'
        )
    page_width = math.ceil(layout.width + 40)
    page_height = math.ceil(layout.height + 40)
    return (
        '<mxfile host="app.diagrams.net"><diagram id="sac-draft" name="SAC DFD">'
        f'<mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" '
        f'arrows="1" fold="1" page="1" pageScale="1" pageWidth="{page_width}" pageHeight="{page_height}" '
        f'math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>{"".join(cells)}</root>'
        "</mxGraphModel></diagram></mxfile>"
    )
