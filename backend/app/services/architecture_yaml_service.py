from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

import yaml
from pydantic import ValidationError
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import VERIFY_COLUMNS, Asset, Flow
from app.schemas.architecture_yaml import (
    ArchitectureYaml,
    COMPONENT_TYPES,
    ZONES,
)
from app.services.architecture_diagram import build_architecture_diagram_xml, resolve_component_type
from app.services.evidence_service import (
    apply_manual_flags,
    initialize_manual_sources,
    preserve_sources_on_selector_edit,
)

MAX_YAML_BYTES = 2 * 1024 * 1024
MAX_YAML_ALIASES = 20
MAX_YAML_NODES = 30000
MAX_YAML_DEPTH = 40

PROTOCOL_PORTS: dict[str, int] = {
    "https": 443,
    "https-login": 443,
    "https-webhook": 443,
    "http": 80,
    "grpc": 443,
    "oidc": 443,
    "postgres-tls": 5432,
    "postgres": 5432,
    "mysql": 3306,
    "redis-tls": 6379,
    "redis": 6379,
    "amqp": 5672,
    "kafka": 9092,
    "ssh": 22,
    "smtp": 587,
}

SENSITIVE_SELECTOR_KEYS = frozenset(
    {
        "_flag_sources",
        "sac_exploit_notes",
        "raw_annotations",
        "annotations",
        "password",
        "passwd",
        "token",
        "access_token",
        "secret",
        "authorization",
        "cookie",
        "payload",
        "body",
    }
)


class ArchitectureYamlTooLarge(ValueError):
    pass


class _BoundedSafeLoader(yaml.SafeLoader):
    """SafeLoader with duplicate-key, alias-bomb and node/depth limits."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._alias_count = 0
        self._node_count = 0
        self._depth = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            self._alias_count += 1
            if self._alias_count > MAX_YAML_ALIASES:
                raise yaml.composer.ComposerError(
                    None, None, f"YAML alias limit exceeded ({MAX_YAML_ALIASES})", self.get_mark()
                )
        self._node_count += 1
        if self._node_count > MAX_YAML_NODES:
            raise yaml.composer.ComposerError(None, None, f"YAML node limit exceeded ({MAX_YAML_NODES})", self.get_mark())
        self._depth += 1
        if self._depth > MAX_YAML_DEPTH:
            raise yaml.composer.ComposerError(None, None, f"YAML nesting limit exceeded ({MAX_YAML_DEPTH})", self.get_mark())
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        if isinstance(node, yaml.MappingNode):
            self.flatten_mapping(node)
            seen: set[Any] = set()
            for key_node, _ in node.value:
                key = self.construct_object(key_node, deep=deep)
                if key in seen:
                    raise yaml.constructor.ConstructorError(
                        "while constructing a mapping", node.start_mark, f"duplicate key: {key!r}", key_node.start_mark
                    )
                seen.add(key)
        return super().construct_mapping(node, deep=deep)


def parse_architecture_yaml(raw: bytes) -> ArchitectureYaml:
    if len(raw) > MAX_YAML_BYTES:
        raise ArchitectureYamlTooLarge(f"Architecture YAML exceeds {MAX_YAML_BYTES // (1024 * 1024)}MB limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Architecture YAML must be UTF-8") from exc
    loader = _BoundedSafeLoader(text)
    try:
        data = loader.get_single_data()
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML: {exc}") from exc
    finally:
        loader.dispose()
    if not isinstance(data, dict):
        raise ValueError("Architecture YAML root must be a mapping with version/assets/flows")
    try:
        return ArchitectureYaml.model_validate(data)
    except ValidationError as exc:
        messages = []
        for error in exc.errors():
            location = ".".join(str(part) for part in error.get("loc", ()))
            messages.append(f"{location}: {error.get('msg', 'invalid value')}" if location else str(error.get("msg", "invalid value")))
        raise ValueError("Invalid architecture YAML: " + "; ".join(messages)) from exc


def _clean_selectors(selectors: dict[str, Any] | None) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in (selectors or {}).items():
        if not isinstance(key, str):
            continue
        if key.startswith("_") or key in SENSITIVE_SELECTOR_KEYS:
            continue
        if key in {"component_type", "privilege_tier", "actor_label", "name"}:
            continue
        cleaned[key] = value
    return cleaned


def _normalized_export_zone(zone: str | None) -> str:
    normalized = (zone or "APP").upper()
    if normalized in ZONES:
        return normalized
    if normalized in ("INTERNET", "EXTERNAL"):
        return "EXTERNAL"
    return "APP"


def _flow_protocol(flow_key: str) -> str:
    return flow_key.split(":", 1)[1] if ":" in flow_key else "https"


def _flow_port(protocol: str) -> int:
    return PROTOCOL_PORTS.get(protocol, 443)


def _flow_verified(flow: Flow) -> bool:
    return all(getattr(flow, field) == "VERIFIED_TRUE" for field in VERIFY_COLUMNS)


def _asset_to_yaml(asset: Asset) -> dict[str, Any]:
    selectors = asset.selectors if isinstance(asset.selectors, dict) else {}
    component_type = resolve_component_type(asset)
    item: dict[str, Any] = {
        "asset_key": asset.asset_key,
    }
    name = selectors.get("name")
    if isinstance(name, str) and name.strip():
        item["name"] = name.strip()
    item.update(
        {
            "zone": _normalized_export_zone(asset.zone),
            "component_type": component_type,
            "owner_team": asset.owner_team,
            "lifecycle": (asset.lifecycle_status or "ACTIVE").upper(),
        }
    )
    if component_type == "people_actor":
        privilege = str(selectors.get("privilege_tier") or "STANDARD_USER").upper()
        item["privilege_tier"] = privilege if privilege in ("ANONYMOUS", "STANDARD_USER", "OPERATOR", "PRIVILEGED_ADMIN") else "STANDARD_USER"
        actor_label = selectors.get("actor_label")
        if isinstance(actor_label, str) and actor_label.strip():
            item["actor_label"] = actor_label.strip()
    flags = {
        str(key): bool(value)
        for key, value in (asset.exposure_flags or {}).items()
        if isinstance(key, str) and isinstance(value, bool)
    }
    item["exposure_flags"] = flags
    item["selectors"] = _clean_selectors(selectors)
    return item


def _flow_to_yaml(flow: Flow) -> dict[str, Any]:
    protocol = _flow_protocol(flow.flow_key)
    return {
        "source": flow.source_asset_key,
        "target": flow.target_asset_key,
        "protocol": protocol,
        "port": _flow_port(protocol),
        "auth_mode": flow.auth_mode,
        "data_classification": list(flow.data_class or []),
        "verified": _flow_verified(flow),
        "op_type": flow.op_type,
        "has_object_id_param": bool(flow.has_object_id_param),
    }


def _dump_yaml(data: dict[str, Any], header: str) -> str:
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False)
    return f"{header}\n{body}"


def export_architecture_yaml(session: Session, project_id: UUID) -> str:
    assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all())
    flows = list(session.scalars(select(Flow).where(Flow.project_id == project_id).order_by(Flow.flow_key)).all())
    data = {
        "version": "1",
        "assets": [_asset_to_yaml(asset) for asset in assets],
        "flows": [_flow_to_yaml(flow) for flow in flows],
    }
    return _dump_yaml(
        data,
        "# SAC Architecture YAML v1 — export từ registry hiện tại\n"
        "# Không chứa metadata nội bộ hay ghi chú nhạy cảm.",
    )


def template_architecture_yaml() -> str:
    data = {
        "version": "1",
        "assets": [
            {
                "asset_key": "people-customer",
                "name": "Khách hàng",
                "zone": "EXTERNAL",
                "component_type": "people_actor",
                "owner_team": "Customer",
                "lifecycle": "ACTIVE",
                "privilege_tier": "STANDARD_USER",
                "actor_label": "Khách hàng",
                "exposure_flags": {"has_mfa": True},
                "selectors": {},
            },
            {
                "asset_key": "waf-edge",
                "zone": "DMZ",
                "component_type": "waf_proxy",
                "owner_team": "Platform-Infra",
                "lifecycle": "ACTIVE",
                "exposure_flags": {"is_public_ingress": True, "has_network_policy_ingress": False},
                "selectors": {},
            },
            {
                "asset_key": "svc-payment-gw",
                "zone": "APP",
                "component_type": "service_api",
                "owner_team": "Team-Payment",
                "lifecycle": "ACTIVE",
                "exposure_flags": {
                    "is_public_ingress": True,
                    "has_network_policy_ingress": False,
                    "runs_as_root_or_privileged": True,
                },
                "selectors": {},
            },
            {
                "asset_key": "db-core",
                "zone": "DATA",
                "component_type": "database",
                "owner_team": "DBA-Core",
                "lifecycle": "ACTIVE",
                "exposure_flags": {"has_network_policy_ingress": False},
                "selectors": {},
            },
        ],
        "flows": [
            {
                "source": "people-customer",
                "target": "waf-edge",
                "protocol": "https",
                "port": 443,
                "auth_mode": "PUBLIC_AUTH_ENDPOINT",
                "data_classification": ["PII"],
                "verified": False,
                "op_type": "WRITE",
            },
            {
                "source": "waf-edge",
                "target": "svc-payment-gw",
                "protocol": "https",
                "port": 443,
                "auth_mode": "JWT",
                "data_classification": ["PII", "FINANCIAL_TX"],
                "verified": False,
                "op_type": "WRITE",
            },
            {
                "source": "svc-payment-gw",
                "target": "db-core",
                "protocol": "postgres-tls",
                "port": 5432,
                "auth_mode": "MTLS",
                "data_classification": ["PII", "FINANCIAL_TX"],
                "verified": False,
                "op_type": "WRITE",
            },
        ],
    }
    return _dump_yaml(
        data,
        "# SAC Architecture YAML v1 — mẫu đủ 4 Zone (EXTERNAL/DMZ/APP/DATA), people_actor và flows\n"
        "# Sửa asset_key/zone/component_type/flows theo kiến trúc thật rồi nạp lại.",
    )


def import_architecture_yaml(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    payload: ArchitectureYaml,
    mode: str = "merge",
) -> dict[str, Any]:
    if mode not in ("merge", "replace"):
        raise ValueError("mode must be 'merge' or 'replace'")

    existing_assets = {
        asset.asset_key: asset
        for asset in session.scalars(select(Asset).where(Asset.project_id == project_id)).all()
    }
    existing_flows = {
        flow.flow_key: flow
        for flow in session.scalars(select(Flow).where(Flow.project_id == project_id)).all()
    }
    if mode == "replace":
        session.execute(delete(Flow).where(Flow.project_id == project_id))
        session.execute(delete(Asset).where(Asset.project_id == project_id))
        session.flush()
        session.expire_all()
        existing_assets = {}
        existing_flows = {}

    final_asset_keys = set(existing_assets) | {item.asset_key for item in payload.assets}
    missing_endpoints: set[str] = set()
    for flow in payload.flows:
        if flow.source not in final_asset_keys:
            missing_endpoints.add(flow.source)
        if flow.target not in final_asset_keys:
            missing_endpoints.add(flow.target)
    if missing_endpoints:
        raise ValueError(
            "flows reference unknown assets: " + ", ".join(sorted(missing_endpoints))
        )

    assets_created = 0
    assets_updated = 0
    for item in payload.assets:
        provided = item.model_fields_set
        existing = existing_assets.get(item.asset_key)
        base_selectors = (
            dict(item.selectors)
            if "selectors" in provided or existing is None
            else dict(existing.selectors or {})
        )
        base_selectors.pop("_flag_sources", None)
        base_selectors["component_type"] = item.component_type
        if "name" in provided or existing is None:
            if item.name and item.name.strip():
                base_selectors["name"] = item.name.strip()
            else:
                base_selectors.pop("name", None)
        if item.component_type == "people_actor":
            if "privilege_tier" in provided or existing is None:
                base_selectors["privilege_tier"] = item.privilege_tier or "STANDARD_USER"
            elif not base_selectors.get("privilege_tier"):
                base_selectors["privilege_tier"] = "STANDARD_USER"
            if "actor_label" in provided or existing is None:
                if item.actor_label and item.actor_label.strip():
                    base_selectors["actor_label"] = item.actor_label.strip()
                else:
                    base_selectors.pop("actor_label", None)
        else:
            base_selectors.pop("privilege_tier", None)
            base_selectors.pop("actor_label", None)

        if existing is not None:
            existing.owner_team = item.owner_team
            existing.zone = item.zone
            if "lifecycle" in provided:
                existing.lifecycle_status = item.lifecycle
            existing.selectors = preserve_sources_on_selector_edit(existing.selectors, base_selectors)
            if "exposure_flags" in provided:
                apply_manual_flags(existing, item.exposure_flags)
            assets_updated += 1
        else:
            flags = dict(item.exposure_flags)
            asset = Asset(
                asset_id=uuid4(),
                tenant_id=tenant_id,
                project_id=project_id,
                asset_key=item.asset_key,
                owner_team=item.owner_team,
                zone=item.zone,
                selectors=initialize_manual_sources(base_selectors, flags),
                exposure_flags=flags,
                lifecycle_status=item.lifecycle,
            )
            session.add(asset)
            assets_created += 1
    session.flush()

    all_assets = {
        asset.asset_key: asset
        for asset in session.scalars(select(Asset).where(Asset.project_id == project_id)).all()
    }
    flows_created = 0
    flows_updated = 0
    for item in payload.flows:
        provided = item.model_fields_set
        flow_key = item.flow_key
        source_asset = all_assets[item.source]
        target_asset = all_assets[item.target]
        crosses = (source_asset.zone or "").upper() != (target_asset.zone or "").upper()
        existing = existing_flows.get(flow_key)
        if item.verified is True:
            verify_values = {field: "VERIFIED_TRUE" for field in VERIFY_COLUMNS}
        elif item.verified is False:
            verify_values = {field: "UNKNOWN" for field in VERIFY_COLUMNS}
        else:
            verify_values = {}

        if existing is not None:
            existing.source_asset_key = item.source
            existing.target_asset_key = item.target
            existing.crosses_trust_boundary = crosses
            if "data_classification" in provided:
                existing.data_class = list(item.data_classification)
            existing.auth_mode = item.auth_mode
            if item.op_type is not None:
                existing.op_type = item.op_type
            if item.has_object_id_param is not None:
                existing.has_object_id_param = item.has_object_id_param
            for field, value in verify_values.items():
                setattr(existing, field, value)
            flows_updated += 1
        else:
            flow = Flow(
                flow_id=uuid4(),
                tenant_id=tenant_id,
                project_id=project_id,
                flow_key=flow_key,
                source_asset_key=item.source,
                target_asset_key=item.target,
                crosses_trust_boundary=crosses,
                data_class=list(item.data_classification),
                auth_mode=item.auth_mode,
                op_type=item.op_type or "WRITE",
                has_object_id_param=bool(item.has_object_id_param) if item.has_object_id_param is not None else False,
                **{field: verify_values.get(field, "UNKNOWN") for field in VERIFY_COLUMNS},
            )
            session.add(flow)
            flows_created += 1
    session.flush()

    assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all())
    flows = list(session.scalars(select(Flow).where(Flow.project_id == project_id).order_by(Flow.flow_key)).all())
    diagram_xml = build_architecture_diagram_xml(assets, flows)
    return {
        "mode": mode,
        "assets_created": assets_created,
        "assets_updated": assets_updated,
        "flows_created": flows_created,
        "flows_updated": flows_updated,
        "assets_total": len(assets),
        "flows_total": len(flows),
        "diagram_xml": diagram_xml,
    }
