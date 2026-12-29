from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.ad_simulator import simulate_ad, summarize_ad
from app.ingestors.ad_bloodhound import AdIngestError, parse_bloodhound_files
from app.models import ADPrincipal, ADRelation, Asset
from app.schemas.ad import AdSimulateRequest


def _normalize_match_name(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if text.endswith("$"):
        text = text[:-1]
    return text


def _asset_match_names(asset: Asset) -> set[str]:
    names: set[str] = set()
    candidates: list[Any] = [asset.asset_key]
    selectors = asset.selectors if isinstance(asset.selectors, dict) else {}
    for key in (
        "hostname",
        "hostnames",
        "fqdn",
        "fqdns",
        "dns_name",
        "dns_names",
        "computer_name",
        "computer_names",
        "asset_name",
        "name",
        "k8s_workload",
    ):
        value = selectors.get(key)
        if isinstance(value, str):
            candidates.append(value)
        elif isinstance(value, list):
            candidates.extend(value)
    for candidate in candidates:
        normalized = _normalize_match_name(candidate)
        if not normalized:
            continue
        names.add(normalized)
        if "." in normalized:
            names.add(normalized.split(".", 1)[0])
    return names


def _principal_match_names(principal: ADPrincipal) -> set[str]:
    names: set[str] = set()
    props = principal.properties if isinstance(principal.properties, dict) else {}
    candidates: list[Any] = [principal.name, props.get("sam_account_name")]
    for candidate in candidates:
        normalized = _normalize_match_name(candidate)
        if not normalized:
            continue
        names.add(normalized)
        if "." in normalized:
            names.add(normalized.split(".", 1)[0])
    base = _normalize_match_name(principal.name)
    domain = _normalize_match_name(principal.domain)
    if base and domain and "." not in base:
        names.add(f"{base}.{domain}")
    return names


def _bridge_assets(session: Session, project_id: UUID, principals: list[ADPrincipal]) -> int:
    assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all())
    asset_by_id = {asset.asset_id: asset for asset in assets}
    asset_by_name: dict[str, Asset] = {}
    for asset in assets:
        for name in sorted(_asset_match_names(asset)):
            asset_by_name.setdefault(name, asset)
    linked = 0
    for principal in principals:
        if principal.kind != "COMPUTER":
            continue
        match: Asset | None = None
        for name in sorted(_principal_match_names(principal)):
            candidate = asset_by_name.get(name)
            if candidate is not None:
                match = candidate
                break
        if match is not None:
            principal.linked_asset_id = match.asset_id
        elif principal.linked_asset_id not in asset_by_id:
            principal.linked_asset_id = None
        if principal.linked_asset_id is not None:
            linked += 1
    return linked


def _principal_dict(principal: ADPrincipal) -> dict[str, Any]:
    return {
        "object_id": principal.object_id,
        "kind": principal.kind,
        "name": principal.name,
        "domain": principal.domain,
        "enabled": principal.enabled,
        "is_tier0": principal.is_tier0,
        "properties": principal.properties or {},
        "linked_asset_id": str(principal.linked_asset_id) if principal.linked_asset_id else None,
    }


def _relation_dict(relation: ADRelation) -> dict[str, Any]:
    return {
        "source_object_id": relation.source_object_id,
        "target_object_id": relation.target_object_id,
        "edge_type": relation.edge_type,
        "is_acl": relation.is_acl,
        "properties": relation.properties or {},
    }


def load_ad_graph(session: Session, project_id: UUID) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    principals = list(
        session.scalars(
            select(ADPrincipal).where(ADPrincipal.project_id == project_id).order_by(ADPrincipal.object_id)
        ).all()
    )
    relations = list(
        session.scalars(
            select(ADRelation)
            .where(ADRelation.project_id == project_id)
            .order_by(ADRelation.source_object_id, ADRelation.target_object_id, ADRelation.edge_type)
        ).all()
    )
    return [_principal_dict(item) for item in principals], [_relation_dict(item) for item in relations]


def ingest_ad_files(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    files: list[tuple[str, bytes]],
) -> dict[str, Any]:
    graph = parse_bloodhound_files(files)
    parsed_by_id = {item.object_id: item for item in graph.principals}
    existing_principals = {
        item.object_id: item
        for item in session.scalars(select(ADPrincipal).where(ADPrincipal.project_id == project_id)).all()
    }
    created_principals = 0
    updated_principals = 0
    unchanged_principals = 0
    for object_id in sorted(parsed_by_id):
        parsed = parsed_by_id[object_id]
        current = existing_principals.get(object_id)
        if current is None:
            current = ADPrincipal(
                id=uuid4(),
                tenant_id=tenant_id,
                project_id=project_id,
                object_id=parsed.object_id,
                kind=parsed.kind,
                name=parsed.name,
                domain=parsed.domain,
                enabled=parsed.enabled,
                is_tier0=parsed.is_tier0,
                properties=parsed.properties,
            )
            session.add(current)
            existing_principals[object_id] = current
            created_principals += 1
            continue
        changed = (
            current.kind != parsed.kind
            or current.name != parsed.name
            or current.domain != parsed.domain
            or current.enabled != parsed.enabled
            or current.is_tier0 != parsed.is_tier0
            or (current.properties or {}) != parsed.properties
        )
        if changed:
            current.kind = parsed.kind
            current.name = parsed.name
            current.domain = parsed.domain
            current.enabled = parsed.enabled
            current.is_tier0 = parsed.is_tier0
            current.properties = parsed.properties
            updated_principals += 1
        else:
            unchanged_principals += 1
    session.flush()

    all_principals = list(
        session.scalars(select(ADPrincipal).where(ADPrincipal.project_id == project_id)).all()
    )
    linked_assets = _bridge_assets(session, project_id, all_principals)
    session.flush()
    principal_ids = {item.object_id for item in all_principals}

    existing_relations = {
        (item.source_object_id, item.target_object_id, item.edge_type): item
        for item in session.scalars(select(ADRelation).where(ADRelation.project_id == project_id)).all()
    }
    created_relations = 0
    updated_relations = 0
    unchanged_relations = 0
    skipped_missing = 0
    for parsed in graph.relations:
        if parsed.source_object_id not in principal_ids or parsed.target_object_id not in principal_ids:
            skipped_missing += 1
            continue
        key = (parsed.source_object_id, parsed.target_object_id, parsed.edge_type)
        current = existing_relations.get(key)
        if current is None:
            current = ADRelation(
                id=uuid4(),
                tenant_id=tenant_id,
                project_id=project_id,
                source_object_id=parsed.source_object_id,
                target_object_id=parsed.target_object_id,
                edge_type=parsed.edge_type,
                is_acl=parsed.is_acl,
                properties=parsed.properties,
            )
            session.add(current)
            existing_relations[key] = current
            created_relations += 1
            continue
        if current.is_acl != parsed.is_acl or (current.properties or {}) != parsed.properties:
            current.is_acl = parsed.is_acl
            current.properties = parsed.properties
            updated_relations += 1
        else:
            unchanged_relations += 1
    session.flush()

    all_relations = list(session.scalars(select(ADRelation).where(ADRelation.project_id == project_id)).all())
    by_kind: dict[str, int] = {}
    for principal in all_principals:
        by_kind[principal.kind] = by_kind.get(principal.kind, 0) + 1
    return {
        "files": len(graph.files),
        "file_names": graph.files,
        "records": graph.records,
        "principals": {
            "created": created_principals,
            "updated": updated_principals,
            "unchanged": unchanged_principals,
            "total": len(all_principals),
        },
        "relations": {
            "created": created_relations,
            "updated": updated_relations,
            "unchanged": unchanged_relations,
            "total": len(all_relations),
        },
        "skipped_relations": graph.skipped_relations + skipped_missing,
        "linked_assets": linked_assets,
        "by_kind": dict(sorted(by_kind.items())),
        "tier0": sum(1 for principal in all_principals if principal.is_tier0),
    }


def get_ad_summary(session: Session, project_id: UUID, *, include_graph: bool = False) -> dict[str, Any]:
    principals, relations = load_ad_graph(session, project_id)
    result = summarize_ad(principals, relations)
    result["project_id"] = str(project_id)
    if include_graph:
        result["graph"] = {"nodes": principals, "edges": relations}
    return result


def simulate_ad_for_project(
    session: Session,
    project_id: UUID,
    payload: AdSimulateRequest,
) -> dict[str, Any]:
    principals, relations = load_ad_graph(session, project_id)
    result = simulate_ad(
        principals,
        relations,
        entry_object_ids=payload.entry_object_ids or None,
        what_if_overrides=payload.what_if_overrides,
    )
    result["project_id"] = str(project_id)
    return result


__all__ = [
    "AdIngestError",
    "get_ad_summary",
    "ingest_ad_files",
    "load_ad_graph",
    "simulate_ad_for_project",
]
