from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.cloud_simulator import normalize_cloud_relations, simulate_cloud, summarize_cloud
from app.ingestors.cloud_terraform import CloudIngestError, parse_cloud_files
from app.models import Asset, CloudRelation, CloudResource
from app.schemas.cloud import CloudSimulateRequest

_MATCH_KEYS = (
    "name",
    "bucket",
    "bucket_name",
    "function_name",
    "identifier",
    "display_name",
    "cluster_name",
    "repository_name",
    "key_vault_name",
    "account_name",
    "server_name",
    "database_name",
    "instance_name",
    "network_name",
    "subnet_name",
    "firewall_name",
    "domain_name",
    "resource_group_name",
    "dataset_id",
    "hostname",
    "hostnames",
    "fqdn",
    "fqdns",
    "dns_name",
    "dns_names",
    "ip",
    "ip_address",
    "public_ip",
    "public_ip_address",
    "private_ip",
    "network_ip",
    "endpoint",
    "address",
)


def _normalize_match_name(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if text.endswith("$"):
        text = text[:-1]
    if "://" in text:
        text = text.split("://", 1)[1]
    if "/" in text and not text.startswith("/"):
        text = text.split("/", 1)[0]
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
        "ip",
        "ip_address",
        "ip_addresses",
        "public_ip",
        "private_ip",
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


def _resource_match_names(resource: CloudResource) -> set[str]:
    names: set[str] = set()
    props = resource.properties if isinstance(resource.properties, dict) else {}
    candidates: list[Any] = [resource.name, resource.address]

    def walk(value: Any, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                if str(key).lower() in _MATCH_KEYS:
                    if isinstance(item, str):
                        candidates.append(item)
                    elif isinstance(item, list):
                        candidates.extend(entry for entry in item if isinstance(entry, str))
                walk(item, depth + 1)
        elif isinstance(value, list):
            for item in value:
                walk(item, depth + 1)

    walk(props)
    for candidate in candidates:
        normalized = _normalize_match_name(candidate)
        if not normalized:
            continue
        names.add(normalized)
        if "." in normalized:
            names.add(normalized.split(".", 1)[0])
    return names


def _bridge_assets(session: Session, project_id: UUID, resources: list[CloudResource]) -> int:
    assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all())
    asset_by_id = {asset.asset_id: asset for asset in assets}
    asset_by_name: dict[str, Asset] = {}
    for asset in assets:
        for name in sorted(_asset_match_names(asset)):
            asset_by_name.setdefault(name, asset)
    linked = 0
    for resource in resources:
        if resource.address == "INTERNET":
            continue
        match: Asset | None = None
        for name in sorted(_resource_match_names(resource)):
            candidate = asset_by_name.get(name)
            if candidate is not None:
                match = candidate
                break
        if match is not None:
            resource.linked_asset_id = match.asset_id
        elif resource.linked_asset_id not in asset_by_id:
            resource.linked_asset_id = None
        if resource.linked_asset_id is not None:
            linked += 1
    return linked


def _resource_dict(resource: CloudResource) -> dict[str, Any]:
    return {
        "address": resource.address,
        "provider": resource.provider,
        "resource_type": resource.resource_type,
        "name": resource.name,
        "category": resource.category,
        "is_public": resource.is_public,
        "is_crown_jewel": resource.is_crown_jewel,
        "properties": resource.properties or {},
        "linked_asset_id": str(resource.linked_asset_id) if resource.linked_asset_id else None,
    }


def _relation_dict(relation: CloudRelation) -> dict[str, Any]:
    return {
        "source_address": relation.source_address,
        "target_address": relation.target_address,
        "edge_type": relation.edge_type,
        "properties": relation.properties or {},
    }


def load_cloud_graph(session: Session, project_id: UUID) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    resources = list(
        session.scalars(
            select(CloudResource).where(CloudResource.project_id == project_id).order_by(CloudResource.address)
        ).all()
    )
    relations = list(
        session.scalars(
            select(CloudRelation)
            .where(CloudRelation.project_id == project_id)
            .order_by(CloudRelation.source_address, CloudRelation.target_address, CloudRelation.edge_type)
        ).all()
    )
    return [_resource_dict(item) for item in resources], [_relation_dict(item) for item in relations]


def ingest_cloud_files(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    files: list[tuple[str, bytes]],
) -> dict[str, Any]:
    graph = parse_cloud_files(files)
    parsed_by_address = {item.address: item for item in graph.resources}
    existing_resources = {
        item.address: item
        for item in session.scalars(select(CloudResource).where(CloudResource.project_id == project_id)).all()
    }
    created_resources = 0
    updated_resources = 0
    unchanged_resources = 0
    for address in sorted(parsed_by_address):
        parsed = parsed_by_address[address]
        synthetic = parsed.address == "INTERNET" or bool(parsed.properties.get("_synthetic"))
        current = existing_resources.get(address)
        if current is None:
            current = CloudResource(
                id=uuid4(),
                tenant_id=tenant_id,
                project_id=project_id,
                address=parsed.address,
                provider=parsed.provider,
                resource_type=parsed.resource_type,
                name=parsed.name,
                category=parsed.category,
                is_public=parsed.is_public,
                is_crown_jewel=parsed.is_crown_jewel,
                properties=parsed.properties,
            )
            session.add(current)
            existing_resources[address] = current
            if not synthetic:
                created_resources += 1
            continue
        changed = (
            current.provider != parsed.provider
            or current.resource_type != parsed.resource_type
            or current.name != parsed.name
            or current.category != parsed.category
            or current.is_public != parsed.is_public
            or current.is_crown_jewel != parsed.is_crown_jewel
            or (current.properties or {}) != parsed.properties
        )
        if changed:
            current.provider = parsed.provider
            current.resource_type = parsed.resource_type
            current.name = parsed.name
            current.category = parsed.category
            current.is_public = parsed.is_public
            current.is_crown_jewel = parsed.is_crown_jewel
            current.properties = parsed.properties
            if not synthetic:
                updated_resources += 1
        elif not synthetic:
            unchanged_resources += 1
    session.flush()

    all_resources = list(
        session.scalars(select(CloudResource).where(CloudResource.project_id == project_id)).all()
    )
    linked_assets = _bridge_assets(session, project_id, all_resources)
    session.flush()
    resource_addresses = {item.address for item in all_resources}

    existing_relations = {
        (item.source_address, item.target_address, item.edge_type): item
        for item in session.scalars(select(CloudRelation).where(CloudRelation.project_id == project_id)).all()
    }
    resource_payloads = [
        {
            "address": item.address,
            "provider": item.provider,
            "resource_type": item.resource_type,
            "name": item.name,
            "category": item.category,
            "is_public": item.is_public,
            "is_crown_jewel": item.is_crown_jewel,
            "properties": item.properties or {},
        }
        for item in all_resources
    ]
    valid_relations = normalize_cloud_relations(
        resource_payloads,
        [
            {
                "source_address": item.source_address,
                "target_address": item.target_address,
                "edge_type": item.edge_type,
                "properties": item.properties,
            }
            for item in graph.relations
        ],
    )
    created_relations = 0
    updated_relations = 0
    unchanged_relations = 0
    skipped_missing = max(0, len(graph.relations) - len(valid_relations))
    for parsed in valid_relations:
        if parsed["source_address"] not in resource_addresses or parsed["target_address"] not in resource_addresses:
            skipped_missing += 1
            continue
        key = (parsed["source_address"], parsed["target_address"], parsed["edge_type"])
        current = existing_relations.get(key)
        if current is None:
            current = CloudRelation(
                id=uuid4(),
                tenant_id=tenant_id,
                project_id=project_id,
                source_address=parsed["source_address"],
                target_address=parsed["target_address"],
                edge_type=parsed["edge_type"],
                properties=parsed["properties"],
            )
            session.add(current)
            existing_relations[key] = current
            created_relations += 1
            continue
        if (current.properties or {}) != parsed["properties"]:
            current.properties = parsed["properties"]
            updated_relations += 1
        else:
            unchanged_relations += 1
    session.flush()

    all_relations = list(session.scalars(select(CloudRelation).where(CloudRelation.project_id == project_id)).all())
    by_provider: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for resource in all_resources:
        if resource.address == "INTERNET" or bool((resource.properties or {}).get("_synthetic")):
            continue
        by_provider[resource.provider] = by_provider.get(resource.provider, 0) + 1
        by_category[resource.category] = by_category.get(resource.category, 0) + 1
    return {
        "files": len(graph.files),
        "file_names": graph.files,
        "records": graph.records,
        "resources": {
            "created": created_resources,
            "updated": updated_resources,
            "unchanged": unchanged_resources,
            "total": len(
                [
                    item
                    for item in all_resources
                    if item.address != "INTERNET" and not bool((item.properties or {}).get("_synthetic"))
                ]
            ),
        },
        "relations": {
            "created": created_relations,
            "updated": updated_relations,
            "unchanged": unchanged_relations,
            "total": len(all_relations),
        },
        "skipped_relations": graph.skipped_relations + skipped_missing,
        "merged_companions": graph.merged_companions,
        "secret_fields": graph.secret_fields,
        "linked_assets": linked_assets,
        "by_provider": dict(sorted(by_provider.items())),
        "by_category": dict(sorted(by_category.items())),
        "public": sum(
            1
            for item in all_resources
            if item.is_public and item.address != "INTERNET" and not bool((item.properties or {}).get("_synthetic"))
        ),
        "crown_jewels": sum(
            1
            for item in all_resources
            if item.is_crown_jewel and item.address != "INTERNET" and not bool((item.properties or {}).get("_synthetic"))
        ),
    }


def get_cloud_summary(session: Session, project_id: UUID, *, include_graph: bool = False) -> dict[str, Any]:
    resources, relations = load_cloud_graph(session, project_id)
    result = summarize_cloud(resources, relations)
    result["project_id"] = str(project_id)
    if include_graph:
        result["graph"] = {"nodes": resources, "edges": relations}
    return result


def simulate_cloud_for_project(
    session: Session,
    project_id: UUID,
    payload: CloudSimulateRequest,
) -> dict[str, Any]:
    resources, relations = load_cloud_graph(session, project_id)
    result = simulate_cloud(
        resources,
        relations,
        entry_addresses=payload.entry_addresses or None,
        what_if_overrides=payload.what_if_overrides,
    )
    result["project_id"] = str(project_id)
    return result


__all__ = [
    "CloudIngestError",
    "get_cloud_summary",
    "ingest_cloud_files",
    "load_cloud_graph",
    "simulate_cloud_for_project",
]
