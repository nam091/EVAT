from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.lifecycle import resolve_status_for_incoming
from app.models import Asset, Finding, FindingAffectedAsset

_UPDATABLE_FIELDS = (
    "severity",
    "title",
    "evidence_summary",
    "recommendation",
    "owner_team",
    "owner_type",
    "rule_id",
    "target_key",
    "vex_status",
    "jira_tag",
    "va_metadata",
)


@dataclass
class UpsertSummary:
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    finding_ids: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "created": self.created,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "finding_ids": list(self.finding_ids),
        }


def upsert_findings(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    incoming: list[Mapping[str, Any]],
    assets_by_key: Mapping[str, Asset],
    existing: dict[str, Finding] | None = None,
    links: dict[UUID, set[UUID]] | None = None,
    collect_ids: bool = True,
) -> UpsertSummary:
    """Dedup findings by full 64-hex fingerprint; N-N links are unioned, never silently dropped."""
    summary = UpsertSummary()
    if existing is None:
        existing = {
            f.fingerprint: f
            for f in session.scalars(select(Finding).where(Finding.project_id == project_id)).all()
        }
    if links is None:
        links = {}
        for finding_id, asset_id in session.execute(
            select(FindingAffectedAsset.finding_id, FindingAffectedAsset.asset_id).where(
                FindingAffectedAsset.project_id == project_id
            )
        ).all():
            links.setdefault(finding_id, set()).add(asset_id)

    for item in incoming:
        fingerprint = item["fingerprint"]
        asset_keys = list(item.get("affected_asset_keys") or item.get("asset_keys") or [])
        asset_ids = {assets_by_key[ak].asset_id for ak in asset_keys if ak in assets_by_key}
        if fingerprint in existing:
            finding = existing[fingerprint]
            changed = False
            for attr in _UPDATABLE_FIELDS:
                value = item.get(attr)
                if value is not None and getattr(finding, attr) != value:
                    setattr(finding, attr, value)
                    changed = True
            new_status = resolve_status_for_incoming(finding.status, item)
            if new_status != finding.status:
                finding.status = new_status
                changed = True
            current_links = links.setdefault(finding.finding_id, set())
            for asset_id in sorted(asset_ids - current_links):
                session.add(
                    FindingAffectedAsset(
                        finding_id=finding.finding_id,
                        asset_id=asset_id,
                        tenant_id=tenant_id,
                        project_id=project_id,
                    )
                )
                current_links.add(asset_id)
                changed = True
            if changed:
                summary.updated += 1
            else:
                summary.unchanged += 1
            if collect_ids:
                summary.finding_ids.append(str(finding.finding_id))
        else:
            finding_id = uuid4()
            status = resolve_status_for_incoming(None, item)
            finding = Finding(
                finding_id=finding_id,
                tenant_id=tenant_id,
                project_id=project_id,
                fingerprint=fingerprint,
                jira_tag=item["jira_tag"],
                owner_type=item["owner_type"],
                owner_team=item["owner_team"],
                severity=item["severity"],
                vex_status=item.get("vex_status") or "AFFECTED",
                status=status,
                disposition="MITIGATE",
                rule_id=item.get("rule_id"),
                target_key=item.get("target_key"),
                title=item["title"],
                evidence_summary=item.get("evidence_summary"),
                recommendation=item.get("recommendation"),
                va_metadata=item.get("va_metadata") or {},
            )
            session.add(finding)
            for asset_id in sorted(asset_ids):
                session.add(
                    FindingAffectedAsset(
                        finding_id=finding_id,
                        asset_id=asset_id,
                        tenant_id=tenant_id,
                        project_id=project_id,
                    )
                )
            existing[fingerprint] = finding
            links[finding_id] = set(asset_ids)
            summary.created += 1
            if collect_ids:
                summary.finding_ids.append(str(finding_id))
    session.flush()
    return summary
