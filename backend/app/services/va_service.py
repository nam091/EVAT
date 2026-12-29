from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, BinaryIO, Mapping
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.common import strip_image_tag
from app.engines.defaults import normalize_ownership_rules
from app.engines.fingerprint import make_fingerprint
from app.engines.va_correlator import correlate_va_findings
from app.models import Asset, Project, UnmappedVaQueue
from app.ports.va_ingestor import IVaIngestor
from app.services.evidence_service import apply_ingested_flags
from app.services.findings_service import upsert_findings
from app.services.ingestion_service import asset_to_engine_dict, load_project_assets

_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_VA_RECOMMENDATION = (
    "Nâng cấp image/gói hoặc áp dụng biện pháp giảm thiểu theo khuyến nghị nhà cung cấp; xác nhận lại VEX."
)
_COMPLIANCE_RECOMMENDATION = (
    "Khắc phục cấu hình theo checklist/benchmark tương ứng và quét lại để xác nhận PASSED."
)
_COMPLIANCE_NEEDS_CHECK_RECOMMENDATION = (
    "Kiểm tra thủ công mục compliance cần xem xét, ghi nhận bằng chứng và cập nhật trạng thái sau khi xác minh."
)


def _k8s_result_for_va(
    project: Project | None,
    assets_engine: Mapping[str, Mapping[str, Any]],
    ownership_rules: Mapping[str, Any] | None,
) -> dict[str, Any]:
    if project is not None and project.last_k8s_analysis:
        data = project.last_k8s_analysis
        return {
            "workloads": data.get("workloads") or [],
            "ingresses": data.get("ingresses") or [],
            "rbac_findings": data.get("rbac_findings") or [],
            "shared_base_repos": set(data.get("shared_base_repos") or []),
        }
    rules = normalize_ownership_rules(ownership_rules)
    explicit = {strip_image_tag(str(x)) for x in rules.get("shared_base_images") or []}
    repo_to_assets: dict[str, set[str]] = defaultdict(set)
    workloads: list[dict[str, Any]] = []
    for ak, asset in assets_engine.items():
        selectors = asset.get("selectors") or {}
        images = selectors.get("image_repos") or []
        if isinstance(images, str):
            images = [images]
        repos = [strip_image_tag(x) for x in images if x]
        for repo in repos:
            repo_to_assets[repo].add(ak)
        workloads.append(
            {
                "name": ak,
                "asset_key": ak,
                "services": [],
                "ingress_hosts": [str(h).lower() for h in (selectors.get("fqdns") or [])],
                "containers": [{"name": "app", "image_repo": repo, "is_sidecar": False} for repo in repos],
                "exposure_flags": asset.get("exposure_flags") or {},
            }
        )
    shared = set(explicit) | {repo for repo, aks in repo_to_assets.items() if len(aks) >= 2}
    return {"workloads": workloads, "ingresses": [], "rbac_findings": [], "shared_base_repos": shared}


def _va_incoming(item: Mapping[str, Any], *, status: str) -> dict[str, Any]:
    cve_id = item["cve_id"]
    source_ref = item.get("source_ref") or ""
    vex_status = item.get("vex_status") or "AFFECTED"
    jira_tag = item.get("jira_tag") or "VA-CVE"
    va_metadata = item.get("va_metadata") if isinstance(item.get("va_metadata"), Mapping) else {}
    is_compliance = jira_tag == "COMPLIANCE"
    compliance_result = va_metadata.get("compliance_result")
    if is_compliance:
        evidence_summary = (
            f"compliance_result={compliance_result}, check_id={va_metadata.get('compliance_check_id') or cve_id}, "
            f"source={source_ref}, owner_type={item['owner_type']}"
        )
        recommendation = (
            _COMPLIANCE_NEEDS_CHECK_RECOMMENDATION if status == "NEEDS_CHECK" else _COMPLIANCE_RECOMMENDATION
        )
    else:
        evidence_summary = (
            f"cve_id={cve_id}, source={source_ref}, vex_status={vex_status}, owner_type={item['owner_type']}"
        )
        recommendation = _VA_RECOMMENDATION if status != "SUPPRESSED_BY_VEX" else None
    cvss_parts = []
    if va_metadata.get("attack_vector"):
        cvss_parts.append(f"attack_vector={va_metadata.get('attack_vector')}")
    if va_metadata.get("privileges_required"):
        cvss_parts.append(f"privileges_required={va_metadata.get('privileges_required')}")
    if va_metadata.get("cvss3_base_score") is not None:
        cvss_parts.append(f"cvss3_base_score={va_metadata.get('cvss3_base_score')}")
    if va_metadata.get("exploit_available") is not None:
        cvss_parts.append(f"exploit_available={va_metadata.get('exploit_available')}")
    if va_metadata.get("cisa_known_exploited") is not None:
        cvss_parts.append(f"cisa_known_exploited={va_metadata.get('cisa_known_exploited')}")
    if cvss_parts:
        evidence_summary = f"{evidence_summary}, " + ", ".join(cvss_parts)
    return {
        "fingerprint": item["fingerprint"],
        "jira_tag": jira_tag,
        "owner_type": item["owner_type"],
        "owner_team": item["owner_team"],
        "severity": item["severity"],
        "vex_status": vex_status,
        "status": status,
        "rule_id": cve_id,
        "target_key": source_ref,
        "title": item.get("title") or f"{cve_id} on {source_ref}",
        "evidence_summary": evidence_summary,
        "recommendation": recommendation,
        "va_metadata": dict(va_metadata),
        "affected_asset_keys": list(item.get("asset_keys") or []),
    }


def _apply_va_evidence_flags(
    session: Session,
    project_id: UUID,
    records: list[Any],
    assets_by_key: Mapping[str, Asset],
) -> list[str]:
    host_to_assets: dict[str, set[str]] = defaultdict(set)
    for asset_key, asset in assets_by_key.items():
        host_to_assets[asset_key.lower()].add(asset_key)
        selectors = asset.selectors or {}
        for ip in selectors.get("ips") or []:
            host_to_assets[str(ip).lower()].add(asset_key)
        for fqdn in selectors.get("fqdns") or []:
            host_to_assets[str(fqdn).lower()].add(asset_key)
    flags_by_asset: dict[str, dict[str, bool]] = defaultdict(dict)
    for record in records:
        evidence_flags = getattr(record, "evidence_flags", None) or {}
        host = str(getattr(record, "host", "") or "").strip().lower()
        if not host or not evidence_flags:
            continue
        for asset_key in host_to_assets.get(host, set()):
            flags_by_asset[asset_key].update({str(k): bool(v) for k, v in evidence_flags.items()})
    updated: list[str] = []
    for asset_key, flags in sorted(flags_by_asset.items()):
        asset = assets_by_key.get(asset_key)
        if asset is not None and apply_ingested_flags(asset, flags):
            updated.append(asset_key)
    return updated


def _merge_unmapped_accumulator(
    accumulator: dict[str, dict[str, Any]],
    groups: list[dict[str, Any]],
) -> None:
    for group in groups:
        target = str(group["unmapped_target"])
        entry = accumulator.get(target)
        if entry is None:
            entry = {
                "unmapped_target": target,
                "target_kind": group["target_kind"],
                "total_findings": 0,
                "severity_breakdown": defaultdict(int),
                "sample_cves": [],
                "records": [],
            }
            accumulator[target] = entry
        entry["total_findings"] += int(group["total_findings"])
        for severity, count in (group.get("severity_breakdown") or {}).items():
            entry["severity_breakdown"][severity] += int(count)
        for cve in group.get("sample_cves") or []:
            if len(entry["sample_cves"]) < 5 and cve not in entry["sample_cves"]:
                entry["sample_cves"].append(cve)
        entry["records"].extend(group.get("records") or [])


def _flush_unmapped_queue(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    accumulator: Mapping[str, Mapping[str, Any]],
    existing_queue: dict[str, UnmappedVaQueue],
) -> None:
    for target, group in accumulator.items():
        row = existing_queue.get(target)
        if row is None:
            row = UnmappedVaQueue(
                unmapped_id=uuid4(),
                tenant_id=tenant_id,
                project_id=project_id,
                unmapped_target=target,
                target_kind=group["target_kind"],
                total_findings=group["total_findings"],
                severity_breakdown=dict(group["severity_breakdown"]),
                sample_cves=list(group["sample_cves"]),
                records=list(group["records"]),
                status="OPEN",
            )
            session.add(row)
            existing_queue[target] = row
        else:
            row.total_findings = group["total_findings"]
            row.severity_breakdown = dict(group["severity_breakdown"])
            row.sample_cves = list(group["sample_cves"])
            row.records = list(group["records"])
            if row.status == "IGNORED":
                row.status = "OPEN"


def process_va_batch(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    records: list[Any],
    assets_by_key: Mapping[str, Asset],
    assets_engine: Mapping[str, Mapping[str, Any]],
    k8s_result: Mapping[str, Any],
    ownership_rules: Mapping[str, Any] | None = None,
    existing_findings: dict[str, Any] | None = None,
    existing_links: dict[UUID, set[UUID]] | None = None,
    unmapped_acc: dict[str, dict[str, Any]] | None = None,
    existing_queue: dict[str, UnmappedVaQueue] | None = None,
) -> dict[str, Any]:
    """Process one bounded VA batch: correlate, upsert findings, apply flags, update unmapped queue."""
    actionable = [record for record in records if not getattr(record, "evidence_only", False)]
    correlation = correlate_va_findings(str(project_id), actionable, assets_engine, k8s_result, ownership_rules)
    incoming = [_va_incoming(item, status=item.get("status") or "OPEN") for item in correlation.correlated]
    incoming += [_va_incoming(item, status="SUPPRESSED_BY_VEX") for item in correlation.suppressed]
    upsert = upsert_findings(
        session,
        tenant_id=tenant_id,
        project_id=project_id,
        incoming=incoming,
        assets_by_key=assets_by_key,
        existing=existing_findings,
        links=existing_links,
        collect_ids=False,
    )
    evidence_flags_updated = _apply_va_evidence_flags(session, project_id, records, assets_by_key)
    if unmapped_acc is not None:
        _merge_unmapped_accumulator(unmapped_acc, correlation.unmapped)
        if existing_queue is not None:
            _flush_unmapped_queue(
                session,
                tenant_id=tenant_id,
                project_id=project_id,
                accumulator=unmapped_acc,
                existing_queue=existing_queue,
            )
    compliance_failed = sum(
        1
        for record in records
        if getattr(record, "jira_tag", "VA-CVE") == "COMPLIANCE"
        and (getattr(record, "va_metadata", {}) or {}).get("compliance_result") == "FAILED"
    )
    compliance_warning = sum(
        1
        for record in records
        if getattr(record, "jira_tag", "VA-CVE") == "COMPLIANCE"
        and (getattr(record, "va_metadata", {}) or {}).get("compliance_result") == "WARNING"
    )
    compliance_passed = sum(
        1
        for record in records
        if getattr(record, "jira_tag", "VA-CVE") == "COMPLIANCE"
        and (getattr(record, "va_metadata", {}) or {}).get("compliance_result") == "PASSED"
    )
    compliance_processed = sum(
        1 for record in records if getattr(record, "jira_tag", "VA-CVE") == "COMPLIANCE"
    )
    return {
        "records": len(records),
        "correlated": len(correlation.correlated),
        "suppressed": len(correlation.suppressed),
        "unmapped_groups": len(unmapped_acc) if unmapped_acc is not None else len(correlation.unmapped),
        "compliance_failed": compliance_failed,
        "compliance_warning": compliance_warning,
        "compliance_passed": compliance_passed,
        "compliance_processed": compliance_processed,
        "evidence_flags_updated": evidence_flags_updated,
        "findings": upsert.as_dict(),
    }


def run_va_ingestion(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    raw_bytes: bytes | None = None,
    raw_stream: BinaryIO | None = None,
    ingestor: IVaIngestor,
    ownership_rules: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    records = ingestor.parse_stream(raw_stream) if raw_stream is not None else ingestor.parse(raw_bytes or b"")
    project = session.get(Project, project_id)
    assets_by_key = load_project_assets(session, project_id)
    assets_engine = {ak: asset_to_engine_dict(a) for ak, a in assets_by_key.items()}
    k8s_result = _k8s_result_for_va(project, assets_engine, ownership_rules)
    actionable = [record for record in records if not getattr(record, "evidence_only", False)]
    correlation = correlate_va_findings(str(project_id), actionable, assets_engine, k8s_result, ownership_rules)

    incoming = [_va_incoming(item, status=item.get("status") or "OPEN") for item in correlation.correlated]
    incoming += [_va_incoming(item, status="SUPPRESSED_BY_VEX") for item in correlation.suppressed]
    upsert = upsert_findings(
        session,
        tenant_id=tenant_id,
        project_id=project_id,
        incoming=incoming,
        assets_by_key=assets_by_key,
    )
    evidence_flags_updated = _apply_va_evidence_flags(session, project_id, records, assets_by_key)

    existing_queue = {
        row.unmapped_target: row
        for row in session.scalars(select(UnmappedVaQueue).where(UnmappedVaQueue.project_id == project_id)).all()
    }
    for group in correlation.unmapped:
        row = existing_queue.get(group["unmapped_target"])
        if row is None:
            row = UnmappedVaQueue(
                unmapped_id=uuid4(),
                tenant_id=tenant_id,
                project_id=project_id,
                unmapped_target=group["unmapped_target"],
                target_kind=group["target_kind"],
                total_findings=group["total_findings"],
                severity_breakdown=group["severity_breakdown"],
                sample_cves=group["sample_cves"],
                records=group["records"],
                status="OPEN",
            )
            session.add(row)
            existing_queue[row.unmapped_target] = row
        else:
            row.total_findings = group["total_findings"]
            row.severity_breakdown = group["severity_breakdown"]
            row.sample_cves = group["sample_cves"]
            row.records = group["records"]
            if row.status == "IGNORED":
                row.status = "OPEN"
    session.flush()

    compliance_failed = sum(
        1
        for record in records
        if getattr(record, "jira_tag", "VA-CVE") == "COMPLIANCE"
        and (getattr(record, "va_metadata", {}) or {}).get("compliance_result") == "FAILED"
    )
    compliance_warning = sum(
        1
        for record in records
        if getattr(record, "jira_tag", "VA-CVE") == "COMPLIANCE"
        and (getattr(record, "va_metadata", {}) or {}).get("compliance_result") == "WARNING"
    )
    compliance_passed = sum(
        1
        for record in records
        if getattr(record, "jira_tag", "VA-CVE") == "COMPLIANCE"
        and (getattr(record, "va_metadata", {}) or {}).get("compliance_result") == "PASSED"
    )
    return {
        "records": len(records),
        "correlated": len(correlation.correlated),
        "suppressed": len(correlation.suppressed),
        "unmapped_groups": len(correlation.unmapped),
        "compliance_failed": compliance_failed,
        "compliance_warning": compliance_warning,
        "compliance_passed": compliance_passed,
        "evidence_flags_updated": evidence_flags_updated,
        "findings": upsert.as_dict(),
    }


def bulk_bind_unmapped(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    unmapped_ids: list[UUID],
    asset_key: str,
    owner_type: str,
    actor_subject: str,
    ownership_rules: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    asset = session.scalars(
        select(Asset).where(Asset.project_id == project_id, Asset.asset_key == asset_key)
    ).first()
    if asset is None:
        raise LookupError(f"Unknown asset_key: {asset_key}")
    rows = list(
        session.scalars(
            select(UnmappedVaQueue).where(
                UnmappedVaQueue.project_id == project_id,
                UnmappedVaQueue.unmapped_id.in_(list(unmapped_ids)),
            )
        ).all()
    )
    if len(rows) != len(set(unmapped_ids)):
        raise LookupError("One or more unmapped_id not found in project")

    rules = normalize_ownership_rules(ownership_rules)
    infra_team = str(rules.get("infra_sidecar_owner") or "Platform-Infra")
    shared_team = str(rules.get("shared_base_owner") or "Platform-BaseImage")
    if owner_type == "APP":
        owner_team = asset.owner_team
    elif owner_type == "INFRA_SIDECAR":
        owner_team = infra_team
    else:
        owner_team = shared_team

    now = datetime.now(timezone.utc)
    incoming: list[dict[str, Any]] = []
    for row in rows:
        row.status = "BOUND"
        row.bound_asset_key = asset_key
        row.bound_owner_type = owner_type
        row.bound_by = actor_subject
        row.bound_at = now

        selectors = dict(asset.selectors or {})
        if row.target_kind == "IMAGE":
            repos = list(selectors.get("image_repos") or [])
            if row.unmapped_target not in repos:
                repos.append(row.unmapped_target)
            selectors["image_repos"] = repos
        else:
            target = row.unmapped_target.lower()
            if _IP_RE.match(target):
                ips = list(selectors.get("ips") or [])
                if target not in ips:
                    ips.append(target)
                selectors["ips"] = ips
            else:
                hosts = list(selectors.get("fqdns") or [])
                if target not in hosts:
                    hosts.append(target)
                selectors["fqdns"] = hosts
        asset.selectors = selectors

        for rec in row.records or []:
            cve_id = str(rec.get("cve_id") or "")
            if not cve_id:
                continue
            if owner_type == "APP":
                fingerprint = make_fingerprint(str(project_id), asset_key, cve_id)
            else:
                fingerprint = make_fingerprint(str(project_id), owner_type, row.unmapped_target, cve_id)
            vex_status = rec.get("vex_status") or "AFFECTED"
            jira_tag = rec.get("jira_tag") or "VA-CVE"
            incoming_status = rec.get("status") or "OPEN"
            va_metadata = rec.get("va_metadata") if isinstance(rec.get("va_metadata"), Mapping) else {}
            is_compliance = jira_tag == "COMPLIANCE"
            evidence_summary = (
                f"compliance_result={va_metadata.get('compliance_result')}, check_id={va_metadata.get('compliance_check_id') or cve_id}, "
                f"source={row.unmapped_target}, owner_type={owner_type}, bulk_bound=true"
                if is_compliance
                else f"cve_id={cve_id}, source={row.unmapped_target}, vex_status={vex_status}, "
                f"owner_type={owner_type}, bulk_bound=true"
            )
            incoming.append(
                {
                    "fingerprint": fingerprint,
                    "jira_tag": jira_tag,
                    "owner_type": owner_type,
                    "owner_team": owner_team,
                    "severity": rec.get("severity") or "Medium",
                    "vex_status": vex_status,
                    "status": incoming_status,
                    "rule_id": cve_id,
                    "target_key": row.unmapped_target,
                    "title": rec.get("title") or f"{cve_id} on {row.unmapped_target}",
                    "evidence_summary": evidence_summary,
                    "recommendation": (
                        _COMPLIANCE_NEEDS_CHECK_RECOMMENDATION
                        if is_compliance and incoming_status == "NEEDS_CHECK"
                        else _COMPLIANCE_RECOMMENDATION
                        if is_compliance
                        else _VA_RECOMMENDATION
                    ),
                    "va_metadata": dict(va_metadata),
                    "affected_asset_keys": [asset_key],
                }
            )
            rec_flags = rec.get("evidence_flags")
            if isinstance(rec_flags, Mapping) and rec_flags:
                apply_ingested_flags(asset, {str(k): bool(v) for k, v in rec_flags.items()})
    session.flush()
    assets_by_key = load_project_assets(session, project_id)
    upsert = upsert_findings(
        session,
        tenant_id=tenant_id,
        project_id=project_id,
        incoming=incoming,
        assets_by_key=assets_by_key,
    )
    return {"bound": len(rows), "asset_key": asset_key, "owner_type": owner_type, "findings": upsert.as_dict()}
