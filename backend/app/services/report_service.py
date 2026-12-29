from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.crypto import EnvelopeCipher
from app.engines.attack_simulator import simulate_attack
from app.engines.drawio_linter import lint_drawio
from app.engines.posture_suite import run_posture_suite
from app.engines.rule_engine import evaluate_design_rules
from app.models import (
    Asset,
    AssessmentSnapshot,
    Assumption,
    AttackScenario,
    Diagram,
    DiagramRisk,
    Finding,
    FindingAffectedAsset,
    FindingVerification,
    Flow,
    Project,
    UnmappedVaQueue,
)
from app.ports.exporter import ReportBundle
from app.services.ingestion_service import asset_to_engine_dict, flow_to_engine_dict
from app.services.kpi_service import compute_kpi
from app.services.verification_service import serialize_verification


def build_report_bundle(
    session: Session,
    *,
    project_id: UUID,
    actor_role: str,
    cipher: EnvelopeCipher,
) -> ReportBundle:
    project = session.get(Project, project_id)
    assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all())
    flows = list(session.scalars(select(Flow).where(Flow.project_id == project_id).order_by(Flow.flow_key)).all())
    findings = list(
        session.scalars(select(Finding).where(Finding.project_id == project_id).order_by(Finding.created_at)).all()
    )
    verifications = list(
        session.scalars(
            select(FindingVerification)
            .where(FindingVerification.project_id == project_id)
            .order_by(FindingVerification.source_domain, FindingVerification.finding_ref_id)
        ).all()
    )
    verification_rows = [serialize_verification(v) for v in verifications]
    va_verification_by_ref = {
        row["finding_ref_id"]: row for row in verification_rows if row["source_domain"] == "VA"
    }
    unmapped = list(
        session.scalars(
            select(UnmappedVaQueue)
            .where(UnmappedVaQueue.project_id == project_id)
            .order_by(UnmappedVaQueue.total_findings.desc(), UnmappedVaQueue.unmapped_target)
        ).all()
    )
    assumptions = list(
        session.scalars(
            select(Assumption).where(Assumption.project_id == project_id).order_by(Assumption.due_date, Assumption.assumption)
        ).all()
    )
    snapshots = list(
        session.scalars(
            select(AssessmentSnapshot)
            .where(AssessmentSnapshot.project_id == project_id)
            .order_by(AssessmentSnapshot.approved_at.desc())
        ).all()
    )
    risks = list(
        session.scalars(
            select(DiagramRisk).where(DiagramRisk.project_id == project_id).order_by(DiagramRisk.created_at, DiagramRisk.rule_id)
        ).all()
    )
    scenarios = list(
        session.scalars(
            select(AttackScenario).where(AttackScenario.project_id == project_id).order_by(AttackScenario.created_at, AttackScenario.name)
        ).all()
    )

    assets_engine = {a.asset_key: asset_to_engine_dict(a) for a in assets}
    flows_engine = [flow_to_engine_dict(f) for f in flows]

    keys_map: dict[UUID, list[str]] = {}
    for finding_id, asset_key in session.execute(
        select(FindingAffectedAsset.finding_id, Asset.asset_key)
        .join(Asset, Asset.asset_id == FindingAffectedAsset.asset_id)
        .where(FindingAffectedAsset.project_id == project_id)
        .order_by(Asset.asset_key)
    ).all():
        keys_map.setdefault(finding_id, []).append(asset_key)

    on_diagram_assets: set[str] | None = None
    on_diagram_flows: set[str] | None = None
    latest_diagram = session.scalars(
        select(Diagram).where(Diagram.project_id == project_id).order_by(Diagram.version.desc()).limit(1)
    ).first()
    if latest_diagram is not None:
        try:
            xml_bytes = cipher.decrypt_column(
                latest_diagram.dfd_xml_enc,
                latest_diagram.dek_wrapped,
                table="diagrams",
                column="dfd_xml_enc",
                tenant_id=latest_diagram.tenant_id,
                project_id=str(project_id),
                row_id=str(latest_diagram.diagram_id),
                actor_role=actor_role,
            )
            lint = lint_drawio(xml_bytes, assets_engine, {f["flow_key"]: f for f in flows_engine})
            on_diagram_assets = set(lint.assets.keys())
            on_diagram_flows = set(lint.flows.keys())
        except Exception:
            on_diagram_assets = None
            on_diagram_flows = None

    flags_override = {ak: dict(a["exposure_flags"]) for ak, a in assets_engine.items() if a.get("exposure_flags")}
    evaluation = evaluate_design_rules(
        str(project_id),
        assets_engine,
        flows_engine,
        {"workloads": [], "ingresses": [], "rbac_findings": [], "shared_base_repos": set()},
        asset_flags_override=flags_override,
    )

    asset_rows: list[dict[str, Any]] = []
    for asset in assets:
        row = asset_to_engine_dict(asset)
        row["description"] = ""
        row["on_diagram"] = None if on_diagram_assets is None else (asset.asset_key in on_diagram_assets)
        asset_rows.append(row)

    flow_rows: list[dict[str, Any]] = []
    for flow in flows:
        row = flow_to_engine_dict(flow)
        target_team = (assets_engine.get(flow.target_asset_key) or {}).get("owner_team")
        source_team = (assets_engine.get(flow.source_asset_key) or {}).get("owner_team")
        row["owner_team"] = target_team or source_team or ""
        row["on_diagram"] = None if on_diagram_flows is None else (flow.flow_key in on_diagram_flows)
        flow_rows.append(row)

    finding_rows: list[dict[str, Any]] = []
    for finding in findings:
        overlay = None
        for candidate in (str(finding.finding_id), finding.fingerprint, finding.rule_id):
            if candidate and candidate in va_verification_by_ref:
                overlay = va_verification_by_ref[candidate]
                break
        original_severity = overlay["original_severity"] if overlay else str(finding.severity).upper()
        residual_severity = overlay["residual_severity"] if overlay else original_severity
        finding_rows.append(
            {
                "finding_id": str(finding.finding_id),
                "fingerprint": finding.fingerprint,
                "jira_tag": finding.jira_tag,
                "owner_type": finding.owner_type,
                "owner_team": finding.owner_team,
                "severity": finding.severity,
                "vex_status": finding.vex_status,
                "status": finding.status,
                "disposition": finding.disposition,
                "risk_acceptance_review_date": (
                    finding.risk_acceptance_review_date.isoformat() if finding.risk_acceptance_review_date else None
                ),
                "external_approver_name": finding.external_approver_name,
                "approval_reference": finding.approval_reference,
                "rule_id": finding.rule_id,
                "target_key": finding.target_key,
                "title": finding.title,
                "evidence_summary": finding.evidence_summary,
                "recommendation": finding.recommendation,
                "va_metadata": finding.va_metadata or {},
                "affected_asset_keys": keys_map.get(finding.finding_id, []),
                "source_ref": finding.target_key,
                "cve_id": finding.rule_id if finding.jira_tag == "VA-CVE" else None,
                "jira_issue_key": finding.jira_issue_key,
                "original_severity": original_severity,
                "verification_status": overlay["verification_status"] if overlay else "UNVERIFIED",
                "compensating_control_type": overlay["compensating_control_type"] if overlay else None,
                "residual_severity": residual_severity,
                "effective_exposure": overlay["effective_exposure"] if overlay else None,
                "lateral_movement_warning": bool(overlay["lateral_movement_warning"]) if overlay else False,
                "evidence_note": overlay["evidence_note"] if overlay else "",
                "evidence_ref": overlay["evidence_ref"] if overlay else None,
                "verified_by": overlay["verified_by"] if overlay else None,
                "verified_at": overlay["verified_at"] if overlay else None,
            }
        )

    vex_rows = [dict(row, jira_action="SUPPRESSED_BY_VEX") for row in finding_rows if row["status"] == "SUPPRESSED_BY_VEX"]
    unmapped_rows = [
        {
            "unmapped_target": u.unmapped_target,
            "total_findings": u.total_findings,
            "severity_breakdown": u.severity_breakdown or {},
            "sample_cves": u.sample_cves or [],
            "bound_asset_key": u.bound_asset_key,
            "bound_owner_type": u.bound_owner_type,
            "status": u.status,
        }
        for u in unmapped
    ]

    assumption_rows = [
        {
            "assumption_id": str(a.assumption_id),
            "assumption": a.assumption,
            "impact_if_wrong": a.impact_if_wrong,
            "verifier": a.verifier,
            "owner": a.owner,
            "due_date": a.due_date.isoformat() if a.due_date else None,
            "status": a.status,
            "linked_finding_id": str(a.linked_finding_id) if a.linked_finding_id else None,
            "updated_at": a.updated_at.isoformat() if a.updated_at else None,
        }
        for a in assumptions
    ]
    snapshot_rows = [
        {
            "snapshot_id": str(s.snapshot_id),
            "approved_by": s.approved_by,
            "recorded_by": s.recorded_by,
            "external_approver_name": s.external_approver_name,
            "approval_reference": s.approval_reference,
            "approved_at": s.approved_at.isoformat() if s.approved_at else None,
            "review_date": s.review_date.isoformat() if s.review_date else None,
            "frozen_payload_hash": s.frozen_payload_hash,
            "finding_id": str(s.finding_id) if s.finding_id else None,
        }
        for s in snapshots
    ]
    risk_rows = [
        {
            "risk_id": str(r.risk_id),
            "target_type": r.target_type,
            "asset_key": next((a.asset_key for a in assets if a.asset_id == r.asset_id), None),
            "flow_key": next((f.flow_key for f in flows if f.flow_id == r.flow_id), None),
            "rule_id": r.rule_id,
            "source_origin": r.source_origin,
            "sources": list(r.sources or []),
            "mitre_tactic": r.mitre_tactic,
            "mitre_technique": r.mitre_technique,
            "title": r.title,
            "severity": r.severity,
            "confidence": r.confidence,
            "review_status": r.review_status,
            "required_privilege": r.required_privilege,
            "granted_privilege": r.granted_privilege,
            "condition_tree": r.condition_tree or {},
            "compensating_control": r.compensating_control,
            "exploit_action_template": r.exploit_action_template,
        }
        for r in risks
    ]
    scenario_rows = [
        {
            "scenario_id": str(s.scenario_id),
            "name": s.name,
            "entry_asset_id": str(s.entry_asset_id),
            "entry_asset_key": next((a.asset_key for a in assets if a.asset_id == s.entry_asset_id), None),
            "target_asset_id": str(s.target_asset_id) if s.target_asset_id else None,
            "target_asset_key": next((a.asset_key for a in assets if a.asset_id == s.target_asset_id), None),
            "actor_mode": s.actor_mode,
            "description": s.description,
            "created_by": s.created_by,
        }
        for s in scenarios
    ]
    kill_chain: list[dict[str, Any]] = []
    if scenarios:
        for scenario in scenarios:
            result = simulate_attack(
                assets,
                flows,
                risks,
                finding_rows,
                entry_asset_id=str(scenario.entry_asset_id),
                target_asset_id=str(scenario.target_asset_id) if scenario.target_asset_id else None,
                actor_mode=scenario.actor_mode,
            )
            kill_chain.append(
                {
                    "scenario_id": str(scenario.scenario_id),
                    "scenario_name": scenario.name,
                    "entry_asset_key": result["entry_asset_key"],
                    "target_asset_key": result["target_asset_key"],
                    "actor_mode": result["actor_mode"],
                    "summary": result["summary"],
                    "steps": result["steps"],
                }
            )
    else:
        confirmed = [r for r in risks if r.review_status == "CONFIRMED"]
        entry_ids: list[str] = []
        for risk in confirmed:
            if risk.asset_id:
                entry_ids.append(str(risk.asset_id))
            elif risk.flow_id:
                flow = next((f for f in flows if f.flow_id == risk.flow_id), None)
                target_asset = next((a for a in assets if flow and a.asset_key == flow.target_asset_key), None)
                if target_asset is not None:
                    entry_ids.append(str(target_asset.asset_id))
        for entry_id in list(dict.fromkeys(entry_ids))[:5]:
            asset = next((a for a in assets if str(a.asset_id) == entry_id), None)
            if asset is None:
                continue
            result = simulate_attack(
                assets,
                flows,
                risks,
                finding_rows,
                entry_asset_id=entry_id,
                target_asset_id=None,
                actor_mode="COMPROMISED" if (asset.selectors or {}).get("component_type") == "people_actor" else None,
            )
            kill_chain.append(
                {
                    "scenario_id": None,
                    "scenario_name": f"Rủi ro đã xác nhận tại {asset.asset_key}",
                    "entry_asset_key": result["entry_asset_key"],
                    "target_asset_key": result["target_asset_key"],
                    "actor_mode": result["actor_mode"],
                    "summary": result["summary"],
                    "steps": result["steps"],
                }
            )
    posture = run_posture_suite(assets, flows, risks, finding_rows, unmapped_rows)
    project_meta = {
        "project_id": str(project_id),
        "tenant_id": project.tenant_id if project is not None else "",
        "name": project.name if project is not None else "",
        "ai_policy": project.ai_policy if project is not None else "",
        "glossary_terms": list(project.glossary_terms or []) if project is not None else [],
    }
    kpi = compute_kpi(session, project_id)

    return ReportBundle(
        project_id=str(project_id),
        project_name=project.name if project is not None else "",
        generated_at=datetime.now(timezone.utc).isoformat(),
        project_meta=project_meta,
        assets=asset_rows,
        flows=flow_rows,
        findings=finding_rows,
        questions=evaluation.questions,
        unmapped=unmapped_rows,
        vex_suppressed=vex_rows,
        assumptions=assumption_rows,
        snapshots=snapshot_rows,
        risks=risk_rows,
        scenarios=scenario_rows,
        kill_chain=kill_chain,
        posture=posture,
        kpi=kpi,
        verifications=verification_rows,
    )


def build_word_preview(bundle: ReportBundle) -> dict[str, Any]:
    """Structured preview for the frontend .word-page (never includes SAC-only payloads)."""
    tm_findings = [f for f in bundle.findings if f.get("jira_tag") == "TM-Design"]
    va_findings = [
        f for f in bundle.findings if f.get("jira_tag") == "VA-CVE" and f.get("status") != "SUPPRESSED_BY_VEX"
    ]
    va_by_owner = {
        owner_type: [f for f in va_findings if f.get("owner_type") == owner_type]
        for owner_type in ("APP", "INFRA_SIDECAR", "SHARED_BASE")
    }
    compliance_findings = [
        f for f in bundle.findings if f.get("jira_tag") == "COMPLIANCE" and f.get("status") != "SUPPRESSED_BY_VEX"
    ]
    verification_summary = {
        "total": len(bundle.verifications),
        "by_status": {},
        "by_source_domain": {},
        "by_residual_severity": {},
        "lateral_movement_warnings": sum(
            1 for row in bundle.verifications if row.get("lateral_movement_warning")
        ),
    }
    for row in bundle.verifications:
        for key, field in (
            ("by_status", "verification_status"),
            ("by_source_domain", "source_domain"),
            ("by_residual_severity", "residual_severity"),
        ):
            value = row.get(field) or "UNKNOWN"
            verification_summary[key][value] = verification_summary[key].get(value, 0) + 1
    return {
        "project": bundle.project_meta or {"project_id": bundle.project_id, "name": bundle.project_name},
        "generated_at": bundle.generated_at,
        "kpi": bundle.kpi,
        "assets": bundle.assets,
        "flows": bundle.flows,
        "tm_findings": tm_findings,
        "va_findings": va_by_owner,
        "compliance_findings": compliance_findings,
        "vex_suppressed": bundle.vex_suppressed,
        "assumptions": bundle.assumptions,
        "snapshots": bundle.snapshots,
        "risks": bundle.risks,
        "scenarios": bundle.scenarios,
        "kill_chain": bundle.kill_chain,
        "posture": bundle.posture,
        "verifications": bundle.verifications,
        "verification_summary": verification_summary,
    }
