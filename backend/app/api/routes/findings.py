from __future__ import annotations

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.api.serializers import decrypt_finding_secrets, serialize_finding
from app.core.container import get_container
from app.core.crypto import sha256_hex
from app.core.rbac import (
    READ_ROLES,
    WRITE_ROLES,
    Role,
    allowed_finding_statuses,
)
from app.core.security import AuthenticatedUser
from app.engines.lifecycle import build_snapshot_bundle, canonical_bundle_bytes
from app.models import Asset, AssessmentSnapshot, Diagram, Finding, FindingAffectedAsset, Flow, Project
from app.schemas.finding import (
    FindingCreate,
    FindingDispositionUpdate,
    FindingStatusUpdate,
    RiskAcceptanceRequest,
    SacNotesUpdate,
    SnapshotOut,
)
from app.services.ingestion_service import asset_to_engine_dict, flow_to_engine_dict

router = APIRouter(prefix="/projects/{project_id}/findings", tags=["findings"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)
_status_actor = require_roles(*WRITE_ROLES, Role.DEV_INFRA)
_va_lead = require_roles(Role.VA_LEAD)


def _affected_keys_map(session: Session, project_id: UUID) -> dict[UUID, list[str]]:
    rows = session.execute(
        select(FindingAffectedAsset.finding_id, Asset.asset_key)
        .join(Asset, Asset.asset_id == FindingAffectedAsset.asset_id)
        .where(FindingAffectedAsset.project_id == project_id)
        .order_by(Asset.asset_key)
    ).all()
    mapping: dict[UUID, list[str]] = {}
    for finding_id, asset_key in rows:
        mapping.setdefault(finding_id, []).append(asset_key)
    return mapping


def _get_finding_or_404(session: Session, project_id: UUID, finding_id: UUID) -> Finding:
    finding = session.get(Finding, finding_id)
    if finding is None or finding.project_id != project_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return finding


def _serialize_for_user(finding: Finding, asset_keys: list[str], user: AuthenticatedUser) -> dict:
    container = get_container()
    notes, raw_evidence = decrypt_finding_secrets(finding, container.cipher, role=user.role, actor_role=user.role.value)
    return serialize_finding(finding, asset_keys, role=user.role, notes=notes, raw_evidence=raw_evidence)


@router.get("")
def list_findings(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[dict]:
    findings = session.scalars(
        select(Finding).where(Finding.project_id == project_id).order_by(Finding.created_at.desc())
    ).all()
    keys_map = _affected_keys_map(session, project_id)
    return [_serialize_for_user(f, keys_map.get(f.finding_id, []), user) for f in findings]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_finding(
    payload: FindingCreate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    asset_keys = sorted(set(payload.affected_asset_keys))
    assets: list[Asset] = []
    if asset_keys:
        assets = list(
            session.scalars(select(Asset).where(Asset.project_id == project_id, Asset.asset_key.in_(asset_keys))).all()
        )
        found = {a.asset_key for a in assets}
        missing = sorted(set(asset_keys) - found)
        if missing:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Unknown affected asset_key(s): {', '.join(missing)}",
            )

    finding_id = uuid4()
    encrypted_fields: dict[str, bytes] = {}
    if payload.sac_exploit_notes is not None:
        encrypted_fields["sac_exploit_notes_enc"] = payload.sac_exploit_notes.encode("utf-8")
    if payload.va_raw_evidence is not None:
        encrypted_fields["va_raw_evidence_enc"] = payload.va_raw_evidence.encode("utf-8")
    ciphertexts: dict[str, bytes] = {}
    dek_wrapped = None
    if encrypted_fields:
        ciphertexts, dek_wrapped = container.cipher.encrypt_row(
            encrypted_fields,
            table="findings",
            tenant_id=user.tenant_id,
            project_id=str(project_id),
            row_id=str(finding_id),
            actor_role=user.role.value,
        )

    finding = Finding(
        finding_id=finding_id,
        tenant_id=user.tenant_id,
        project_id=project_id,
        fingerprint=payload.fingerprint,
        jira_tag=payload.jira_tag,
        owner_type=payload.owner_type,
        owner_team=payload.owner_team,
        severity=payload.severity,
        vex_status=payload.vex_status,
        status=payload.status,
        disposition=payload.disposition,
        rule_id=payload.rule_id,
        target_key=payload.target_key,
        title=payload.title,
        evidence_summary=payload.evidence_summary,
        recommendation=payload.recommendation,
        va_metadata=payload.va_metadata,
        sac_exploit_notes_enc=ciphertexts.get("sac_exploit_notes_enc"),
        va_raw_evidence_enc=ciphertexts.get("va_raw_evidence_enc"),
        dek_wrapped=dek_wrapped,
    )
    session.add(finding)
    for asset in assets:
        session.add(
            FindingAffectedAsset(
                finding_id=finding_id,
                asset_id=asset.asset_id,
                tenant_id=user.tenant_id,
                project_id=project_id,
            )
        )
    try:
        session.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Duplicate fingerprint in project or invalid finding payload",
        ) from exc
    container.audit.log(
        "finding.created",
        user=user,
        project_id=project_id,
        resource_type="finding",
        resource_id=finding_id,
        metadata={
            "fingerprint": finding.fingerprint,
            "jira_tag": finding.jira_tag,
            "owner_type": finding.owner_type,
            "severity": finding.severity,
            "affected_asset_keys": asset_keys,
        },
    )
    notes, raw_evidence = decrypt_finding_secrets(finding, container.cipher, role=user.role, actor_role=user.role.value)
    return serialize_finding(finding, asset_keys, role=user.role, notes=notes, raw_evidence=raw_evidence)


@router.get("/{finding_id}")
def get_finding(
    finding_id: UUID,
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    finding = _get_finding_or_404(session, project_id, finding_id)
    keys_map = _affected_keys_map(session, project_id)
    return _serialize_for_user(finding, keys_map.get(finding.finding_id, []), user)


@router.patch("/{finding_id}/status")
def update_finding_status(
    finding_id: UUID,
    payload: FindingStatusUpdate,
    user: AuthenticatedUser = Depends(_status_actor),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    finding = _get_finding_or_404(session, project_id, finding_id)
    if payload.status not in allowed_finding_statuses(user.role):
        if user.role == Role.DEV_INFRA:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="DEV_INFRA may only move findings up to READY_FOR_RETEST (cannot CLOSED)",
            )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot change finding status")
    if finding.disposition == "ACCEPT" and user.role != Role.VA_LEAD:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Risk-accepted findings are frozen for this role (VA_LEAD only)",
        )
    previous = finding.status
    finding.status = payload.status
    session.flush()
    get_container().audit.log(
        "finding.status_changed",
        user=user,
        project_id=project_id,
        resource_type="finding",
        resource_id=finding.finding_id,
        metadata={"from": previous, "to": payload.status, "fingerprint": finding.fingerprint},
    )
    keys_map = _affected_keys_map(session, project_id)
    return _serialize_for_user(finding, keys_map.get(finding.finding_id, []), user)


@router.patch("/{finding_id}/disposition")
def update_finding_disposition(
    finding_id: UUID,
    payload: FindingDispositionUpdate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    finding = _get_finding_or_404(session, project_id, finding_id)
    if finding.disposition == "ACCEPT":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Finding was risk-accepted by VA_LEAD; disposition cannot be changed via PATCH",
        )
    previous = finding.disposition
    finding.disposition = payload.disposition
    session.flush()
    get_container().audit.log(
        "finding.disposition_changed",
        user=user,
        project_id=project_id,
        resource_type="finding",
        resource_id=finding.finding_id,
        metadata={"from": previous, "to": payload.disposition},
    )
    keys_map = _affected_keys_map(session, project_id)
    return _serialize_for_user(finding, keys_map.get(finding.finding_id, []), user)


@router.patch("/{finding_id}/sac-notes")
def update_sac_notes(
    finding_id: UUID,
    payload: SacNotesUpdate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    """Update SAC-only encrypted payloads. Each updated column is re-encrypted with a fresh
    96-bit nonce under the row's existing DEK; the other column's ciphertext is untouched."""
    finding = _get_finding_or_404(session, project_id, finding_id)
    if finding.disposition == "ACCEPT" and user.role != Role.VA_LEAD:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Risk-accepted findings are frozen for this role (VA_LEAD only)",
        )
    container = get_container()
    fields_set = payload.model_fields_set
    if finding.dek_wrapped is None:
        # First time secrets are written on this row: create a row DEK and encrypt provided columns.
        to_encrypt: dict[str, bytes] = {}
        if "sac_exploit_notes" in fields_set and payload.sac_exploit_notes is not None:
            to_encrypt["sac_exploit_notes_enc"] = payload.sac_exploit_notes.encode("utf-8")
        if "va_raw_evidence" in fields_set and payload.va_raw_evidence is not None:
            to_encrypt["va_raw_evidence_enc"] = payload.va_raw_evidence.encode("utf-8")
        if to_encrypt:
            ciphertexts, dek_wrapped = container.cipher.encrypt_row(
                to_encrypt,
                table="findings",
                tenant_id=finding.tenant_id,
                project_id=str(finding.project_id),
                row_id=str(finding.finding_id),
                actor_role=user.role.value,
            )
            finding.dek_wrapped = dek_wrapped
            for column, ciphertext in ciphertexts.items():
                setattr(finding, column, ciphertext)
    else:
        if "sac_exploit_notes" in fields_set:
            if payload.sac_exploit_notes is None:
                finding.sac_exploit_notes_enc = None
            else:
                finding.sac_exploit_notes_enc = container.cipher.reencrypt_column(
                    payload.sac_exploit_notes.encode("utf-8"),
                    finding.dek_wrapped,
                    table="findings",
                    column="sac_exploit_notes_enc",
                    tenant_id=finding.tenant_id,
                    project_id=str(finding.project_id),
                    row_id=str(finding.finding_id),
                    actor_role=user.role.value,
                )
        if "va_raw_evidence" in fields_set:
            if payload.va_raw_evidence is None:
                finding.va_raw_evidence_enc = None
            else:
                finding.va_raw_evidence_enc = container.cipher.reencrypt_column(
                    payload.va_raw_evidence.encode("utf-8"),
                    finding.dek_wrapped,
                    table="findings",
                    column="va_raw_evidence_enc",
                    tenant_id=finding.tenant_id,
                    project_id=str(finding.project_id),
                    row_id=str(finding.finding_id),
                    actor_role=user.role.value,
                )
    session.flush()
    container.audit.log(
        "finding.sac_notes_updated",
        user=user,
        project_id=project_id,
        resource_type="finding",
        resource_id=finding.finding_id,
        metadata={"fields": sorted(fields_set)},
    )
    keys_map = _affected_keys_map(session, project_id)
    return _serialize_for_user(finding, keys_map.get(finding.finding_id, []), user)


@router.post("/{finding_id}/risk-acceptance", response_model=SnapshotOut, status_code=status.HTTP_201_CREATED)
def approve_risk_acceptance(
    finding_id: UUID,
    payload: RiskAcceptanceRequest,
    user: AuthenticatedUser = Depends(_va_lead),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> AssessmentSnapshot:
    container = get_container()
    finding = _get_finding_or_404(session, project_id, finding_id)
    if finding.status == "OBSOLETE":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Cannot accept risk on an OBSOLETE finding")

    project = session.get(Project, project_id)
    if project is None:  # pragma: no cover - get_scoped_project already verified visibility
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")

    finding.disposition = "ACCEPT"
    finding.risk_acceptance_review_date = payload.review_date
    finding.external_approver_name = payload.external_approver_name
    finding.approval_reference = payload.approval_reference
    session.flush()

    assets = session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all()
    flows = session.scalars(select(Flow).where(Flow.project_id == project_id).order_by(Flow.flow_key)).all()
    all_findings = session.scalars(select(Finding).where(Finding.project_id == project_id).order_by(Finding.fingerprint)).all()
    keys_map = _affected_keys_map(session, project_id)
    latest_diagram = session.scalars(
        select(Diagram).where(Diagram.project_id == project_id).order_by(Diagram.version.desc()).limit(1)
    ).first()
    dfd_block = None
    if latest_diagram is not None:
        dfd_xml = container.cipher.decrypt_column(
            latest_diagram.dfd_xml_enc,
            latest_diagram.dek_wrapped,
            table="diagrams",
            column="dfd_xml_enc",
            tenant_id=latest_diagram.tenant_id,
            project_id=str(project_id),
            row_id=str(latest_diagram.diagram_id),
            actor_role=user.role.value,
        ).decode("utf-8")
        dfd_block = {"diagram_id": str(latest_diagram.diagram_id), "version": latest_diagram.version, "dfd_xml": dfd_xml}

    bundle = build_snapshot_bundle(
        project={
            "project_id": project.project_id,
            "tenant_id": project.tenant_id,
            "name": project.name,
            "ai_policy": project.ai_policy,
        },
        assets=[asset_to_engine_dict(a) for a in assets],
        flows=[flow_to_engine_dict(f) for f in flows],
        findings=[
            {
                "finding_id": f.finding_id,
                "fingerprint": f.fingerprint,
                "jira_tag": f.jira_tag,
                "owner_type": f.owner_type,
                "owner_team": f.owner_team,
                "severity": f.severity,
                "vex_status": f.vex_status,
                "status": f.status,
                "disposition": f.disposition,
                "risk_acceptance_review_date": f.risk_acceptance_review_date,
                "external_approver_name": f.external_approver_name,
                "approval_reference": f.approval_reference,
                "rule_id": f.rule_id,
                "target_key": f.target_key,
                "title": f.title,
                "evidence_summary": f.evidence_summary,
                "recommendation": f.recommendation,
            }
            for f in all_findings
        ],
        keys_map={str(fid): keys for fid, keys in keys_map.items()},
        dfd_block=dfd_block,
        approved_by=user.subject,
        approved_by_username=user.username,
        review_date=payload.review_date.isoformat(),
        finding_id=str(finding.finding_id),
        justification=payload.justification,
        external_approver_name=payload.external_approver_name,
        approval_reference=payload.approval_reference,
        recorded_by=user.subject,
    )
    canonical = canonical_bundle_bytes(bundle)
    frozen_hash = sha256_hex(canonical)
    snapshot_id = uuid4()
    encrypted = container.cipher.encrypt(
        canonical,
        table="assessment_snapshots",
        column="frozen_bundle_enc",
        tenant_id=user.tenant_id,
        project_id=str(project_id),
        row_id=str(snapshot_id),
        actor_role=user.role.value,
    )
    snapshot = AssessmentSnapshot(
        snapshot_id=snapshot_id,
        tenant_id=user.tenant_id,
        project_id=project_id,
        approved_by=user.subject,
        recorded_by=user.subject,
        external_approver_name=payload.external_approver_name,
        approval_reference=payload.approval_reference,
        review_date=payload.review_date,
        frozen_payload_hash=frozen_hash,
        frozen_bundle_enc=encrypted.ciphertext,
        dek_wrapped=encrypted.dek_wrapped,
        finding_id=finding.finding_id,
    )
    session.add(snapshot)
    session.flush()
    container.audit.log(
        "risk_acceptance.approved",
        user=user,
        project_id=project_id,
        resource_type="finding",
        resource_id=finding.finding_id,
        metadata={
            "fingerprint": finding.fingerprint,
            "review_date": payload.review_date.isoformat(),
            "snapshot_id": str(snapshot_id),
            "external_approver_name": payload.external_approver_name,
            "approval_reference": payload.approval_reference,
        },
    )
    container.audit.log(
        "snapshot.created",
        user=user,
        project_id=project_id,
        resource_type="assessment_snapshot",
        resource_id=snapshot_id,
        metadata={"frozen_payload_hash": frozen_hash, "finding_id": str(finding.finding_id)},
    )
    return snapshot
