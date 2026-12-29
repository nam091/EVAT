from __future__ import annotations

import json
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.crypto import PayloadDecryptionError, sha256_hex
from app.core.rbac import READ_ROLES
from app.core.security import AuthenticatedUser
from app.models import AssessmentSnapshot
from app.schemas.finding import SnapshotDetailOut, SnapshotOut

router = APIRouter(prefix="/projects/{project_id}/snapshots", tags=["snapshots"])

_reader = require_roles(*READ_ROLES)


@router.get("", response_model=list[SnapshotOut])
def list_snapshots(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[AssessmentSnapshot]:
    return list(
        session.scalars(
            select(AssessmentSnapshot)
            .where(AssessmentSnapshot.project_id == project_id)
            .order_by(AssessmentSnapshot.approved_at.desc())
        ).all()
    )


@router.get("/{snapshot_id}", response_model=SnapshotDetailOut)
def get_snapshot(
    snapshot_id: UUID,
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> SnapshotDetailOut:
    snapshot = session.get(AssessmentSnapshot, snapshot_id)
    if snapshot is None or snapshot.project_id != project_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Snapshot not found")
    container = get_container()
    try:
        plaintext = container.cipher.decrypt_column(
            snapshot.frozen_bundle_enc,
            snapshot.dek_wrapped,
            table="assessment_snapshots",
            column="frozen_bundle_enc",
            tenant_id=snapshot.tenant_id,
            project_id=str(snapshot.project_id),
            row_id=str(snapshot.snapshot_id),
            actor_role=user.role.value,
        )
    except PayloadDecryptionError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Snapshot payload failed integrity check") from exc
    if sha256_hex(plaintext) != snapshot.frozen_payload_hash:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Snapshot hash mismatch")
    return SnapshotDetailOut(
        snapshot_id=snapshot.snapshot_id,
        project_id=snapshot.project_id,
        approved_by=snapshot.approved_by,
        recorded_by=snapshot.recorded_by,
        external_approver_name=snapshot.external_approver_name,
        approval_reference=snapshot.approval_reference,
        approved_at=snapshot.approved_at,
        review_date=snapshot.review_date,
        frozen_payload_hash=snapshot.frozen_payload_hash,
        finding_id=snapshot.finding_id,
        bundle=json.loads(plaintext.decode("utf-8")),
        hash_verified=True,
    )
