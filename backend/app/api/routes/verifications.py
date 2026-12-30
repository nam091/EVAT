from __future__ import annotations

from fastapi import APIRouter, Depends, File, Query, UploadFile
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_project_reader, require_project_writer
from app.core.errors import ApiError
from app.models import Project, User
from app.services import bulk_verification_service, excel_import_service, project_service, verification_service

router = APIRouter(prefix="/projects/{project_id}", tags=["verifications"])


def _project(session: Session, project_id: str) -> Project:
    return project_service.get_project_or_404(session, parse_uuid(project_id, "dự án"))


class VerificationUpsert(BaseModel):
    finding_ref_id: str
    status: str
    evidence_note: str | None = None
    compensating_control_type: str | None = None
    original_severity: str | None = None


class VerificationPatch(BaseModel):
    status: str | None = None
    evidence_note: str | None = None
    compensating_control_type: str | None = None
    original_severity: str | None = None


class BulkVerificationPayload(BaseModel):
    finding_ref_ids: list[str] | None = None
    vuln_id: str | None = None
    cve: str | None = None
    source_domain: str | None = None
    asset_keys: list[str] | None = None
    status: str
    evidence_note: str | None = None
    compensating_control_type: str | None = None
    evidence_ref: str | None = None


class ResidualPreview(BaseModel):
    original_severity: str
    status: str
    compensating_control_type: str | None = None
    lateral_movement_warning: bool = False


@router.get("/findings")
def list_findings(
    project_id: str,
    domain: str | None = Query(default=None),
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    search: str | None = Query(default=None),
    include_inactive: bool = Query(default=False),
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return verification_service.list_findings_with_verification(
        session, project, domain=domain, status=status, severity=severity, search=search, include_inactive=include_inactive
    )


@router.get("/verifications")
def list_verifications(
    project_id: str,
    domain: str | None = Query(default=None),
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    search: str | None = Query(default=None),
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return verification_service.list_findings_with_verification(
        session, project, domain=domain, status=status, severity=severity, search=search
    )


@router.get("/verifications/summary")
def verification_summary(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    listing = verification_service.list_findings_with_verification(session, project)
    return {"summary": listing["summary"], "total": listing["total"]}


@router.post("/verifications/bulk")
def bulk_upsert_verifications_route(
    project_id: str,
    payload: BulkVerificationPayload,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return bulk_verification_service.bulk_upsert_verifications(session, project, user, payload.model_dump())


@router.post("/verifications/import-excel")
async def import_verifications_excel_route(
    project_id: str,
    file: UploadFile = File(...),
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    limit = excel_import_service.MAX_IMPORT_BYTES
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise ApiError(413, "EXCEL_TOO_LARGE", "Tệp Excel vượt quá giới hạn 15 MB.")
    return excel_import_service.import_verifications_excel(
        session, project, user, filename=file.filename or "verifications.xlsx", data=data
    )


@router.post("/verifications")
def upsert_verification(
    project_id: str,
    payload: VerificationUpsert,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return verification_service.upsert_verification(session, project, user, payload.model_dump())


@router.patch("/verifications/{verification_id}")
def patch_verification(
    project_id: str,
    verification_id: str,
    payload: VerificationPatch,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return verification_service.patch_verification(
        session, project, user, parse_uuid(verification_id, "bản ghi xác minh"), payload.model_dump(exclude_unset=True)
    )


@router.delete("/verifications/{verification_id}")
def delete_verification(
    project_id: str,
    verification_id: str,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return verification_service.delete_verification(session, project, user, parse_uuid(verification_id, "bản ghi xác minh"))


@router.post("/verifications/preview")
def preview_residual(project_id: str, payload: ResidualPreview, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    _project(session, project_id)
    return verification_service.preview_residual(
        payload.original_severity, payload.status, payload.compensating_control_type, payload.lateral_movement_warning
    )
