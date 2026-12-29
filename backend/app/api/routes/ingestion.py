from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.db import rls_session
from app.core.rbac import READ_ROLES, WRITE_ROLES
from app.core.security import AuthenticatedUser
from app.models import IngestJob, UnmappedVaQueue
from app.ports.issue_tracker import IssueTrackerError
from app.schemas.ingest_job import IngestJobOut
from app.schemas.ingestion import K8sIngestRequest, VaIngestRequest
from app.schemas.unmapped import UnmappedBulkBindRequest, UnmappedOut
from app.services import ingest_worker, ingestion_service, jira_service, report_service, va_service

router = APIRouter(prefix="/projects/{project_id}", tags=["ingestion"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)


def _as_items(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, dict):
        items = value.get("items")
        if isinstance(items, list):
            return [item for item in items if isinstance(item, dict)]
        return [value]
    return []


@router.post("/ingest/k8s")
def ingest_k8s(
    payload: K8sIngestRequest,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    result = ingestion_service.run_k8s_ingestion(
        session,
        tenant_id=user.tenant_id,
        project_id=project_id,
        sanitized_items=_as_items(payload.sanitized),
        crb_items=_as_items(payload.clusterrolebindings),
        role_items=_as_items(payload.rbac_roles),
        ownership_rules=payload.ownership_rules,
    )
    container.audit.log(
        "k8s.ingested",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "workloads": result["workloads"],
            "ingresses": result["ingresses"],
            "rbac_findings": result["rbac_findings"],
            "findings_created": result["findings"]["created"],
            "findings_updated": result["findings"]["updated"],
            "assets_pending": result["decommission"]["assets_pending"],
            "findings_pending": result["decommission"]["findings_pending"],
        },
    )
    return result


def _va_audit_metadata(result: dict[str, Any], *, source: str) -> dict[str, Any]:
    return {
        "source": source,
        "records": result["records"],
        "correlated": result["correlated"],
        "suppressed": result["suppressed"],
        "unmapped_groups": result["unmapped_groups"],
        "compliance_failed": result.get("compliance_failed", 0),
        "compliance_warning": result.get("compliance_warning", 0),
        "compliance_passed": result.get("compliance_passed", 0),
        "evidence_flags_updated": result.get("evidence_flags_updated", []),
        "findings_created": result["findings"]["created"],
        "findings_updated": result["findings"]["updated"],
    }


@router.post("/ingest/va")
def ingest_va(
    payload: VaIngestRequest,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    try:
        result = va_service.run_va_ingestion(
            session,
            tenant_id=user.tenant_id,
            project_id=project_id,
            raw_bytes=payload.csv_text.encode("utf-8"),
            ingestor=container.va_ingestor,
            ownership_rules=payload.ownership_rules,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    container.audit.log(
        "va.ingested",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata=_va_audit_metadata(result, source="json"),
    )
    return result


@router.post("/ingest/va/upload")
def ingest_va_upload(
    file: UploadFile = File(...),
    ownership_rules: str | None = Form(default=None),
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    parsed_rules: dict[str, Any] | None = None
    if ownership_rules:
        try:
            raw_rules = json.loads(ownership_rules)
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="ownership_rules must be valid JSON",
            ) from exc
        if not isinstance(raw_rules, dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="ownership_rules must be a JSON object",
            )
        parsed_rules = raw_rules
    file_size = getattr(file, "size", None)
    if file_size is not None and file_size > 100 * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="VA upload exceeds 100MB limit",
        )
    try:
        result = va_service.run_va_ingestion(
            session,
            tenant_id=user.tenant_id,
            project_id=project_id,
            raw_stream=file.file,
            ingestor=container.va_ingestor,
            ownership_rules=parsed_rules,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    finally:
        file.file.close()
    container.audit.log(
        "va.ingested",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={**_va_audit_metadata(result, source="upload"), "filename": file.filename or ""},
    )
    return result


MAX_INGEST_FILE_BYTES = 1024 * 1024 * 1024
MAX_INGEST_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
INGEST_COPY_CHUNK_BYTES = 1024 * 1024


def _parse_ownership_rules(raw: str | None) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="ownership_rules must be valid JSON",
        ) from exc
    if not isinstance(parsed, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="ownership_rules must be a JSON object",
        )
    return parsed


def _job_or_404(session: Session, project_id: UUID, job_id: UUID) -> IngestJob:
    job = session.get(IngestJob, job_id)
    if job is None or job.project_id != project_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ingest job not found")
    return job


@router.post("/ingest/va/jobs", status_code=status.HTTP_202_ACCEPTED, response_model=IngestJobOut)
def create_va_ingest_job(
    files: list[UploadFile] = File(default=[], alias="files[]"),
    files_plain: list[UploadFile] = File(default=[], alias="files"),
    ownership_rules: str | None = Form(default=None),
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
) -> IngestJob:
    uploads = [*files, *files_plain]
    if not uploads:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="At least one file is required")
    parsed_rules = _parse_ownership_rules(ownership_rules)
    container = get_container()
    job_id = uuid4()
    tmp_dir = Path(container.settings.ingest_tmp_dir) / str(job_id)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    manifest: list[dict[str, Any]] = []
    total_bytes = 0
    try:
        for index, upload in enumerate(uploads):
            original_name = (upload.filename or f"file-{index + 1}").strip() or f"file-{index + 1}"
            safe_name = Path(original_name).name[:180] or f"file-{index + 1}"
            stored_name = f"{index:04d}_{safe_name}"
            destination = tmp_dir / stored_name
            size = 0
            with destination.open("wb") as output:
                while True:
                    chunk = upload.file.read(INGEST_COPY_CHUNK_BYTES)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_INGEST_FILE_BYTES:
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail=f"File {original_name} exceeds 1GB limit",
                        )
                    total_bytes += len(chunk)
                    if total_bytes > MAX_INGEST_TOTAL_BYTES:
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail="Total VA upload exceeds 2GB limit",
                        )
                    output.write(chunk)
            manifest.append({"name": original_name, "path": stored_name, "size": size})

        now = datetime.now(timezone.utc)
        job = IngestJob(
            job_id=job_id,
            tenant_id=user.tenant_id,
            project_id=project_id,
            created_by=user.subject,
            job_type="VA_MULTI",
            status="QUEUED",
            files_total=len(manifest),
            files_done=0,
            current_file=None,
            bytes_total=total_bytes,
            records_processed=0,
            findings_created=0,
            findings_updated=0,
            compliance_processed=0,
            unmapped_groups=0,
            error_message=None,
            created_at=now,
            updated_at=now,
            finished_at=None,
        )
        with rls_session(
            tenant_id=user.tenant_id,
            role=user.role.value,
            project_scope=str(project_id),
            subject=user.subject,
        ) as job_session:
            job_session.add(job)
            job_session.flush()
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise
    finally:
        for upload in uploads:
            try:
                upload.file.close()
            except Exception:  # pragma: no cover
                pass

    try:
        ingest_worker.submit_va_job(
            job_id=str(job_id),
            tenant_id=user.tenant_id,
            project_id=str(project_id),
            created_by=user.subject,
            role=user.role.value,
            temp_dir=str(tmp_dir),
            files=manifest,
            ownership_rules=parsed_rules,
        )
    except Exception as exc:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        try:
            with rls_session(
                tenant_id=user.tenant_id,
                role=user.role.value,
                project_scope=str(project_id),
                subject=user.subject,
            ) as failed_session:
                failed_job = failed_session.get(IngestJob, job_id)
                if failed_job is not None:
                    failed_job.status = "FAILED"
                    failed_job.error_message = "Failed to queue ingest job"
                    failed_job.finished_at = datetime.now(timezone.utc)
                    failed_job.updated_at = datetime.now(timezone.utc)
                    failed_session.flush()
        except Exception:  # pragma: no cover
            pass
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to queue ingest job",
        ) from exc

    container.audit.log(
        "va.ingest_job_queued",
        user=user,
        project_id=project_id,
        resource_type="ingest_job",
        resource_id=job_id,
        metadata={
            "source": "multi_upload",
            "files_total": len(manifest),
            "bytes_total": total_bytes,
            "filenames": [item["name"] for item in manifest],
        },
    )
    return job


@router.get("/ingest/va/jobs", response_model=list[IngestJobOut])
def list_va_ingest_jobs(
    limit: int = Query(default=20, ge=1, le=100),
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[IngestJob]:
    return list(
        session.scalars(
            select(IngestJob)
            .where(IngestJob.project_id == project_id)
            .order_by(IngestJob.created_at.desc())
            .limit(limit)
        ).all()
    )


@router.get("/ingest/va/jobs/{job_id}", response_model=IngestJobOut)
def get_va_ingest_job(
    job_id: UUID,
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> IngestJob:
    return _job_or_404(session, project_id, job_id)


@router.post("/ingest/va/jobs/{job_id}/cancel", response_model=IngestJobOut)
def cancel_va_ingest_job(
    job_id: UUID,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> IngestJob:
    container = get_container()
    job = _job_or_404(session, project_id, job_id)
    if job.status in ("COMPLETED", "FAILED"):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Ingest job already finished")
    if job.status == "CANCELLED":
        return job
    if job.status != "CANCELLING":
        job.status = "CANCELLING"
        job.updated_at = datetime.now(timezone.utc)
        session.flush()
        event_found = ingest_worker.request_cancel(str(job_id))
        if not event_found:
            job.status = "CANCELLED"
            job.current_file = None
            job.finished_at = datetime.now(timezone.utc)
            job.updated_at = datetime.now(timezone.utc)
            session.flush()
            container.audit.log(
                "va.ingest_cancelled",
                user=user,
                project_id=project_id,
                resource_type="ingest_job",
                resource_id=job_id,
                metadata={
                    "files_done": job.files_done,
                    "records_processed": job.records_processed,
                    "findings_created": job.findings_created,
                    "findings_updated": job.findings_updated,
                    "compliance_processed": job.compliance_processed,
                    "unmapped_groups": job.unmapped_groups,
                },
            )
        else:
            container.audit.log(
                "va.ingest_cancel_requested",
                user=user,
                project_id=project_id,
                resource_type="ingest_job",
                resource_id=job_id,
                metadata={"files_done": job.files_done, "records_processed": job.records_processed},
            )
    return job


@router.post("/rules/evaluate")
def evaluate_rules(
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    result = ingestion_service.evaluate_rules_for_project(
        session, tenant_id=user.tenant_id, project_id=project_id
    )
    container.audit.log(
        "rules.evaluated",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "findings_created": result["findings"]["created"],
            "findings_updated": result["findings"]["updated"],
            "questions": len(result["questions"]),
            "passed_controls": len(result["passed_controls"]),
        },
    )
    return result


@router.get("/questions")
def get_questions(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    return ingestion_service.get_comodeling_questions(session, project_id)


@router.get("/unmapped", response_model=list[UnmappedOut])
def list_unmapped(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[UnmappedVaQueue]:
    return list(
        session.scalars(
            select(UnmappedVaQueue)
            .where(UnmappedVaQueue.project_id == project_id)
            .order_by(UnmappedVaQueue.total_findings.desc(), UnmappedVaQueue.unmapped_target)
        ).all()
    )


@router.post("/unmapped/bulk-bind")
def bulk_bind_unmapped(
    payload: UnmappedBulkBindRequest,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    try:
        result = va_service.bulk_bind_unmapped(
            session,
            tenant_id=user.tenant_id,
            project_id=project_id,
            unmapped_ids=payload.unmapped_ids,
            asset_key=payload.asset_key,
            owner_type=payload.owner_type,
            actor_subject=user.subject,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    container.audit.log(
        "va.unmapped_bound",
        user=user,
        project_id=project_id,
        resource_type="unmapped_va_queue",
        resource_id=payload.asset_key,
        metadata={
            "bound": result["bound"],
            "asset_key": result["asset_key"],
            "owner_type": result["owner_type"],
            "findings_created": result["findings"]["created"],
            "findings_updated": result["findings"]["updated"],
        },
    )
    return result


@router.post("/jira/sync")
def sync_jira(
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    tracker = container.issue_tracker
    if tracker is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Jira issue tracker is not configured")
    try:
        result = jira_service.sync_findings_to_jira(
            session,
            project_id=project_id,
            tracker=tracker,
            project_key=container.settings.jira_project_key,
            actor_role=user.role.value,
        )
    except IssueTrackerError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Jira sync failed: {exc}") from exc
    container.audit.log(
        "jira.synced",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "pushed": result["pushed"],
            "issue_keys": [item["issue_key"] for item in result["issues"]],
        },
    )
    return result


@router.post("/reports/excel")
def export_excel(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Response:
    container = get_container()
    bundle = report_service.build_report_bundle(
        session, project_id=project_id, actor_role=user.role.value, cipher=container.cipher
    )
    data = container.report_exporter.export(bundle)
    container.audit.log(
        "report.exported",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "exporter": container.report_exporter.exporter_name,
            "assets": len(bundle.assets),
            "flows": len(bundle.flows),
            "findings": len(bundle.findings),
            "questions": len(bundle.questions),
            "unmapped": len(bundle.unmapped),
            "verifications": len(bundle.verifications),
        },
    )
    filename = f"sac-tm-{project_id}.{container.report_exporter.file_extension}"
    return Response(
        content=data,
        media_type=container.report_exporter.content_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
