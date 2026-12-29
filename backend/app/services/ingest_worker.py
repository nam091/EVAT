from __future__ import annotations

import logging
import shutil
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.container import get_container
from app.core.db import get_session_factory, set_rls_context
from app.models import Finding, FindingAffectedAsset, IngestJob, Project, UnmappedVaQueue
from app.services import va_service
from app.services.ingestion_service import asset_to_engine_dict, load_project_assets

logger = logging.getLogger("sac.ingest")

BATCH_SIZE = 500

_executor: ThreadPoolExecutor | None = None
_executor_lock = threading.Lock()
_cancel_events: dict[str, threading.Event] = {}
_job_contexts: dict[str, dict[str, Any]] = {}


class IngestCancelled(Exception):
    pass


@dataclass
class _JobState:
    records_processed: int = 0
    findings_created: int = 0
    findings_updated: int = 0
    compliance_processed: int = 0
    unmapped_groups: int = 0
    evidence_flags_updated: set[str] = field(default_factory=set)
    unmapped_acc: dict[str, dict[str, Any]] = field(default_factory=dict)

    def audit_metadata(self) -> dict[str, Any]:
        return {
            "records_processed": self.records_processed,
            "findings_created": self.findings_created,
            "findings_updated": self.findings_updated,
            "compliance_processed": self.compliance_processed,
            "unmapped_groups": self.unmapped_groups,
            "evidence_flags_updated": sorted(self.evidence_flags_updated),
        }


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _get_executor() -> ThreadPoolExecutor:
    global _executor
    with _executor_lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sac-va-ingest")
        return _executor


def submit_va_job(
    *,
    job_id: str,
    tenant_id: str,
    project_id: str,
    created_by: str,
    role: str,
    temp_dir: str,
    files: list[dict[str, Any]],
    ownership_rules: dict[str, Any] | None = None,
) -> None:
    key = str(job_id)
    event = threading.Event()
    _cancel_events[key] = event
    _job_contexts[key] = {
        "job_id": UUID(key),
        "tenant_id": tenant_id,
        "project_id": UUID(str(project_id)),
        "subject": created_by,
        "role": role if role in ("VA_LEAD", "VA_ENGINEER") else "VA_ENGINEER",
        "temp_dir": temp_dir,
        "files": files,
        "ownership_rules": ownership_rules,
    }
    try:
        _get_executor().submit(_run_va_job, key)
    except Exception:
        _cancel_events.pop(key, None)
        _job_contexts.pop(key, None)
        raise


def request_cancel(job_id: str) -> bool:
    event = _cancel_events.get(str(job_id))
    if event is None:
        return False
    event.set()
    return True


@contextmanager
def _job_tx(session: Session, ctx: dict[str, Any]) -> Iterator[Session]:
    with session.begin():
        set_rls_context(
            session,
            tenant_id=ctx["tenant_id"],
            role=ctx["role"],
            project_scope=str(ctx["project_id"]),
            subject=ctx["subject"],
        )
        yield session


def _audit(
    event_type: str,
    ctx: dict[str, Any],
    *,
    metadata: dict[str, Any] | None = None,
    outcome: str = "SUCCESS",
) -> None:
    try:
        get_container().audit.log(
            event_type,
            project_id=ctx["project_id"],
            resource_type="ingest_job",
            resource_id=ctx["job_id"],
            actor_subject=ctx["subject"],
            actor_role=ctx["role"],
            tenant_id=ctx["tenant_id"],
            outcome=outcome,
            metadata=metadata or {},
        )
    except Exception:  # pragma: no cover - audit outage must not mask job result
        logger.exception("Failed to audit %s for ingest job %s", event_type, ctx["job_id"])


def _job_status(session: Session, job_id: UUID) -> str | None:
    return session.execute(select(IngestJob.status).where(IngestJob.job_id == job_id)).scalar_one_or_none()


def _cancel_requested(session: Session, ctx: dict[str, Any], event: threading.Event) -> bool:
    if event.is_set():
        return True
    try:
        with _job_tx(session, ctx) as tx:
            status = _job_status(tx, ctx["job_id"])
        return status == "CANCELLING"
    except Exception:
        logger.exception("Failed to check cancel status for ingest job %s", ctx["job_id"])
        return event.is_set()


def _process_batch_and_progress(
    session: Session,
    ctx: dict[str, Any],
    state: _JobState,
    batch: list[Any],
    *,
    assets_by_key: dict[str, Any],
    assets_engine: dict[str, dict[str, Any]],
    k8s_result: dict[str, Any],
    existing_findings: dict[str, Finding],
    existing_links: dict[UUID, set[UUID]],
    existing_queue: dict[str, UnmappedVaQueue],
    event: threading.Event,
) -> None:
    with _job_tx(session, ctx) as tx:
        if event.is_set() or _job_status(tx, ctx["job_id"]) == "CANCELLING":
            raise IngestCancelled()
        result = va_service.process_va_batch(
            tx,
            tenant_id=ctx["tenant_id"],
            project_id=ctx["project_id"],
            records=batch,
            assets_by_key=assets_by_key,
            assets_engine=assets_engine,
            k8s_result=k8s_result,
            ownership_rules=ctx["ownership_rules"],
            existing_findings=existing_findings,
            existing_links=existing_links,
            unmapped_acc=state.unmapped_acc,
            existing_queue=existing_queue,
        )
        state.records_processed += len(batch)
        state.findings_created += int(result["findings"]["created"])
        state.findings_updated += int(result["findings"]["updated"])
        state.compliance_processed += int(result["compliance_processed"])
        state.unmapped_groups = len(state.unmapped_acc)
        state.evidence_flags_updated.update(result["evidence_flags_updated"])
        job = tx.get(IngestJob, ctx["job_id"])
        if job is None:
            raise RuntimeError("Ingest job not found")
        job.records_processed = state.records_processed
        job.findings_created = state.findings_created
        job.findings_updated = state.findings_updated
        job.compliance_processed = state.compliance_processed
        job.unmapped_groups = state.unmapped_groups
        job.updated_at = _now()
        tx.flush()


def _execute_job(session: Session, ctx: dict[str, Any], event: threading.Event) -> None:
    job_id: UUID = ctx["job_id"]
    cancelled_at_start = False
    with _job_tx(session, ctx) as tx:
        job = tx.get(IngestJob, job_id)
        if job is None:
            raise RuntimeError("Ingest job not found")
        if event.is_set() or job.status == "CANCELLING":
            job.status = "CANCELLED"
            job.current_file = None
            job.finished_at = _now()
            job.updated_at = _now()
            tx.flush()
            cancelled_at_start = True
        else:
            job.status = "RUNNING"
            job.updated_at = _now()
            tx.flush()
    if cancelled_at_start:
        _audit("va.ingest_cancelled", ctx, metadata={"files_done": 0, "records_processed": 0})
        return

    with _job_tx(session, ctx) as tx:
        project = tx.get(Project, ctx["project_id"])
        assets_by_key = load_project_assets(tx, ctx["project_id"])
        assets_engine = {ak: asset_to_engine_dict(asset) for ak, asset in assets_by_key.items()}
        k8s_result = va_service._k8s_result_for_va(project, assets_engine, ctx["ownership_rules"])
        existing_findings: dict[str, Finding] = {
            finding.fingerprint: finding
            for finding in tx.scalars(select(Finding).where(Finding.project_id == ctx["project_id"])).all()
        }
        existing_links: dict[UUID, set[UUID]] = {}
        for finding_id, asset_id in tx.execute(
            select(FindingAffectedAsset.finding_id, FindingAffectedAsset.asset_id).where(
                FindingAffectedAsset.project_id == ctx["project_id"]
            )
        ).all():
            existing_links.setdefault(finding_id, set()).add(asset_id)
        existing_queue = {
            row.unmapped_target: row
            for row in tx.scalars(select(UnmappedVaQueue).where(UnmappedVaQueue.project_id == ctx["project_id"])).all()
        }

    state = _JobState()
    ingestor = get_container().va_ingestor
    files = ctx["files"]
    for index, file_info in enumerate(files):
        if _cancel_requested(session, ctx, event):
            raise IngestCancelled()
        with _job_tx(session, ctx) as tx:
            job = tx.get(IngestJob, job_id)
            if job is None:
                raise RuntimeError("Ingest job not found")
            job.current_file = str(file_info["name"])
            job.updated_at = _now()
            tx.flush()
        path = Path(ctx["temp_dir"]) / str(file_info["path"])
        batch: list[Any] = []
        with path.open("rb") as handle:
            for record in ingestor.iter_stream(handle):
                if event.is_set():
                    raise IngestCancelled()
                batch.append(record)
                if len(batch) >= BATCH_SIZE:
                    _process_batch_and_progress(
                        session,
                        ctx,
                        state,
                        batch,
                        assets_by_key=assets_by_key,
                        assets_engine=assets_engine,
                        k8s_result=k8s_result,
                        existing_findings=existing_findings,
                        existing_links=existing_links,
                        existing_queue=existing_queue,
                        event=event,
                    )
                    batch = []
                    if event.is_set():
                        raise IngestCancelled()
        if batch:
            _process_batch_and_progress(
                session,
                ctx,
                state,
                batch,
                assets_by_key=assets_by_key,
                assets_engine=assets_engine,
                k8s_result=k8s_result,
                existing_findings=existing_findings,
                existing_links=existing_links,
                existing_queue=existing_queue,
                event=event,
            )
        with _job_tx(session, ctx) as tx:
            job = tx.get(IngestJob, job_id)
            if job is None:
                raise RuntimeError("Ingest job not found")
            job.files_done = index + 1
            job.current_file = None
            job.updated_at = _now()
            tx.flush()

    cancelled = False
    with _job_tx(session, ctx) as tx:
        job = tx.get(IngestJob, job_id)
        if job is None:
            raise RuntimeError("Ingest job not found")
        if event.is_set() or job.status == "CANCELLING":
            job.status = "CANCELLED"
            cancelled = True
        else:
            job.status = "COMPLETED"
            job.files_done = len(files)
        job.current_file = None
        job.finished_at = _now()
        job.updated_at = _now()
        tx.flush()
    _audit("va.ingest_cancelled" if cancelled else "va.ingest_completed", ctx, metadata=state.audit_metadata())


def _finalize_cancelled(session: Session, ctx: dict[str, Any]) -> None:
    metadata: dict[str, Any] = {}
    try:
        session.rollback()
        with _job_tx(session, ctx) as tx:
            job = tx.get(IngestJob, ctx["job_id"])
            if job is not None:
                job.status = "CANCELLED"
                job.current_file = None
                job.finished_at = _now()
                job.updated_at = _now()
                tx.flush()
                metadata = {
                    "files_done": job.files_done,
                    "records_processed": job.records_processed,
                    "findings_created": job.findings_created,
                    "findings_updated": job.findings_updated,
                    "compliance_processed": job.compliance_processed,
                    "unmapped_groups": job.unmapped_groups,
                }
        _audit("va.ingest_cancelled", ctx, metadata=metadata)
    except Exception:  # pragma: no cover - best effort finalization
        logger.exception("Failed to finalize cancelled ingest job %s", ctx["job_id"])


def _finalize_failed(session: Session, ctx: dict[str, Any], exc: Exception) -> None:
    metadata: dict[str, Any] = {}
    try:
        session.rollback()
        with _job_tx(session, ctx) as tx:
            job = tx.get(IngestJob, ctx["job_id"])
            if job is not None:
                job.status = "FAILED"
                job.error_message = str(exc)[:2000]
                job.current_file = None
                job.finished_at = _now()
                job.updated_at = _now()
                tx.flush()
                metadata = {
                    "files_done": job.files_done,
                    "records_processed": job.records_processed,
                    "findings_created": job.findings_created,
                    "findings_updated": job.findings_updated,
                    "compliance_processed": job.compliance_processed,
                    "unmapped_groups": job.unmapped_groups,
                    "error_type": type(exc).__name__,
                    "error_message": str(exc)[:200],
                }
        _audit("va.ingest_failed", ctx, metadata=metadata, outcome="FAILED")
    except Exception:  # pragma: no cover - best effort finalization
        logger.exception("Failed to finalize failed ingest job %s", ctx["job_id"])


def _run_va_job(job_id_str: str) -> None:
    ctx = _job_contexts.get(job_id_str)
    event = _cancel_events.get(job_id_str) or threading.Event()
    if ctx is None:
        logger.error("Missing context for ingest job %s", job_id_str)
        return
    temp_dir = Path(ctx["temp_dir"])
    session = get_session_factory()()
    try:
        _execute_job(session, ctx, event)
    except IngestCancelled:
        _finalize_cancelled(session, ctx)
    except Exception as exc:
        logger.exception("VA ingest job %s failed", job_id_str)
        _finalize_failed(session, ctx, exc)
    finally:
        try:
            session.close()
        except Exception:  # pragma: no cover
            pass
        shutil.rmtree(temp_dir, ignore_errors=True)
        _cancel_events.pop(job_id_str, None)
        _job_contexts.pop(job_id_str, None)
