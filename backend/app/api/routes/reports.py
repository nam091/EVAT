from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.rbac import READ_ROLES, WRITE_ROLES
from app.core.security import AuthenticatedUser
from app.services import kpi_service, report_service

router = APIRouter(prefix="/projects/{project_id}", tags=["reports"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)


@router.get("/kpi")
def get_kpi(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    return kpi_service.compute_kpi(session, project_id)


@router.get("/reports/word/preview")
def preview_word_report(
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    bundle = report_service.build_report_bundle(
        session, project_id=project_id, actor_role=user.role.value, cipher=container.cipher
    )
    return report_service.build_word_preview(bundle)


@router.post("/reports/word")
def export_word_report(
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Response:
    container = get_container()
    bundle = report_service.build_report_bundle(
        session, project_id=project_id, actor_role=user.role.value, cipher=container.cipher
    )
    data = container.word_exporter.export(bundle)
    container.audit.log(
        "report.word_exported",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "exporter": container.word_exporter.exporter_name,
            "assets": len(bundle.assets),
            "flows": len(bundle.flows),
            "findings": len(bundle.findings),
            "assumptions": len(bundle.assumptions),
            "snapshots": len(bundle.snapshots),
            "verifications": len(bundle.verifications),
        },
    )
    filename = f"sac-tm-{project_id}.{container.word_exporter.file_extension}"
    return Response(
        content=data,
        media_type=container.word_exporter.content_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/reports/tmbom")
def export_tmbom(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Response:
    container = get_container()
    bundle = report_service.build_report_bundle(
        session, project_id=project_id, actor_role=user.role.value, cipher=container.cipher
    )
    data = container.tmbom_exporter.export(bundle)
    container.audit.log(
        "report.tmbom_exported",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "exporter": container.tmbom_exporter.exporter_name,
            "assets": len(bundle.assets),
            "flows": len(bundle.flows),
            "findings": len(bundle.findings),
            "assumptions": len(bundle.assumptions),
            "snapshots": len(bundle.snapshots),
            "verifications": len(bundle.verifications),
        },
    )
    filename = f"sac-tm-{project_id}-tmbom.{container.tmbom_exporter.file_extension}"
    return Response(
        content=data,
        media_type=container.tmbom_exporter.content_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
