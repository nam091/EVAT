from __future__ import annotations

from fastapi import APIRouter, Depends, File, UploadFile, Response
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_project_reader, require_project_writer
from app.core.config import get_settings
from app.core.errors import ApiError
from app.models import Project, User
from app.services import bundle_service, project_service

router = APIRouter(prefix="/projects", tags=["bundles"])


def _project(session: Session, project_id: str) -> Project:
    return project_service.get_project_or_404(session, parse_uuid(project_id, "dự án"))


@router.get("/{project_id}/bundle")
def export_bundle_route(
    project_id: str,
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    content, filename = bundle_service.export_bundle(session, project)
    return Response(
        content=content,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-EVAT-Bundle-Filename": filename,
        },
    )


@router.post("/import-bundle", status_code=201)
async def import_bundle_route(
    file: UploadFile = File(...),
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    limit = int(get_settings().max_upload_bytes)
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise ApiError(413, "BUNDLE_TOO_LARGE", "Tệp bundle vượt quá dung lượng cho phép.")
    return bundle_service.import_bundle(session, user, filename=file.filename or "upload.evat.zip", data=data)
