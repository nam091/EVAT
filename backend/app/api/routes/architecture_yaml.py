from __future__ import annotations

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile as StarletteUploadFile

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.rbac import READ_ROLES, WRITE_ROLES
from app.core.security import AuthenticatedUser
from app.models import Diagram
from app.services.architecture_yaml_service import (
    ArchitectureYamlTooLarge,
    MAX_YAML_BYTES,
    export_architecture_yaml,
    import_architecture_yaml,
    parse_architecture_yaml,
    template_architecture_yaml,
)

router = APIRouter(prefix="/projects/{project_id}/architecture", tags=["architecture-yaml"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)


def _persist_imported_diagram(
    session: Session,
    *,
    container,
    user: AuthenticatedUser,
    project_id: UUID,
    diagram_xml: str,
) -> Diagram:
    current_max = session.scalar(select(func.max(Diagram.version)).where(Diagram.project_id == project_id))
    version = (current_max or 0) + 1
    diagram_id = uuid4()
    plaintext = diagram_xml.encode("utf-8")
    encrypted = container.cipher.encrypt(
        plaintext,
        table="diagrams",
        column="dfd_xml_enc",
        tenant_id=user.tenant_id,
        project_id=str(project_id),
        row_id=str(diagram_id),
        actor_role=user.role.value,
    )
    diagram = Diagram(
        diagram_id=diagram_id,
        tenant_id=user.tenant_id,
        project_id=project_id,
        version=version,
        dfd_xml_enc=encrypted.ciphertext,
        dek_wrapped=encrypted.dek_wrapped,
        uploaded_by=user.subject,
    )
    session.add(diagram)
    session.flush()
    return diagram


@router.post("/import-yaml")
async def import_yaml(
    request: Request,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    content_type = (request.headers.get("content-type") or "").lower()
    filename = ""
    mode = request.query_params.get("mode", "merge")
    if content_type.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file") or form.get("yaml") or form.get("files")
        if not isinstance(upload, StarletteUploadFile):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Multipart import requires a 'file' field containing .yaml/.yml",
            )
        filename = upload.filename or ""
        if filename and not filename.lower().endswith((".yaml", ".yml")):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Architecture YAML file must end with .yaml or .yml",
            )
        raw = await upload.read(MAX_YAML_BYTES + 1)
        await upload.close()
        form_mode = form.get("mode")
        if isinstance(form_mode, str) and form_mode.strip():
            mode = form_mode.strip()
    else:
        raw = await request.body()
    if not raw:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Architecture YAML body is empty")
    container = get_container()
    try:
        payload = parse_architecture_yaml(raw)
        result = import_architecture_yaml(
            session,
            tenant_id=user.tenant_id,
            project_id=project_id,
            payload=payload,
            mode=mode,
        )
        diagram = _persist_imported_diagram(
            session,
            container=container,
            user=user,
            project_id=project_id,
            diagram_xml=result["diagram_xml"],
        )
        result["diagram_id"] = str(diagram.diagram_id)
        result["diagram_version"] = diagram.version
    except ArchitectureYamlTooLarge as exc:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Architecture YAML conflicts with existing assets/flows or violates constraints",
        ) from exc
    container.audit.log(
        "architecture.yaml_imported",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "mode": result["mode"],
            "filename": filename,
            "assets_created": result["assets_created"],
            "assets_updated": result["assets_updated"],
            "flows_created": result["flows_created"],
            "flows_updated": result["flows_updated"],
            "assets_total": result["assets_total"],
            "flows_total": result["flows_total"],
            "diagram_id": result["diagram_id"],
            "diagram_version": result["diagram_version"],
        },
    )
    container.audit.log(
        "diagram.uploaded",
        user=user,
        project_id=project_id,
        resource_type="diagram",
        resource_id=result["diagram_id"],
        metadata={
            "version": result["diagram_version"],
            "size_bytes": len(result["diagram_xml"].encode("utf-8")),
            "source": "architecture_yaml_import",
        },
    )
    return result


@router.get("/export-yaml")
def export_yaml(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Response:
    content = export_architecture_yaml(session, project_id)
    return Response(
        content=content,
        media_type="application/yaml; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="architecture.yaml"'},
    )


@router.get("/template-yaml")
def template_yaml(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Response:
    content = template_architecture_yaml()
    return Response(
        content=content,
        media_type="application/yaml; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="architecture-template.yaml"'},
    )
