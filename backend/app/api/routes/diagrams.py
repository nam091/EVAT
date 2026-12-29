from __future__ import annotations

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.crypto import PayloadDecryptionError
from app.core.rbac import READ_ROLES, WRITE_ROLES
from app.core.security import AuthenticatedUser
from app.engines.drawio_linter import lint_drawio
from app.models import Asset, Diagram, Flow
from app.schemas.diagram import DiagramDetailOut, DiagramLintRequest, DiagramOut, DiagramUpload

router = APIRouter(prefix="/projects/{project_id}/diagrams", tags=["diagrams"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)


def _registry(session: Session, project_id: UUID) -> tuple[dict[str, Asset], dict[str, Flow]]:
    assets_by_key = {
        a.asset_key: a
        for a in session.scalars(select(Asset).where(Asset.project_id == project_id)).all()
    }
    flows_by_key = {
        f.flow_key: f
        for f in session.scalars(select(Flow).where(Flow.project_id == project_id)).all()
    }
    return assets_by_key, flows_by_key


@router.get("", response_model=list[DiagramOut])
def list_diagrams(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[Diagram]:
    return list(
        session.scalars(select(Diagram).where(Diagram.project_id == project_id).order_by(Diagram.version.desc())).all()
    )


@router.post("/lint")
def lint_diagram(
    payload: DiagramLintRequest,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    assets_by_key, flows_by_key = _registry(session, project_id)
    result = lint_drawio(payload.dfd_xml.encode("utf-8"), assets_by_key, flows_by_key)
    get_container().audit.log(
        "diagram.linted",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={"ok": result.ok, "error_codes": [e.code for e in result.errors]},
    )
    return result.as_dict()


@router.post("", response_model=DiagramOut, status_code=status.HTTP_201_CREATED)
def upload_diagram(
    payload: DiagramUpload,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Diagram:
    container = get_container()
    assets_by_key, flows_by_key = _registry(session, project_id)
    lint = lint_drawio(payload.dfd_xml.encode("utf-8"), assets_by_key, flows_by_key)
    if not lint.ok:
        container.audit.log(
            "diagram.lint_failed",
            user=user,
            project_id=project_id,
            resource_type="project",
            resource_id=project_id,
            outcome="DENIED",
            metadata={"error_codes": [e.code for e in lint.errors]},
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "message": "Draw.io diagram failed lint",
                "errors": [e.as_dict() for e in lint.errors],
                "warnings": lint.warnings,
            },
        )
    if payload.version is None:
        current_max = session.scalar(select(func.max(Diagram.version)).where(Diagram.project_id == project_id))
        version = (current_max or 0) + 1
    else:
        version = payload.version
    diagram_id = uuid4()
    plaintext = payload.dfd_xml.encode("utf-8")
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
    try:
        session.flush()
    except IntegrityError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Diagram version already exists") from exc
    container.audit.log(
        "diagram.uploaded",
        user=user,
        project_id=project_id,
        resource_type="diagram",
        resource_id=diagram_id,
        metadata={"version": version, "size_bytes": len(plaintext), "warnings": len(lint.warnings)},
    )
    return diagram


@router.get("/{diagram_id}", response_model=DiagramDetailOut)
def get_diagram(
    diagram_id: UUID,
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> DiagramDetailOut:
    diagram = session.get(Diagram, diagram_id)
    if diagram is None or diagram.project_id != project_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Diagram not found")
    container = get_container()
    try:
        plaintext = container.cipher.decrypt_column(
            diagram.dfd_xml_enc,
            diagram.dek_wrapped,
            table="diagrams",
            column="dfd_xml_enc",
            tenant_id=diagram.tenant_id,
            project_id=str(diagram.project_id),
            row_id=str(diagram.diagram_id),
            actor_role=user.role.value,
        )
    except PayloadDecryptionError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Diagram payload failed integrity check") from exc
    return DiagramDetailOut(
        diagram_id=diagram.diagram_id,
        project_id=diagram.project_id,
        version=diagram.version,
        uploaded_by=diagram.uploaded_by,
        created_at=diagram.created_at,
        dfd_xml=plaintext.decode("utf-8"),
    )
