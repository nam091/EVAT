from __future__ import annotations

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.rbac import FLOW_VERIFY_FIELDS, READ_ROLES, WRITE_ROLES, Role, can_answer_flow_questions
from app.core.security import AuthenticatedUser
from app.models import Flow
from app.schemas.flow import FlowCreate, FlowOut, FlowUpdate, FlowVerificationUpdate

router = APIRouter(prefix="/projects/{project_id}/flows", tags=["flows"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)
_verifier = require_roles(*WRITE_ROLES, Role.DEV_INFRA)


def _split_flow_key(flow_key: str) -> tuple[str, str]:
    left, _, _proto = flow_key.partition(":")
    source, _, target = left.partition("->")
    return source, target


@router.get("", response_model=list[FlowOut])
def list_flows(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[Flow]:
    return list(session.scalars(select(Flow).where(Flow.project_id == project_id).order_by(Flow.flow_key)).all())


@router.post("", response_model=FlowOut, status_code=status.HTTP_201_CREATED)
def create_flow(
    payload: FlowCreate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Flow:
    source, target = _split_flow_key(payload.flow_key)
    flow = Flow(
        flow_id=uuid4(),
        tenant_id=user.tenant_id,
        project_id=project_id,
        flow_key=payload.flow_key,
        source_asset_key=source,
        target_asset_key=target,
        **payload.model_dump(exclude={"flow_key"}),
    )
    session.add(flow)
    try:
        session.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Flow key already exists, endpoint assets are missing, or payload is invalid",
        ) from exc
    get_container().audit.log(
        "flow.created",
        user=user,
        project_id=project_id,
        resource_type="flow",
        resource_id=flow.flow_id,
        metadata={"flow_key": flow.flow_key, "auth_mode": flow.auth_mode, "op_type": flow.op_type},
    )
    return flow


@router.patch("/{flow_id}", response_model=FlowOut)
def update_flow(
    flow_id: UUID,
    payload: FlowUpdate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Flow:
    flow = session.get(Flow, flow_id)
    if flow is None or flow.project_id != project_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flow not found")
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(flow, field, value)
    session.flush()
    get_container().audit.log(
        "flow.updated",
        user=user,
        project_id=project_id,
        resource_type="flow",
        resource_id=flow.flow_id,
        metadata={"flow_key": flow.flow_key, "fields": sorted(changes.keys())},
    )
    return flow


@router.patch("/{flow_id}/verification", response_model=FlowOut)
def answer_flow_verification(
    flow_id: UUID,
    payload: FlowVerificationUpdate,
    user: AuthenticatedUser = Depends(_verifier),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Flow:
    if not can_answer_flow_questions(user.role):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Role cannot answer flow verification questions")
    flow = session.get(Flow, flow_id)
    if flow is None or flow.project_id != project_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flow not found")
    changes = {k: v for k, v in payload.model_dump(exclude_unset=True).items() if k in FLOW_VERIFY_FIELDS and v is not None}
    if not changes:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="No verification field provided")
    for field, value in changes.items():
        setattr(flow, field, value)
    session.flush()
    get_container().audit.log(
        "flow.verification_answered",
        user=user,
        project_id=project_id,
        resource_type="flow",
        resource_id=flow.flow_id,
        metadata={"flow_key": flow.flow_key, "fields": sorted(changes.keys())},
    )
    return flow
