from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.rbac import READ_ROLES, WRITE_ROLES, Role
from app.core.security import AuthenticatedUser
from app.models import Project, ProjectMembership
from app.schemas.member import MemberAdd, MemberOut
from app.schemas.project import ProjectCreate, ProjectOut, ProjectUpdate

router = APIRouter(prefix="/projects", tags=["projects"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)
_lead = require_roles(Role.VA_LEAD)


@router.get("", response_model=list[ProjectOut])
def list_projects(
    user: AuthenticatedUser = Depends(_reader),
    session: Session = Depends(get_db),
) -> list[Project]:
    return list(session.scalars(select(Project).order_by(Project.created_at.desc())).all())


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    user: AuthenticatedUser = Depends(_writer),
    session: Session = Depends(get_db),
) -> ProjectOut:
    if user.role != Role.VA_LEAD and (payload.ai_policy != "DISABLED" or payload.glossary_terms):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only VA_LEAD can set project ai_policy or glossary_terms",
        )
    # Core INSERT without RETURNING: the new project is not yet in the caller's project allowlist,
    # so a RETURNING clause would be filtered by the projects SELECT policy.
    project_id = uuid4()
    now = datetime.now(timezone.utc)
    session.execute(
        insert(Project).values(
            project_id=project_id,
            tenant_id=user.tenant_id,
            name=payload.name,
            ai_policy=payload.ai_policy,
            glossary_terms=payload.glossary_terms,
            created_at=now,
            updated_at=now,
        )
    )
    # DB-backed membership: the creator can operate on the project immediately (same JWT),
    # without widening the token allowlist or weakening cross-tenant RLS.
    session.execute(
        insert(ProjectMembership).values(
            project_id=project_id,
            user_subject=user.subject,
            tenant_id=user.tenant_id,
            role=user.role.value,
            granted_by=user.subject,
            created_at=now,
        )
    )
    container = get_container()
    container.audit.log(
        "project.created",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={"ai_policy": payload.ai_policy},
    )
    container.audit.log(
        "project.member_added",
        user=user,
        project_id=project_id,
        resource_type="project_membership",
        resource_id=user.subject,
        metadata={"member_role": user.role.value, "creator": True},
    )
    return ProjectOut(
        project_id=project_id,
        tenant_id=user.tenant_id,
        name=payload.name,
        ai_policy=payload.ai_policy,
        glossary_terms=payload.glossary_terms,
        created_at=now,
        updated_at=now,
    )


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Project:
    project = session.get(Project, project_id)
    if project is None:  # pragma: no cover - get_scoped_project already verified visibility
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    return project


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    payload: ProjectUpdate,
    user: AuthenticatedUser = Depends(_lead),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Project:
    project = session.get(Project, project_id)
    if project is None:  # pragma: no cover
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(project, field, value)
    session.flush()
    get_container().audit.log(
        "project.updated",
        user=user,
        project_id=project.project_id,
        resource_type="project",
        resource_id=project.project_id,
        metadata={"fields": sorted(changes.keys())},
    )
    return project


@router.get("/{project_id}/members", response_model=list[MemberOut])
def list_members(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[ProjectMembership]:
    return list(
        session.scalars(
            select(ProjectMembership)
            .where(ProjectMembership.project_id == project_id)
            .order_by(ProjectMembership.user_subject)
        ).all()
    )


@router.post("/{project_id}/members", response_model=MemberOut, status_code=status.HTTP_201_CREATED)
def add_member(
    payload: MemberAdd,
    user: AuthenticatedUser = Depends(_lead),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> ProjectMembership:
    existing = session.get(ProjectMembership, (project_id, payload.user_subject))
    if existing is not None:
        existing.role = payload.role
        existing.granted_by = user.subject
        session.flush()
        membership = existing
    else:
        membership = ProjectMembership(
            project_id=project_id,
            user_subject=payload.user_subject,
            tenant_id=user.tenant_id,
            role=payload.role,
            granted_by=user.subject,
        )
        session.add(membership)
        session.flush()
    get_container().audit.log(
        "project.member_added",
        user=user,
        project_id=project_id,
        resource_type="project_membership",
        resource_id=payload.user_subject,
        metadata={"member_role": payload.role},
    )
    return membership


@router.delete("/{project_id}/members/{user_subject}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    user_subject: str,
    user: AuthenticatedUser = Depends(_lead),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
):
    result = session.execute(
        delete(ProjectMembership).where(
            ProjectMembership.project_id == project_id,
            ProjectMembership.user_subject == user_subject,
        )
    )
    if result.rowcount == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Membership not found")
    get_container().audit.log(
        "project.member_removed",
        user=user,
        project_id=project_id,
        resource_type="project_membership",
        resource_id=user_subject,
    )
