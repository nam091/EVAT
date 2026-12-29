from __future__ import annotations

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.rbac import READ_ROLES, WRITE_ROLES
from app.core.security import AuthenticatedUser
from app.models import Asset
from app.schemas.asset import AssetCreate, AssetOut, AssetUpdate
from app.services.evidence_service import (
    apply_manual_flags,
    initialize_manual_sources,
    preserve_sources_on_selector_edit,
)

router = APIRouter(prefix="/projects/{project_id}/assets", tags=["assets"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)


@router.get("", response_model=list[AssetOut])
def list_assets(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[Asset]:
    return list(session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all())


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Asset:
    asset = Asset(
        asset_id=uuid4(),
        tenant_id=user.tenant_id,
        project_id=project_id,
        asset_key=payload.asset_key,
        owner_team=payload.owner_team,
        zone=payload.zone,
        selectors=initialize_manual_sources(payload.selectors, payload.exposure_flags),
        exposure_flags=payload.exposure_flags,
        lifecycle_status=payload.lifecycle_status,
    )
    session.add(asset)
    try:
        session.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Asset key already exists in project or payload is invalid",
        ) from exc
    get_container().audit.log(
        "asset.created",
        user=user,
        project_id=project_id,
        resource_type="asset",
        resource_id=asset.asset_id,
        metadata={"asset_key": asset.asset_key, "owner_team": asset.owner_team, "zone": asset.zone},
    )
    return asset


@router.patch("/{asset_id}", response_model=AssetOut)
def update_asset(
    asset_id: UUID,
    payload: AssetUpdate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Asset:
    asset = session.get(Asset, asset_id)
    if asset is None or asset.project_id != project_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    changes = payload.model_dump(exclude_unset=True)
    changed_fields = sorted(changes.keys())
    old_selectors = asset.selectors
    if "selectors" in changes:
        asset.selectors = preserve_sources_on_selector_edit(old_selectors, changes.pop("selectors"))
    if "exposure_flags" in changes:
        apply_manual_flags(asset, changes.pop("exposure_flags"))
    for field, value in changes.items():
        setattr(asset, field, value)
    try:
        session.flush()
    except IntegrityError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid asset payload") from exc
    get_container().audit.log(
        "asset.updated",
        user=user,
        project_id=project_id,
        resource_type="asset",
        resource_id=asset.asset_id,
        metadata={"asset_key": asset.asset_key, "fields": changed_fields},
    )
    return asset
