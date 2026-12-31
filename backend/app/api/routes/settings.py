from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_session
from app.models import User
from app.services import settings_service

router = APIRouter(prefix="/settings", tags=["settings"])


class AiSettingsUpdate(BaseModel):
    provider: str | None = None
    endpoint: str | None = None
    model: str | None = None
    api_key: str | None = None
    clear_api_key: bool | None = None
    timeout_seconds: float | None = None
    temperature: float | None = None
    max_tokens: int | None = None
    system_prompt: str | None = None
    reset_prompt: bool | None = None
    enable_ai_advisory: bool | None = None


@router.get("/ai")
def get_ai_settings(user: User = Depends(get_current_user), session: Session = Depends(get_session)):
    return {"ai": settings_service.get_ai_settings(session, user)}


@router.put("/ai")
def update_ai_settings(
    payload: AiSettingsUpdate,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    return {"ai": settings_service.update_ai_settings(session, user, payload.model_dump(exclude_unset=True))}
