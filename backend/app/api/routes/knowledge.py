from __future__ import annotations

from fastapi import APIRouter, Depends, File, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import get_session, require_admin
from app.models import User
from app.services import knowledge_service

router = APIRouter(prefix="/admin/knowledge", tags=["knowledge"])


@router.get("")
def get_knowledge(admin: User = Depends(require_admin), session: Session = Depends(get_session)):
    return knowledge_service.get_knowledge_state(session, admin)


@router.post("/cve-cwe")
async def upload_cve_cwe(file: UploadFile = File(...), admin: User = Depends(require_admin), session: Session = Depends(get_session)):
    data = await file.read()
    return knowledge_service.upload_cve_cwe_override(session, admin, file.filename or "cve_cwe.json", data)


@router.delete("/cve-cwe")
def reset_cve_cwe(admin: User = Depends(require_admin), session: Session = Depends(get_session)):
    return knowledge_service.delete_cve_cwe_override(session, admin)
