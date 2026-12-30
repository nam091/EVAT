from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse

from app.api.deps import require_project_reader
from app.models import User

router = APIRouter(prefix="/architecture", tags=["architecture"])
_KNOWLEDGE_DIR = Path(__file__).resolve().parents[2] / "knowledge"


@router.get("/sample")
def architecture_sample(user: User = Depends(require_project_reader)):
    content = (_KNOWLEDGE_DIR / "evat-arch-v1.sample.yaml").read_text(encoding="utf-8")
    return PlainTextResponse(
        content,
        media_type="application/yaml; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="evat-arch-v1-sample.yaml"'},
    )


@router.get("/extraction-prompt")
def architecture_extraction_prompt(user: User = Depends(require_project_reader)):
    content = (_KNOWLEDGE_DIR / "evat-arch-v1.extraction-prompt.txt").read_text(encoding="utf-8")
    return PlainTextResponse(content, media_type="text/plain; charset=utf-8")
