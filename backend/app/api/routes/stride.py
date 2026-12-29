from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_project_reader, require_project_writer
from app.core.config import get_settings
from app.core.errors import fail
from app.models import Project, User
from app.services import project_service, settings_service, stride_service
from app.services.audit_service import write_audit

router = APIRouter(prefix="/projects/{project_id}/stride", tags=["stride"])


def _project(session: Session, project_id: str) -> Project:
    return project_service.get_project_or_404(session, parse_uuid(project_id, "dự án"))


class StrideNotePayload(BaseModel):
    target_type: str
    target_key: str
    stride_category: str
    manual_note: str = ""
    manual_result: str | None = None


class AdvisoryPayload(BaseModel):
    target_type: str
    target_key: str
    stride_category: str
    question: str | None = None


@router.get("")
def get_matrix(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    return stride_service.build_stride_matrix(session, project)


@router.put("/notes")
def save_note(
    project_id: str,
    payload: StrideNotePayload,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return stride_service.save_stride_note(session, project, user, payload.model_dump())


@router.post("/advisory")
def ai_advisory(
    project_id: str,
    payload: AdvisoryPayload,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    flags = settings_service.get_flags(session)
    if not flags["enable_ai_advisory"]:
        raise fail(403, "AI_ADVISORY_DISABLED", "AI Advisory đang tắt (EVAT_ENABLE_AI_ADVISORY=false).")
    settings = get_settings()
    if not settings.ai_endpoint:
        raise fail(422, "AI_NOT_CONFIGURED", "Chưa cấu hình endpoint LLM nội bộ/ZDR (EVAT_AI_ENDPOINT).")
    matrix = stride_service.build_stride_matrix(session, project)
    row = next((r for r in matrix["rows"] if r["target_type"] == payload.target_type and r["target_key"] == payload.target_key), None)
    if row is None:
        raise fail(404, "STRIDE_TARGET_NOT_FOUND", "Không tìm thấy đối tượng STRIDE.")
    cell = row["cells"].get(payload.stride_category.upper())
    if cell is None:
        raise fail(422, "INVALID_STRIDE_CATEGORY", "Hạng mục STRIDE không hợp lệ.")
    prompt_lines = [
        "Bạn là trợ lý gợi ý câu hỏi kiểm tra STRIDE cho kỹ sư VA. Không kết luận an toàn, chỉ đặt câu hỏi và nháp khuyến nghị.",
        f"Thành phần: {row['label']} ({row['kind']}), trust boundary: {row['trust_boundary']}",
        f"Hạng mục: {payload.stride_category.upper()}",
        "Câu hỏi gợi ý có sẵn: " + " | ".join(cell["guided_prompts"]),
        "Bằng chứng tự động: " + ", ".join(a["title"] for a in cell["auto"][:5]),
    ]
    if payload.question:
        prompt_lines.append("Câu hỏi bổ sung của kỹ sư: " + payload.question[:500])
    import httpx

    try:
        response = httpx.post(
            settings.ai_endpoint,
            headers={"Authorization": f"Bearer {settings.ai_api_key}"} if settings.ai_api_key else {},
            json={
                "model": settings.ai_model or "internal",
                "messages": [{"role": "user", "content": "\n".join(prompt_lines)}],
                "temperature": 0.1,
                "max_tokens": 400,
            },
            timeout=settings.ai_timeout_seconds,
        )
        response.raise_for_status()
        data = response.json()
        text = ""
        if isinstance(data.get("choices"), list) and data["choices"]:
            text = str((data["choices"][0].get("message") or {}).get("content") or "")
        elif isinstance(data.get("content"), str):
            text = data["content"]
        if not text.strip():
            raise ValueError("empty response")
    except Exception as exc:  # noqa: BLE001
        raise fail(502, "AI_GATEWAY_ERROR", "Không gọi được endpoint LLM nội bộ.") from exc
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="ai.advisory_generated",
        target_type="stride",
        target_id=f"{payload.target_type}:{payload.target_key}:{payload.stride_category}",
        detail={"verification_status": "UNVERIFIED", "model": settings.ai_model},
    )
    return {
        "advisory": text.strip(),
        "verification_status": "UNVERIFIED",
        "model": settings.ai_model,
        "notice": "Đầu ra AI chỉ mang tính gợi ý và bắt buộc ở trạng thái UNVERIFIED cho tới khi kỹ sư kiểm chứng.",
    }
