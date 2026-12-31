from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import ApiError
from app.core.rbac import Role, coerce_role
from app.models import AppSetting, User
from app.services.audit_service import write_audit

AI_PROVIDERS: tuple[str, ...] = ("internal", "openai_compatible", "azure_openai", "ollama", "zdr_gateway")

DEFAULT_AI_PROMPT = (
    "Bạn là trợ lý gợi ý câu hỏi kiểm tra STRIDE cho kỹ sư VA. Không kết luận an toàn, chỉ đặt câu hỏi và nháp khuyến nghị.\n"
    "Thành phần: {component} ({kind}), trust boundary: {trust_boundary}\n"
    "Hạng mục: {category}\n"
    "Câu hỏi gợi ý có sẵn: {guided_prompts}\n"
    "Bằng chứng tự động: {evidence}"
)


def _stored_ai_config(session: Session) -> dict[str, Any]:
    row = session.get(AppSetting, "ai_config")
    return dict(row.value) if row is not None and isinstance(row.value, dict) else {}


def get_ai_config(session: Session) -> dict[str, Any]:
    settings = get_settings()
    stored = _stored_ai_config(session)

    def pick(key: str, env_value: Any) -> Any:
        if key in stored and stored[key] is not None:
            return stored[key]
        return env_value

    return {
        "provider": str(stored.get("provider") or "internal"),
        "endpoint": str(pick("endpoint", settings.ai_endpoint) or "").strip(),
        "model": str(pick("model", settings.ai_model) or "").strip(),
        "api_key": str(pick("api_key", settings.ai_api_key) or "").strip(),
        "timeout_seconds": float(pick("timeout_seconds", settings.ai_timeout_seconds)),
        "temperature": float(pick("temperature", 0.1)),
        "max_tokens": int(pick("max_tokens", 400)),
        "system_prompt": str(pick("system_prompt", DEFAULT_AI_PROMPT) or DEFAULT_AI_PROMPT),
    }


def get_flags(session: Session) -> dict[str, Any]:
    settings = get_settings()
    stored = session.get(AppSetting, "feature_flags")
    value = stored.value if stored is not None and isinstance(stored.value, dict) else {}
    ai_config = _stored_ai_config(session)
    endpoint_configured = bool(
        (ai_config.get("endpoint") if "endpoint" in ai_config else settings.ai_endpoint)
    )
    return {
        "enable_cloud_iac": False,
        "enable_ai_advisory": bool(value.get("enable_ai_advisory", settings.enable_ai_advisory)),
        "ai_endpoint_configured": endpoint_configured,
    }


def set_flags(session: Session, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("enable_cloud_iac") is True:
        raise ApiError(422, "CLOUD_IAC_LOCKED", "Cloud / IaC nằm ngoài luồng VA-First; cổng EVAT_ENABLE_CLOUD_IAC được khóa ở false.")
    current = get_flags(session)
    ai_value = payload.get("enable_ai_advisory")
    new_value = bool(ai_value) if ai_value is not None else current["enable_ai_advisory"]
    row = session.get(AppSetting, "feature_flags")
    if row is None:
        row = AppSetting(key="feature_flags", value={"enable_ai_advisory": new_value}, updated_by=user.id)
        session.add(row)
    else:
        row.value = {"enable_ai_advisory": new_value}
        row.updated_by = user.id
    session.flush()
    return get_flags(session)


def get_ai_settings(session: Session, user: User) -> dict[str, Any]:
    config = get_ai_config(session)
    row = session.get(AppSetting, "ai_config")
    flags = get_flags(session)
    role = coerce_role(user.role)
    return {
        "provider": config["provider"],
        "endpoint": config["endpoint"],
        "model": config["model"],
        "api_key_configured": bool(config["api_key"]),
        "timeout_seconds": config["timeout_seconds"],
        "temperature": config["temperature"],
        "max_tokens": config["max_tokens"],
        "system_prompt": config["system_prompt"],
        "default_system_prompt": DEFAULT_AI_PROMPT,
        "enable_ai_advisory": flags["enable_ai_advisory"],
        "ai_endpoint_configured": flags["ai_endpoint_configured"],
        "can_edit": role in {Role.VA_LEAD, Role.PLATFORM_ADMIN},
        "providers": list(AI_PROVIDERS),
        "updated_at": row.updated_at.isoformat() if row is not None and row.updated_at else None,
        "updated_by": str(row.updated_by) if row is not None and row.updated_by else None,
    }


def _validate_endpoint(value: str) -> str:
    endpoint = value.strip()
    if not endpoint:
        return ""
    if len(endpoint) > 500:
        raise ApiError(422, "INVALID_AI_ENDPOINT", "Endpoint tối đa 500 ký tự.")
    parsed = urlparse(endpoint)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ApiError(422, "INVALID_AI_ENDPOINT", "Endpoint phải là URL http:// hoặc https:// hợp lệ.")
    if parsed.username or parsed.password:
        raise ApiError(422, "INVALID_AI_ENDPOINT", "Không nhúng thông tin đăng nhập trong URL endpoint.")
    return endpoint


def update_ai_settings(session: Session, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    role = coerce_role(user.role)
    if role not in {Role.VA_LEAD, Role.PLATFORM_ADMIN}:
        raise ApiError(403, "FORBIDDEN", "Chỉ Trưởng nhóm VA hoặc Quản trị nền tảng được cấu hình AI.")

    row = session.get(AppSetting, "ai_config")
    stored: dict[str, Any] = dict(row.value) if row is not None and isinstance(row.value, dict) else {}
    changed: list[str] = []

    if payload.get("provider") is not None:
        provider = str(payload["provider"]).strip()
        if provider not in AI_PROVIDERS:
            raise ApiError(422, "INVALID_AI_PROVIDER", "Nhà cung cấp AI không hợp lệ.")
        if stored.get("provider") != provider:
            changed.append("provider")
        stored["provider"] = provider

    if payload.get("endpoint") is not None:
        endpoint = _validate_endpoint(str(payload["endpoint"]))
        if stored.get("endpoint") != endpoint:
            changed.append("endpoint")
        stored["endpoint"] = endpoint

    if payload.get("model") is not None:
        model = str(payload["model"]).strip()
        if len(model) > 120:
            raise ApiError(422, "INVALID_AI_MODEL", "Model tối đa 120 ký tự.")
        if stored.get("model") != model:
            changed.append("model")
        stored["model"] = model

    if payload.get("clear_api_key") is True:
        if stored.get("api_key") != "":
            changed.append("api_key")
        stored["api_key"] = ""
    elif payload.get("api_key") is not None and str(payload["api_key"]).strip():
        api_key = str(payload["api_key"]).strip()
        if len(api_key) > 500:
            raise ApiError(422, "INVALID_AI_API_KEY", "API key tối đa 500 ký tự.")
        if stored.get("api_key") != api_key:
            changed.append("api_key")
        stored["api_key"] = api_key

    if payload.get("timeout_seconds") is not None:
        timeout = float(payload["timeout_seconds"])
        if not 1 <= timeout <= 120:
            raise ApiError(422, "INVALID_AI_TIMEOUT", "Timeout phải trong khoảng 1–120 giây.")
        if stored.get("timeout_seconds") != timeout:
            changed.append("timeout_seconds")
        stored["timeout_seconds"] = timeout

    if payload.get("temperature") is not None:
        temperature = float(payload["temperature"])
        if not 0 <= temperature <= 2:
            raise ApiError(422, "INVALID_AI_TEMPERATURE", "Temperature phải trong khoảng 0–2.")
        if stored.get("temperature") != temperature:
            changed.append("temperature")
        stored["temperature"] = temperature

    if payload.get("max_tokens") is not None:
        max_tokens = int(payload["max_tokens"])
        if not 50 <= max_tokens <= 4000:
            raise ApiError(422, "INVALID_AI_MAX_TOKENS", "Max tokens phải trong khoảng 50–4000.")
        if stored.get("max_tokens") != max_tokens:
            changed.append("max_tokens")
        stored["max_tokens"] = max_tokens

    if payload.get("reset_prompt") is True:
        if stored.get("system_prompt") != DEFAULT_AI_PROMPT:
            changed.append("system_prompt")
        stored["system_prompt"] = DEFAULT_AI_PROMPT
    elif payload.get("system_prompt") is not None:
        prompt = str(payload["system_prompt"]).strip()
        if not prompt:
            raise ApiError(422, "INVALID_AI_PROMPT", "Prompt không được để trống.")
        if len(prompt) > 4000:
            raise ApiError(422, "INVALID_AI_PROMPT", "Prompt tối đa 4000 ký tự.")
        if stored.get("system_prompt") != prompt:
            changed.append("system_prompt")
        stored["system_prompt"] = prompt

    settings = get_settings()
    effective_endpoint = stored["endpoint"] if "endpoint" in stored else settings.ai_endpoint
    enable_flag = payload.get("enable_ai_advisory")
    if enable_flag is True and not str(effective_endpoint or "").strip():
        raise ApiError(422, "AI_ENDPOINT_REQUIRED", "Cần nhập Endpoint trước khi bật AI Advisory.")

    if row is None:
        row = AppSetting(key="ai_config", value=stored, updated_by=user.id)
        session.add(row)
    else:
        row.value = stored
        row.updated_by = user.id

    if enable_flag is not None:
        current_flags = get_flags(session)
        if bool(enable_flag) != current_flags["enable_ai_advisory"]:
            changed.append("enable_ai_advisory")
        set_flags(session, user, {"enable_ai_advisory": bool(enable_flag)})

    session.flush()
    if changed:
        config = get_ai_config(session)
        write_audit(
            session,
            tenant_id=user.tenant_id,
            project_id=None,
            actor=user,
            action="settings.ai_updated",
            target_type="settings",
            target_id="ai",
            detail={
                "changed": sorted(set(changed)),
                "provider": config["provider"],
                "model": config["model"],
                "enable_ai_advisory": get_flags(session)["enable_ai_advisory"],
            },
        )
    return get_ai_settings(session, user)


def render_ai_prompt(template: str, context: dict[str, Any]) -> str:
    rendered = template or DEFAULT_AI_PROMPT
    for key, value in context.items():
        rendered = rendered.replace("{" + key + "}", str(value))
    return rendered
