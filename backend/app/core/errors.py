from __future__ import annotations

from fastapi import HTTPException


class ApiError(Exception):
    def __init__(self, status_code: int, code: str, message: str, details: dict | list | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details


def fail(status_code: int, code: str, message: str, details: dict | list | None = None) -> HTTPException:
    payload: dict = {"code": code, "message": message}
    if details is not None:
        payload["details"] = details
    return HTTPException(status_code=status_code, detail=payload)


def error_message(detail: object) -> str:
    if isinstance(detail, dict):
        return str(detail.get("message") or detail.get("code") or "Lỗi xử lý yêu cầu")
    if isinstance(detail, list) and detail:
        first = detail[0]
        if isinstance(first, dict):
            loc = ".".join(str(p) for p in first.get("loc", []) if p != "body")
            msg = first.get("msg", "Dữ liệu không hợp lệ")
            return f"{loc}: {msg}" if loc else str(msg)
    return str(detail or "Lỗi xử lý yêu cầu")
