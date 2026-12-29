from __future__ import annotations

import io
import re
import zipfile
from typing import Any

from app.core.config import get_settings
from app.core.errors import ApiError

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|client[_-]?secret|"
    r"authorization|access[_-]?key|credential|passphrase|connection[_-]?string|session[_-]?key|"
    r"signing[_-]?key|encryption[_-]?key|master[_-]?key|jwt[_-]?secret)",
    re.IGNORECASE,
)

_SAFE_CONTAINER_KEYS = frozenset({"data", "stringData", "binaryData", "env", "valueFrom", "envFrom"})
_SAFE_REFERENCE_KEYS = frozenset(
    {
        "secretname",
        "secretkeyref",
        "secretref",
        "imagepullsecrets",
        "serviceaccountname",
        "serviceaccount",
        "automountserviceaccounttoken",
        "serviceaccounttoken",
    }
)
_SAFE_METADATA_ANNOTATION = "kubectl.kubernetes.io/last-applied-configuration"


def is_sensitive_key(key: str) -> bool:
    text = str(key)
    if text.lower() in _SAFE_REFERENCE_KEYS:
        return False
    return bool(_SENSITIVE_KEY_RE.search(text))


def redact_text(value: str) -> str:
    return REDACTED


def redact_secret_values(value: Any) -> Any:
    """Redact an entire Secret data/stringData/binaryData mapping."""
    if isinstance(value, dict):
        return {str(key): REDACTED for key in value}
    if isinstance(value, list):
        return [REDACTED for _ in value]
    if value is None:
        return None
    return REDACTED


def sanitize_k8s_object(obj: Any) -> tuple[Any, int]:
    """Deep-redact Kubernetes manifests before any persistence or logging.

    Returns (sanitized_object, redaction_count). Zero raw secret values leave this function.
    """
    counter = {"n": 0}

    def walk(node: Any, parent_key: str | None = None, in_secret: bool = False, in_env: bool = False) -> Any:
        if isinstance(node, dict):
            kind = str(node.get("kind", "")).strip()
            obj_is_secret = kind == "Secret" or in_secret
            # Strip server-managed status and last-applied annotation which can embed secrets.
            out: dict[str, Any] = {}
            env_name = str(node.get("name", "")) if in_env else ""
            for key, val in node.items():
                key_str = str(key)
                if key_str == "status" and ("kind" in node or parent_key is None):
                    continue
                if key_str == "managedFields":
                    continue
                if key_str == _SAFE_METADATA_ANNOTATION:
                    out[key_str] = REDACTED
                    counter["n"] += 1
                    continue
                if obj_is_secret and key_str in {"data", "stringData", "binaryData"}:
                    out[key_str] = redact_secret_values(val)
                    counter["n"] += 1
                    continue
                if key_str == "value" and in_env and (is_sensitive_key(env_name) or is_sensitive_key(parent_key or "")):
                    out[key_str] = REDACTED
                    counter["n"] += 1
                    continue
                if key_str in {"data", "stringData"} and obj_is_secret:
                    out[key_str] = redact_secret_values(val)
                    counter["n"] += 1
                    continue
                if is_sensitive_key(key_str) and key_str not in _SAFE_CONTAINER_KEYS and not isinstance(val, (dict, list, bool)):
                    if val not in (None, "", REDACTED):
                        out[key_str] = REDACTED
                        counter["n"] += 1
                    else:
                        out[key_str] = val
                    continue
                out[key_str] = walk(val, key_str, obj_is_secret, in_env or key_str == "env")
            return out
        if isinstance(node, list):
            return [walk(item, parent_key, in_secret, in_env) for item in node]
        if isinstance(node, str):
            if in_secret:
                counter["n"] += 1
                return REDACTED
            return node
        return node

    sanitized = walk(obj)
    return sanitized, counter["n"]


def sanitize_generic(obj: Any) -> tuple[Any, int]:
    """Recursively redact sensitive keys in arbitrary structured input (YAML/JSON)."""
    counter = {"n": 0}

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for key, val in node.items():
                key_str = str(key)
                if is_sensitive_key(key_str) and not isinstance(val, (dict, list, bool)):
                    if val not in (None, "", REDACTED):
                        counter["n"] += 1
                    out[key_str] = REDACTED if val not in (None, "") else val
                else:
                    out[key_str] = walk(val)
            return out
        if isinstance(node, list):
            return [walk(item) for item in node]
        return node

    return walk(obj), counter["n"]


def assert_no_redacted_leak(serialized: str, sentinels: list[str]) -> bool:
    return all(sentinel not in serialized for sentinel in sentinels if sentinel)


def read_upload_bytes(data: bytes, filename: str) -> bytes:
    settings = get_settings()
    if not data:
        raise ApiError(422, "EMPTY_FILE", "Tệp rỗng, không có dữ liệu để nạp.")
    if len(data) > settings.max_upload_bytes:
        raise ApiError(422, "FILE_TOO_LARGE", f"Tệp vượt quá giới hạn {settings.max_upload_bytes // (1024 * 1024)}MB.")
    return data


def is_zip_payload(data: bytes, filename: str = "") -> bool:
    return data[:4] == b"PK\x03\x04" or filename.lower().endswith(".zip")


def safe_read_zip(data: bytes, filename: str = "") -> list[tuple[str, bytes]]:
    """Read a ZIP archive safely in memory: rejects traversal, bombs and excessive entries."""
    settings = get_settings()
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ApiError(422, "INVALID_ZIP", "Tệp ZIP không hợp lệ hoặc bị hỏng.") from exc

    with archive:
        infos = archive.infolist()
        if not infos:
            raise ApiError(422, "EMPTY_ARCHIVE", "Tệp ZIP rỗng.")
        if len(infos) > settings.max_zip_entries:
            raise ApiError(422, "ZIP_TOO_MANY_ENTRIES", "Tệp ZIP chứa quá nhiều tệp.")
        total_uncompressed = 0
        for info in infos:
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in [part for part in name.split("/") if part] or re.match(r"^[A-Za-z]:", name):
                raise ApiError(422, "ZIP_PATH_TRAVERSAL", "Tệp ZIP chứa đường dẫn không an toàn (path traversal).")
            if info.is_dir():
                continue
            total_uncompressed += info.file_size
            if total_uncompressed > settings.max_zip_uncompressed_bytes:
                raise ApiError(422, "ZIP_BOMB", "Tệp ZIP vượt quá tổng dung lượng giải nén cho phép.")
            if info.compress_size > 0 and info.file_size / max(1, info.compress_size) > settings.max_zip_compression_ratio and info.file_size > 1024 * 1024:
                raise ApiError(422, "ZIP_BOMB", "Tệp ZIP có tỷ lệ nén bất thường (nghi ngờ zip-bomb).")
        result: list[tuple[str, bytes]] = []
        for info in infos:
            if info.is_dir():
                continue
            if info.filename.endswith("/"):
                continue
            payload = archive.read(info)
            if len(payload) > settings.max_upload_bytes:
                raise ApiError(422, "FILE_TOO_LARGE", "Tệp bên trong ZIP vượt quá giới hạn cho phép.")
            result.append((info.filename, payload))
        return result
