from __future__ import annotations

import json
from typing import Any


def build_json_document(context: dict[str, Any]) -> dict[str, Any]:
    return context


def dumps_json(context: dict[str, Any]) -> str:
    return json.dumps(context, ensure_ascii=False, indent=2)
