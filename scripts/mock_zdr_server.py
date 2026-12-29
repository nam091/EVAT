#!/usr/bin/env python3
"""Local mock Enterprise ZDR endpoint for Milestone 2 live verification.

Implements POST /v1/chat/completions (OpenAI-compatible) and records every request so the
live verification script can assert temperature <= 0.2 and that only allowlisted payload
fields left SAC. Never used in production.
"""
from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("MOCK_ZDR_PORT", "18090"))
API_KEY = os.environ.get("MOCK_ZDR_API_KEY", "local-mock-zdr-key")
LOG_PATH = os.environ.get("MOCK_ZDR_LOG", "/tmp/mock_zdr_requests.jsonl")

_lock = threading.Lock()
_requests: list[dict] = []


def _build_items(payload: dict) -> list[dict]:
    items: list[dict] = []
    for node in payload.get("nodes", [])[:2]:
        node_id = node.get("node_id", "NODE_01")
        items.append(
            {
                "target_id": node_id,
                "title": "Mock ZDR: review node exposure",
                "severity": "High",
                "evidence_flag": f"zone_enum={node.get('zone_enum')}",
                "rationale": f"{node_id} has zone_enum={node.get('zone_enum')} and role_enum={node.get('role_enum')}.",
                "recommendation": f"Verify ingress controls for {node_id}.",
            }
        )
    for flow in payload.get("flows", [])[:2]:
        flow_id = flow.get("flow_id", "FLOW_01")
        items.append(
            {
                "target_id": flow_id,
                "title": "Mock ZDR: review flow auth",
                "severity": "Medium",
                "evidence_flag": f"auth_mode={flow.get('auth_mode')}",
                "rationale": f"{flow_id} uses auth_mode={flow.get('auth_mode')} with op_type={flow.get('op_type')}.",
                "recommendation": f"Verify object-level authorization for {flow_id}.",
            }
        )
    items.append(
        {
            "target_id": "NODE_99",
            "title": "Mock ZDR: hallucinated node",
            "severity": "High",
            "evidence_flag": "zone_enum=APP",
            "rationale": "Invented node that does not exist in the payload.",
            "recommendation": "Grounding must drop this item.",
        }
    )
    if items:
        items.append(dict(items[0], rationale="Duplicate item that grounding must drop."))
    return items


class Handler(BaseHTTPRequestHandler):
    server_version = "MockZDR/1.0"

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        print(f"[mock-zdr] {fmt % args}", flush=True)

    def _send(self, status: int, body: dict) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send(200, {"status": "ok", "service": "mock-zdr"})
        elif self.path == "/last":
            with _lock:
                self._send(200, {"last": _requests[-1] if _requests else None, "count": len(_requests)})
        else:
            self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        if self.path == "/reset":
            with _lock:
                _requests.clear()
            self._send(200, {"reset": True})
            return
        if self.path != "/v1/chat/completions":
            self._send(404, {"error": "not_found"})
            return
        auth = self.headers.get("Authorization", "")
        if auth != f"Bearer {API_KEY}":
            self._send(401, {"error": "invalid_api_key"})
            return
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send(400, {"error": "invalid_json"})
            return
        messages = body.get("messages") or []
        user_content = ""
        for message in messages:
            if isinstance(message, dict) and message.get("role") == "user":
                user_content = message.get("content") or ""
        try:
            payload = json.loads(user_content) if isinstance(user_content, str) else {}
        except Exception:
            payload = {}
        record = {
            "received_at": time.time(),
            "path": self.path,
            "authorization_present": bool(auth),
            "model": body.get("model"),
            "temperature": body.get("temperature"),
            "max_tokens": body.get("max_tokens"),
            "response_format": body.get("response_format"),
            "system_prompt_sha256": __import__("hashlib").sha256(
                str(messages[0].get("content", "") if messages else "").encode("utf-8")
            ).hexdigest(),
            "payload": payload,
            "raw_user_content": user_content,
        }
        with _lock:
            _requests.append(record)
            with open(LOG_PATH, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        items = _build_items(payload if isinstance(payload, dict) else {})
        content = json.dumps({"items": items})
        self._send(
            200,
            {
                "id": f"chatcmpl-mock-{int(time.time() * 1000)}",
                "object": "chat.completion",
                "model": body.get("model") or "mock-zdr-1",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 64, "total_tokens": 184},
            },
        )


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"[mock-zdr] listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()

