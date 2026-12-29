from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import asdict
from pathlib import Path

from app.ports.audit import AuditEvent, IAuditLogReader, IAuditSink

GENESIS_HASH = "0" * 64


class AppendOnlyFileSink(IAuditSink, IAuditLogReader):
    """Append-only JSONL audit sink with a SHA-256 hash chain (tamper-evident)."""

    def __init__(self, path: str) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq, self._last_hash = self._recover_tail()

    @property
    def path(self) -> Path:
        return self._path

    def _recover_tail(self) -> tuple[int, str]:
        if not self._path.exists():
            return 0, GENESIS_HASH
        last_line = None
        with open(self._path, "r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last_line = line
        if last_line is None:
            return 0, GENESIS_HASH
        record = json.loads(last_line)
        return int(record["seq"]), str(record["record_hash"])

    @staticmethod
    def _canonical(event_payload: dict) -> str:
        return json.dumps(event_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)

    def emit(self, event: AuditEvent) -> None:
        with self._lock:
            seq = self._seq + 1
            payload = asdict(event)
            payload["metadata"] = dict(payload.get("metadata") or {})
            canonical = self._canonical(payload)
            record_hash = hashlib.sha256((self._last_hash + canonical).encode("utf-8")).hexdigest()
            record = {"seq": seq, "prev_hash": self._last_hash, "event": payload, "record_hash": record_hash}
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
            fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            self._seq, self._last_hash = seq, record_hash

    def read_events(self, *, limit: int = 200, project_id: str | None = None) -> list[dict]:
        if not self._path.exists():
            return []
        records: list[dict] = []
        with open(self._path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if project_id and (record.get("event") or {}).get("project_id") != project_id:
                    continue
                records.append(record)
        return list(reversed(records[-limit:]))

    def verify_chain(self) -> bool:
        if not self._path.exists():
            return True
        prev = GENESIS_HASH
        expected_seq = 1
        with open(self._path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                if record.get("seq") != expected_seq or record.get("prev_hash") != prev:
                    return False
                canonical = self._canonical(record["event"])
                if hashlib.sha256((prev + canonical).encode("utf-8")).hexdigest() != record.get("record_hash"):
                    return False
                prev = record["record_hash"]
                expected_seq += 1
        return True

    def health(self) -> dict:
        return {"sink": "append-only-file", "status": "ok", "records": self._seq}
