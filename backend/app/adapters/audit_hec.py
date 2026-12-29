from __future__ import annotations

import time
from dataclasses import asdict

import httpx

from app.ports.audit import AuditEvent, AuditSinkError, IAuditSink


class SyslogHecAuditSink(IAuditSink):
    """HTTP Event Collector sink (Splunk HEC / SIEM WORM). Append-only by contract; the
    platform holds no update/delete capability on the external SIEM."""

    def __init__(
        self,
        *,
        hec_url: str,
        token: str,
        index: str = "sac_tm_audit",
        verify_tls: bool = True,
        timeout: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        if not hec_url or not token:
            raise AuditSinkError("SyslogHecAuditSink requires SAC_AUDIT_HEC_URL and SAC_AUDIT_HEC_TOKEN")
        self._url = hec_url
        self._token = token
        self._index = index
        self._client = client or httpx.Client(timeout=timeout, verify=verify_tls)

    def emit(self, event: AuditEvent) -> None:
        payload = {
            "time": time.time(),
            "host": "sac-tm-backend",
            "source": "sac-tm-platform",
            "sourcetype": "_json",
            "index": self._index,
            "event": asdict(event),
        }
        try:
            response = self._client.post(
                self._url,
                json=payload,
                headers={"Authorization": f"Splunk {self._token}"},
            )
        except httpx.HTTPError as exc:
            raise AuditSinkError(f"audit HEC request failed: {exc}") from exc
        if response.status_code >= 300:
            raise AuditSinkError(f"audit HEC rejected event with HTTP {response.status_code}")

    def health(self) -> dict:
        return {"sink": "syslog-hec", "status": "configured"}
