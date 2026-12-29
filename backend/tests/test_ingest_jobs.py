from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, BinaryIO, Iterator

from sqlalchemy import text

from app.ports.va_ingestor import IVaIngestor, VaRecord
from tests.conftest import auth
from tests.helpers import TENANT_A, seed_asset, seed_project

API = "/api/v1"


def _wait_job(
    client,
    token: str,
    project_id,
    job_id: str,
    *,
    timeout: float = 30.0,
    until=None,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        response = client.get(f"{API}/projects/{project_id}/ingest/va/jobs/{job_id}", headers=auth(token))
        assert response.status_code == 200, response.text
        last = response.json()
        if until is not None:
            if until(last):
                return last
        elif last["status"] in ("COMPLETED", "CANCELLED", "FAILED"):
            return last
        time.sleep(0.05)
    raise AssertionError(f"job did not reach expected state: {last}")


def _nessus_xml() -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm">\n'
        '<Report name="Multi Demo">\n'
        '<ReportHost name="100.126.196.30">\n'
        '<HostProperties><tag name="host-ip">100.126.196.30</tag></HostProperties>\n'
        '<ReportItem pluginID="21157" pluginName="Unix Compliance Checks" severity="3" port="0" protocol="tcp">'
        "<cm:compliance-check-name>LNX-AUTH-02 PermitRootLogin no</cm:compliance-check-name>"
        "<cm:compliance-check-id>multijobfailed0000000000000000000000000000000000000000000000000000</cm:compliance-check-id>"
        "<cm:compliance-result>FAILED</cm:compliance-result>"
        "</ReportItem>\n"
        '<ReportItem pluginID="90001" pluginName="Remote CVE Plugin" severity="4" port="443" protocol="tcp">'
        "<cve>CVE-2026-4444</cve>"
        "<cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector>"
        "<cvss3_base_score>9.8</cvss3_base_score>"
        "</ReportItem>\n"
        "</ReportHost>\n"
        "</Report>\n"
        "</NessusClientData_v2>\n"
    ).encode("utf-8")


def _csv_bytes() -> bytes:
    return (
        "cve_id,severity,host,image_repo,title\n"
        "CVE-2026-5555,High,100.126.196.30,,CSV mapped finding\n"
        "CVE-2026-6666,Medium,,registry.local/legacy-shadow,CSV unmapped finding\n"
    ).encode("utf-8")


def _large_nessus_xml(count: int = 2000, padding: int = 4000) -> bytes:
    filler = "x" * padding
    items = [
        f'<ReportItem pluginID="{index}" pluginName="Synthetic Plugin" severity="2" port="443" protocol="tcp">'
        f"<plugin_type>remote</plugin_type><plugin_output>{filler}</plugin_output></ReportItem>"
        for index in range(count)
    ]
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm">\n'
        '<Report name="Large Stream">\n'
        '<ReportHost name="10.9.9.9">\n'
        '<HostProperties><tag name="host-ip">10.9.9.9</tag></HostProperties>\n'
        + "\n".join(items)
        + "\n</ReportHost>\n</Report>\n</NessusClientData_v2>\n"
    ).encode("utf-8")


class _SlowIngestor(IVaIngestor):
    def __init__(self, records: list[VaRecord], started: threading.Event, release: threading.Event) -> None:
        self._records = records
        self._started = started
        self._release = release

    @property
    def ingestor_name(self) -> str:
        return "slow-test"

    def parse(self, raw: bytes) -> list[VaRecord]:
        return list(self._records)

    def iter_stream(self, stream: BinaryIO) -> Iterator[VaRecord]:
        self._started.set()
        self._release.wait(timeout=10)
        yield from self._records


class _GateIngestor(IVaIngestor):
    def __init__(self, records: list[VaRecord], gate: threading.Event) -> None:
        self._records = records
        self._gate = gate

    @property
    def ingestor_name(self) -> str:
        return "gate-test"

    def parse(self, raw: bytes) -> list[VaRecord]:
        return list(self._records)

    def iter_stream(self, stream: BinaryIO) -> Iterator[VaRecord]:
        for index, record in enumerate(self._records):
            if index == 500:
                self._gate.wait(timeout=10)
            yield record


def test_multi_file_job_completes_with_progress_and_cleans_temp(client, container, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Multi File Job")
    seed_asset(
        admin_engine,
        TENANT_A,
        pid,
        "host-ubuntu",
        zone="APP",
        selectors={"component_type": "service_api", "ips": ["100.126.196.30"]},
        exposure_flags={"is_public_ingress": True, "has_network_policy_ingress": False},
    )
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    xml = _nessus_xml()
    csv_bytes = _csv_bytes()
    response = client.post(
        f"{API}/projects/{pid}/ingest/va/jobs",
        files=[
            ("files[]", ("scan.nessus", xml, "application/xml")),
            ("files[]", ("findings.csv", csv_bytes, "text/csv")),
        ],
        headers=auth(token),
    )
    assert response.status_code == 202, response.text
    created = response.json()
    assert created["status"] == "QUEUED"
    assert created["job_type"] == "VA_MULTI"
    assert created["files_total"] == 2
    assert created["files_done"] == 0
    assert created["bytes_total"] == len(xml) + len(csv_bytes)
    job_id = created["job_id"]

    job = _wait_job(client, token, pid, job_id)
    assert job["status"] == "COMPLETED", job
    assert job["files_total"] == 2
    assert job["files_done"] == 2
    assert job["current_file"] is None
    assert job["records_processed"] == 4
    assert job["findings_created"] == 3
    assert job["findings_updated"] == 0
    assert job["compliance_processed"] == 1
    assert job["unmapped_groups"] == 1
    assert job["error_message"] is None
    assert job["finished_at"] is not None
    assert not (Path(container.settings.ingest_tmp_dir) / job_id).exists()

    findings = client.get(f"{API}/projects/{pid}/findings", headers=auth(token)).json()
    assert len(findings) == 3
    assert {f["jira_tag"] for f in findings} == {"VA-CVE", "COMPLIANCE"}
    unmapped = client.get(f"{API}/projects/{pid}/unmapped", headers=auth(token)).json()
    assert len(unmapped) == 1
    assert unmapped[0]["unmapped_target"] == "registry.local/legacy-shadow"

    events = [record["event"]["event_type"] for record in container.audit_sink.read_events(limit=300)]
    assert "va.ingest_job_queued" in events
    assert "va.ingest_completed" in events

    listed = client.get(f"{API}/projects/{pid}/ingest/va/jobs", headers=auth(token))
    assert listed.status_code == 200
    assert listed.json()[0]["job_id"] == job_id


def test_streaming_large_nessus_job_processes_batches_and_cleans_temp(client, container, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Large Stream Job")
    seed_asset(admin_engine, TENANT_A, pid, "host-large", zone="APP", selectors={"ips": ["10.9.9.9"]})
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    xml = _large_nessus_xml()
    assert 5_000_000 <= len(xml) <= 12_000_000
    response = client.post(
        f"{API}/projects/{pid}/ingest/va/jobs",
        files=[("files[]", ("large.nessus", xml, "application/xml"))],
        headers=auth(token),
    )
    assert response.status_code == 202, response.text
    job_id = response.json()["job_id"]
    job = _wait_job(client, token, pid, job_id, timeout=90)
    assert job["status"] == "COMPLETED", job
    assert job["files_done"] == 1
    assert job["records_processed"] == 2000
    assert job["findings_created"] == 2000
    assert not (Path(container.settings.ingest_tmp_dir) / job_id).exists()
    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM findings WHERE project_id = :p"), {"p": pid}).scalar() == 2000


def test_job_transitions_queued_running_completed(client, container, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Job State Machine")
    seed_asset(admin_engine, TENANT_A, pid, "host-slow", zone="APP", selectors={"ips": ["10.0.0.5"]})
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    started = threading.Event()
    release = threading.Event()
    container.va_ingestor = _SlowIngestor(
        [VaRecord(cve_id="CVE-2026-7777", severity="High", host="10.0.0.5", title="Slow finding")],
        started,
        release,
    )
    try:
        response = client.post(
            f"{API}/projects/{pid}/ingest/va/jobs",
            files=[("files[]", ("slow.nessus", b"<NessusClientData_v2/>", "application/xml"))],
            headers=auth(token),
        )
        assert response.status_code == 202, response.text
        job_id = response.json()["job_id"]
        running = _wait_job(
            client,
            token,
            pid,
            job_id,
            until=lambda item: item["status"] == "RUNNING" and item["current_file"] == "slow.nessus",
        )
        assert running["files_done"] == 0
        assert running["records_processed"] == 0
        assert started.wait(timeout=5)
        release.set()
        completed = _wait_job(client, token, pid, job_id)
        assert completed["status"] == "COMPLETED"
        assert completed["files_done"] == 1
        assert completed["records_processed"] == 1
        assert completed["findings_created"] == 1
    finally:
        release.set()


def test_cancel_running_job_transitions_cancelling_cancelled_and_cleans_temp(client, container, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Cancel Job")
    seed_asset(admin_engine, TENANT_A, pid, "host-cancel", zone="APP", selectors={"ips": ["10.0.0.5"]})
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    gate = threading.Event()
    records = [
        VaRecord(cve_id=f"CVE-2026-{index:04d}", severity="Medium", host="10.0.0.5", title=f"Cancel finding {index}")
        for index in range(600)
    ]
    container.va_ingestor = _GateIngestor(records, gate)
    try:
        response = client.post(
            f"{API}/projects/{pid}/ingest/va/jobs",
            files=[("files[]", ("cancel.nessus", b"<NessusClientData_v2/>", "application/xml"))],
            headers=auth(token),
        )
        assert response.status_code == 202, response.text
        job_id = response.json()["job_id"]
        progressed = _wait_job(
            client,
            token,
            pid,
            job_id,
            until=lambda item: item["status"] == "RUNNING" and item["records_processed"] >= 500,
        )
        assert progressed["findings_created"] == 500
        cancel = client.post(f"{API}/projects/{pid}/ingest/va/jobs/{job_id}/cancel", headers=auth(token))
        assert cancel.status_code == 200, cancel.text
        assert cancel.json()["status"] in ("CANCELLING", "CANCELLED")
        gate.set()
        cancelled = _wait_job(client, token, pid, job_id)
        assert cancelled["status"] == "CANCELLED", cancelled
        assert cancelled["records_processed"] == 500
        assert cancelled["files_done"] == 0
        assert cancelled["finished_at"] is not None
        assert not (Path(container.settings.ingest_tmp_dir) / job_id).exists()
        events = [record["event"]["event_type"] for record in container.audit_sink.read_events(limit=300)]
        assert "va.ingest_cancelled" in events
    finally:
        gate.set()


def test_invalid_nessus_job_fails_and_cleans_temp(client, container, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Invalid Job")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    xxe = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><NessusClientData_v2/>'
    response = client.post(
        f"{API}/projects/{pid}/ingest/va/jobs",
        files=[("files[]", ("xxe.nessus", xxe, "application/xml"))],
        headers=auth(token),
    )
    assert response.status_code == 202, response.text
    job_id = response.json()["job_id"]
    failed = _wait_job(client, token, pid, job_id)
    assert failed["status"] == "FAILED", failed
    assert "DTD/ENTITY" in (failed["error_message"] or "")
    assert failed["finished_at"] is not None
    assert not (Path(container.settings.ingest_tmp_dir) / job_id).exists()
    events = [record["event"]["event_type"] for record in container.audit_sink.read_events(limit=300)]
    assert "va.ingest_failed" in events


def test_ingest_jobs_api_rbac_and_validation(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Jobs RBAC")
    seed_asset(admin_engine, TENANT_A, pid, "host-rbac", zone="APP", selectors={"ips": ["10.0.0.5"]})
    lead = make_token("VA_LEAD", TENANT_A, [str(pid)])
    engineer = make_token("VA_ENGINEER", TENANT_A, [str(pid)])
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    platform = make_token("PLATFORM_ADMIN", TENANT_A, [])

    empty = client.post(f"{API}/projects/{pid}/ingest/va/jobs", files=[], headers=auth(lead))
    assert empty.status_code == 422
    for role_token in (dev, platform):
        assert client.post(
            f"{API}/projects/{pid}/ingest/va/jobs",
            files=[("files[]", ("scan.csv", b"cve_id,severity,host\nCVE-2026-1,High,10.0.0.5\n", "text/csv"))],
            headers=auth(role_token),
        ).status_code == 403
    assert client.get(f"{API}/projects/{pid}/ingest/va/jobs", headers=auth(dev)).status_code == 200
    assert client.get(f"{API}/projects/{pid}/ingest/va/jobs", headers=auth(platform)).status_code == 403

    created = client.post(
        f"{API}/projects/{pid}/ingest/va/jobs",
        files=[("files[]", ("scan.csv", b"cve_id,severity,host\nCVE-2026-1,High,10.0.0.5\n", "text/csv"))],
        headers=auth(engineer),
    )
    assert created.status_code == 202, created.text
    job_id = created.json()["job_id"]
    completed = _wait_job(client, engineer, pid, job_id)
    assert completed["status"] == "COMPLETED"
    assert client.get(f"{API}/projects/{pid}/ingest/va/jobs/{job_id}", headers=auth(dev)).status_code == 200
    assert client.get(f"{API}/projects/{pid}/ingest/va/jobs", headers=auth(dev)).status_code == 200
    assert client.post(f"{API}/projects/{pid}/ingest/va/jobs/{job_id}/cancel", headers=auth(dev)).status_code == 403
    assert client.post(f"{API}/projects/{pid}/ingest/va/jobs/{job_id}/cancel", headers=auth(engineer)).status_code == 409
