from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.rbac import READ_ROLES, WRITE_ROLES
from app.core.security import AuthenticatedUser
from app.ingestors.network_config import MAX_NETWORK_UPLOAD_BYTES, NetworkIngestError
from app.schemas.network import NetworkSimulateRequest
from app.services import network_service

router = APIRouter(prefix="/projects/{project_id}", tags=["network"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)


def _json_bytes(value: Any) -> bytes:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False).encode("utf-8")
    if isinstance(value, str):
        return value.encode("utf-8")
    raise NetworkIngestError("JSON file content must be a JSON object, array or string")


async def _read_network_uploads(request: Request) -> list[tuple[str, bytes]]:
    content_type = (request.headers.get("content-type") or "").lower()
    files: list[tuple[str, bytes]] = []
    if "multipart/form-data" in content_type:
        try:
            form = await request.form()
        except Exception as exc:  # pragma: no cover - malformed multipart boundary
            raise NetworkIngestError("Invalid multipart form data") from exc
        uploads = []
        for key, value in form.multi_items():
            if key in ("files", "files[]", "file") and hasattr(value, "read"):
                uploads.append(value)
        if not uploads:
            raise NetworkIngestError("At least one network configuration file is required")
        for upload in uploads:
            filename = getattr(upload, "filename", None) or "upload.cfg"
            data = await upload.read(MAX_NETWORK_UPLOAD_BYTES + 1)
            try:
                await upload.close()
            except Exception:
                pass
            if len(data) > MAX_NETWORK_UPLOAD_BYTES:
                raise NetworkIngestError(f"File {filename} exceeds the network upload size limit")
            files.append((filename, data))
        return files
    if "application/json" in content_type:
        body = await request.body()
        if len(body) > MAX_NETWORK_UPLOAD_BYTES:
            raise NetworkIngestError("Network JSON body exceeds the size limit")
        if not body:
            raise NetworkIngestError("Network JSON body is empty")
        try:
            payload = json.loads(body.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise NetworkIngestError("Request body is not valid JSON") from exc
        if isinstance(payload, dict) and "files" in payload:
            raw_files = payload.get("files")
            if isinstance(raw_files, dict):
                for name, content in raw_files.items():
                    files.append((str(name), _json_bytes(content)))
            elif isinstance(raw_files, list):
                for index, item in enumerate(raw_files):
                    if not isinstance(item, dict) or ("content" not in item and "data" not in item):
                        raise NetworkIngestError("JSON files[] entries must contain name and content")
                    name = str(item.get("name") or f"upload-{index + 1}.json")
                    files.append((name, _json_bytes(item.get("content", item.get("data")))))
            else:
                raise NetworkIngestError("JSON files must be an object or array")
            if not files:
                raise NetworkIngestError("At least one network configuration file is required")
            return files
        filename = request.headers.get("x-filename") or "network.json"
        return [(filename, body)]
    if any(token in content_type for token in ("yaml", "yml", "text/plain", "text/csv", "application/octet-stream")):
        body = await request.body()
        if len(body) > MAX_NETWORK_UPLOAD_BYTES:
            raise NetworkIngestError("Network body exceeds the size limit")
        if not body:
            raise NetworkIngestError("Network body is empty")
        filename = request.headers.get("x-filename") or ("network.yaml" if "yaml" in content_type else "network.cfg")
        return [(filename, body)]
    raise NetworkIngestError("Content-Type must be multipart/form-data, application/json, YAML, CSV or text")


@router.post("/ingest/network")
async def ingest_network(
    request: Request,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    try:
        files = await _read_network_uploads(request)
        result = network_service.ingest_network_files(
            session,
            tenant_id=user.tenant_id,
            project_id=project_id,
            files=files,
        )
    except NetworkIngestError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    container.audit.log(
        "network.ingested",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "files": result["files"],
            "records": result["records"],
            "nodes_created": result["nodes"]["created"],
            "nodes_updated": result["nodes"]["updated"],
            "nodes_total": result["nodes"]["total"],
            "links_created": result["links"]["created"],
            "links_updated": result["links"]["updated"],
            "links_total": result["links"]["total"],
            "linked_assets": result["linked_assets"],
            "entry_points": result["entry_points"],
            "crown_jewels": result["crown_jewels"],
            "secret_fields": result["secret_fields"],
            "skipped_links": result["skipped_links"],
        },
    )
    return result


@router.get("/network/summary")
def network_summary(
    include_graph: bool = Query(default=False),
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    return network_service.get_network_summary(session, project_id, include_graph=include_graph)


@router.post("/network/simulate")
def network_simulate(
    payload: NetworkSimulateRequest,
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    try:
        result = network_service.simulate_network_for_project(session, project_id, payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    summary = result["summary"]
    container.audit.log(
        "network.simulated",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "entry_points": len(result["entry_keys"]),
            "paths_total": summary["paths_total"],
            "exploited": summary["exploited"],
            "blocked": summary["blocked"],
            "detected": summary["detected"],
            "audit_findings_total": summary["audit_findings_total"],
            "controls_enabled": sorted(name for name, enabled in result["controls"].items() if enabled),
        },
    )
    return result
