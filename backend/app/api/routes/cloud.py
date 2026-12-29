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
from app.ingestors.cloud_terraform import MAX_CLOUD_JSON_BYTES, MAX_CLOUD_UPLOAD_BYTES, CloudIngestError
from app.schemas.cloud import CloudSimulateRequest
from app.services import cloud_service

router = APIRouter(prefix="/projects/{project_id}", tags=["cloud"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)


def _json_bytes(value: Any) -> bytes:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False).encode("utf-8")
    if isinstance(value, str):
        return value.encode("utf-8")
    raise CloudIngestError("JSON file content must be a JSON object, array or string")


async def _read_cloud_uploads(request: Request) -> list[tuple[str, bytes]]:
    content_type = (request.headers.get("content-type") or "").lower()
    files: list[tuple[str, bytes]] = []
    if "multipart/form-data" in content_type:
        try:
            form = await request.form()
        except Exception as exc:  # pragma: no cover - malformed multipart boundary
            raise CloudIngestError("Invalid multipart form data") from exc
        uploads = []
        for key, value in form.multi_items():
            if key in ("files", "files[]", "file") and hasattr(value, "read"):
                uploads.append(value)
        if not uploads:
            raise CloudIngestError("At least one Terraform JSON or ZIP file is required")
        for upload in uploads:
            filename = getattr(upload, "filename", None) or "upload.json"
            data = await upload.read(MAX_CLOUD_UPLOAD_BYTES + 1)
            try:
                await upload.close()
            except Exception:
                pass
            if len(data) > MAX_CLOUD_UPLOAD_BYTES:
                raise CloudIngestError(f"File {filename} exceeds the Terraform upload size limit")
            files.append((filename, data))
        return files
    if "application/json" in content_type:
        body = await request.body()
        if len(body) > MAX_CLOUD_JSON_BYTES:
            raise CloudIngestError("Terraform JSON body exceeds the size limit")
        if not body:
            raise CloudIngestError("Terraform JSON body is empty")
        try:
            payload = json.loads(body.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CloudIngestError("Request body is not valid JSON") from exc
        if isinstance(payload, dict) and "files" in payload:
            raw_files = payload.get("files")
            if isinstance(raw_files, dict):
                for name, content in raw_files.items():
                    files.append((str(name), _json_bytes(content)))
            elif isinstance(raw_files, list):
                for index, item in enumerate(raw_files):
                    if not isinstance(item, dict) or ("content" not in item and "data" not in item):
                        raise CloudIngestError("JSON files[] entries must contain name and content")
                    name = str(item.get("name") or f"upload-{index + 1}.json")
                    files.append((name, _json_bytes(item.get("content", item.get("data")))))
            else:
                raise CloudIngestError("JSON files must be an object or array")
            if not files:
                raise CloudIngestError("At least one Terraform JSON or ZIP file is required")
            return files
        filename = request.headers.get("x-filename") or "terraform.json"
        return [(filename, body)]
    raise CloudIngestError("Content-Type must be multipart/form-data or application/json")


@router.post("/ingest/cloud")
async def ingest_cloud(
    request: Request,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    try:
        files = await _read_cloud_uploads(request)
        result = cloud_service.ingest_cloud_files(
            session,
            tenant_id=user.tenant_id,
            project_id=project_id,
            files=files,
        )
    except CloudIngestError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    container.audit.log(
        "cloud.ingested",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "files": result["files"],
            "records": result["records"],
            "resources_created": result["resources"]["created"],
            "resources_updated": result["resources"]["updated"],
            "resources_total": result["resources"]["total"],
            "relations_created": result["relations"]["created"],
            "relations_updated": result["relations"]["updated"],
            "relations_total": result["relations"]["total"],
            "linked_assets": result["linked_assets"],
            "public": result["public"],
            "crown_jewels": result["crown_jewels"],
            "merged_companions": result["merged_companions"],
            "secret_fields": result["secret_fields"],
            "skipped_relations": result["skipped_relations"],
        },
    )
    return result


@router.get("/cloud/summary")
def cloud_summary(
    include_graph: bool = Query(default=False),
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    return cloud_service.get_cloud_summary(session, project_id, include_graph=include_graph)


@router.post("/cloud/simulate")
def cloud_simulate(
    payload: CloudSimulateRequest,
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    try:
        result = cloud_service.simulate_cloud_for_project(session, project_id, payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    summary = result["summary"]
    container.audit.log(
        "cloud.simulated",
        user=user,
        project_id=project_id,
        resource_type="project",
        resource_id=project_id,
        metadata={
            "entry_points": len(result["entry_addresses"]),
            "paths_total": summary["paths_total"],
            "exploited": summary["exploited"],
            "blocked": summary["blocked"],
            "detected": summary["detected"],
            "posture_findings_total": summary["posture_findings_total"],
            "controls_enabled": sorted(name for name, enabled in result["controls"].items() if enabled),
        },
    )
    return result
