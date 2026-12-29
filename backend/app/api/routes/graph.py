from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_project_reader, require_project_writer
from app.core.errors import ApiError, fail
from app.models import GraphEdge, Project, User
from app.services import analysis_service, graph_override_service, project_service
from app.services.audit_service import write_audit

router = APIRouter(prefix="/projects/{project_id}", tags=["graph"])


def _project(session: Session, project_id: str) -> Project:
    return project_service.get_project_or_404(session, parse_uuid(project_id, "dự án"))


def _parse_layers(layers: str | None) -> set[str] | None:
    if not layers:
        return None
    tokens = {token.strip().upper() for token in layers.split(",") if token.strip()}
    mapping = {"NETWORK": "NETWORK", "APP_K8S": "APP_K8S", "APP": "APP_K8S", "K8S": "APP_K8S", "AD": "AD"}
    parsed = {mapping[t] for t in tokens if t in mapping}
    return parsed or None


@router.get("/graph")
def get_graph(
    project_id: str,
    layers: str | None = Query(default=None),
    view: str = Query(default="standard"),
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    normalized_view = "report" if view.lower() == "report" else "standard"
    return analysis_service.build_graph_payload(session, project, layers=_parse_layers(layers), view=normalized_view)


@router.get("/graph/clusters/{cluster_id:path}")
def get_subdiagram(project_id: str, cluster_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    payload = analysis_service.build_subdiagram_payload(session, project, cluster_id)
    if payload is None:
        raise fail(404, "CLUSTER_NOT_FOUND", "Không tìm thấy khối thành phần để mở sơ đồ con.")
    return payload


@router.get("/graph/node")
def get_node_detail(project_id: str, key: str = Query(...), user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    payload = analysis_service.build_node_detail(session, project, key)
    if payload is None:
        raise fail(404, "NODE_NOT_FOUND", "Không tìm thấy thành phần.")
    return payload


class ProvenancePayload(BaseModel):
    edge_ids: list[str]
    action: str
    note: str | None = None


@router.post("/flows/provenance")
def update_flow_provenance(
    project_id: str,
    payload: ProvenancePayload,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    if project.status == "FINALIZED":
        raise fail(409, "PROJECT_FINALIZED", "Dự án đã FINALIZED; không thể thay đổi trạng thái luồng.")
    action = payload.action.strip().upper()
    if action not in {"CONFIRM", "DISMISS", "REOPEN"}:
        raise fail(422, "INVALID_ACTION", "action phải là CONFIRM, DISMISS hoặc REOPEN.")
    edge_ids = []
    for raw in payload.edge_ids:
        edge_ids.append(parse_uuid(raw, "luồng dữ liệu"))
    edges = session.scalars(select(GraphEdge).where(GraphEdge.project_id == project.id, GraphEdge.id.in_(edge_ids))).all()
    if not edges:
        raise fail(404, "EDGE_NOT_FOUND", "Không tìm thấy luồng dữ liệu.")
    changes = []
    for edge in edges:
        before = {"provenance": edge.provenance, "status": edge.status}
        if action == "CONFIRM":
            edge.provenance = "OBSERVED"
            edge.status = "CONFIRMED"
        elif action == "DISMISS":
            edge.status = "DISMISSED"
        else:
            edge.status = "ACTIVE"
        attrs = dict(edge.attributes or {})
        if payload.note:
            attrs["provenance_note"] = payload.note[:1000]
        edge.attributes = attrs
        changes.append({"edge_id": str(edge.id), "before": before, "after": {"provenance": edge.provenance, "status": edge.status}})
    session.flush()
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="flow.provenance_updated",
        target_type="graph_edge",
        target_id=",".join(str(e.id) for e in edges)[:500],
        detail={"action": action, "changes": changes, "note": payload.note},
    )
    return {"updated": len(edges), "action": action, "changes": changes}


class NodeOverridePayload(BaseModel):
    is_crown_jewel: bool | None = None
    crown_jewel_reason: str | None = None
    trust_boundary: str | None = None
    zone: str | None = None


class MergeNodesPayload(BaseModel):
    source_key: str
    target_key: str


@router.patch("/graph/nodes/{node_key:path}")
def override_graph_node(
    project_id: str,
    node_key: str,
    payload: NodeOverridePayload,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return graph_override_service.override_node(session, project, user, node_key, payload.model_dump(exclude_unset=True))


@router.post("/graph/merge-nodes")
def merge_graph_nodes(
    project_id: str,
    payload: MergeNodesPayload,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return graph_override_service.merge_nodes(session, project, user, payload.model_dump())
