from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AssessmentSnapshot, Project
from app.services.analysis_service import analyze_project
from app.services.snapshot_service import _state_payload
from app.services.tcvn_service import build_tcvn_summary
from app.services.verification_service import build_summary, list_findings_with_verification


def build_kpi(session: Session, project: Project) -> dict[str, Any]:
    listing = list_findings_with_verification(session, project)
    summary = listing["summary"]
    analysis = analyze_project(session, project)
    tcvn = build_tcvn_summary(session, project, listing)
    raw_sim = analysis["raw_sim"]
    snapshots = session.scalars(
        select(AssessmentSnapshot).where(AssessmentSnapshot.project_id == project.id).order_by(AssessmentSnapshot.created_at.desc())
    ).all()
    latest_baseline = next((s for s in snapshots if s.kind == "BASELINE"), None)
    top_paths = [
        {
            "hash": p["hash"],
            "cost": p["cost"],
            "display_narrative": p["display_narrative"],
            "cluster_keys": p["cluster_keys"],
            "crosses_domains": p["crosses_domains"],
            "crown_jewel_label": str(analysis["cluster_by_id"].get(p["crown_jewel_key"], {}).get("label") or p["crown_jewel_label"]),
        }
        for p in analysis["paths"][:5]
    ]
    return {
        "project": {
            "id": str(project.id),
            "name": project.name,
            "code": project.code,
            "status": project.status,
            "crown_jewel_roles": project.crown_jewel_roles or ["Database"],
        },
        "summary": summary,
        "attack": {
            "total_paths": raw_sim["summary"]["total_paths"],
            "crown_jewels": raw_sim["summary"]["crown_jewels"],
            "entry_points": raw_sim["summary"]["entry_points"],
            "crosses_domains": raw_sim["summary"]["crosses_domains"],
            "top_paths": top_paths,
            "top_choke_points": analysis["choke_points"][:6],
            "topology_status": raw_sim["summary"].get("topology_status", "OK"),
            "topology_insufficient_reasons": raw_sim["summary"].get("topology_insufficient_reasons", []),
        },
        "graph": {
            "clusters": len(analysis["clusters"]),
            "raw_nodes": len(analysis["raw"]["nodes"]),
            "raw_edges": len(analysis["raw"]["edges"]),
            "layers": analysis["layer_counts"],
            "outliers": sum(1 for c in analysis["clusters"] if c.get("outlier")),
            "crown_jewels": sum(1 for c in analysis["clusters"] if c.get("is_crown_jewel")),
        },
        "tcvn": tcvn,
        "snapshots": {
            "count": len(snapshots),
            "latest_baseline": {
                "id": str(latest_baseline.id),
                "label": latest_baseline.label,
                "created_at": latest_baseline.created_at.isoformat() if latest_baseline.created_at else None,
                "summary": (latest_baseline.payload or {}).get("summary") or {},
            }
            if latest_baseline
            else None,
        },
    }
