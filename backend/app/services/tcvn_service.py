from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.clustering import is_crown_jewel
from app.engines.common import severity_rank
from app.engines.tcvn_mapper import (
    TCVN_DISCLAIMER,
    TCVN_STATUS_LABELS,
    finding_tcvn_group_ids,
    finding_tcvn_groups,
    severity_to_tcvn_level,
    tcvn_config,
)
from app.models import GraphNode, Project


def build_tcvn_summary(session: Session, project: Project, listing: dict[str, Any]) -> dict[str, Any]:
    config = tcvn_config()
    findings = listing.get("findings", [])
    nodes = {n.node_key: n for n in session.scalars(select(GraphNode).where(GraphNode.project_id == project.id))}
    crown_roles = project.crown_jewel_roles or ["Database"]
    crown_assets = {
        key
        for key, node in nodes.items()
        if is_crown_jewel(
            {"kind": node.kind, "role_tech": node.role_tech, "attributes": node.attributes or {}},
            crown_roles,
        )
    }

    group_stats: dict[str, dict[str, Any]] = {
        group["id"]: {
            "id": group["id"],
            "name": group["name"],
            "requirement": group["requirement"],
            "total": 0,
            "unresolved": 0,
            "high_critical": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low_info": 0,
            "residual_risk_score": 0.0,
        }
        for group in config["groups"]
    }
    risk_weights = {"CRITICAL": 10.0, "HIGH": 5.0, "MEDIUM": 2.0, "LOW": 1.0, "INFO": 0.5, "NONE": 0.0}
    level_counts = {level["level"]: 0 for level in config["levels"]}
    unassigned = 0
    for finding in findings:
        residual = str(finding.get("residual_severity") or "INFO").upper()
        unresolved = residual != "NONE"
        group_ids = finding_tcvn_group_ids(finding, config)
        if not group_ids:
            unassigned += 1
        for gid in group_ids:
            bucket = group_stats[gid]
            bucket["total"] += 1
            if unresolved:
                bucket["unresolved"] += 1
                bucket["residual_risk_score"] += risk_weights.get(residual, 0.0)
                if severity_rank(residual) >= severity_rank("HIGH"):
                    bucket["high_critical"] += 1
                if residual == "CRITICAL":
                    bucket["critical"] += 1
                elif residual == "HIGH":
                    bucket["high"] += 1
                elif residual == "MEDIUM":
                    bucket["medium"] += 1
                else:
                    bucket["low_info"] += 1
                asset_key = str(finding.get("asset_key") or "")
                if asset_key in crown_assets and severity_rank(residual) >= severity_rank("HIGH"):
                    level_counts[5] += 1
                else:
                    mapped_level = severity_to_tcvn_level(residual)
                    mapped_level = max(1, min(4, mapped_level))
                    level_counts[mapped_level] += 1
    groups: list[dict[str, Any]] = []
    for gid, bucket in group_stats.items():
        bucket["residual_risk_score"] = round(bucket["residual_risk_score"], 1)
        if bucket["unresolved"] == 0:
            bucket["status"] = "COMPLIANT"
        elif bucket["unresolved"] <= max(1, int(bucket["total"] * 0.25)):
            bucket["status"] = "PARTIAL"
        else:
            bucket["status"] = "AT_RISK"
        bucket["status_label"] = TCVN_STATUS_LABELS[bucket["status"]]
        groups.append(bucket)
    total_unresolved = sum(g["unresolved"] for g in groups)
    total_findings = sum(g["total"] for g in groups)
    compliant_groups = sum(1 for g in groups if g["status"] == "COMPLIANT")
    levels = [
        {
            **level,
            "unresolved": int(level_counts.get(int(level["level"]), 0)),
        }
        for level in config["levels"]
    ]
    overall_status = "COMPLIANT" if total_unresolved == 0 else ("PARTIAL" if all(g["unresolved"] == 0 for g in groups if g["id"] in {"NETWORK", "IAM"}) else "AT_RISK")
    return {
        "standard": config["standard"],
        "title": config["title"],
        "disclaimer": TCVN_DISCLAIMER,
        "groups": groups,
        "levels": levels,
        "overall": {
            "status": overall_status,
            "status_label": TCVN_STATUS_LABELS[overall_status],
            "total_findings": total_findings,
            "unresolved": total_unresolved,
            "compliant_groups": compliant_groups,
            "total_groups": len(groups),
            "unassigned": unassigned,
            "highest_level": max([lvl["level"] for lvl in levels if lvl["unresolved"] > 0], default=0),
        },
    }


__all__ = ["build_tcvn_summary", "finding_tcvn_groups", "TCVN_DISCLAIMER", "TCVN_STATUS_LABELS"]
