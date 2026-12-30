from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.clustering import short_name
from app.engines.common import canonical_hash, norm_severity, stable_finding_ref
from app.engines.entity_resolution import EntityResolver, collect_identifiers, merge_attributes
from app.models import Finding, GraphEdge, GraphNode, IngestBatch, Project, User


class IngestWriter:
    """Single write path for every data source into the unified graph/findings store."""

    def __init__(
        self,
        session: Session,
        project: Project,
        user: User,
        *,
        source_kind: str,
        filename: str,
        source_mode: str,
    ):
        self.session = session
        self.project = project
        self.user = user
        self.tenant_id = project.tenant_id
        self.project_id = project.id
        self.batch = IngestBatch(
            tenant_id=self.tenant_id,
            project_id=self.project_id,
            source_kind=source_kind,
            filename=filename,
            source_mode=source_mode,
            stats={},
            warnings=[],
            created_by=user.id,
        )
        session.add(self.batch)
        session.flush()

        self.nodes: dict[str, GraphNode] = {
            n.node_key: n
            for n in session.scalars(select(GraphNode).where(GraphNode.project_id == self.project_id))
        }
        self.edges: dict[str, GraphEdge] = {
            e.edge_key: e
            for e in session.scalars(select(GraphEdge).where(GraphEdge.project_id == self.project_id))
        }
        self.findings: dict[str, Finding] = {
            f.finding_ref_id: f
            for f in session.scalars(select(Finding).where(Finding.project_id == self.project_id))
        }
        self.merged_aliases: dict[str, str] = {}
        for node in self.nodes.values():
            for alias in node.merged_from_keys or []:
                alias_text = str(alias)
                if alias_text:
                    self.merged_aliases[alias_text] = node.node_key
        self.resolver = EntityResolver(self.nodes.values())
        self.seen_nodes: set[str] = set()
        self.seen_findings: set[str] = set()
        self.touched_assets: set[str] = set()
        self.warnings: list[dict[str, str]] = []
        self.stats: dict[str, int] = {
            "nodes_created": 0,
            "nodes_updated": 0,
            "edges_created": 0,
            "edges_updated": 0,
            "findings_created": 0,
            "findings_updated": 0,
            "findings_deactivated": 0,
            "redactions": 0,
            "info_skipped": 0,
        }

    def add_warning(self, code: str, message: str) -> None:
        self.warnings.append({"code": code, "message": message})

    def upsert_node(self, candidate: dict[str, Any]) -> str:
        identifiers = collect_identifiers(candidate)
        default_key = str(candidate["node_key"])
        attrs = dict(candidate.get("attributes") or {})
        attr_ids = [{"type": t, "value": v} for t, v in identifiers]
        attrs["identifiers"] = attr_ids
        alias_target = self.merged_aliases.get(default_key)
        if alias_target and alias_target in self.nodes:
            key, matched = alias_target, True
        else:
            key, matched = self.resolver.resolve(
                identifiers,
                default_key,
                attributes=attrs,
                name=str(candidate.get("name") or ""),
                kind=str(candidate.get("kind") or ""),
            )
            if not matched and default_key in self.nodes:
                key, matched = default_key, True
        candidate_layer = str(candidate.get("layer") or "NETWORK").upper()

        if matched and key in self.nodes:
            node = self.nodes[key]
            existing_attrs = dict(node.attributes or {})
            existing_tb = node.trust_boundary
            existing_zone = node.zone
            overrides = set(node.manual_overrides or [])
            merged = merge_attributes(existing_attrs, attrs)
            if "is_crown_jewel" in overrides:
                if "is_crown_jewel" in existing_attrs:
                    merged["is_crown_jewel"] = existing_attrs.get("is_crown_jewel")
                else:
                    merged.pop("is_crown_jewel", None)
                if existing_attrs.get("crown_jewel_reason") is not None:
                    merged["crown_jewel_reason"] = existing_attrs.get("crown_jewel_reason")
                else:
                    merged.pop("crown_jewel_reason", None)
            if "zone" in overrides:
                if existing_attrs.get("zone_name") is not None:
                    merged["zone_name"] = existing_attrs.get("zone_name")
                else:
                    merged.pop("zone_name", None)
            node.attributes = merged
            existing_layers = {str(x).upper() for x in (node.layers or []) if x}
            if not existing_layers:
                existing_layers = {str(node.layer).upper()}
            existing_layers.add(candidate_layer)
            node.layers = sorted(existing_layers)
            self.resolver.register(
                key,
                identifiers,
                attributes=attrs,
                name=str(candidate.get("name") or ""),
                kind=str(candidate.get("kind") or ""),
            )
            candidate_role = str(candidate.get("role_tech") or "")
            if candidate_role and (not node.role_tech or node.role_tech in {"Máy chủ", "Host", "Workload"}):
                node.role_tech = candidate_role
            candidate_boundary = str(candidate.get("trust_boundary") or "")
            if "trust_boundary" in overrides:
                node.trust_boundary = existing_tb
            elif candidate_boundary and (not node.trust_boundary or node.trust_boundary in {"Mạng nội bộ", "Internal"}):
                node.trust_boundary = candidate_boundary
                if candidate.get("zone") and "zone" not in overrides:
                    node.zone = str(candidate["zone"])
            if "zone" in overrides:
                node.zone = existing_zone
            priority = {"VA": 1, "NETWORK": 1, "ARCH": 1, "K8S": 2, "AD": 3}
            candidate_domain = str(candidate.get("source_domain", "")).upper()
            if priority.get(candidate_domain, 0) > priority.get(node.source_domain, 0):
                node.layer = str(candidate.get("layer") or node.layer)
                node.source_domain = candidate_domain
                if candidate.get("kind"):
                    node.kind = str(candidate["kind"])
                if candidate.get("name"):
                    node.name = str(candidate["name"])
            candidate_seg = str(candidate.get("machine_segregation") or "")
            if candidate_seg and node.machine_segregation in {"NONE", "INTERNAL"} and candidate_seg not in {"NONE", "INTERNAL"}:
                node.machine_segregation = candidate_seg
            node.last_batch_id = self.batch.id
            self.stats["nodes_updated"] += 1
        else:
            key = default_key
            node = GraphNode(
                tenant_id=self.tenant_id,
                project_id=self.project_id,
                node_key=key,
                layer=candidate_layer,
                layers=[candidate_layer],
                kind=str(candidate.get("kind") or "PROCESS").upper(),
                name=str(candidate.get("name") or key),
                role_tech=str(candidate.get("role_tech") or ""),
                zone=str(candidate.get("zone") or ""),
                trust_boundary=str(candidate.get("trust_boundary") or "External"),
                machine_segregation=str(candidate.get("machine_segregation") or "NONE").upper(),
                source_domain=str(candidate.get("source_domain") or "VA").upper(),
                manual_overrides=[],
                merged_from_keys=[],
                attributes={**attrs, "identifiers": attr_ids},
                first_batch_id=self.batch.id,
                last_batch_id=self.batch.id,
            )
            self.session.add(node)
            self.nodes[key] = node
            self.resolver.register(
                key,
                identifiers,
                attributes=attrs,
                name=str(candidate.get("name") or ""),
                kind=str(candidate.get("kind") or ""),
            )
            self.stats["nodes_created"] += 1
        self.seen_nodes.add(key)
        return key

    def get_node(self, node_key: str) -> GraphNode | None:
        return self.nodes.get(node_key)

    def upsert_edge(self, candidate: dict[str, Any]) -> str | None:
        src_key = str(candidate.get("source_key") or "")
        dst_key = str(candidate.get("target_key") or "")
        src_key = self.merged_aliases.get(src_key, src_key)
        dst_key = self.merged_aliases.get(dst_key, dst_key)
        if not src_key or not dst_key or src_key == dst_key:
            return None
        src = self.nodes.get(src_key)
        dst = self.nodes.get(dst_key)
        if src is None or dst is None:
            return None
        kind = str(candidate.get("kind") or "FLOW").upper()
        label = str(candidate.get("label") or kind)
        provenance = str(candidate.get("provenance") or "OBSERVED").upper()
        if provenance not in {"OBSERVED", "INFERRED", "MANUAL_VERIFIED"}:
            provenance = "OBSERVED"
        structural = kind in {"CONTAINS", "BRIDGE", "MEMBER_OF", "JOINED_DOMAIN"}
        boundary = bool(candidate.get("is_boundary_crossing")) if candidate.get("is_boundary_crossing") is not None else False
        if not structural and src.trust_boundary != dst.trust_boundary:
            boundary = True
        has_tls = bool(candidate.get("has_tls")) if candidate.get("has_tls") is not None else False
        has_auth = bool(candidate.get("has_auth")) if candidate.get("has_auth") is not None else False
        if structural:
            has_tls = True
            has_auth = True
            boundary = False
        edge_key = "e:" + canonical_hash([src_key, dst_key, kind, label], 20)
        existing = self.edges.get(edge_key)
        attrs = dict(candidate.get("attributes") or {})
        if existing is not None:
            if existing.provenance == "INFERRED" and provenance in {"OBSERVED", "MANUAL_VERIFIED"}:
                existing.provenance = provenance
            elif existing.provenance == "OBSERVED" and provenance == "MANUAL_VERIFIED":
                existing.provenance = "MANUAL_VERIFIED"
            existing.is_boundary_crossing = bool(existing.is_boundary_crossing) or boundary
            existing.has_tls = bool(existing.has_tls) or has_tls
            existing.has_auth = bool(existing.has_auth) or has_auth
            existing.attributes = {**(existing.attributes or {}), **attrs}
            existing.batch_id = self.batch.id
            self.stats["edges_updated"] += 1
            return edge_key
        edge = GraphEdge(
            tenant_id=self.tenant_id,
            project_id=self.project_id,
            edge_key=edge_key,
            layer=str(candidate.get("layer") or src.layer).upper(),
            source_key=src_key,
            target_key=dst_key,
            kind=kind,
            protocol=(str(candidate["protocol"]).lower() if candidate.get("protocol") else None),
            port=(int(candidate["port"]) if candidate.get("port") is not None else None),
            label=label,
            provenance=provenance,
            status=str(candidate.get("status") or "ACTIVE").upper(),
            is_boundary_crossing=boundary,
            has_tls=has_tls,
            has_auth=has_auth,
            attributes=attrs,
            batch_id=self.batch.id,
        )
        self.session.add(edge)
        self.edges[edge_key] = edge
        self.stats["edges_created"] += 1
        return edge_key

    def upsert_finding(self, candidate: dict[str, Any], asset_key: str, *, track_asset: bool = True) -> str:
        asset_key = self.merged_aliases.get(asset_key, asset_key)
        asset = self.nodes.get(asset_key)
        source_domain = str(candidate.get("source_domain") or "").upper()
        vuln_id = str(candidate.get("vuln_id") or "").strip()
        port = candidate.get("port")
        protocol = candidate.get("protocol")
        ref = stable_finding_ref(source_domain, asset_key, vuln_id, port, protocol)
        severity = norm_severity(candidate.get("severity"))
        values = {
            "source_domain": source_domain,
            "asset_key": asset_key,
            "asset_name": str(candidate.get("asset_name") or (asset.name if asset else asset_key)),
            "vuln_id": vuln_id,
            "cve": candidate.get("cve") or None,
            "cwe": list(candidate.get("cwe") or []),
            "title": str(candidate.get("title") or vuln_id),
            "description": str(candidate.get("description") or ""),
            "recommendation": str(candidate.get("recommendation") or ""),
            "severity": severity,
            "cvss_score": candidate.get("cvss_score"),
            "cvss_vector": candidate.get("cvss_vector") or None,
            "port": int(port) if port is not None else None,
            "protocol": str(protocol).lower() if protocol else None,
            "stride_labels": list(candidate.get("stride_labels") or []),
            "stride_unmapped": bool(candidate.get("stride_unmapped")),
            "structured_flags": dict(candidate.get("structured_flags") or {}),
            "evidence": dict(candidate.get("evidence") or {}),
            "required_evidence_hint": str(candidate.get("required_evidence_hint") or ""),
            "is_active": True,
            "last_batch_id": self.batch.id,
        }
        existing = self.findings.get(ref)
        if existing is not None:
            for key, value in values.items():
                setattr(existing, key, value)
            self.stats["findings_updated"] += 1
        else:
            finding = Finding(
                tenant_id=self.tenant_id,
                project_id=self.project_id,
                finding_ref_id=ref,
                first_batch_id=self.batch.id,
                **values,
            )
            self.session.add(finding)
            self.findings[ref] = finding
            self.stats["findings_created"] += 1
        self.seen_findings.add(ref)
        if track_asset:
            self.touched_assets.add(asset_key)
        return ref

    def deactivate_missing_findings(self, source_domain: str, *, scope_assets: set[str] | None = None) -> int:
        count = 0
        for finding in self.findings.values():
            if finding.source_domain != source_domain or not finding.is_active:
                continue
            if finding.finding_ref_id in self.seen_findings:
                continue
            if scope_assets is not None and finding.asset_key not in scope_assets:
                continue
            finding.is_active = False
            count += 1
        self.stats["findings_deactivated"] += count
        return count

    def finalize(self, extra_stats: dict[str, Any] | None = None) -> dict[str, Any]:
        stats: dict[str, Any] = {**self.stats, **(extra_stats or {})}
        self.batch.stats = stats
        self.batch.warnings = self.warnings
        self.session.flush()
        return {
            "batch_id": str(self.batch.id),
            "source_kind": self.batch.source_kind,
            "source_mode": self.batch.source_mode,
            "filename": self.batch.filename,
            "stats": stats,
            "warnings": self.warnings,
            "created_at": self.batch.created_at.isoformat() if self.batch.created_at else None,
        }


def display_name(value: str, limit: int = 32) -> str:
    return short_name(value, limit)
