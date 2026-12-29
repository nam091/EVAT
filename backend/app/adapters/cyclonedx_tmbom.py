"""CycloneDX TM-BOM 2.0 exporter — PostgreSQL Canonical Schema -> CycloneDX JSON (components/services/dependencies/vulnerabilities/annotations)."""
from __future__ import annotations

import json
import uuid
from typing import Any

from app.ports.exporter import IReportExporter, ReportBundle

SEVERITY_MAP = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low"}
VEX_SUPPRESSED = {"NOT_AFFECTED", "FIXED", "FALSE_POSITIVE"}


def _vex_state(finding: dict[str, Any]) -> str:
    status = finding.get("status")
    vex_status = str(finding.get("vex_status") or "").upper()
    if status in ("CLOSED", "OBSOLETE"):
        return "resolved"
    if status == "SUPPRESSED_BY_VEX" or vex_status in VEX_SUPPRESSED:
        return "not_affected"
    return "exploitable"


def _props(pairs: list[tuple[str, Any]]) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    for name, value in pairs:
        if value is None:
            continue
        if isinstance(value, bool):
            text = "true" if value else "false"
        elif isinstance(value, (list, tuple)):
            text = ",".join(str(v) for v in value)
        else:
            text = str(value)
        result.append({"name": name, "value": text})
    return result


class CycloneDxTmBomExporter(IReportExporter):
    """Standalone export plugin: never includes SAC Exploit Notes / VA Raw Evidence."""

    @property
    def exporter_name(self) -> str:
        return "cyclonedx-tmbom"

    @property
    def content_type(self) -> str:
        return "application/json"

    @property
    def file_extension(self) -> str:
        return "json"

    def export(self, bundle: ReportBundle) -> bytes:
        project_ref = f"project:{bundle.project_id}"
        components: list[dict[str, Any]] = []
        for asset in bundle.assets:
            key = asset.get("asset_key", "")
            flags = asset.get("exposure_flags") or {}
            components.append(
                {
                    "type": "data" if str(asset.get("zone", "")).upper() in ("DATA", "DB", "STORAGE") else "application",
                    "bom-ref": f"asset:{key}",
                    "name": key,
                    "description": f"zone={asset.get('zone', '')}; owner_team={asset.get('owner_team', '')}",
                    "properties": _props(
                        [
                            ("sac:asset_key", key),
                            ("sac:owner_team", asset.get("owner_team")),
                            ("sac:zone", asset.get("zone")),
                            ("sac:lifecycle_status", asset.get("lifecycle_status")),
                            *[(f"sac:exposure_flag:{flag_key}", flag_value) for flag_key, flag_value in sorted(flags.items())],
                        ]
                    ),
                }
            )

        services: list[dict[str, Any]] = []
        dependencies: list[dict[str, Any]] = []
        incoming: dict[str, list[str]] = {}
        for flow in bundle.flows:
            flow_key = flow.get("flow_key", "")
            source = flow.get("source_asset_key", "")
            target = flow.get("target_asset_key", "")
            flow_ref = f"flow:{flow_key}"
            services.append(
                {
                    "bom-ref": flow_ref,
                    "name": flow_key,
                    "description": f"{source} -> {target}",
                    "properties": _props(
                        [
                            ("sac:flow_key", flow_key),
                            ("sac:source_asset_key", source),
                            ("sac:target_asset_key", target),
                            ("sac:data_class", flow.get("data_class")),
                            ("sac:auth_mode", flow.get("auth_mode")),
                            ("sac:op_type", flow.get("op_type")),
                            ("sac:crosses_trust_boundary", flow.get("crosses_trust_boundary")),
                            ("sac:has_object_id_param", flow.get("has_object_id_param")),
                            ("sac:idempotency_implemented", flow.get("idempotency_implemented")),
                            ("sac:object_level_authz_verified", flow.get("object_level_authz_verified")),
                            ("sac:sensitive_logging_masked", flow.get("sensitive_logging_masked")),
                            ("sac:rate_limit_and_lockout_verified", flow.get("rate_limit_and_lockout_verified")),
                            ("sac:webhook_hmac_and_replay_verified", flow.get("webhook_hmac_and_replay_verified")),
                        ]
                    ),
                }
            )
            dependencies.append({"ref": flow_ref, "dependsOn": [f"asset:{source}", f"asset:{target}"]})
            incoming.setdefault(target, []).append(flow_ref)
        for asset in bundle.assets:
            key = asset.get("asset_key", "")
            dependencies.append({"ref": f"asset:{key}", "dependsOn": incoming.get(key, [])})

        vulnerabilities: list[dict[str, Any]] = []
        for finding in bundle.findings:
            finding_id = finding.get("finding_id", "")
            affects = [{"ref": f"asset:{key}"} for key in (finding.get("affected_asset_keys") or [])]
            if not affects and finding.get("target_key"):
                target_key = str(finding["target_key"])
                if any(a.get("asset_key") == target_key for a in bundle.assets):
                    affects = [{"ref": f"asset:{target_key}"}]
            vulnerabilities.append(
                {
                    "bom-ref": f"finding:{finding_id}",
                    "id": finding.get("cve_id") or finding.get("rule_id") or finding_id,
                    "source": {"name": "SAC-TM", "url": "https://sac.local/threat-modeling"},
                    "ratings": [
                        {
                            "severity": SEVERITY_MAP.get(str(finding.get("severity")), "unknown"),
                            "method": "other",
                            "source": {"name": "SAC-TM"},
                        }
                    ],
                    "description": finding.get("title", ""),
                    "detail": finding.get("evidence_summary") or "",
                    "recommendation": finding.get("recommendation") or "",
                    "analysis": {
                        "state": _vex_state(finding),
                        "detail": f"vex_status={finding.get('vex_status')}; status={finding.get('status')}",
                    },
                    "affects": affects,
                    "properties": _props(
                        [
                            ("sac:finding_id", finding_id),
                            ("sac:fingerprint", finding.get("fingerprint")),
                            ("sac:jira_tag", finding.get("jira_tag")),
                            ("sac:rule_id", finding.get("rule_id")),
                            ("sac:owner_type", finding.get("owner_type")),
                            ("sac:owner_team", finding.get("owner_team")),
                            ("sac:status", finding.get("status")),
                            ("sac:disposition", finding.get("disposition")),
                            ("sac:vex_status", finding.get("vex_status")),
                            ("sac:risk_acceptance_review_date", finding.get("risk_acceptance_review_date")),
                            ("sac:external_approver_name", finding.get("external_approver_name")),
                            ("sac:approval_reference", finding.get("approval_reference")),
                        ]
                    ),
                }
            )

        annotations: list[dict[str, Any]] = []
        for assumption in bundle.assumptions:
            annotations.append(
                {
                    "subjects": [project_ref],
                    "annotator": {"individual": assumption.get("owner") or "SAC"},
                    "timestamp": assumption.get("updated_at") or bundle.generated_at,
                    "text": (
                        f"Assumption: {assumption.get('assumption', '')} | Impact if wrong: {assumption.get('impact_if_wrong', '')} | "
                        f"Verifier: {assumption.get('verifier', '')} | Status: {assumption.get('status', '')} | Due: {assumption.get('due_date') or '—'}"
                    ),
                    "properties": _props(
                        [
                            ("sac:annotation_kind", "assumption"),
                            ("sac:assumption_id", assumption.get("assumption_id")),
                            ("sac:status", assumption.get("status")),
                            ("sac:due_date", assumption.get("due_date")),
                        ]
                    ),
                }
            )
        for snapshot in bundle.snapshots:
            subjects = [project_ref]
            if snapshot.get("finding_id"):
                subjects.append(f"finding:{snapshot['finding_id']}")
            annotations.append(
                {
                    "subjects": subjects,
                    "annotator": {"individual": snapshot.get("approved_by") or "SAC"},
                    "timestamp": snapshot.get("approved_at") or bundle.generated_at,
                    "text": (
                        f"Risk Acceptance Snapshot: external_approver_name={snapshot.get('external_approver_name') or '—'}; "
                        f"approval_reference={snapshot.get('approval_reference') or '—'}; recorded_by={snapshot.get('recorded_by') or '—'}; "
                        f"review_date={snapshot.get('review_date')}; frozen_payload_hash={snapshot.get('frozen_payload_hash')}"
                    ),
                    "properties": _props(
                        [
                            ("sac:annotation_kind", "risk_acceptance_snapshot"),
                            ("sac:snapshot_id", snapshot.get("snapshot_id")),
                            ("sac:external_approver_name", snapshot.get("external_approver_name")),
                            ("sac:approval_reference", snapshot.get("approval_reference")),
                            ("sac:recorded_by", snapshot.get("recorded_by")),
                            ("sac:frozen_payload_hash", snapshot.get("frozen_payload_hash")),
                        ]
                    ),
                }
            )

        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": bundle.generated_at,
                "tools": [{"vendor": "SAC", "name": "sac-tm-tmbom-exporter", "version": "2.0.0"}],
                "component": {
                    "type": "application",
                    "bom-ref": project_ref,
                    "name": bundle.project_name or bundle.project_id,
                    "description": "SAC Threat Modeling & VA — TM-BOM 2.0",
                },
                "properties": _props(
                    [
                        ("sac:tmbom:schema", "sac-tm.tmbom.v2"),
                        ("sac:tmbom:specVersion", "1.5"),
                        ("sac:project_id", bundle.project_id),
                        ("sac:tenant_id", (bundle.project_meta or {}).get("tenant_id")),
                        ("sac:ai_policy", (bundle.project_meta or {}).get("ai_policy")),
                    ]
                ),
            },
            "components": components,
            "services": services,
            "dependencies": dependencies,
            "vulnerabilities": vulnerabilities,
            "annotations": annotations,
        }
        return json.dumps(bom, indent=2, ensure_ascii=False).encode("utf-8")
