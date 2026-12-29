"""VA/VEX Correlator with App / Infra-Sidecar / Shared-Base splitter (pure domain core).

- APP: assigned to the application team owning the matched asset.
- INFRA_SIDECAR: one finding per (sidecar image, CVE) assigned to Platform-Infra, linked N-N to every
  affected asset via finding_affected_assets.
- SHARED_BASE: one root finding per (base image, CVE) assigned to Platform-BaseImage, linked N-N to
  every workload using that base image.
- VEX NOT_AFFECTED / FIXED -> suppressed (SUPPRESSED_BY_VEX, never pushed to Jira, never in Unmapped Queue).
- Unmatched records -> grouped by image/host for bulk-bind (Unmapped Queue).
All fingerprints are full 64-hex SHA-256.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from app.engines.common import strip_image_tag
from app.engines.defaults import normalize_ownership_rules
from app.engines.fingerprint import make_fingerprint

VEX_SUPPRESSED_STATUSES = {"NOT_AFFECTED", "FIXED"}


@dataclass
class VaCorrelationResult:
    correlated: list[dict[str, Any]] = field(default_factory=list)
    unmapped: list[dict[str, Any]] = field(default_factory=list)
    suppressed: list[dict[str, Any]] = field(default_factory=list)


def _field(record: Any, name: str, default: str = "") -> str:
    if isinstance(record, Mapping):
        value = record.get(name, default)
    else:
        value = getattr(record, name, default)
    return str(value if value is not None else default)


def _normalize_vex(value: str) -> str:
    return (value or "AFFECTED").strip().upper().replace(" ", "_").replace("-", "_")


def correlate_va_findings(
    project_id: str,
    va_records: Iterable[Any],
    assets_by_key: Mapping[str, Any],
    k8s_result: Mapping[str, Any],
    ownership_rules: Mapping[str, Any] | None = None,
) -> VaCorrelationResult:
    rules = normalize_ownership_rules(ownership_rules)
    sidecar_images = [str(x).lower() for x in (rules.get("sidecar_images") or [])]
    infra_team = str(rules.get("infra_sidecar_owner") or "Platform-Infra")
    shared_base_team = str(rules.get("shared_base_owner") or "Platform-BaseImage")
    shared_base_repos = set(k8s_result.get("shared_base_repos") or set())

    image_to_assets: dict[str, set[str]] = defaultdict(set)
    fqdn_to_asset: dict[str, str] = {}
    ip_to_asset: dict[str, str] = {}

    for ak, asset in assets_by_key.items():
        sel = asset.get("selectors") or {}
        for img in sel.get("image_repos") or []:
            image_to_assets[strip_image_tag(img)].add(ak)
        for host in sel.get("fqdns") or []:
            fqdn_to_asset[str(host).lower()] = ak
        for ip in sel.get("ips") or []:
            ip_to_asset[str(ip).lower()] = ak

    for wl in k8s_result.get("workloads", []):
        ak = wl.get("asset_key")
        if not ak:
            continue
        for c in wl.get("containers", []):
            if c.get("image_repo"):
                image_to_assets[c["image_repo"]].add(ak)
        for host in wl.get("ingress_hosts", []):
            fqdn_to_asset[str(host).lower()] = ak

    correlated: dict[str, dict[str, Any]] = {}
    suppressed: dict[str, dict[str, Any]] = {}
    unmapped_groups: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"count": 0, "severities": defaultdict(int), "sample_cves": [], "records": []}
    )

    def classify(img_repo: str, host: str) -> tuple[str, str, list[str], str]:
        """Return (owner_type, owner_team, asset_keys, fingerprint)."""
        if img_repo and any(pat in img_repo for pat in sidecar_images):
            affected = sorted(image_to_assets.get(img_repo, set()))
            return "INFRA_SIDECAR", infra_team, affected, make_fingerprint(project_id, "INFRA_SIDECAR", img_repo, "")
        if img_repo and img_repo in shared_base_repos:
            affected = sorted(image_to_assets.get(img_repo, set()))
            return "SHARED_BASE", shared_base_team, affected, make_fingerprint(project_id, "SHARED_BASE", img_repo, "")
        matched: set[str] = set()
        if img_repo and img_repo in image_to_assets:
            matched.update(image_to_assets[img_repo])
        elif host and host in fqdn_to_asset:
            matched.add(fqdn_to_asset[host])
        elif host and host in ip_to_asset:
            matched.add(ip_to_asset[host])
        if matched:
            ak = sorted(matched)[0]
            owner_team = (assets_by_key.get(ak) or {}).get("owner_team") or "Unassigned-Dev"
            return "APP", owner_team, sorted(matched), make_fingerprint(project_id, ak, "")
        return "UNMAPPED", "Unassigned-Dev", [], ""

    for record in va_records or []:
        cve_id = (_field(record, "cve_id") or _field(record, "finding_id")).strip()
        severity = (_field(record, "severity", "Medium") or "Medium").strip().capitalize()
        title = _field(record, "title").strip()
        img_repo = strip_image_tag(_field(record, "image_repo") or _field(record, "image"))
        host = (_field(record, "host") or _field(record, "fqdn") or _field(record, "ip")).strip().lower()
        vex_status = _normalize_vex(_field(record, "vex_status", "AFFECTED"))
        source_ref = img_repo or host
        jira_tag = _field(record, "jira_tag", "VA-CVE") or "VA-CVE"
        incoming_status = _field(record, "status", "OPEN") or "OPEN"
        va_metadata = getattr(record, "va_metadata", None) if not isinstance(record, Mapping) else record.get("va_metadata")
        if not isinstance(va_metadata, Mapping):
            va_metadata = {}
        evidence_flags = getattr(record, "evidence_flags", None) if not isinstance(record, Mapping) else record.get("evidence_flags")
        if not isinstance(evidence_flags, Mapping):
            evidence_flags = {}

        owner_type, owner_team, affected, _ = classify(img_repo, host)

        if vex_status in VEX_SUPPRESSED_STATUSES:
            if owner_type == "INFRA_SIDECAR":
                fp = make_fingerprint(project_id, "INFRA_SIDECAR", img_repo, cve_id)
            elif owner_type == "SHARED_BASE":
                fp = make_fingerprint(project_id, "SHARED_BASE", img_repo, cve_id)
            elif owner_type == "APP":
                fp = make_fingerprint(project_id, affected[0], cve_id)
            else:
                fp = make_fingerprint(project_id, "VEX_SUPPRESSED", source_ref or "unknown", cve_id)
            suppressed[fp] = {
                "fingerprint": fp,
                "jira_tag": jira_tag,
                "owner_type": owner_type if owner_type != "UNMAPPED" else "APP",
                "owner_team": owner_team,
                "asset_keys": affected,
                "source_ref": source_ref,
                "cve_id": cve_id,
                "severity": severity,
                "vex_status": vex_status,
                "title": title,
                "jira_action": "SUPPRESSED_BY_VEX",
                "status": "SUPPRESSED_BY_VEX",
                "va_metadata": dict(va_metadata),
                "evidence_flags": dict(evidence_flags),
            }
            continue

        if owner_type == "INFRA_SIDECAR":
            fp = make_fingerprint(project_id, "INFRA_SIDECAR", img_repo, cve_id)
            if fp not in correlated:
                correlated[fp] = {
                    "fingerprint": fp, "jira_tag": jira_tag, "owner_type": "INFRA_SIDECAR",
                    "owner_team": infra_team, "asset_keys": set(affected), "source_ref": img_repo,
                    "cve_id": cve_id, "severity": severity, "vex_status": vex_status, "title": title,
                    "status": incoming_status, "va_metadata": dict(va_metadata), "evidence_flags": dict(evidence_flags),
                }
            else:
                correlated[fp]["asset_keys"].update(affected)
            continue

        if owner_type == "SHARED_BASE":
            fp = make_fingerprint(project_id, "SHARED_BASE", img_repo, cve_id)
            if fp not in correlated:
                correlated[fp] = {
                    "fingerprint": fp, "jira_tag": jira_tag, "owner_type": "SHARED_BASE",
                    "owner_team": shared_base_team, "asset_keys": set(affected), "source_ref": img_repo,
                    "cve_id": cve_id, "severity": severity, "vex_status": vex_status, "title": title,
                    "status": incoming_status, "va_metadata": dict(va_metadata), "evidence_flags": dict(evidence_flags),
                }
            else:
                correlated[fp]["asset_keys"].update(affected)
            continue

        if owner_type == "APP":
            for ak in affected:
                owner_team_ak = (assets_by_key.get(ak) or {}).get("owner_team") or "Unassigned-Dev"
                fp = make_fingerprint(project_id, ak, cve_id)
                if fp not in correlated:
                    correlated[fp] = {
                        "fingerprint": fp, "jira_tag": jira_tag, "owner_type": "APP",
                        "owner_team": owner_team_ak, "asset_keys": {ak}, "source_ref": source_ref,
                        "cve_id": cve_id, "severity": severity, "vex_status": vex_status, "title": title,
                        "status": incoming_status, "va_metadata": dict(va_metadata), "evidence_flags": dict(evidence_flags),
                    }
                else:
                    correlated[fp]["asset_keys"].add(ak)
            continue

        grp_key = source_ref or "UNKNOWN_SOURCE"
        group = unmapped_groups[grp_key]
        group["count"] += 1
        group["severities"][severity] += 1
        if len(group["sample_cves"]) < 5 and cve_id:
            group["sample_cves"].append(cve_id)
        group["records"].append(
            {
                "cve_id": cve_id,
                "severity": severity,
                "title": title,
                "vex_status": vex_status,
                "source_ref": source_ref,
                "jira_tag": jira_tag,
                "status": incoming_status,
                "va_metadata": dict(va_metadata),
                "evidence_flags": dict(evidence_flags),
            }
        )

    correlated_list: list[dict[str, Any]] = []
    for item in correlated.values():
        item["asset_keys"] = sorted(item["asset_keys"])
        correlated_list.append(item)

    unmapped_list: list[dict[str, Any]] = []
    for grp_key, info in sorted(unmapped_groups.items(), key=lambda x: -x[1]["count"]):
        unmapped_list.append(
            {
                "unmapped_target": grp_key,
                "target_kind": "IMAGE" if "/" in grp_key or ":" in grp_key else "HOST",
                "total_findings": info["count"],
                "severity_breakdown": dict(info["severities"]),
                "sample_cves": list(info["sample_cves"]),
                "records": list(info["records"]),
            }
        )

    return VaCorrelationResult(correlated=correlated_list, unmapped=unmapped_list, suppressed=list(suppressed.values()))
