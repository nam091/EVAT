from __future__ import annotations

import base64
import io
import json
import re
from pathlib import Path
from urllib.parse import quote

import pytest
from openpyxl import load_workbook
from sqlalchemy import select, text

from app.core.db import OwnerSessionLocal
from app.engines.clustering import compute_clusters
from app.engines.entity_resolution import EntityResolver, collect_identifiers
from app.engines.tcvn_mapper import TCVN_DISCLAIMER, finding_tcvn_groups
from app.engines.what_if import ACTION_HANDLERS
from app.ingestors import registry as ingestor_registry
from tests.conftest import (
    create_project,
    ingest_full_sample,
    login,
    sample_bytes,
    simple_nessus,
    upload,
)

ROOT = Path(__file__).resolve().parents[2]
PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/p9sAAAAASUVORK5CYII="
)


def _node(key: str, **extra):
    base = {
        "node_key": key,
        "layer": "NETWORK",
        "kind": "PROCESS",
        "name": key,
        "role_tech": "Web Server",
        "zone": "DMZ",
        "trust_boundary": "DMZ",
        "machine_segregation": "INTERNAL",
        "source_domain": "VA",
        "attributes": {},
    }
    base.update(extra)
    return base


def _finding(ref: str, asset_key: str, severity: str = "HIGH", **extra):
    base = {
        "finding_ref_id": ref,
        "source_domain": "VA",
        "asset_key": asset_key,
        "asset_name": asset_key,
        "vuln_id": ref,
        "title": ref,
        "severity": severity,
        "structured_flags": {},
        "stride_labels": ["T"],
        "is_active": True,
    }
    base.update(extra)
    return base


def _edge(key: str, src: str, dst: str, **attrs):
    return {
        "id": key,
        "edge_key": key,
        "layer": "NETWORK",
        "source_key": src,
        "target_key": dst,
        "kind": "FLOW",
        "label": "HTTPS",
        "provenance": "OBSERVED",
        "status": "ACTIVE",
        "is_boundary_crossing": True,
        "has_tls": True,
        "has_auth": True,
        "attributes": {},
        **attrs,
    }


def test_fix1_firewall_flow_pair_prevents_cross_zone_shortcut():
    from app.engines.attack_simulator import simulate_attack_paths

    nodes = [
        _node("ext", kind="EXTERNAL_ENTITY", name="Internet", trust_boundary="External", machine_segregation="EXTERNAL", zone="WAN"),
        _node("fw", kind="FIREWALL", name="FW", trust_boundary="Perimeter", machine_segregation="PERIMETER", zone="PERIMETER"),
        _node("db", kind="DATA_STORE", name="DB", role_tech="Database", trust_boundary="DATA", zone="DATA"),
    ]
    # ext->fw is only for flow_pair P1; fw->db belongs to P2, so DB must be unreachable.
    edges = [
        _edge("e:in", "ext", "fw", label="P1", attributes={"flow_pair": "FW|WAN->APP", "direction": "to_firewall"}),
        _edge("e:out", "fw", "db", label="P2", attributes={"flow_pair": "FW|WAN->DATA", "direction": "from_firewall"}),
    ]
    result = simulate_attack_paths(nodes=nodes, edges=edges, findings=[], verifications=[], crown_jewel_roles=["Database"])
    assert result["paths"] == []

    # Adding the matching ingress pair makes the DB path reachable through the firewall.
    edges.append(
        _edge("e:in2", "ext", "fw", label="P2", attributes={"flow_pair": "FW|WAN->DATA", "direction": "to_firewall"})
    )
    edges.append(
        _edge("e:in2-dup", "ext", "fw", label="P2-dup", attributes={"flow_pair": "FW|WAN->DATA", "direction": "to_firewall"})
    )
    result2 = simulate_attack_paths(nodes=nodes, edges=edges, findings=[], verifications=[], crown_jewel_roles=["Database"])
    assert len(result2["paths"]) == 1
    path = result2["paths"][0]
    assert path["crown_jewel_key"] == "db"
    ingress_step = path["steps"][0]
    assert ingress_step["flow_pair"] == "FW|WAN->DATA"
    # Parallel edges with the same (u, v, flow_pair) collapse but preserve their reasons.
    assert len(ingress_step["edge_reasons"]) == 2
    assert all(step["flow_pair"] == "FW|WAN->DATA" for step in path["steps"] if step.get("to_key") == "fw" or step.get("from_key") == "fw")


def test_fix2_canonical_host_merge_requires_domain_and_ip_compatibility():
    existing = {
        "node_key": "host:10.0.0.1",
        "layer": "NETWORK",
        "kind": "HOST",
        "name": "DC01.CORP.A",
        "attributes": {"fqdn": "dc01.corp.a", "ip": "10.0.0.1", "ips": ["10.0.0.1"]},
    }
    resolver = EntityResolver([existing])

    def resolve(candidate):
        identifiers = collect_identifiers(candidate)
        return resolver.resolve(
            identifiers,
            str(candidate["node_key"]),
            attributes=candidate.get("attributes") or {},
            name=str(candidate.get("name") or ""),
            kind=str(candidate.get("kind") or ""),
        )

    # (a) different domains must NOT merge even with same canonical token and same IP.
    assert resolve({"node_key": "host:new1", "kind": "HOST", "name": "dc-01.corp.b", "attributes": {"fqdn": "dc-01.corp.b"}})[1] is False
    # (b) same domain but disjoint IP must NOT merge.
    assert resolve({"node_key": "host:new2", "kind": "HOST", "name": "dc-01.corp.a", "attributes": {"fqdn": "dc-01.corp.a", "ip": "10.0.0.99"}})[1] is False
    # same domain + overlapping IP merges.
    assert resolve({"node_key": "host:new3", "kind": "HOST", "name": "dc-01.corp.a", "attributes": {"fqdn": "dc-01.corp.a", "ip": "10.0.0.1"}})[1] is True
    # one side has no domain and no IP conflict merges.
    assert resolve({"node_key": "host:new4", "kind": "HOST", "name": "dc01", "attributes": {}})[1] is True
    # one side has no domain but IP conflicts must NOT merge.
    assert resolve({"node_key": "host:new5", "kind": "HOST", "name": "dc01", "attributes": {"ip": "10.0.0.2"}})[1] is False


def test_fix3_hidden_zone_does_not_cartesian_expand_edges():
    zone = _node("zone:app", kind="ZONE", name="APP", zone="APP", trust_boundary="APP", machine_segregation="INTERNAL")
    members = [
        _node("h1", kind="HOST", name="h1", role_tech="Web Server", zone="APP", trust_boundary="APP", attributes={"ip": "10.1.0.1", "ips": ["10.1.0.1"]}),
        _node("h2", kind="HOST", name="h2", role_tech="Core API", zone="APP", trust_boundary="APP", attributes={"ip": "10.1.0.2", "ips": ["10.1.0.2"]}),
        _node("h3", kind="HOST", name="h3", role_tech="Database", zone="APP", trust_boundary="APP", attributes={"ip": "10.1.0.3", "ips": ["10.1.0.3"]}),
    ]
    fw = _node("fw", kind="FIREWALL", name="FW", zone="PERIMETER", trust_boundary="Perimeter", machine_segregation="PERIMETER")
    edges = [
        {"id": "e:c1", "edge_key": "e:c1", "kind": "CONTAINS", "source_key": "zone:app", "target_key": "h1", "label": "member", "status": "ACTIVE", "attributes": {}},
        {"id": "e:c2", "edge_key": "e:c2", "kind": "CONTAINS", "source_key": "zone:app", "target_key": "h2", "label": "member", "status": "ACTIVE", "attributes": {}},
        {"id": "e:c3", "edge_key": "e:c3", "kind": "CONTAINS", "source_key": "zone:app", "target_key": "h3", "label": "member", "status": "ACTIVE", "attributes": {}},
        _edge("e:f1", "fw", "zone:app", label="HTTPS", attributes={}),
    ]
    result = compute_clusters(nodes=[zone, *members, fw], edges=edges, findings=[], verifications=[], crown_jewel_roles=[])
    assert "zone:app" in result["hidden_zone_keys"]
    cluster_ids = {c["id"] for c in result["clusters"]}
    assert "nd:zone:app" not in cluster_ids
    member_clusters = {result["node_to_cluster"][k] for k in ("h1", "h2", "h3")}
    assert len(member_clusters) == 3
    fw_cluster = result["node_to_cluster"]["fw"]
    out_edges = [e for e in result["edges"] if e["source"] == fw_cluster and e["target"] in member_clusters]
    assert len(out_edges) == 1, "zone edge must use one representative, not fan out to every member cluster"

    # Explicit CIDR target resolves only to the matching member cluster.
    edges_cidr = edges[:-1] + [
        _edge("e:f1", "fw", "zone:app", label="HTTPS", attributes={"dst_cidr": "10.1.0.2/32"})
    ]
    result_cidr = compute_clusters(nodes=[zone, *members, fw], edges=edges_cidr, findings=[], verifications=[], crown_jewel_roles=[])
    fw_cluster2 = result_cidr["node_to_cluster"]["fw"]
    out_edges2 = [e for e in result_cidr["edges"] if e["source"] == fw_cluster2]
    assert len(out_edges2) == 1
    assert out_edges2[0]["target"] == result_cidr["node_to_cluster"]["h2"]


def test_tcvn_mapper_and_what_if_handlers_are_pure_registries():
    assert set(ACTION_HANDLERS) == {"BLOCK_NODE", "BLOCK_EDGE", "PATCH_FINDING", "PATCH_CVE", "PATCH_NODE_EXPLOITS", "APPLY_CONTROL"}
    assert all(callable(handler) for handler in ACTION_HANDLERS.values())
    groups = finding_tcvn_groups({"source_domain": "NETWORK", "stride_labels": ["T"], "title": "ACL any-any"})
    assert [g["id"] for g in groups] == ["NETWORK"]
    what_if_src = (ROOT / "backend/app/engines/what_if.py").read_text(encoding="utf-8")
    tcvn_src = (ROOT / "backend/app/engines/tcvn_mapper.py").read_text(encoding="utf-8")
    assert "sqlalchemy" not in what_if_src and "fastapi" not in what_if_src
    assert "sqlalchemy" not in tcvn_src and "fastapi" not in tcvn_src
    assert TCVN_DISCLAIMER == "Ánh xạ tham chiếu kỹ thuật (sơ bộ)"


def test_network_vendor_objects_groups_and_unresolved_warning(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Vendor Objects", code="VOBJ-1")
    cisco = b"""
hostname edge-obj
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.252
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.50.0.1 255.255.255.0
object network WEB1
 host 10.50.0.10
object network WEB2
 subnet 10.50.0.16 255.255.255.240
object-group network WEB-SERVERS
 network-object object WEB1
 network-object object WEB2
object-group service WEB-PORTS tcp
 port-object eq https
 port-object range 8080 8090
access-list outside_in extended permit tcp any object-group WEB-SERVERS object-group WEB-PORTS
access-list outside_in extended permit tcp any object-group MISSING-NET eq https
access-list outside_in extended deny ip any any
"""
    resp = upload(client, lead, pid, "network", "cisco-objects.cfg", cisco)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["stats"]["rules"] == 5  # 2 dst CIDR x 2 service specs + explicit deny
    assert any(w["code"] == "UNRESOLVED_OBJECT" and "MISSING-NET" in w["message"] for w in body["warnings"])
    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    assert not any(f["vuln_id"].startswith("EVAT-NET-001") for f in findings)

    pid2 = create_project(client, lead, name="Vendor Forti", code="VOBJ-2")
    forti = b"""
config system global
 set hostname fw-forti
end
config system interface
 edit "port1"
  set alias "WAN"
  set ip 198.51.100.2 255.255.255.252
  set allowaccess ping https ssh http
 next
 edit "port2"
  set alias "LAN"
  set ip 10.60.0.1 255.255.255.0
 next
end
config firewall address
 edit "h1"
  set subnet 10.60.0.10 255.255.255.255
 next
 edit "h2"
  set subnet 10.60.0.11 255.255.255.255
 next
end
config firewall addrgrp
 edit "grp-inner"
  set member "h1" "h2"
 next
 edit "grp-outer"
  set member "grp-inner"
 next
end
config firewall service custom
 edit "custom-https"
  set protocol TCP
  set tcp-portrange 443
 next
end
config firewall service group
 edit "svc-grp"
  set member "custom-https" "SSH"
 next
end
config firewall policy
 edit 1
  set name "Allow-Multi"
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "all"
  set dstaddr "grp-outer"
  set action accept
  set service "svc-grp"
 next
 edit 2
  set name "Unresolved-Policy"
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "all"
  set dstaddr "missing-grp"
  set action accept
  set service "HTTPS"
 next
end
"""
    resp2 = upload(client, lead, pid2, "network", "forti-objects.conf", forti)
    assert resp2.status_code == 200, resp2.text
    body2 = resp2.json()
    assert body2["stats"]["rules"] == 4  # 2 dst CIDR x 2 services; unresolved policy skipped
    assert any(w["code"] == "UNRESOLVED_OBJECT" and "missing-grp" in w["message"] for w in body2["warnings"])
    findings2 = client.get(f"/api/v1/projects/{pid2}/findings", headers=lead).json()["findings"]
    assert not any(f["vuln_id"].startswith("EVAT-NET-001") for f in findings2)

    pid3 = create_project(client, lead, name="Vendor PAN XML", code="VOBJ-3")
    pan_xml = """<config>
  <devices><entry name="localhost.localdomain">
    <deviceconfig><system><hostname>pan-xml</hostname></system></deviceconfig>
    <network>
      <interface><ethernet>
        <entry name="ethernet1/1"><layer3><ip><entry name="198.51.100.2/30"/></ip></layer3></entry>
      </ethernet></interface>
      <zone><entry name="untrust"><network><layer3><member>ethernet1/1</member></layer3></network></entry></zone>
    </network>
    <vsys><entry name="vsys1">
      <address>
        <entry name="web1"><ip-netmask>10.70.0.10/32</ip-netmask></entry>
        <entry name="web2"><ip-netmask>10.70.0.11/32</ip-netmask></entry>
      </address>
      <address-group><entry name="web-grp"><static><member>web1</member><member>web2</member></static></entry></address-group>
      <service><entry name="svc-https"><protocol><tcp><port>443</port></tcp></protocol></entry></service>
      <service-group><entry name="web-svc"><members><member>svc-https</member><member>service-ssh</member></members></entry></service-group>
      <rulebase><security><rules>
        <entry name="Allow-XML">
          <from><member>untrust</member></from>
          <to><member>trust</member></to>
          <source><member>any</member></source>
          <destination><member>web-grp</member></destination>
          <service><member>web-svc</member></service>
          <action>allow</action>
        </entry>
        <entry name="Bad-XML">
          <from><member>untrust</member></from>
          <to><member>trust</member></to>
          <source><member>any</member></source>
          <destination><member>missing-addr</member></destination>
          <service><member>service-https</member></service>
          <action>allow</action>
        </entry>
      </rules></security></rulebase>
    </entry></vsys>
  </entry></devices>
</config>"""
    resp3 = upload(client, lead, pid3, "network", "pan-objects.xml", pan_xml.encode())
    assert resp3.status_code == 200, resp3.text
    body3 = resp3.json()
    assert body3["stats"]["rules"] == 4  # 2 dst CIDR x 2 services; unresolved rule skipped
    assert any(w["code"] == "UNRESOLVED_OBJECT" and "missing-addr" in w["message"] for w in body3["warnings"])
    findings3 = client.get(f"/api/v1/projects/{pid3}/findings", headers=lead).json()["findings"]
    assert not any(f["vuln_id"].startswith("EVAT-NET-001") for f in findings3)


def test_manual_override_merge_and_reingest_preserves(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Override", code="OVR-1", crown_jewel_roles=["Database"])
    nessus = simple_nessus(
        [
            {
                "ip": "10.90.0.5",
                "fqdn": "old-app.corp.local",
                "name": "old-app",
                "items": [{"attrs": {"port": "443", "protocol": "tcp", "severity": "3", "pluginID": "88001", "pluginFamily": "Web Servers"}, "plugin_name": "Old App High", "risk_factor": "High", "cves": ["CVE-2024-1111"]}],
            },
            {
                "ip": "10.90.0.6",
                "fqdn": "new-app.corp.local",
                "name": "new-app",
                "items": [{"attrs": {"port": "443", "protocol": "tcp", "severity": "2", "pluginID": "88002", "pluginFamily": "Web Servers"}, "plugin_name": "New App Medium", "risk_factor": "Medium"}],
            },
        ]
    )
    assert upload(client, lead, pid, "nessus", "apps.nessus", nessus).status_code == 200
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    node_keys = sorted({k for c in graph["nodes"] for k in c.get("member_keys", [])})
    old_key = next(k for k in node_keys if "10.90.0.5" in k)
    new_key = next(k for k in node_keys if "10.90.0.6" in k)

    override = client.patch(
        f"/api/v1/projects/{pid}/graph/nodes/{quote(old_key, safe=':')}",
        headers=lead,
        json={"is_crown_jewel": True, "trust_boundary": "DMZ", "zone": "DMZ-Zone"},
    )
    assert override.status_code == 200, override.text
    assert override.json()["attributes"].get("is_crown_jewel") is True
    assert override.json()["trust_boundary"] == "DMZ" and override.json()["zone"] == "DMZ-Zone"
    assert set(override.json()["manual_overrides"]) == {"is_crown_jewel", "trust_boundary", "zone"}

    merged = client.post(
        f"/api/v1/projects/{pid}/graph/merge-nodes",
        headers=lead,
        json={"source_key": old_key, "target_key": new_key},
    )
    assert merged.status_code == 200, merged.text
    body = merged.json()
    assert body["merged"] is True
    assert old_key in body["merged_from_keys"]
    target = body["target"]
    assert target["trust_boundary"] == "DMZ" and target["zone"] == "DMZ-Zone"
    assert target["attributes"]["is_crown_jewel"] is True
    assert set(target["manual_overrides"]) == {"is_crown_jewel", "trust_boundary", "zone"}

    # Re-ingest the same Nessus file: old node must not reappear and locked overrides must survive.
    assert upload(client, lead, pid, "nessus", "apps.nessus", nessus).status_code == 200
    graph2 = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    all_keys = {k for c in graph2["nodes"] for k in c.get("member_keys", [])}
    assert old_key not in all_keys
    assert new_key in all_keys
    detail = client.get(f"/api/v1/projects/{pid}/graph/node", headers=lead, params={"key": new_key}).json()["node"]
    assert detail["trust_boundary"] == "DMZ" and detail["zone"] == "DMZ-Zone"
    assert detail["attributes"]["is_crown_jewel"] is True
    assert set(detail["manual_overrides"]) == {"is_crown_jewel", "trust_boundary", "zone"}
    assert old_key in detail["merged_from_keys"]

    # Full manual CRUD is intentionally out of scope for v2.1.0.
    assert client.post(f"/api/v1/projects/{pid}/graph/nodes", headers=lead, json={"kind": "PROCESS", "name": "X"}).status_code in {404, 405}
    assert client.post(f"/api/v1/projects/{pid}/graph/edges", headers=lead, json={"source_key": old_key, "target_key": new_key}).status_code in {404, 405}
    assert client.delete(f"/api/v1/projects/{pid}/graph/nodes/{quote(new_key, safe=':')}", headers=lead).status_code in {404, 405}


def test_what_if_stateless_api_and_no_scenario_table(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="WhatIf", code="WI-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    choke = graph["attack_paths"]["choke_points"][0]

    before = client.post(
        f"/api/v1/projects/{pid}/simulate/what-if",
        headers=lead,
        json={"actions": [{"type": "BLOCK_NODE", "cluster_key": choke["key"]}], "save": True, "name": "Should not persist"},
    )
    assert before.status_code == 200, before.text
    body = before.json()
    assert body["paths_before"] == 4
    assert body["paths_after"] < body["paths_before"]
    assert body["paths_eliminated"] > 0
    assert body["exposure_reduction_pct"] > 0
    assert "scenario_id" not in body

    patched = client.post(
        f"/api/v1/projects/{pid}/simulate/what-if",
        headers=lead,
        json={"actions": [{"type": "PATCH_CVE", "cve": "CVE-2021-44228"}]},
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["risk_score_after"] < patched.json()["risk_score_before"]

    boundaries = [b["name"] for b in graph["boundaries"]]
    if len(boundaries) >= 2:
        control = client.post(
            f"/api/v1/projects/{pid}/simulate/what-if",
            headers=lead,
            json={"actions": [{"type": "APPLY_CONTROL", "control": "SEGMENTATION", "from_boundary": boundaries[0], "to_boundary": boundaries[1]}]},
        )
        assert control.status_code == 200, control.text
        assert control.json()["changed_counts"]["controls_applied"] == 1

    assert client.post(f"/api/v1/projects/{pid}/simulate/what-if", headers=lead, json={"actions": []}).status_code == 422
    assert client.post(f"/api/v1/projects/{pid}/simulate/what-if", headers=lead, json={"actions": [{"type": "NOPE"}]}).status_code == 422
    assert client.get(f"/api/v1/projects/{pid}/simulate/what-if/scenarios", headers=lead).status_code == 404
    assert client.delete(f"/api/v1/projects/{pid}/simulate/what-if/scenarios/00000000-0000-0000-0000-000000000000", headers=lead).status_code in {404, 405}
    owner = OwnerSessionLocal()
    try:
        assert owner.execute(text("SELECT to_regclass('public.what_if_scenarios')")).scalar() is None
    finally:
        owner.close()


def test_evidence_lifecycle_finalized_and_project_delete_cleanup(client):
    from app.core.config import get_settings

    lead = login(client, "lead")
    evidence_dir = Path(get_settings().evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    files_before = {p.name for p in evidence_dir.iterdir() if p.is_file()}
    pid = create_project(client, lead, name="Evidence", code="EVD-1")
    nessus = simple_nessus(
        [{"ip": "10.91.0.5", "fqdn": "evd-host.corp.local", "name": "evd-host", "items": [{"attrs": {"port": "443", "protocol": "tcp", "severity": "3", "pluginID": "88101", "pluginFamily": "Web Servers"}, "plugin_name": "Evidence Finding", "risk_factor": "High"}]}]
    )
    assert upload(client, lead, pid, "nessus", "evd.nessus", nessus).status_code == 200
    finding = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"][0]

    uploaded = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("poc.png", PNG_BYTES, "image/png")},
        data={"finding_ref_id": finding["finding_ref_id"]},
    )
    assert uploaded.status_code == 201, uploaded.text
    ev = uploaded.json()
    assert ev["sha256"] and ev["content_type"] == "image/png"
    after_upload_files = {p.name for p in evidence_dir.iterdir() if p.is_file()}
    new_upload_files = after_upload_files - files_before
    assert len(new_upload_files) == 1
    stored_file = evidence_dir / next(iter(new_upload_files))
    assert stored_file.is_file()

    listed = client.get(f"/api/v1/projects/{pid}/evidences", headers=lead, params={"finding_ref_id": finding["finding_ref_id"]}).json()
    assert listed["total"] == 1
    content = client.get(ev["content_url"], headers=lead)
    assert content.status_code == 200 and content.content == PNG_BYTES
    assert content.headers["content-type"].startswith("image/png")

    # Security validation
    assert client.post(f"/api/v1/projects/{pid}/evidences", headers=lead, files={"file": ("../evil.png", PNG_BYTES, "image/png")}, data={"finding_ref_id": finding["finding_ref_id"]}).status_code == 422
    assert client.post(f"/api/v1/projects/{pid}/evidences", headers=lead, files={"file": ("bad.exe", b"x", "application/octet-stream")}, data={"finding_ref_id": finding["finding_ref_id"]}).status_code == 422
    assert client.post(f"/api/v1/projects/{pid}/evidences", headers=lead, files={"file": ("fake.png", b"not-png", "image/png")}, data={"finding_ref_id": finding["finding_ref_id"]}).status_code == 422
    assert client.post(f"/api/v1/projects/{pid}/evidences", headers=lead, files={"file": ("mime.png", PNG_BYTES, "text/plain")}, data={"finding_ref_id": finding["finding_ref_id"]}).status_code == 422
    assert client.post(f"/api/v1/projects/{pid}/evidences", headers=lead, files={"file": ("no-target.png", PNG_BYTES, "image/png")}).status_code == 422
    assert client.post(f"/api/v1/projects/{pid}/evidences", headers=lead, files={"file": ("poc.png", PNG_BYTES, "image/png")}, data={"finding_ref_id": finding["finding_ref_id"]}).status_code == 201
    # stride note + evidence
    matrix = client.get(f"/api/v1/projects/{pid}/stride", headers=lead).json()
    node_row = next(r for r in matrix["rows"] if r["target_type"] == "NODE_CLUSTER")
    saved = client.put(
        f"/api/v1/projects/{pid}/stride/notes",
        headers=lead,
        json={"target_type": "NODE_CLUSTER", "target_key": node_row["target_key"], "stride_category": "S", "manual_note": "Đã kiểm chứng bằng ảnh cấu hình."},
    )
    assert saved.status_code == 200, saved.text
    assessment_id = saved.json()["cell"]["assessment_id"]
    assert assessment_id
    stride_ev = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("config.png", PNG_BYTES, "image/png")},
        data={"stride_assessment_id": assessment_id},
    )
    assert stride_ev.status_code == 201, stride_ev.text
    matrix2 = client.get(f"/api/v1/projects/{pid}/stride", headers=lead).json()
    row2 = next(r for r in matrix2["rows"] if r["target_key"] == node_row["target_key"])
    assert len(row2["cells"]["S"]["evidences"]) == 1
    assert row2["cells"]["S"]["assessment_id"] == assessment_id

    # FINALIZED blocks upload and delete with 409.
    assert client.post(f"/api/v1/projects/{pid}/status", headers=lead, json={"status": "FINALIZED"}).status_code == 200
    blocked_upload = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("late.png", PNG_BYTES, "image/png")},
        data={"finding_ref_id": finding["finding_ref_id"]},
    )
    assert blocked_upload.status_code == 409
    assert client.delete(f"/api/v1/projects/{pid}/evidences/{ev['id']}", headers=lead).status_code == 409

    # DRAFT project delete removes DB rows and physical files (0 orphans).
    pid_del = create_project(client, lead, name="Evidence Delete", code="EVD-DEL", status="DRAFT")
    assert upload(client, lead, pid_del, "nessus", "evd.nessus", nessus).status_code == 200
    finding_del = client.get(f"/api/v1/projects/{pid_del}/findings", headers=lead).json()["findings"][0]
    before_del_upload = {p.name for p in evidence_dir.iterdir() if p.is_file()}
    ev_del = client.post(
        f"/api/v1/projects/{pid_del}/evidences",
        headers=lead,
        files={"file": ("delete-me.png", PNG_BYTES, "image/png")},
        data={"finding_ref_id": finding_del["finding_ref_id"]},
    )
    assert ev_del.status_code == 201, ev_del.text
    after_del_upload = {p.name for p in evidence_dir.iterdir() if p.is_file()}
    new_del_files = after_del_upload - before_del_upload
    assert len(new_del_files) == 1
    stored_del = evidence_dir / next(iter(new_del_files))
    assert stored_del.is_file()
    deleted = client.delete(f"/api/v1/projects/{pid_del}", headers=lead)
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["remaining_rows"]["evidence_attachments"] == 0
    assert all(v == 0 for v in deleted.json()["remaining_rows"].values())
    assert not stored_del.exists()
    # cleanup the finalized test's files so temp dir stays tidy
    for p in evidence_dir.iterdir():
        if p.is_file() and p.name not in files_before:
            p.unlink(missing_ok=True)


def test_host_audit_nessus_compliance_json_and_csv(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Host Audit", code="HA-1")
    nessus = b"""<?xml version="1.0" encoding="UTF-8"?>
<NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm">
  <Report name="compliance">
    <ReportHost name="srv-compliance.corp.local">
      <HostProperties>
        <tag name="host-ip">10.92.0.5</tag>
        <tag name="host-fqdn">srv-compliance.corp.local</tag>
        <tag name="hostname">srv-compliance</tag>
      </HostProperties>
      <ReportItem port="0" protocol="tcp" severity="3" pluginID="77001" pluginName="Compliance Check" pluginFamily="Compliance">
        <cm:compliance-check-name>Ensure password policy and MFA authentication</cm:compliance-check-name>
        <cm:compliance-check-id>cis-1.1.1</cm:compliance-check-id>
        <cm:compliance-result>FAILED</cm:compliance-result>
        <cm:compliance-severity>HIGH</cm:compliance-severity>
        <cm:compliance-info>Password policy is weak</cm:compliance-info>
        <cm:compliance-solution>Enforce MFA and strong password policy</cm:compliance-solution>
      </ReportItem>
      <ReportItem port="0" protocol="tcp" severity="2" pluginID="77002" pluginName="Compliance Check" pluginFamily="Compliance">
        <cm:compliance-check-name>Ensure auditd logging and central log forwarding</cm:compliance-check-name>
        <cm:compliance-check-id>cis-4.1.1</cm:compliance-check-id>
        <cm:compliance-result>FAILED</cm:compliance-result>
        <cm:compliance-severity>MEDIUM</cm:compliance-severity>
        <cm:compliance-info>Audit logging is not forwarded</cm:compliance-info>
        <cm:compliance-solution>Configure auditd and remote syslog</cm:compliance-solution>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>"""
    resp = upload(client, lead, pid, "nessus", "compliance.nessus", nessus)
    assert resp.status_code == 200, resp.text
    assert resp.json()["stats"]["compliance_findings"] == 2
    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    compliance = [f for f in findings if f["source_domain"] == "HOST_AUDIT"]
    assert len(compliance) == 2
    stride_labels = {label for f in compliance for label in f["stride_labels"]}
    assert {"S", "R"} <= stride_labels
    matrix = client.get(f"/api/v1/projects/{pid}/stride", headers=lead).json()
    host_row = next(r for r in matrix["rows"] if r["target_type"] == "NODE_CLUSTER" and "srv-compliance" in r["label"].lower())
    assert host_row["cells"]["S"]["status"] == "AUTO" and host_row["cells"]["R"]["status"] == "AUTO"

    pid2 = create_project(client, lead, name="Host Audit JSON", code="HA-2")
    payload = {
        "hostname": "srv-json",
        "fqdn": "srv-json.corp.local",
        "ip": "10.92.0.6",
        "checks": [
            {"id": "AUTH-01", "title": "MFA and account authentication policy", "result": "failed", "severity": "high"},
            {"id": "AUD-01", "title": "Central audit logging retention", "result": "failed", "severity": "medium"},
            {"id": "PASS-01", "title": "Unrelated passing check", "result": "passed", "severity": "low"},
        ],
    }
    resp2 = upload(client, lead, pid2, "host-audit", "host-audit.json", json.dumps(payload).encode())
    assert resp2.status_code == 200, resp2.text
    assert resp2.json()["stats"]["failed_checks"] == 2
    findings2 = client.get(f"/api/v1/projects/{pid2}/findings", headers=lead).json()["findings"]
    labels2 = {label for f in findings2 for label in f["stride_labels"]}
    assert {"S", "R"} <= labels2
    matrix2 = client.get(f"/api/v1/projects/{pid2}/stride", headers=lead).json()
    row2 = next(r for r in matrix2["rows"] if r["target_type"] == "NODE_CLUSTER" and "srv-json" in r["label"].lower())
    assert row2["cells"]["S"]["status"] == "AUTO" and row2["cells"]["R"]["status"] == "AUTO"

    pid3 = create_project(client, lead, name="Host Audit CSV", code="HA-3")
    csv_data = b"hostname,fqdn,ip,id,title,result,severity\nsrv-csv,srv-csv.corp.local,10.92.0.7,CSV-01,SSH root login and password authentication,failed,high\nsrv-csv,srv-csv.corp.local,10.92.0.7,CSV-02,Sysmon audit log forwarding,failed,medium\n"
    resp3 = upload(client, lead, pid3, "host-audit", "host-audit.csv", csv_data)
    assert resp3.status_code == 200, resp3.text
    assert resp3.json()["stats"]["failed_checks"] == 2


def test_exports_excel_enhancements_tcvn_disclaimer_and_module_structure(client):
    lead = login(client, "lead")
    dev = login(client, "dev")
    pid = create_project(client, lead, name="Export v21", code="EXP-21", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    client.post(
        f"/api/v1/projects/{pid}/verifications",
        headers=lead,
        json={"finding_ref_id": findings[0]["finding_ref_id"], "status": "MITIGATED_BY_CONTROL", "compensating_control_type": "SEGMENTATION", "evidence_note": "Đã cách ly theo vùng."},
    )
    exported = client.get(f"/api/v1/projects/{pid}/export/findings.json", headers=dev)
    data = json.loads(exported.text)
    assert data["tcvn_disclaimer"] == TCVN_DISCLAIMER
    assert "what_if_scenarios" not in data
    tcvn = client.get(f"/api/v1/projects/{pid}/tcvn", headers=lead).json()
    assert tcvn["disclaimer"] == TCVN_DISCLAIMER
    assert len(tcvn["groups"]) == 4 and len(tcvn["levels"]) == 5

    for path in (f"/api/v1/projects/{pid}/export/findings.xlsx", f"/api/v1/projects/{pid}/export/excel"):
        xlsx = client.get(path, headers=lead)
        assert xlsx.status_code == 200
        workbook = load_workbook(io.BytesIO(xlsx.content))
        assert workbook.sheetnames == [
            "Tổng quan",
            "Bảng 3 lớp",
            "Đường tấn công & Choke Point",
            "STRIDE",
            "TCVN 11930 (Sơ bộ)",
        ]
        sheet = workbook["Bảng 3 lớp"]
        headers = [cell.value for cell in sheet[1]]
        assert headers[:8] == ["STT", "Mã CVE / Rule", "Miền", "Tên tài sản", "CWE", "Tiêu đề", "Mức gốc", "CVSS"]
        assert any("Nhóm TCVN 11930" in str(h) and TCVN_DISCLAIMER in str(h) for h in headers)
        # Conditional formatting for CRITICAL #8B0000 exists
        cf_colors = set()
        cf_formulas = set()
        for cf in sheet.conditional_formatting:
            for rule in cf.rules:
                if rule.dxf and rule.dxf.fill and rule.dxf.fill.fgColor:
                    cf_colors.add(str(rule.dxf.fill.fgColor.rgb).upper())
                for formula in rule.formula or []:
                    cf_formulas.add(str(formula))
        assert "008B0000" in cf_colors or "FF8B0000" in cf_colors or "8B0000" in cf_colors
        assert any("CRITICAL" in formula for formula in cf_formulas)
        # Data Validation dropdowns for verification status & compensating control
        validations = sheet.data_validations.dataValidation
        formulas = " ".join(str(dv.formula1) for dv in validations)
        assert "Chưa xác minh" in formulas and "Phân vùng cách ly" in formulas
        # Conditional formatting only applies to the Vietnamese severity column (G) and residual column (M), never H (CVSS).
        cf_ranges = {str(cf.sqref) for cf in sheet.conditional_formatting}
        assert cf_ranges == {f"G2:G{sheet.max_row}", f"M2:M{sheet.max_row}"}
        assert not any("H" in rng.split(":")[0] for rng in cf_ranges)
        sheet6 = workbook["TCVN 11930 (Sơ bộ)"]
        all_values = [str(cell.value) for row in workbook["Tổng quan"].iter_rows() for cell in row if cell.value is not None]
        all_values += [str(cell.value) for row in sheet6.iter_rows() for cell in row if cell.value is not None]
        assert any(TCVN_DISCLAIMER in value for value in all_values)
        assert not any("tuân thủ TCVN 11930" in value.lower() for value in all_values)
        assert workbook["Đường tấn công & Choke Point"].max_row > 5
        # No raw UUIDs in Excel cells
        uuid_re = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
        for ws in workbook.worksheets:
            for row in ws.iter_rows():
                for cell in row:
                    if isinstance(cell.value, str):
                        assert not uuid_re.search(cell.value), f"raw UUID in {ws.title}!{cell.coordinate}"

    # Module structure / registry / out-of-scope removal
    specs = ingestor_registry.list_ingestors()
    assert {spec.kind for spec in specs} == {"NESSUS", "K8S", "NETWORK", "AD", "ARCHITECTURE", "HOST_AUDIT"}
    assert all(callable(spec.detect) and callable(spec.ingest) for spec in specs)
    for rel in (
        "backend/app/ingestors/network/cisco.py",
        "backend/app/ingestors/network/fortigate.py",
        "backend/app/ingestors/network/paloalto.py",
        "backend/app/ingestors/network/structured.py",
        "backend/app/ingestors/network/csv_rules.py",
        "backend/app/ingestors/network/builder.py",
        "backend/app/ingestors/network.py",
        "backend/app/services/exporters/context.py",
        "backend/app/services/exporters/json_exporter.py",
        "backend/app/services/exporters/excel_exporter.py",
        "backend/app/services/exporters/drawio_exporter.py",
        "backend/app/engines/what_if.py",
        "backend/app/engines/tcvn_mapper.py",
        "backend/app/services/knowledge_service.py",
    ):
        assert (ROOT / rel).is_file(), rel
    assert not (ROOT / "backend/app/services/word_export_service.py").exists()
    assert not (ROOT / "backend/app/services/attack_tree_service.py").exists()
    assert "python-docx" not in (ROOT / "backend/requirements.txt").read_text(encoding="utf-8").lower()
    from app import models as model_module

    assert not hasattr(model_module, "WhatIfScenario")
    assert "what_if_scenarios" not in model_module.PROJECT_DATA_TABLES
    assert client.get(f"/api/v1/projects/{pid}/graph/attack-tree", headers=lead).status_code == 404
    assert client.get(f"/api/v1/projects/{pid}/export/docx", headers=lead).status_code == 404
    for rel in ("backend/app/ingestors/network/cisco.py", "backend/app/ingestors/network/fortigate.py", "backend/app/ingestors/network/paloalto.py", "backend/app/ingestors/network/builder.py"):
        assert len((ROOT / rel).read_text(encoding="utf-8").splitlines()) < 1000, rel


def test_knowledge_overrides_rls_tenant_isolation(client):
    admin = login(client, "admin")
    payload = {"CVE-2024-12345": ["79", "89"]}
    uploaded = client.post(
        "/api/v1/admin/knowledge/cve-cwe",
        headers=admin,
        files={"file": ("cve_cwe.json", json.dumps(payload).encode(), "application/json")},
    )
    assert uploaded.status_code == 200, uploaded.text
    assert uploaded.json()["cve_cwe"]["entry_count"] == 1
    assert client.get("/api/v1/admin/knowledge", headers=admin).json()["cve_cwe"]["present"] is True
    owner = OwnerSessionLocal()
    try:
        flags = owner.execute(
            text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname='knowledge_overrides'")
        ).one()
        assert tuple(flags) == (True, True)
    finally:
        owner.close()

def test_pan_cli_groups_and_sample_files_ingest(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="PAN CLI", code="PAN-CLI")
    cli = b"""set deviceconfig system hostname pan-cli-fw
set network interface ethernet ethernet1/1 layer3 ip 198.51.100.2/30
set zone untrust network layer3 ethernet1/1
set zone trust network layer3 ethernet1/2
set address web1 ip-netmask 10.80.0.10/32
set address web2 ip-netmask 10.80.0.11/32
set address-group web-grp static web1 web2
set service svc-https protocol tcp port 443
set service-group web-svc members svc-https service-ssh
set rulebase security rules Allow-CLI from untrust
set rulebase security rules Allow-CLI to trust
set rulebase security rules Allow-CLI source any
set rulebase security rules Allow-CLI destination web-grp
set rulebase security rules Allow-CLI service web-svc
set rulebase security rules Allow-CLI action allow
"""
    resp = upload(client, lead, pid, "network", "pan-cli.conf", cli)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["stats"]["rules"] == 4  # 2 dst CIDR x 2 services
    assert not any(w["code"] == "UNRESOLVED_OBJECT" for w in body["warnings"])

    # Bundled vendor and host-audit samples must ingest cleanly through the registry.
    for kind, relative, expect_min_rules in (
        ("network", "network/fortigate.conf", 1),
        ("network", "network/cisco-asa.conf", 1),
        ("network", "network/paloalto.xml", 1),
    ):
        sample_pid = create_project(client, lead, name=f"Sample {relative}", code="SMP-" + relative.split(".")[0][-6:].upper())
        sample_resp = upload(client, lead, sample_pid, kind, Path(relative).name, sample_bytes(relative))
        assert sample_resp.status_code == 200, f"{relative}: {sample_resp.text}"
        assert sample_resp.json()["stats"]["rules"] >= expect_min_rules, relative
    for relative in ("host_audit/nessus_compliance.nessus", "host_audit/hardeningkitty.json", "host_audit/lynis.csv"):
        sample_pid = create_project(client, lead, name=f"Sample {relative}", code="HA-" + relative.split(".")[0][-6:].upper())
        sample_resp = upload(client, lead, sample_pid, "host-audit", Path(relative).name, sample_bytes(relative))
        assert sample_resp.status_code == 200, f"{relative}: {sample_resp.text}"
        findings = client.get(f"/api/v1/projects/{sample_pid}/findings", headers=lead).json()["findings"]
        assert findings and all(f["source_domain"] == "HOST_AUDIT" for f in findings), relative


def test_evidence_extra_formats_limits_stride_guard_and_bulk_verification(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Evidence Bulk", code="EVD-BULK")
    nessus = simple_nessus(
        [
            {
                "ip": "10.93.0.5",
                "fqdn": "bulk-host.corp.local",
                "name": "bulk-host",
                "items": [
                    {"attrs": {"port": "443", "protocol": "tcp", "severity": "3", "pluginID": "88201", "pluginFamily": "Web Servers"}, "plugin_name": "Bulk One", "risk_factor": "High", "cves": ["CVE-2024-2222"]},
                    {"attrs": {"port": "8443", "protocol": "tcp", "severity": "2", "pluginID": "88202", "pluginFamily": "Web Servers"}, "plugin_name": "Bulk Two", "risk_factor": "Medium", "cves": ["CVE-2024-2222"]},
                ],
            }
        ]
    )
    assert upload(client, lead, pid, "nessus", "bulk.nessus", nessus).status_code == 200
    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    assert len(findings) == 2
    refs = [f["finding_ref_id"] for f in findings]

    too_large = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("too-large.txt", b"a" * (10 * 1024 * 1024 + 1), "text/plain")},
        data={"finding_ref_id": refs[0]},
    )
    assert too_large.status_code == 413, too_large.text
    json_ev = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("config.json", b'{"ok": true}', "application/json")},
        data={"finding_ref_id": refs[0]},
    )
    assert json_ev.status_code == 201, json_ev.text
    pdf_ev = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("report.pdf", b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n", "application/pdf")},
        data={"finding_ref_id": refs[0]},
    )
    assert pdf_ev.status_code == 201, pdf_ev.text
    assert pdf_ev.json()["content_type"] == "application/pdf"
    bad_pdf = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("fake.pdf", b"not-a-pdf", "application/pdf")},
        data={"finding_ref_id": refs[0]},
    )
    assert bad_pdf.status_code == 422
    assert client.delete(f"/api/v1/projects/{pid}/evidences/{json_ev.json()['id']}", headers=lead).status_code == 200

    matrix = client.get(f"/api/v1/projects/{pid}/stride", headers=lead).json()
    row = next(r for r in matrix["rows"] if r["target_type"] == "NODE_CLUSTER")
    saved = client.put(
        f"/api/v1/projects/{pid}/stride/notes",
        headers=lead,
        json={"target_type": "NODE_CLUSTER", "target_key": row["target_key"], "stride_category": "S", "manual_note": "Ghi chú có bằng chứng đính kèm."},
    )
    assert saved.status_code == 200, saved.text
    assessment_id = saved.json()["cell"]["assessment_id"]
    stride_ev = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("stride.png", PNG_BYTES, "image/png")},
        data={"stride_assessment_id": assessment_id},
    )
    assert stride_ev.status_code == 201, stride_ev.text
    blocked_clear = client.put(
        f"/api/v1/projects/{pid}/stride/notes",
        headers=lead,
        json={"target_type": "NODE_CLUSTER", "target_key": row["target_key"], "stride_category": "S", "manual_note": ""},
    )
    assert blocked_clear.status_code == 409
    assert blocked_clear.json()["detail"]["code"] == "STRIDE_NOTE_HAS_EVIDENCE"
    assert client.delete(f"/api/v1/projects/{pid}/evidences/{stride_ev.json()['id']}", headers=lead).status_code == 200
    cleared = client.put(
        f"/api/v1/projects/{pid}/stride/notes",
        headers=lead,
        json={"target_type": "NODE_CLUSTER", "target_key": row["target_key"], "stride_category": "S", "manual_note": ""},
    )
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["cell"]["assessment_id"] is None

    bulk = client.post(
        f"/api/v1/projects/{pid}/verifications/bulk",
        headers=lead,
        json={
            "finding_ref_ids": refs,
            "status": "MITIGATED_BY_CONTROL",
            "compensating_control_type": "SEGMENTATION",
            "evidence_note": "Áp dụng phân vùng cách ly cho cả hai phát hiện.",
            "evidence_ref": "CHG-2026-001",
        },
    )
    assert bulk.status_code == 200, bulk.text
    bulk_body = bulk.json()
    assert bulk_body["total"] == 2 and bulk_body["created_count"] == 2
    assert all(f["verification_status"] == "MITIGATED_BY_CONTROL" for f in bulk_body["findings"])
    logs = client.get(f"/api/v1/projects/{pid}/audit-logs", headers=lead).json()["logs"]
    assert any(log["action"] == "verification.bulk_recorded" and log["detail"].get("count") == 2 for log in logs)

    missing_control = client.post(
        f"/api/v1/projects/{pid}/verifications/bulk",
        headers=lead,
        json={"finding_ref_ids": [refs[0]], "status": "MITIGATED_BY_CONTROL", "evidence_note": "Thiếu kiểm soát bù."},
    )
    assert missing_control.status_code == 422
    by_cve = client.post(
        f"/api/v1/projects/{pid}/verifications/bulk",
        headers=lead,
        json={"cve": "CVE-2024-2222", "status": "CONFIRMED", "evidence_note": "Xác nhận hàng loạt theo CVE."},
    )
    assert by_cve.status_code == 200, by_cve.text
    assert by_cve.json()["total"] == 2 and by_cve.json()["updated_count"] == 2
    assert client.post(f"/api/v1/projects/{pid}/verifications/bulk", headers=lead, json={"status": "CONFIRMED", "evidence_note": "Không có bộ lọc."}).status_code == 422


def test_unmark_crown_jewel_reingest_and_merge_reingest_network_ad(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Override Reingest", code="OVR-2", crown_jewel_roles=["Database"])
    nessus = simple_nessus(
        [
            {
                "ip": "10.94.0.5",
                "fqdn": "crown-host.corp.local",
                "name": "crown-host",
                "items": [{"attrs": {"port": "443", "protocol": "tcp", "severity": "3", "pluginID": "88301", "pluginFamily": "Web Servers"}, "plugin_name": "Crown Override", "risk_factor": "High"}],
            }
        ]
    )
    assert upload(client, lead, pid, "nessus", "crown.nessus", nessus).status_code == 200
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    key = next(k for c in graph["nodes"] for k in c.get("member_keys", []) if "10.94.0.5" in k)
    marked = client.patch(f"/api/v1/projects/{pid}/graph/nodes/{quote(key, safe=':')}", headers=lead, json={"is_crown_jewel": True})
    assert marked.status_code == 200 and marked.json()["attributes"]["is_crown_jewel"] is True
    unmarked = client.patch(f"/api/v1/projects/{pid}/graph/nodes/{quote(key, safe=':')}", headers=lead, json={"is_crown_jewel": False})
    assert unmarked.status_code == 200, unmarked.text
    assert unmarked.json()["attributes"]["is_crown_jewel"] is False
    assert upload(client, lead, pid, "nessus", "crown.nessus", nessus).status_code == 200
    detail = client.get(f"/api/v1/projects/{pid}/graph/node", headers=lead, params={"key": key}).json()["node"]
    assert detail["attributes"]["is_crown_jewel"] is False
    assert "is_crown_jewel" in detail["manual_overrides"]
    graph2 = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    cluster = next(c for c in graph2["nodes"] if key in c.get("member_keys", []))
    assert cluster["is_crown_jewel"] is False

    pid2 = create_project(client, lead, name="Merge Reingest", code="MRG-2", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid2)
    graph_full = client.get(f"/api/v1/projects/{pid2}/graph", headers=lead).json()
    candidates = []
    for layer, relative in (("AD", "ad/bloodhound.json"), ("NETWORK", "network/enterprise-network.yaml")):
        keys = []
        for cluster in graph_full["nodes"]:
            if layer in (cluster.get("layers") or [cluster.get("layer")]):
                keys.extend(cluster.get("member_keys") or [])
        keys = sorted(set(keys))
        if len(keys) >= 2:
            candidates = [(layer, relative, keys[0], keys[1])]
            break
    assert candidates, "full sample must contain at least two nodes in AD or NETWORK layer"
    layer, relative, source_key, target_key = candidates[0]
    merged = client.post(
        f"/api/v1/projects/{pid2}/graph/merge-nodes",
        headers=lead,
        json={"source_key": source_key, "target_key": target_key},
    )
    assert merged.status_code == 200, merged.text
    assert source_key in merged.json()["merged_from_keys"]
    reingest = upload(client, lead, pid2, "ad" if layer == "AD" else "network", Path(relative).name, sample_bytes(relative))
    assert reingest.status_code == 200, reingest.text
    graph_after = client.get(f"/api/v1/projects/{pid2}/graph", headers=lead).json()
    all_keys = {k for c in graph_after["nodes"] for k in c.get("member_keys", [])}
    assert source_key not in all_keys, f"merged source {source_key} reappeared after {layer} re-ingest"
    assert target_key in all_keys
    target_detail = client.get(f"/api/v1/projects/{pid2}/graph/node", headers=lead, params={"key": target_key}).json()["node"]
    assert source_key in target_detail["merged_from_keys"]


def test_knowledge_override_validation_and_rls_new_tables(client):
    admin = login(client, "admin")
    lead = login(client, "lead")
    invalid_cases = [
        ("notes.txt", b"{}"),
        ("broken.json", b"{not-json"),
        ("list.json", b"[]"),
        ("bad-key.json", b'{"NOT-A-CVE": ["79"]}'),
        ("bad-cwe.json", b'{"CVE-2024-1234": ["not-a-cwe"]}'),
        ("empty-list.json", b'{"CVE-2024-1234": []}'),
    ]
    for filename, payload in invalid_cases:
        response = client.post(
            "/api/v1/admin/knowledge/cve-cwe",
            headers=admin,
            files={"file": (filename, payload, "application/json")},
        )
        assert response.status_code == 422, f"{filename}: {response.text}"
    valid_payload = {"CVE-2024-12345": ["79", "CWE-89"]}
    uploaded = client.post(
        "/api/v1/admin/knowledge/cve-cwe",
        headers=admin,
        files={"file": ("cve_cwe.json", json.dumps(valid_payload).encode(), "application/json")},
    )
    assert uploaded.status_code == 200, uploaded.text
    assert uploaded.json()["cve_cwe"]["entry_count"] == 1
    assert client.get("/api/v1/admin/knowledge", headers=lead).status_code == 403

    pid = create_project(client, lead, name="RLS New Tables", code="RLS-NEW")
    nessus = simple_nessus(
        [{"ip": "10.95.0.5", "fqdn": "rls-host.corp.local", "name": "rls-host", "items": [{"attrs": {"port": "443", "protocol": "tcp", "severity": "2", "pluginID": "88401", "pluginFamily": "Web Servers"}, "plugin_name": "RLS Evidence Finding", "risk_factor": "Medium"}]}]
    )
    assert upload(client, lead, pid, "nessus", "rls.nessus", nessus).status_code == 200
    finding = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"][0]
    evidence = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("rls.png", PNG_BYTES, "image/png")},
        data={"finding_ref_id": finding["finding_ref_id"]},
    )
    assert evidence.status_code == 201, evidence.text

    from app.core.security import hash_password
    from app.models import Tenant, User

    owner = OwnerSessionLocal()
    tenant_b = Tenant(name="Tenant RLS B", slug="tenant-rls-b")
    owner.add(tenant_b)
    owner.flush()
    owner.add(
        User(
            tenant_id=tenant_b.id,
            username="lead_rls_b",
            display_name="Lead RLS B",
            email="lead_rls_b@example.test",
            password_hash=hash_password("Evat@2026"),
            role="VA_LEAD",
            is_active=True,
        )
    )
    owner.commit()
    tenant_b_id = str(tenant_b.id)
    owner.close()
    tenant_a_id = client.get("/api/v1/auth/me", headers=lead).json()["user"]["tenant_id"]

    from app.core.db import SessionLocal, apply_rls_context

    app_session_b = SessionLocal()
    try:
        apply_rls_context(app_session_b, tenant_b_id)
        assert app_session_b.execute(text("SELECT count(*) FROM evidence_attachments")).scalar() == 0
        assert app_session_b.execute(text("SELECT count(*) FROM knowledge_overrides")).scalar() == 0
        assert app_session_b.execute(text("SELECT count(*) FROM projects")).scalar() == 0
        app_session_b.rollback()
    finally:
        app_session_b.close()
    app_session_a = SessionLocal()
    try:
        apply_rls_context(app_session_a, tenant_a_id)
        assert app_session_a.execute(text("SELECT count(*) FROM evidence_attachments")).scalar() >= 1
        assert app_session_a.execute(text("SELECT count(*) FROM knowledge_overrides")).scalar() >= 1
        app_session_a.rollback()
    finally:
        app_session_a.close()

    reset = client.delete("/api/v1/admin/knowledge/cve-cwe", headers=admin)
    assert reset.status_code == 200, reset.text
    assert reset.json()["cve_cwe"]["present"] is False
