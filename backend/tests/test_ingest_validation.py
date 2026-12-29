from __future__ import annotations

import base64
import json
from pathlib import Path

from sqlalchemy import text

from app.core.db import OwnerSessionLocal
from app.engines.acl import ACLRule, detect_shadowed_rules, evaluate_acl, longest_prefix_match
from app.engines.entity_resolution import EntityResolver
from app.engines.stride import map_nessus_stride
from tests.conftest import (
    create_project,
    ingest_full_sample,
    login,
    make_zip,
    sample_bytes,
    simple_k8s_yaml,
    simple_nessus,
    upload,
)


def _db_dump(project_id: str) -> str:
    owner = OwnerSessionLocal()
    try:
        parts = []
        for table in ("graph_nodes", "graph_edges", "findings", "finding_verifications", "ingest_batches", "audit_logs"):
            rows = owner.execute(text(f"SELECT row_to_json(t)::text FROM {table} t WHERE project_id = :pid"), {"pid": project_id}).scalars().all()
            parts.extend(rows)
        return "\n".join(parts)
    finally:
        owner.close()


def test_nessus_ingest_dedup_stable_refs_and_stride(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Nessus", code="NESSUS-1")
    payload = simple_nessus(
        [
            {
                "ip": "10.20.0.5",
                "fqdn": "app.example.test",
                "name": "app",
                "items": [
                    {
                        "attrs": {"port": "443", "protocol": "tcp", "severity": "4", "pluginID": "90001", "pluginFamily": "Web Servers"},
                        "plugin_name": "SQL Injection in Portal",
                        "description": "Injectable parameter",
                        "solution": "Use parameterized queries",
                        "risk_factor": "Critical",
                        "cvss3_base_score": "9.8",
                        "cvss3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "cwes": ["89"],
                        "cves": ["CVE-2024-0001"],
                    },
                    {
                        "attrs": {"port": "80", "protocol": "tcp", "severity": "3", "pluginID": "90002", "pluginFamily": "Web Servers"},
                        "plugin_name": "Remote Code Execution via upload",
                        "risk_factor": "High",
                        "cvss3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    },
                    {
                        "attrs": {"port": "0", "protocol": "tcp", "severity": "1", "pluginID": "90003", "pluginFamily": "Misc"},
                        "plugin_name": "Odd informational banner",
                        "risk_factor": "Low",
                    },
                    {
                        "attrs": {"port": "0", "protocol": "tcp", "severity": "0", "pluginID": "19506", "pluginFamily": "Settings"},
                        "plugin_name": "Scan Info",
                        "risk_factor": "None",
                    },
                ],
            }
        ]
    )
    first = upload(client, lead, pid, "nessus", "scan.nessus", payload)
    assert first.status_code == 200, first.text
    stats = first.json()["stats"]
    assert stats["findings_created"] == 3
    assert stats["info_skipped"] == 1

    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    by_vuln = {f["vuln_id"]: f for f in findings}
    assert by_vuln["NESSUS-90001"]["severity"] == "CRITICAL"
    assert by_vuln["NESSUS-90001"]["stride_labels"] == ["T"]
    assert by_vuln["NESSUS-90001"]["structured_flags"]["critical_cve"] is True
    assert by_vuln["NESSUS-90001"]["stride_unmapped"] is False
    assert "E" in by_vuln["NESSUS-90002"]["stride_labels"] and by_vuln["NESSUS-90002"]["evidence"]["stride_tier"] == "TIER2"
    assert by_vuln["NESSUS-90003"]["stride_labels"] == []
    assert by_vuln["NESSUS-90003"]["stride_unmapped"] is True
    assert all(f["required_evidence_hint"] for f in findings)

    # Deterministic hash dedup: re-ingest updates in place, refs stay stable.
    refs_before = sorted(f["finding_ref_id"] for f in findings)
    second = upload(client, lead, pid, "nessus", "scan.nessus", payload)
    assert second.status_code == 200
    assert second.json()["stats"]["findings_created"] == 0
    assert second.json()["stats"]["findings_updated"] == 3
    findings_after = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    assert sorted(f["finding_ref_id"] for f in findings_after) == refs_before
    assert len(findings_after) == 3


def test_stride_mapper_tiers():
    labels, tier = map_nessus_stride(cwe=["CWE-287"], cve=None)
    assert labels == ["S"] and tier == "TIER1"
    labels, tier = map_nessus_stride(cwe=[], cve="CVE-2021-44228")
    assert tier == "TIER1" and "T" in labels
    labels, tier = map_nessus_stride(cwe=[], cve=None, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", title="Authentication Bypass")
    assert tier == "TIER2" and {"I", "T", "D", "S"} <= set(labels)
    labels, tier = map_nessus_stride(cwe=[], cve=None, plugin_family="Misc", title="Banner")
    assert labels == [] and tier == "UNMAPPED"


def test_k8s_rejects_bad_inputs_with_422(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="K8s Validation", code="K8S-VAL")
    cases = [
        ("empty.yaml", b"", "EMPTY_FILE"),
        ("helm.yaml", b"apiVersion: v1\nkind: Service\nmetadata:\n  name: {{ .Values.name }}\n", "HELM_TEMPLATE_UNRENDERED"),
        ("bad.yaml", b"kind: [unclosed", "INVALID_YAML"),
        ("bad.json", b"{not json", "INVALID_JSON"),
        ("nokind.yaml", b"foo: bar\n", "INVALID_MANIFEST"),
        ("chart.zip", make_zip({"mychart/Chart.yaml": b"apiVersion: v2\nname: x\nversion: 0.1.0\n", "mychart/templates/a.yaml": b"kind: Pod\n"}), "HELM_TEMPLATE_UNRENDERED"),
        ("traversal.zip", make_zip({"../evil.yaml": simple_k8s_yaml()}), "ZIP_PATH_TRAVERSAL"),
        ("bomb.zip", make_zip({"huge.yaml": b"#" * (2 * 1024 * 1024)}), "ZIP_BOMB"),
        ("nomatch.zip", make_zip({"readme.txt": b"hello"}), "NO_MANIFEST"),
    ]
    for filename, payload, expected_code in cases:
        response = upload(client, lead, pid, "k8s", filename, payload)
        assert response.status_code == 422, f"{filename}: {response.status_code} {response.text}"
        assert response.json()["detail"]["code"] == expected_code, f"{filename}: {response.text}"

    response = upload(client, lead, pid, "nessus", "empty.nessus", b"")
    assert response.status_code == 422 and response.json()["detail"]["code"] == "EMPTY_FILE"
    response = upload(client, lead, pid, "nessus", "bad.nessus", b"<NessusClientData_v2><broken")
    assert response.status_code == 422 and response.json()["detail"]["code"] == "INVALID_XML"
    response = upload(client, lead, pid, "network", "bad.yaml", b"not: a: network\n")
    assert response.status_code == 422


def test_k8s_secret_redaction_modes_and_findings(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="K8s Secrets", code="K8S-SEC")
    secret_value = "TOPSECRET_SENTINEL_XYZ_123"
    env_value = "ENV_SENTINEL_PASSWORD_456"
    manifest = f"""
apiVersion: v1
kind: Secret
metadata:
  name: db-secret
  namespace: prod-ns
type: Opaque
data:
  password: {base64.b64encode(secret_value.encode()).decode()}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders
  namespace: prod-ns
spec:
  template:
    metadata:
      labels:
        app: orders
        app.kubernetes.io/component: api
    spec:
      containers:
        - name: api
          image: registry.local/orders:latest
          env:
            - name: DB_PASSWORD
              value: {env_value}
          securityContext:
            privileged: true
""".encode()
    response = upload(client, lead, pid, "k8s", "orders.yaml", manifest)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["source_mode"] == "STATIC_MANIFEST"
    assert any(w["code"] == "STATIC_MANIFEST_DRIFT" for w in body["warnings"])
    assert body["stats"]["redactions"] >= 2

    dump = _db_dump(pid)
    assert secret_value not in dump
    assert env_value not in dump
    graph_text = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).text
    findings_text = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).text
    assert secret_value not in graph_text and env_value not in graph_text
    assert secret_value not in findings_text and env_value not in findings_text

    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    by_vuln = {f["vuln_id"]: f for f in findings}
    assert by_vuln["EVAT-K8S-001"]["structured_flags"]["privileged"] is True
    assert by_vuln["EVAT-K8S-010"]["structured_flags"]["cleartext_secret"] is True
    assert by_vuln["EVAT-K8S-010"]["evidence"]["value"] == "[REDACTED]"
    assert env_value not in json.dumps(by_vuln["EVAT-K8S-010"]["evidence"])
    assert "EVAT-K8S-012" in by_vuln and "EVAT-K8S-008" in by_vuln

    # Explicit mode override + live snapshot auto detection.
    pid2 = create_project(client, lead, name="K8s Modes", code="K8S-MODE")
    live_manifest = b"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: live-app
  namespace: live-ns
  resourceVersion: "12345"
spec:
  template:
    metadata:
      labels: {app: live-app, component: api}
    spec:
      containers:
        - name: app
          image: registry.local/live-app:1.0.0
"""
    live = upload(client, lead, pid2, "k8s", "live.yaml", live_manifest)
    assert live.status_code == 200
    assert live.json()["source_mode"] == "LIVE_SNAPSHOT"
    assert live.json()["warnings"] == []
    forced = upload(client, lead, pid2, "k8s", "static.yaml", simple_k8s_yaml("static-ns", "static-app"), source_mode="STATIC_MANIFEST")
    assert forced.status_code == 200 and forced.json()["source_mode"] == "STATIC_MANIFEST"


def test_entity_resolution_multi_key_across_sources(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Entity Resolution", code="ENT-1")
    nessus = simple_nessus(
        [
            {
                "ip": "10.9.0.10",
                "fqdn": "api-01.example.test",
                "name": "api-01",
                "items": [
                    {
                        "attrs": {"port": "8443", "protocol": "tcp", "severity": "3", "pluginID": "70001", "pluginFamily": "Web"},
                        "plugin_name": "TLS Misconfiguration",
                        "risk_factor": "High",
                        "cwes": ["326"],
                    }
                ],
            }
        ]
    )
    assert upload(client, lead, pid, "nessus", "scan.nessus", nessus).status_code == 200
    k8s_manifest = json.dumps(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "api-pod", "namespace": "payments", "labels": {"app": "api", "component": "api"}},
            "spec": {"containers": [{"name": "api", "image": "example/api:1.0"}]},
            "status": {"podIP": "10.9.0.10"},
        }
    ).encode()
    assert upload(client, lead, pid, "k8s", "pod.json", k8s_manifest).status_code == 200
    ad = json.dumps(
        {
            "domains": [{"ObjectIdentifier": "S-1-5-21-9-9-9", "Properties": {"name": "EXAMPLE.TEST", "domainsid": "S-1-5-21-9-9-9"}}],
            "computers": [
                {
                    "ObjectIdentifier": "S-1-5-21-9-9-9-2001",
                    "Properties": {"name": "API-01.EXAMPLE.TEST", "domain": "EXAMPLE.TEST", "enabled": True},
                    "LocalAdmins": [],
                }
            ],
        }
    ).encode()
    assert upload(client, lead, pid, "ad", "computers.json", ad).status_code == 200

    owner = OwnerSessionLocal()
    try:
        rows = owner.execute(text("SELECT node_key, layer, source_domain, kind, name FROM graph_nodes WHERE project_id = :pid"), {"pid": pid}).fetchall()
    finally:
        owner.close()
    host_nodes = [r for r in rows if "10.9.0.10" in r.node_key or "api-01" in r.node_key.lower() or "api-pod" in r.node_key.lower() or "2001" in r.node_key]
    assert len(host_nodes) == 1, host_nodes
    assert host_nodes[0].layer == "AD"
    assert host_nodes[0].source_domain == "AD"
    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    va = [f for f in findings if f["source_domain"] == "VA"]
    assert len(va) == 1 and va[0]["asset_key"] == host_nodes[0].node_key


def test_entity_resolver_keys_unit():
    existing = [
        {
            "node_key": "host:10.0.0.1",
            "name": "srv",
            "attributes": {"identifiers": [{"type": "ip", "value": "10.0.0.1"}, {"type": "fqdn", "value": "srv.corp.test"}, {"type": "sid", "value": "S-1-5-21-1-2-3-1000"}]},
        }
    ]
    resolver = EntityResolver(existing)
    key, matched = resolver.resolve([("hostname", "SRV"), ("sid", "s-1-5-21-1-2-3-1000")], "ad:computer:new")
    assert matched is True and key == "host:10.0.0.1"
    key, matched = resolver.resolve([("ip", "10.0.0.99")], "host:10.0.0.99")
    assert matched is False and key == "host:10.0.0.99"


def test_acl_ordered_first_match_lpm_and_shadowing():
    rules = [
        ACLRule(order=1, action="DENY", src="any", dst="any", protocol="any", name="deny-all"),
        ACLRule(order=2, action="ALLOW", src="any", dst="any", protocol="any", name="allow-all-below"),
    ]
    result = evaluate_acl(rules, "203.0.113.5", "10.0.0.5", "tcp", 443)
    assert result["action"] == "DENY" and result["matched_rule"]["name"] == "deny-all"
    shadowed = detect_shadowed_rules(rules)
    assert len(shadowed) == 1 and shadowed[0]["rule_order"] == 2 and shadowed[0]["shadowed_by_order"] == 1

    allow_first = [
        ACLRule(order=1, action="ALLOW", src="10.0.0.0/24", dst="10.1.0.0/24", protocol="tcp", ports=[(443, 443)], name="allow-https"),
        ACLRule(order=2, action="DENY", src="10.0.0.0/24", dst="10.1.0.0/24", protocol="tcp", ports=[(443, 443)], name="deny-https"),
        ACLRule(order=3, action="ALLOW", src="10.0.0.0/24", dst="10.1.0.0/24", protocol="tcp", ports=[(443, 443)], name="shadowed"),
    ]
    assert evaluate_acl(allow_first, "10.0.0.9", "10.1.0.9", "tcp", 443)["matched_rule"]["name"] == "allow-https"
    assert evaluate_acl(allow_first, "10.0.0.9", "10.1.0.9", "tcp", 80)["action"] == "DENY"
    assert evaluate_acl(allow_first, "10.0.0.9", "10.1.0.9", "tcp", 80)["implicit"] is True
    assert [s["rule_order"] for s in detect_shadowed_rules(allow_first)] == [2, 3]

    routes = [
        {"prefix": "0.0.0.0/0", "next_hop": "203.0.113.1", "metric": 10},
        {"prefix": "10.10.0.0/16", "next_hop": "10.0.0.254", "metric": 5},
        {"prefix": "10.10.2.0/24", "next_hop": "10.10.2.1", "metric": 20},
        {"prefix": "10.10.2.0/24", "next_hop": "10.10.2.2", "metric": 1},
    ]
    assert longest_prefix_match(routes, "10.10.2.77")["next_hop"] == "10.10.2.2"
    assert longest_prefix_match(routes, "10.10.9.1")["next_hop"] == "10.0.0.254"
    assert longest_prefix_match(routes, "8.8.8.8")["next_hop"] == "203.0.113.1"


def test_network_ingest_deny_above_any_any_avoids_false_flow(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="ACL", code="ACL-1")
    csv_deny_first = b"order,name,action,src,dst,protocol,port,zone_from,zone_to\n1,Deny-All,deny,any,any,any,,WAN,APP\n2,Allow-All,allow,any,any,any,,WAN,APP\n"
    response = upload(client, lead, pid, "network", "rules.csv", csv_deny_first)
    assert response.status_code == 200, response.text
    stats = response.json()["stats"]
    assert stats["flows"] == 0
    assert stats["shadowed_rules"] == 1
    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    vulns = {f["vuln_id"] for f in findings}
    assert "EVAT-NET-002:2" in vulns
    assert not any(v.startswith("EVAT-NET-001") for v in vulns)

    pid2 = create_project(client, lead, name="ACL Allow", code="ACL-2")
    csv_allow = b"order,name,action,src,dst,protocol,port,zone_from,zone_to\n1,Allow-All,allow,any,any,any,,WAN,APP\n2,Allow-HTTPS,allow,any,any,tcp,443,WAN,APP\n"
    response = upload(client, lead, pid2, "network", "rules.csv", csv_allow)
    assert response.status_code == 200
    stats = response.json()["stats"]
    assert stats["any_any_rules"] == 1
    assert stats["flows"] >= 2
    findings = client.get(f"/api/v1/projects/{pid2}/findings", headers=lead).json()["findings"]
    any_any = [f for f in findings if f["vuln_id"].startswith("EVAT-NET-001")]
    assert len(any_any) == 1 and any_any[0]["structured_flags"]["any_any"] is True
    graph = client.get(f"/api/v1/projects/{pid2}/graph", headers=lead).json()
    assert any(e["kind"] == "FLOW" for e in graph["edges"])
    assert len(graph["edges"]) >= 2


def test_network_parsers_cisco_fortigate_paloalto(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Vendors", code="VEND-1")
    cisco = """
hostname edge-asa
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.252
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.50.0.1 255.255.255.0
access-list outside_in extended permit tcp any 10.50.0.0 255.255.255.0 eq https
access-list outside_in extended deny ip any any
line vty 0 4
 transport input telnet
ip route 0.0.0.0 0.0.0.0 203.0.113.1
""".encode()
    response = upload(client, lead, pid, "network", "edge-asa.cfg", cisco)
    assert response.status_code == 200, response.text
    assert response.json()["stats"]["rules"] == 2
    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    vulns = {f["vuln_id"]: f for f in findings}
    assert "EVAT-NET-003:telnet" in vulns
    assert vulns["EVAT-NET-003:telnet"]["structured_flags"]["cleartext_secret"] is True

    pid2 = create_project(client, lead, name="Forti", code="VEND-2")
    forti = """
config system global
 set hostname fw-forti
end
config system interface
 edit "port1"
  set alias "WAN"
  set ip 198.51.100.2 255.255.255.252
  set allowaccess ping https ssh http telnet
 next
 edit "port2"
  set alias "LAN"
  set ip 10.60.0.1 255.255.255.0
 next
end
config firewall policy
 edit 1
  set name "Allow-HTTPS"
  set srcintf "port1"
  set dstintf "port2"
  set srcaddr "all"
  set dstaddr "all"
  set action accept
  set service "HTTPS"
 next
end
""".encode()
    response = upload(client, lead, pid2, "network", "forti.conf", forti)
    assert response.status_code == 200, response.text
    assert response.json()["stats"]["rules"] == 1
    findings2 = client.get(f"/api/v1/projects/{pid2}/findings", headers=lead).json()["findings"]
    vulns2 = {f["vuln_id"] for f in findings2}
    assert "EVAT-NET-003:telnet" in vulns2 and "EVAT-NET-003:http" in vulns2

    pid3 = create_project(client, lead, name="PAN", code="VEND-3")
    pan = """
set deviceconfig system hostname pan-edge
set network interface ethernet ethernet1/1 layer3 ip 198.51.100.2/30
set network interface ethernet ethernet1/2 layer3 ip 10.70.0.1/24
set zone untrust network layer3 ethernet1/1
set zone trust network layer3 ethernet1/2
set address web-net ip-netmask 10.70.0.0/24
set rulebase security rules Allow-Web from [ untrust ]
set rulebase security rules Allow-Web to [ trust ]
set rulebase security rules Allow-Web source any
set rulebase security rules Allow-Web destination [ web-net ]
set rulebase security rules Allow-Web service [ service-https ]
set rulebase security rules Allow-Web action allow
""".encode()
    response = upload(client, lead, pid3, "network", "pan.conf", pan)
    assert response.status_code == 200, response.text
    assert response.json()["stats"]["rules"] == 1


def test_ad_ingest_findings_flags_and_redaction(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="AD", code="AD-1")
    sid_prefix = "S-1-5-21-555-666-777"
    ad = {
        "domains": [
            {
                "ObjectIdentifier": sid_prefix,
                "Properties": {"name": "LAB.TEST", "domainsid": sid_prefix},
                "Aces": [
                    {"PrincipalSID": f"{sid_prefix}-1200", "RightName": "GetChanges", "AceType": "Allowed"},
                    {"PrincipalSID": f"{sid_prefix}-1200", "RightName": "GetChangesAll", "AceType": "Allowed"},
                ],
            }
        ],
        "groups": [
            {
                "ObjectIdentifier": f"{sid_prefix}-512",
                "Properties": {"name": "DOMAIN ADMINS@LAB.TEST", "domain": "LAB.TEST"},
                "Members": [{"ObjectIdentifier": f"{sid_prefix}-1100"}],
            }
        ],
        "users": [
            {"ObjectIdentifier": f"{sid_prefix}-1100", "Properties": {"name": "ADMIN1@LAB.TEST", "domain": "LAB.TEST", "enabled": True, "admincount": True}},
            {"ObjectIdentifier": f"{sid_prefix}-1101", "Properties": {"name": "SVC1@LAB.TEST", "domain": "LAB.TEST", "enabled": True, "serviceprincipalnames": ["HTTP/svc1.lab.test"]}},
            {"ObjectIdentifier": f"{sid_prefix}-1102", "Properties": {"name": "ROAST1@LAB.TEST", "domain": "LAB.TEST", "enabled": True, "dontreqpreauth": True}},
            {"ObjectIdentifier": f"{sid_prefix}-1103", "Properties": {"name": "PLAIN1@LAB.TEST", "domain": "LAB.TEST", "enabled": True, "description": "Password: Sup3rSecretDesc!"}},
            {"ObjectIdentifier": f"{sid_prefix}-1104", "Properties": {"name": "DELEG1@LAB.TEST", "domain": "LAB.TEST", "enabled": True, "unconstraineddelegation": True}},
            {"ObjectIdentifier": f"{sid_prefix}-1200", "Properties": {"name": "HELPDESK@LAB.TEST", "domain": "LAB.TEST", "enabled": True}},
        ],
        "computers": [
            {
                "ObjectIdentifier": f"{sid_prefix}-2000",
                "Properties": {"name": "WS01.LAB.TEST", "domain": "LAB.TEST", "enabled": True},
                "LocalAdmins": [{"PrincipalSID": f"{sid_prefix}-1104", "PrincipalType": "User"}],
            },
            {
                "ObjectIdentifier": f"{sid_prefix}-2001",
                "Properties": {"name": "WS02.LAB.TEST", "domain": "LAB.TEST", "enabled": True},
                "LocalAdmins": [{"PrincipalSID": f"{sid_prefix}-1104", "PrincipalType": "User"}],
            },
        ],
    }
    response = upload(client, lead, pid, "ad", "bloodhound.json", json.dumps(ad).encode())
    assert response.status_code == 200, response.text
    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    vulns = {f["vuln_id"]: f for f in findings}
    assert vulns["EVAT-AD-001:kerberoastable"]["structured_flags"] == {"privileged": False}
    assert vulns["EVAT-AD-002:asrep"]["severity"] == "HIGH"
    assert vulns["EVAT-AD-004:privileged-member"]["structured_flags"]["privileged"] is True
    assert vulns["EVAT-AD-006:dcsync"]["severity"] == "CRITICAL" and vulns["EVAT-AD-006:dcsync"]["structured_flags"]["dcsync"] is True
    assert vulns["EVAT-AD-005:delegation"]["structured_flags"]["privileged"] is True
    assert vulns["EVAT-AD-007:cleartext-description"]["structured_flags"]["cleartext_secret"] is True
    assert "Sup3rSecretDesc!" not in json.dumps(vulns["EVAT-AD-007:cleartext-description"]["evidence"])
    assert "[REDACTED]" in vulns["EVAT-AD-007:cleartext-description"]["evidence"]["description"]
    assert "EVAT-AD-009:local-admin-multi" in vulns
    assert "Sup3rSecretDesc!" not in _db_dump(pid)


def test_architecture_yaml_ingest(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Arch", code="ARCH-1")
    arch = b"""
nodes:
  - key: internet
    name: Internet
    kind: EXTERNAL_ENTITY
    layer: NETWORK
    trust_boundary: External
    external: true
  - key: api
    name: Core API
    kind: PROCESS
    layer: APP_K8S
    trust_boundary: App
    role_tech: Core API
    privileged: true
  - key: db
    name: Customer DB
    kind: DATA_STORE
    layer: APP_K8S
    trust_boundary: Data
    role_tech: Database
    crown_jewel: true
edges:
  - source: internet
    target: api
    protocol: tcp
    port: 443
    has_tls: true
    has_auth: true
  - source: api
    target: db
    protocol: tcp
    port: 5432
    provenance: inferred
"""
    response = upload(client, lead, pid, "architecture", "architecture.yaml", arch)
    assert response.status_code == 200, response.text
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    assert graph["stats"]["raw_nodes"] == 3
    assert graph["stats"]["raw_edges"] == 2
    labels = {n["label"]: n for n in graph["nodes"]}
    assert labels["Core API"]["outlier"] is True and "PRIVILEGED" in labels["Core API"]["outlier_reasons"]
    assert labels["Customer DB"]["is_crown_jewel"] is True
    inferred_edges = [e for e in graph["edges"] if e["provenance"] == "INFERRED"]
    assert len(inferred_edges) == 1

    bad = b"nodes:\n  - key: a\n    name: A\nedges:\n  - source: a\n    target: missing\n"
    assert upload(client, lead, pid, "architecture", "bad.yaml", bad).status_code == 422


def test_full_sample_ingest_is_deterministic(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Full", code="FULL-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    g1 = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    assert g1["stats"]["active_findings"] == 43
    assert any("public-gateway" in p["display_narrative"] and "postgres" in p["display_narrative"] for p in g1["attack_paths"]["paths"])
    assert any("web-01" in p["display_narrative"].lower() and "DOMAIN ADMINS" in p["display_narrative"] for p in g1["attack_paths"]["paths"])
    assert any(c["label"] == "Web Server ×3" for c in g1["nodes"])
    assert any(c["label"] == "Core API ×2" for c in g1["nodes"])
    web01 = next(c for c in g1["nodes"] if c["label"].lower() == "web-01")
    assert "CRITICAL_CVE" in web01["outlier_reasons"] and web01["member_count"] == 1
    # Re-run analysis: identical structure.
    g2 = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    assert g2["stats"] == g1["stats"]
    assert [p["hash"] for p in g2["attack_paths"]["paths"]] == [p["hash"] for p in g1["attack_paths"]["paths"]]
