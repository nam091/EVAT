from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import text

from app.engines.network_simulator import (
    NETWORK_CONTROLS,
    NET_EDGE_DIRECTION_SCHEMA,
    simulate_network,
    summarize_network,
)
from app.ingestors.network_config import NetworkIngestError, parse_network_files
from tests.conftest import auth
from tests.helpers import TENANT_A, TENANT_B, seed_asset, seed_project

API = "/api/v1"

CISCO_CONFIG = """
version 15.2
hostname edge-rtr
ip domain name lab.local
enable secret 5 $1$abc$supersecret
username admin password 0 SuperSecret123
snmp-server community public RO
ip http server
ip ssh version 2
ip routing
interface GigabitEthernet0/0
 description WAN outside
 ip address 203.0.113.2 255.255.255.0
 ip access-group OUTSIDE_IN in
 no shutdown
interface GigabitEthernet0/1
 description LAN users
 ip address 10.10.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/2
 description Server zone
 ip address 10.10.20.1 255.255.255.0
 no shutdown
ip route 0.0.0.0 0.0.0.0 203.0.113.1
ip access-list extended OUTSIDE_IN
 permit tcp any any eq 22 log
 permit ip any any
 deny ip any any
line vty 0 4
 transport input telnet ssh
crypto isakmp policy 10
 encryption 3des
 hash md5
 group 2
 authentication pre-share
crypto ipsec transform-set TS esp-3des esp-md5-hmac
crypto map VPNMAP 10 ipsec-isakmp
 set peer 198.51.100.10
 set transform-set TS
tunnel-group 198.51.100.10 type ipsec-l2l
"""

FORTIGATE_CONFIG = """
#config-version=FGT
config system global
 set hostname "FGT-EDGE"
end
config system interface
 edit "port1"
  set vdom "root"
  set ip 203.0.113.2 255.255.255.248
  set allowaccess ping https ssh
  set role wan
  set alias "ISP-A"
 next
 edit "internal1"
  set vdom "root"
  set ip 10.20.0.1 255.255.255.0
  set allowaccess ping https ssh
  set role lan
  set alias "LAN"
 next
 edit "dmz"
  set vdom "root"
  set ip 10.30.0.1 255.255.255.0
  set allowaccess ping
  set role dmz
 next
end
config system zone
 edit "INTERNET"
  set interface "port1"
 next
end
config firewall address
 edit "all"
  set subnet 0.0.0.0 0.0.0.0
 next
 edit "LAN-USERS"
  set subnet 10.20.0.0 255.255.255.0
 next
end
config firewall addrgrp
 edit "ANY-SOURCE-GRP"
  set member "all"
 next
end
config firewall service custom
 edit "HTTP"
  set tcp-portrange 80
 next
end
config firewall policy
 edit 10
  set name "Inbound-Website"
  set srcintf "port1"
  set dstintf "dmz"
  set action accept
  set srcaddr "all"
  set dstaddr "all"
  set service "HTTP" "HTTPS"
  set logtraffic all
 next
 edit 11
  set name "Inbound-RDP"
  set srcintf "port1"
  set dstintf "internal1"
  set action accept
  set srcaddr "all"
  set dstaddr "all"
  set service "ALL"
 next
 edit 12
  set name "LAN-to-Internet"
  set srcintf "internal1"
  set dstintf "INTERNET"
  set action accept
  set srcaddr "LAN-USERS"
  set dstaddr "all"
  set service "ALL"
  set nat enable
 next
end
config vpn ipsec phase1-interface
 edit "vpn1"
  set interface "port1"
  set ike-version 1
  set proposal aes128-sha1
  set dhgrp 5
  set remote-gw 198.51.100.10
  set psksecret ENC abcdef123456
 next
end
"""

YAML_TOPOLOGY = """
nodes:
  - key: wan
    name: WAN Edge
    vendor: GENERIC
    node_type: WAN_INTERNET
    zone_tier: WAN
    is_entry: true
  - key: fw
    name: Edge Firewall
    vendor: FORTINET
    node_type: FIREWALL
    zone_tier: DMZ
    properties:
      hostname: edge-fw
      management_ip: 10.0.0.1
      _has_inline_secret: true
      _secret_fields: ["psk"]
      legacy_mgmt: ["TELNET"]
  - key: srv-any
    name: Server Any
    vendor: GENERIC
    node_type: SERVER_ZONE
    zone_tier: SERVER_LAN
    cidr: 10.10.10.0/24
    is_crown_jewel: true
  - key: srv-mgmt
    name: Server Mgmt
    vendor: GENERIC
    node_type: SERVER_ZONE
    zone_tier: SERVER_LAN
    cidr: 10.10.20.0/24
    is_crown_jewel: true
  - key: srv-legacy
    name: Server Legacy
    vendor: GENERIC
    node_type: SERVER_ZONE
    zone_tier: SERVER_LAN
    cidr: 10.10.30.0/24
    is_crown_jewel: true
  - key: srv-vpn
    name: Server VPN
    vendor: GENERIC
    node_type: SERVER_ZONE
    zone_tier: SERVER_LAN
    cidr: 10.10.40.0/24
    is_crown_jewel: true
  - key: user
    name: User LAN
    vendor: GENERIC
    node_type: USER_ZONE
    zone_tier: USER_LAN
    cidr: 10.10.0.0/24
    is_entry: true
  - key: mgmt
    name: Mgmt Zone
    vendor: GENERIC
    node_type: MGMT_ZONE
    zone_tier: USER_LAN
    cidr: 10.10.50.0/24
  - key: vlan100
    name: VLAN 100 Users
    vendor: CISCO
    node_type: VLAN_SEGMENT
    zone_tier: USER_LAN
    vlan_id: 100
  - key: vlan200
    name: VLAN 200 Servers
    vendor: CISCO
    node_type: SERVER_ZONE
    zone_tier: SERVER_LAN
    vlan_id: 200
    is_crown_jewel: true
  - key: vpn
    name: Branch Tunnel
    vendor: FORTINET
    node_type: VPN_GATEWAY
    zone_tier: BRANCH_WAN
links:
  - source: wan
    target: fw
    edge_type: EXPOSES_WAN
  - source: fw
    target: srv-any
    edge_type: PERMITS_TRAFFIC
    properties:
      rule_id: r-any
      action: permit
      any_source: true
      any_destination: true
      any_port: true
      logging: false
  - source: wan
    target: mgmt
    edge_type: MGMT_ACCESS
    properties:
      ports: [22]
      protocols: [tcp]
      logging: false
  - source: mgmt
    target: srv-mgmt
    edge_type: ROUTES_TO
  - source: fw
    target: srv-legacy
    edge_type: PERMITS_TRAFFIC
    properties:
      rule_id: r-legacy
      action: permit
      ports: [23]
      protocols: [tcp]
      logging: false
  - source: fw
    target: vlan100
    edge_type: ROUTES_TO
  - source: vlan100
    target: vlan200
    edge_type: INTER_VLAN
    properties:
      flat: true
  - source: fw
    target: vpn
    edge_type: VPN_TUNNEL
    properties:
      ike_version: "1"
      crypto_suite: "3des-md5"
      mfa: false
  - source: vpn
    target: srv-vpn
    edge_type: VPN_TUNNEL
    properties:
      ike_version: "1"
      crypto_suite: "3des-md5"
      mfa: false
"""

JSON_TOPOLOGY = json.dumps(
    {
        "nodes": [
            {"key": "wan", "name": "WAN", "vendor": "GENERIC", "node_type": "WAN_INTERNET", "zone_tier": "WAN", "is_entry": True},
            {"key": "fw", "name": "FW", "vendor": "FORTINET", "node_type": "FIREWALL", "zone_tier": "DMZ"},
            {"key": "srv", "name": "Server", "vendor": "GENERIC", "node_type": "SERVER_ZONE", "zone_tier": "SERVER_LAN", "is_crown_jewel": True},
        ],
        "links": [
            {"source": "wan", "target": "fw", "edge_type": "EXPOSES_WAN"},
            {
                "source": "fw",
                "target": "srv",
                "edge_type": "PERMITS_TRAFFIC",
                "properties": {"rule_id": "json-any", "action": "permit", "any_source": True, "any_destination": True, "any_port": True, "logging": False},
            },
        ],
    }
)

CSV_RULES = """rule_id,source,destination,source_zone,destination_zone,protocol,ports,action,logging
r1,any,any,WAN,SERVER,tcp,any,permit,false
r2,any,10.10.20.0/24,WAN,SERVER,tcp,22,permit,true
r3,any,10.10.20.0/24,WAN,SERVER,tcp,23,permit,false
r4,10.10.0.0/24,10.10.20.0/24,USER,SERVER,tcp,443,permit,true
"""


def _zip_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _upload(client, token, pid, files: dict[str, bytes], *, zip_name: str | None = None):
    if zip_name:
        return client.post(
            f"{API}/projects/{pid}/ingest/network",
            files={"files": (zip_name, _zip_bytes(files), "application/zip")},
            headers=auth(token),
        )
    multipart = [("files", (name, data, "application/octet-stream")) for name, data in files.items()]
    return client.post(f"{API}/projects/{pid}/ingest/network", files=multipart, headers=auth(token))


def _network_db_hash(engine, pid) -> str:
    with engine.connect() as conn:
        nodes = conn.execute(
            text(
                "SELECT node_key, vendor, node_type, zone_tier, name, cidr, vlan_id, is_entry, is_crown_jewel, properties::text, linked_asset_id "
                "FROM net_nodes WHERE project_id = :p ORDER BY node_key"
            ),
            {"p": pid},
        ).all()
        links = conn.execute(
            text(
                "SELECT source_key, target_key, edge_type, properties::text "
                "FROM net_links WHERE project_id = :p ORDER BY source_key, target_key, edge_type"
            ),
            {"p": pid},
        ).all()
    blob = json.dumps({"nodes": [list(row) for row in nodes], "links": [list(row) for row in links]}, default=str, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _canonical_summary(summary: dict) -> dict:
    return {
        "nodes": {
            key: summary["nodes"][key]
            for key in ("total", "by_vendor", "by_type", "by_zone_tier", "entry_points", "crown_jewels")
        },
        "links": {"total": summary["links"]["total"], "by_type": summary["links"]["by_type"]},
        "audit_findings": {
            "total": summary["audit_findings"]["total"],
            "by_severity": summary["audit_findings"]["by_severity"],
            "by_rule": summary["audit_findings"]["by_rule"],
        },
        "attack_paths": summary["attack_paths"],
        "choke_points": sorted(
            [
                {
                    "kind": item["kind"],
                    "node_type": item.get("node_type"),
                    "zone_tier": item.get("zone_tier"),
                    "edge_type": item.get("edge_type"),
                    "path_count": item["path_count"],
                }
                for item in summary["choke_points"]
            ],
            key=lambda item: json.dumps(item, sort_keys=True),
        ),
    }


def _canonical_simulation(sim: dict) -> dict:
    return {
        "summary": {
            key: sim["summary"][key]
            for key in ("paths_total", "exploited", "blocked", "detected", "blocked_by_control", "audit_findings_total", "crown_jewel_targets", "entry_points", "shortest_length")
        },
        "paths": sorted(
            [
                {
                    "length": path["length"],
                    "status": path["status"],
                    "blocked_at_step": path["blocked_at_step"],
                    "blocked_by": path["blocked_by"],
                    "detection_status": path["detection_status"],
                    "steps": [(step["edge_type"], step["status"], step["blocked_by"], step["detected_by"]) for step in path["steps"]],
                }
                for path in sim["paths"]
            ],
            key=lambda item: json.dumps(item, sort_keys=True),
        ),
    }


def test_network_ingest_formats_zip_idempotent_bridge_summary_and_audit(client, make_token, admin_engine, container) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Network Ingest")
    asset_id = seed_asset(
        admin_engine,
        TENANT_A,
        pid,
        "edge-fw-asset",
        selectors={"hostnames": ["edge-fw"], "ip_addresses": ["10.0.0.1"]},
    )
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    files = {
        "edge.cfg": CISCO_CONFIG.encode(),
        "fgt.conf": FORTIGATE_CONFIG.encode(),
        "topology.yaml": YAML_TOPOLOGY.encode(),
        "topology.json": JSON_TOPOLOGY.encode(),
        "rules.csv": CSV_RULES.encode(),
    }
    first = _upload(client, token, pid, files, zip_name="network_bundle.zip")
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["files"] == 1
    assert body["records"] > 20
    assert body["nodes"]["created"] == body["nodes"]["total"]
    assert body["nodes"]["total"] >= 20
    assert body["links"]["total"] >= 20
    assert body["secret_fields"] >= 4
    assert body["linked_assets"] >= 1
    assert body["crown_jewels"] >= 4
    assert body["entry_points"] >= 2
    assert body["formats"]["CISCO"] == 1
    assert body["formats"]["FORTINET"] == 1
    assert body["formats"]["YAML"] == 1
    assert body["formats"]["JSON"] == 1
    assert body["formats"]["CSV"] == 1

    with admin_engine.connect() as conn:
        counts = conn.execute(
            text(
                "SELECT (SELECT count(*) FROM net_nodes WHERE project_id = :p), "
                "(SELECT count(*) FROM net_links WHERE project_id = :p)"
            ),
            {"p": pid},
        ).one()
        assert counts[0] == body["nodes"]["total"]
        assert counts[1] == body["links"]["total"]
        linked = conn.execute(
            text("SELECT linked_asset_id FROM net_nodes WHERE project_id = :p AND node_key = 'fw'"),
            {"p": pid},
        ).scalar()
        assert linked == asset_id
        raw_properties = "\n".join(
            row[0]
            for row in conn.execute(
                text("SELECT properties::text FROM net_nodes WHERE project_id = :p"), {"p": pid}
            ).all()
        )
        for secret in ("$1$abc$supersecret", "SuperSecret123", "abcdef123456", "public"):
            assert secret not in raw_properties
        assert "_secret_fields" in raw_properties
        assert "_has_inline_secret" in raw_properties

    second = _upload(client, token, pid, files, zip_name="network_bundle.zip")
    assert second.status_code == 200, second.text
    again = second.json()
    assert again["nodes"]["created"] == 0
    assert again["nodes"]["updated"] == 0
    assert again["nodes"]["unchanged"] == again["nodes"]["total"]
    assert again["links"]["created"] == 0
    assert again["links"]["updated"] == 0
    assert again["links"]["unchanged"] == again["links"]["total"]

    summary = client.get(f"{API}/projects/{pid}/network/summary", headers=auth(token))
    assert summary.status_code == 200, summary.text
    data = summary.json()
    assert data["nodes"]["total"] == body["nodes"]["total"]
    assert data["links"]["total"] == body["links"]["total"]
    assert data["nodes"]["linked_assets"] >= 1
    assert data["audit_findings"]["total"] > 0
    assert set(data["audit_findings"]["by_rule"]) == {
        "NET-ANY-ANY-RULE",
        "NET-EXPOSED-MGMT-PORT",
        "NET-FLAT-INTER-VLAN",
        "NET-NO-RULE-LOGGING",
        "NET-LEGACY-MGMT-PROTO",
        "NET-WEAK-VPN-CRYPTO",
        "NET-NO-OOB-MGMT",
        "NET-CLEARTEXT-SECRET",
    }
    assert data["attack_paths"]["total"] > 0
    assert data["attack_paths"]["shortest_length"] is not None
    assert data["choke_points"]
    assert "graph" not in data

    graph_summary = client.get(f"{API}/projects/{pid}/network/summary?include_graph=true", headers=auth(token)).json()
    assert len(graph_summary["graph"]["nodes"]) == body["nodes"]["total"]
    assert len(graph_summary["graph"]["links"]) == body["links"]["total"]

    audit_path = container.settings.audit_file_path
    events = [json.loads(line) for line in open(audit_path, encoding="utf-8") if line.strip()]
    ingested = [event for event in events if event["event"]["event_type"] == "network.ingested"]
    assert len(ingested) == 2
    assert ingested[-1]["event"]["metadata"]["nodes_created"] == 0
    assert "payload" not in json.dumps(ingested[-1]["event"]["metadata"]).lower()
    assert "supersecret" not in json.dumps(ingested[-1]["event"]["metadata"]).lower()


def test_network_zip_and_fuzz_return_422(client, make_token, admin_engine, monkeypatch) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Network Fuzz")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    bad_payloads = [
        ("empty.yaml", b""),
        ("bad.yaml", b"nodes: [unterminated"),
        ("bad.json", b"{not-json"),
        ("empty.json", b"{}"),
        ("unknown.txt", b"hello world"),
        ("bad-vendor.yaml", b"nodes:\n  - key: x\n    name: x\n    vendor: UNKNOWN\n"),
        ("bad-type.yaml", b"nodes:\n  - key: x\n    name: x\n    node_type: UNKNOWN\n"),
        ("bad-edge.yaml", b"nodes:\n  - key: x\n    name: x\nlinks:\n  - source: x\n    target: x\n    edge_type: UNKNOWN\n"),
        ("bad-csv.csv", b"foo,bar\n1,2\n"),
        ("empty.csv", b"rule_id,source,destination\n"),
    ]
    for name, data in bad_payloads:
        response = client.post(
            f"{API}/projects/{pid}/ingest/network",
            files={"files": (name, data, "application/octet-stream")},
            headers=auth(token),
        )
        assert response.status_code == 422, f"{name} -> {response.status_code} {response.text}"

    traversal = io.BytesIO()
    with zipfile.ZipFile(traversal, "w") as archive:
        archive.writestr("../evil.yaml", YAML_TOPOLOGY)
    response = client.post(
        f"{API}/projects/{pid}/ingest/network",
        files={"files": ("traversal.zip", traversal.getvalue(), "application/zip")},
        headers=auth(token),
    )
    assert response.status_code == 422

    no_supported = io.BytesIO()
    with zipfile.ZipFile(no_supported, "w") as archive:
        archive.writestr("readme.md", "not a network config")
    response = client.post(
        f"{API}/projects/{pid}/ingest/network",
        files={"files": ("nosupported.zip", no_supported.getvalue(), "application/zip")},
        headers=auth(token),
    )
    assert response.status_code == 422

    monkeypatch.setattr("app.ingestors.network_config.MAX_NETWORK_FILE_BYTES", 512)
    big = ("nodes:\n  - key: x\n    name: " + "x" * 2000 + "\n").encode()
    response = client.post(
        f"{API}/projects/{pid}/ingest/network",
        files={"files": ("big.yaml", big, "application/yaml")},
        headers=auth(token),
    )
    assert response.status_code == 422


def test_network_rbac_and_cross_tenant(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Network RBAC")
    other_pid = seed_project(admin_engine, TENANT_B, "Network RBAC Other")
    lead = make_token("VA_LEAD", TENANT_A, [str(pid)])
    engineer = make_token("VA_ENGINEER", TENANT_A, [str(pid)])
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    admin = make_token("PLATFORM_ADMIN", TENANT_A, [str(pid)])
    other_lead = make_token("VA_LEAD", TENANT_B, [str(other_pid)])

    assert _upload(client, lead, pid, {"topology.yaml": YAML_TOPOLOGY.encode()}).status_code == 200
    assert _upload(client, engineer, pid, {"topology.yaml": YAML_TOPOLOGY.encode()}).status_code == 200
    assert _upload(client, dev, pid, {"topology.yaml": YAML_TOPOLOGY.encode()}).status_code == 403
    assert _upload(client, admin, pid, {"topology.yaml": YAML_TOPOLOGY.encode()}).status_code == 403

    assert client.get(f"{API}/projects/{pid}/network/summary", headers=auth(dev)).status_code == 200
    assert client.post(f"{API}/projects/{pid}/network/simulate", json={}, headers=auth(dev)).status_code == 200
    assert client.get(f"{API}/projects/{pid}/network/summary", headers=auth(admin)).status_code == 403
    assert client.post(f"{API}/projects/{pid}/network/simulate", json={}, headers=auth(admin)).status_code == 403
    assert client.get(f"{API}/projects/{pid}/network/summary", headers=auth(other_lead)).status_code in {403, 404}
    assert _upload(client, other_lead, pid, {"topology.yaml": YAML_TOPOLOGY.encode()}).status_code in {403, 404}


def test_network_control_flip_no_db_mutation(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Network Controls")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    assert _upload(client, token, pid, {"topology.yaml": YAML_TOPOLOGY.encode()}).status_code == 200
    before = _network_db_hash(admin_engine, pid)
    baseline = client.post(f"{API}/projects/{pid}/network/simulate", json={}, headers=auth(token))
    assert baseline.status_code == 200, baseline.text
    baseline_data = baseline.json()
    paths_total = baseline_data["summary"]["paths_total"]
    assert paths_total > 0
    assert baseline_data["summary"]["blocked"] == 0
    assert baseline_data["summary"]["exploited"] == paths_total

    blocked_controls = [name for name in NETWORK_CONTROLS if name != "NETFLOW_SIEM"]
    for control in NETWORK_CONTROLS:
        response = client.post(
            f"{API}/projects/{pid}/network/simulate",
            json={"what_if_overrides": {control: True}},
            headers=auth(token),
        )
        assert response.status_code == 200, f"{control}: {response.text}"
        data = response.json()
        summary = data["summary"]
        assert summary["paths_total"] == paths_total
        assert data["controls"][control] is True
        if control == "NETFLOW_SIEM":
            assert summary["blocked"] == 0
            assert summary["blocked_by_control"] == {}
            assert summary["detected"] == paths_total
            assert all(path["detection_status"] == "DETECTED" for path in data["paths"])
            assert all(path["status"] == "EXPLOITED" for path in data["paths"])
        else:
            assert summary["blocked"] > 0, f"{control} did not block any path"
            assert summary["blocked_by_control"].get(control, 0) > 0
            assert summary["detected"] == 0
    assert _network_db_hash(admin_engine, pid) == before

    unknown_control = client.post(
        f"{API}/projects/{pid}/network/simulate",
        json={"what_if_overrides": {"UNKNOWN_CONTROL": True}},
        headers=auth(token),
    )
    assert unknown_control.status_code == 422
    unknown_entry = client.post(
        f"{API}/projects/{pid}/network/simulate",
        json={"entry_keys": ["does-not-exist"]},
        headers=auth(token),
    )
    assert unknown_entry.status_code == 422
    explicit_entry = client.post(
        f"{API}/projects/{pid}/network/simulate",
        json={"entry_keys": ["wan"]},
        headers=auth(token),
    )
    assert explicit_entry.status_code == 200
    assert explicit_entry.json()["entry_keys"] == ["wan"]


def test_network_blind_rename_structural_equivalence(client, make_token, admin_engine) -> None:
    normal_pid = seed_project(admin_engine, TENANT_A, "Network Normal")
    blind_pid = seed_project(admin_engine, TENANT_A, "Network Blind")
    normal_token = make_token("VA_LEAD", TENANT_A, [str(normal_pid)])
    blind_token = make_token("VA_LEAD", TENANT_A, [str(blind_pid)])
    assert _upload(client, normal_token, normal_pid, {"topology.yaml": YAML_TOPOLOGY.encode()}).status_code == 200

    blind_yaml = YAML_TOPOLOGY
    replacements = {
        "WAN Edge": "Zeta Edge",
        "Edge Firewall": "Omega Firewall",
        "Server Any": "Node Alpha",
        "Server Mgmt": "Node Beta",
        "Server Legacy": "Node Gamma",
        "Server VPN": "Node Delta",
        "User LAN": "Segment One",
        "Mgmt Zone": "Segment Two",
        "VLAN 100 Users": "Segment Three",
        "VLAN 200 Servers": "Segment Four",
        "Branch Tunnel": "Tunnel Zeta",
        "edge-fw": "host-zeta",
        "10.0.0.1": "10.99.0.1",
        "10.10.10.0/24": "10.99.10.0/24",
        "10.10.20.0/24": "10.99.20.0/24",
        "10.10.30.0/24": "10.99.30.0/24",
        "10.10.40.0/24": "10.99.40.0/24",
        "10.10.0.0/24": "10.99.0.0/24",
        "10.10.50.0/24": "10.99.50.0/24",
        "vlan_id: 100": "vlan_id: 3100",
        "vlan_id: 200": "vlan_id: 3200",
        "key: wan": "key: z-wan",
        "key: fw": "key: z-fw",
        "key: srv-any": "key: z-srv-any",
        "key: srv-mgmt": "key: z-srv-mgmt",
        "key: srv-legacy": "key: z-srv-legacy",
        "key: srv-vpn": "key: z-srv-vpn",
        "key: user": "key: z-user",
        "key: mgmt": "key: z-mgmt",
        "key: vlan100": "key: z-vlan100",
        "key: vlan200": "key: z-vlan200",
        "key: vpn": "key: z-vpn",
        "source: wan": "source: z-wan",
        "source: fw": "source: z-fw",
        "target: fw": "target: z-fw",
        "target: srv-any": "target: z-srv-any",
        "target: mgmt": "target: z-mgmt",
        "source: mgmt": "source: z-mgmt",
        "target: srv-mgmt": "target: z-srv-mgmt",
        "target: srv-legacy": "target: z-srv-legacy",
        "target: vlan100": "target: z-vlan100",
        "source: vlan100": "source: z-vlan100",
        "target: vlan200": "target: z-vlan200",
        "target: vpn": "target: z-vpn",
        "source: vpn": "source: z-vpn",
        "target: srv-vpn": "target: z-srv-vpn",
        "rule_id: r-any": "rule_id: z-rule-any",
        "rule_id: r-legacy": "rule_id: z-rule-legacy",
    }
    for old, new in replacements.items():
        blind_yaml = blind_yaml.replace(old, new)
    assert _upload(client, blind_token, blind_pid, {"topology.yaml": blind_yaml.encode()}).status_code == 200

    normal_summary = client.get(f"{API}/projects/{normal_pid}/network/summary?include_graph=true", headers=auth(normal_token)).json()
    blind_summary = client.get(f"{API}/projects/{blind_pid}/network/summary?include_graph=true", headers=auth(blind_token)).json()
    assert _canonical_summary(normal_summary) == _canonical_summary(blind_summary)

    normal_sim = client.post(f"{API}/projects/{normal_pid}/network/simulate", json={}, headers=auth(normal_token)).json()
    blind_sim = client.post(f"{API}/projects/{blind_pid}/network/simulate", json={}, headers=auth(blind_token)).json()
    assert _canonical_simulation(normal_sim) == _canonical_simulation(blind_sim)
    for control in NETWORK_CONTROLS:
        normal_control = client.post(
            f"{API}/projects/{normal_pid}/network/simulate",
            json={"what_if_overrides": {control: True}},
            headers=auth(normal_token),
        ).json()
        blind_control = client.post(
            f"{API}/projects/{blind_pid}/network/simulate",
            json={"what_if_overrides": {control: True}},
            headers=auth(blind_token),
        ).json()
        assert _canonical_simulation(normal_control) == _canonical_simulation(blind_control)

    blind_text = json.dumps(blind_summary, ensure_ascii=False) + json.dumps(blind_sim, ensure_ascii=False)
    leaked = [
        identifier
        for identifier in (
            "WAN Edge", "Edge Firewall", "Server Any", "Server Mgmt", "Server Legacy", "Server VPN",
            "User LAN", "Mgmt Zone", "VLAN 100 Users", "VLAN 200 Servers", "Branch Tunnel",
            "edge-fw", "10.0.0.1", "10.10.10.0/24", "10.10.20.0/24", "10.10.30.0/24", "10.10.40.0/24",
            "10.10.0.0/24", "10.10.50.0/24", "r-any", "r-legacy",
        )
        if identifier in blind_text
    ]
    assert leaked == []
    before = _network_db_hash(admin_engine, blind_pid)
    client.post(
        f"{API}/projects/{blind_pid}/network/simulate",
        json={"what_if_overrides": {"NETFLOW_SIEM": True}},
        headers=auth(blind_token),
    )
    assert _network_db_hash(admin_engine, blind_pid) == before


def test_network_parser_engine_units_and_rls_twenty_tables(app_engine) -> None:
    graph = parse_network_files([("topology.yaml", YAML_TOPOLOGY.encode())])
    nodes = [
        {
            "node_key": node.node_key,
            "vendor": node.vendor,
            "node_type": node.node_type,
            "zone_tier": node.zone_tier,
            "name": node.name,
            "cidr": node.cidr,
            "vlan_id": node.vlan_id,
            "is_entry": node.is_entry,
            "is_crown_jewel": node.is_crown_jewel,
            "properties": node.properties,
        }
        for node in graph.nodes
    ]
    links = [
        {"source_key": link.source_key, "target_key": link.target_key, "edge_type": link.edge_type, "properties": link.properties}
        for link in graph.links
    ]
    summary = summarize_network(nodes, links)
    assert set(summary["audit_findings"]["by_rule"]) == {
        "NET-ANY-ANY-RULE",
        "NET-EXPOSED-MGMT-PORT",
        "NET-FLAT-INTER-VLAN",
        "NET-NO-RULE-LOGGING",
        "NET-LEGACY-MGMT-PROTO",
        "NET-WEAK-VPN-CRYPTO",
        "NET-NO-OOB-MGMT",
        "NET-CLEARTEXT-SECRET",
    }
    assert set(NET_EDGE_DIRECTION_SCHEMA) == {
        "EXPOSES_WAN", "ROUTES_TO", "PERMITS_TRAFFIC", "INTER_VLAN", "VPN_TUNNEL", "TRUNK_LINK", "MGMT_ACCESS"
    }
    with pytest.raises(ValueError):
        simulate_network(nodes, links, what_if_overrides={"NOT_A_CONTROL": True})
    with pytest.raises(ValueError):
        simulate_network(nodes, links, entry_keys=["missing-entry"])
    with pytest.raises(NetworkIngestError):
        parse_network_files([("empty.yaml", b"")])

    tables = [
        "projects", "assets", "flows", "diagrams", "findings", "finding_affected_assets", "assumptions",
        "assessment_snapshots", "project_memberships", "unmapped_va_queue", "ai_advisory_proposals",
        "diagram_risks", "attack_scenarios", "ingest_jobs", "ad_principals", "ad_relations",
        "cloud_resources", "cloud_relations", "net_nodes", "net_links",
    ]
    with app_engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                "WHERE relname = ANY(:tables) AND relkind = 'r'"
            ),
            {"tables": tables},
        ).all()
        policies = conn.execute(
            text("SELECT tablename, qual, with_check FROM pg_policies WHERE schemaname = 'public' AND tablename = ANY(:tables)"),
            {"tables": ["net_nodes", "net_links"]},
        ).all()
    assert len(rows) == 20
    assert all(row.relrowsecurity and row.relforcerowsecurity for row in rows)
    assert {row.tablename for row in policies} == {"net_nodes", "net_links"}
    for row in policies:
        assert "PLATFORM_ADMIN" not in (row.qual or "")
        assert "PLATFORM_ADMIN" not in (row.with_check or "")
