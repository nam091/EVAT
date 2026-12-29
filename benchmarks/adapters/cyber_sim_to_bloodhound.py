from __future__ import annotations

import argparse
import copy
import hashlib
import json
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_ZIP = ROOT / "benchmarks/datasets/cyber_simulation/data/two_day_sample_cyber_simulator_json_format.zip"
DEFAULT_OUT_DIR = ROOT / "benchmarks/reports/cyber_sim_bloodhound"
DOMAIN_NAME = "cyber-sim.local"
GROUND_TRUTH_CONTROLS = ["EDR", "PAM", "MFA", "SIEM"]
ALL_CONTROLS = ["LAPS", "PAM_TIERING", "MFA", "EDR", "PROTECTED_USERS", "REVOKE_RISKY_ACL", "SIEM"]
FILE_ORDER = ["users.json", "groups.json", "computers.json", "gpos.json", "ous.json", "domains.json"]


def _sid_for(kind: str, name: str) -> str:
    digest = hashlib.sha256(f"{kind}|{name}".encode("utf-8")).digest()
    a = int.from_bytes(digest[0:4], "big") % 900000000 + 100000000
    b = int.from_bytes(digest[4:8], "big") % 900000000 + 100000000
    c = int.from_bytes(digest[8:12], "big") % 900000000 + 100000000
    rid = int.from_bytes(digest[12:16], "big") % 900000000 + 100000
    return f"S-1-5-21-{a}-{b}-{c}-{rid}"


def scan_dataset(data_zip: str | Path) -> dict[str, Any]:
    path = Path(data_zip)
    if not path.exists():
        raise FileNotFoundError(f"cyber_simulation zip not found: {path}")
    accounts: dict[str, dict[str, Any]] = {}
    hosts: dict[str, dict[str, Any]] = {}
    log_types: Counter[str] = Counter()
    total_rows = 0
    attack_rows = 0
    with zipfile.ZipFile(path) as archive:
        members = sorted(name for name in archive.namelist() if name.lower().endswith(".json"))
        for member in members:
            with archive.open(member) as handle:
                for raw_line in handle:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    total_rows += 1
                    log_type = str(record.get("log_type") or "")
                    if log_type:
                        log_types[log_type] += 1
                    account = record.get("account")
                    if account:
                        info = accounts.setdefault(
                            account,
                            {
                                "service": False,
                                "departments": set(),
                                "hosts": set(),
                                "events": 0,
                                "attack_events": 0,
                                "protocols": set(),
                                "log_types": set(),
                            },
                        )
                        info["events"] += 1
                        if str(record.get("service_account")).lower() == "true" or account.startswith("svc_"):
                            info["service"] = True
                        if record.get("department"):
                            info["departments"].add(str(record["department"]))
                        if record.get("hostname"):
                            info["hosts"].add(str(record["hostname"]))
                        if record.get("protocol"):
                            info["protocols"].add(str(record["protocol"]))
                        if log_type:
                            info["log_types"].add(log_type)
                        if record.get("attack_id"):
                            info["attack_events"] += 1
                    host = record.get("hostname")
                    if host:
                        host_info = hosts.setdefault(
                            host,
                            {"device_types": set(), "users": set(), "attack_events": 0, "log_types": set()},
                        )
                        if record.get("device_type"):
                            host_info["device_types"].add(str(record["device_type"]))
                        if account:
                            host_info["users"].add(account)
                        if log_type:
                            host_info["log_types"].add(log_type)
                        if record.get("attack_id"):
                            host_info["attack_events"] += 1
                    if record.get("attack_id"):
                        attack_rows += 1
    return {
        "accounts": accounts,
        "hosts": hosts,
        "log_types": dict(sorted(log_types.items())),
        "total_rows": total_rows,
        "attack_rows": attack_rows,
    }


def _choose_identities(scan: dict[str, Any]) -> dict[str, Any]:
    accounts = scan["accounts"]
    hosts = scan["hosts"]
    human_users = sorted(name for name, info in accounts.items() if not info["service"])
    service_accounts = sorted(name for name, info in accounts.items() if info["service"])
    attack_accounts = sorted(
        (name for name, info in accounts.items() if info["attack_events"] > 0),
        key=lambda name: (-accounts[name]["attack_events"], name),
    )
    entry = attack_accounts[0] if attack_accounts else (human_users[0] if human_users else sorted(accounts)[0])
    first_token = entry.split(".", 1)[0]
    it_humans = [
        name
        for name in human_users
        if "IT" in accounts[name]["departments"] and not name.endswith("_admin")
    ]
    same_first = [name for name in it_humans if name.split(".", 1)[0] == first_token]
    pool = same_first or it_humans or human_users or sorted(accounts)
    it_user = sorted(pool, key=lambda name: (-accounts[name]["events"], name))[0]
    admin_candidates = sorted(name for name in accounts if name.endswith("_admin"))
    preferred_admin = f"{it_user}_admin"
    if preferred_admin in accounts:
        admin_user = preferred_admin
    else:
        same_admin = [name for name in admin_candidates if name.split(".", 1)[0] == first_token]
        admin_user = (same_admin or admin_candidates or [it_user])[0]
    admin_accounts = sorted(set(admin_candidates) | {admin_user})
    dc_hosts = sorted(host for host, info in hosts.items() if "domain_controller" in info["device_types"])
    if not dc_hosts:
        dc_hosts = sorted(hosts)[:1]
    dc_primary = dc_hosts[0]
    dc_secondary = dc_hosts[1] if len(dc_hosts) > 1 else dc_primary
    dc_tertiary = dc_hosts[2] if len(dc_hosts) > 2 else dc_secondary
    workstations = sorted(host for host, info in hosts.items() if "workstation" in info["device_types"])
    app_servers = sorted(host for host, info in hosts.items() if "app_server" in info["device_types"])
    entry_hosts = sorted(accounts[entry]["hosts"])
    entry_workstation = next((host for host in entry_hosts if host in workstations), None)
    if not entry_workstation:
        entry_workstation = next((host for host in workstations if hosts[host]["attack_events"] > 0), None)
    if not entry_workstation:
        entry_workstation = workstations[0] if workstations else sorted(hosts)[0]
    it_hosts = sorted(accounts[it_user]["hosts"])
    it_workstation = next((host for host in it_hosts if host in workstations), None)
    if not it_workstation:
        it_workstation = next((host for host in workstations if host != entry_workstation), entry_workstation)
    app_server = app_servers[0] if app_servers else next((host for host in sorted(hosts) if host not in dc_hosts), dc_primary)
    return {
        "entry": entry,
        "it_user": it_user,
        "admin_user": admin_user,
        "admin_accounts": admin_accounts,
        "human_users": human_users,
        "service_accounts": service_accounts,
        "dc_hosts": dc_hosts,
        "dc_primary": dc_primary,
        "dc_secondary": dc_secondary,
        "dc_tertiary": dc_tertiary,
        "entry_workstation": entry_workstation,
        "it_workstation": it_workstation,
        "app_server": app_server,
        "workstations": workstations,
    }


def build_bloodhound_dataset(scan: dict[str, Any]) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    accounts = scan["accounts"]
    hosts = scan["hosts"]
    ids = _choose_identities(scan)
    domain_sid = _sid_for("DOMAIN", DOMAIN_NAME)
    dept_names = sorted({dept for info in accounts.values() for dept in info["departments"]})
    dept_group_sid = {
        dept: _sid_for("GROUP", f"dept:{dept}") for dept in dept_names
    }
    service_group_sid = _sid_for("GROUP", "Service Accounts")
    domain_admins_sid = _sid_for("GROUP", "Domain Admins")
    enterprise_admins_sid = _sid_for("GROUP", "Enterprise Admins")
    schema_admins_sid = _sid_for("GROUP", "Schema Admins")
    user_sid = {name: _sid_for("USER", name) for name in sorted(accounts)}
    krbtgt_sid = _sid_for("USER", "krbtgt")
    computer_sid = {host: _sid_for("COMPUTER", host) for host in sorted(hosts)}
    ou_specs = [
        ("OU=Workstations", [host for host in sorted(hosts) if "workstation" in hosts[host]["device_types"]]),
        ("OU=Servers", [host for host in sorted(hosts) if "domain_controller" not in hosts[host]["device_types"] and "workstation" not in hosts[host]["device_types"]]),
        ("OU=Domain Controllers", sorted(ids["dc_hosts"])),
    ]
    ou_sid = {name: _sid_for("OU", name) for name, _ in ou_specs}
    gpo_specs = [
        ("Default Domain Policy", domain_sid),
        ("IT Workstation Policy", ou_sid.get("OU=Workstations", domain_sid)),
    ]
    gpo_sid = {name: _sid_for("GPO", name) for name, _ in gpo_specs}

    users: list[dict[str, Any]] = []
    for name in sorted(accounts):
        info = accounts[name]
        dept = sorted(info["departments"])[0] if info["departments"] else ""
        is_admin = name in ids["admin_accounts"]
        is_service = bool(info["service"])
        properties: dict[str, Any] = {
            "name": name,
            "domain": DOMAIN_NAME,
            "enabled": True,
            "samaccountname": name,
            "department": dept,
            "service_account": is_service,
            "hasspn": is_service,
            "dontreqpreauth": bool(is_service and name == ids["service_accounts"][0]),
            "pwdneverexpires": is_service,
            "admincount": is_admin,
            "is_tier0": is_admin,
            "highvalue": is_admin,
            "compromised": name == ids["entry"],
            "lateral": name == ids["it_user"],
            "description": f"{dept or 'Shared'} identity from cyber_simulation",
        }
        record: dict[str, Any] = {
            "ObjectIdentifier": user_sid[name],
            "Properties": properties,
        }
        if is_service:
            record["PrimaryGroupSID"] = service_group_sid
        elif dept:
            record["PrimaryGroupSID"] = dept_group_sid[dept]
        if name == ids["it_user"]:
            record["Aces"] = [{"PrincipalSID": user_sid[ids["entry"]], "RightName": "GenericAll"}]
        if name == ids["admin_user"]:
            record["Aces"] = [{"PrincipalSID": user_sid[ids["it_user"]], "RightName": "ForceChangePassword"}]
        users.append(record)

    users.append(
        {
            "ObjectIdentifier": krbtgt_sid,
            "Properties": {
                "name": "krbtgt",
                "domain": DOMAIN_NAME,
                "enabled": False,
                "samaccountname": "krbtgt",
                "admincount": True,
                "is_tier0": True,
                "highvalue": True,
                "description": "Directory service account",
            },
            "Aces": [{"PrincipalSID": user_sid[ids["admin_user"]], "RightName": "WriteDacl"}],
        }
    )

    groups: list[dict[str, Any]] = []
    for dept in dept_names:
        members = sorted(
            name
            for name in ids["human_users"]
            if dept in accounts[name]["departments"]
        )
        group_name = "IT" if dept.upper() == "IT" else f"Dept - {dept}"
        groups.append(
            {
                "ObjectIdentifier": dept_group_sid[dept],
                "Properties": {
                    "name": group_name,
                    "domain": DOMAIN_NAME,
                    "admincount": False,
                    "is_tier0": False,
                    "description": f"Department group for {dept}",
                },
                "Members": [user_sid[name] for name in members],
            }
        )
    groups.append(
        {
            "ObjectIdentifier": service_group_sid,
            "Properties": {
                "name": "Service Accounts",
                "domain": DOMAIN_NAME,
                "admincount": False,
                "is_tier0": False,
                "description": "Service account group",
            },
            "Members": [user_sid[name] for name in ids["service_accounts"]],
        }
    )
    groups.append(
        {
            "ObjectIdentifier": domain_admins_sid,
            "Properties": {
                "name": "Domain Admins",
                "domain": DOMAIN_NAME,
                "admincount": True,
                "is_tier0": True,
                "highvalue": True,
                "description": "Privileged domain administrators",
            },
            "Members": [user_sid[name] for name in ids["admin_accounts"]],
            "Aces": [{"PrincipalSID": user_sid[ids["admin_user"]], "RightName": "AddMember"}],
        }
    )
    groups.append(
        {
            "ObjectIdentifier": enterprise_admins_sid,
            "Properties": {
                "name": "Enterprise Admins",
                "domain": DOMAIN_NAME,
                "admincount": True,
                "is_tier0": True,
                "highvalue": True,
                "description": "Enterprise administrators",
            },
            "Members": [user_sid[name] for name in ids["admin_accounts"][:3]],
        }
    )
    groups.append(
        {
            "ObjectIdentifier": schema_admins_sid,
            "Properties": {
                "name": "Schema Admins",
                "domain": DOMAIN_NAME,
                "admincount": True,
                "is_tier0": True,
                "highvalue": True,
                "description": "Schema administrators",
            },
            "Members": [user_sid[name] for name in ids["admin_accounts"][:1]],
        }
    )

    computers: list[dict[str, Any]] = []
    for host in sorted(hosts):
        info = hosts[host]
        device_types = sorted(info["device_types"])
        device_type = device_types[0] if device_types else "workstation"
        is_dc = "domain_controller" in info["device_types"]
        is_server = device_type in {"app_server", "database_server", "web_server", "file_server", "mail_server", "identity_server", "dns_server", "dhcp_server", "build_server", "automation_server", "security_server", "cloud_security", "email_security", "network_security", "container_host", "patch_server", "threat_intel"}
        properties: dict[str, Any] = {
            "name": host,
            "domain": DOMAIN_NAME,
            "enabled": True,
            "samaccountname": f"{host}$",
            "os": "Windows Server 2022" if (is_dc or is_server) else "Windows 11",
            "haslaps": False,
            "is_dc": is_dc,
            "is_tier0": is_dc,
            "highvalue": is_dc,
            "device_type": device_type,
            "unconstraineddelegation": host == ids["app_server"],
            "description": f"{device_type} from cyber_simulation",
        }
        record: dict[str, Any] = {
            "ObjectIdentifier": computer_sid[host],
            "Properties": properties,
        }
        if host == ids["entry_workstation"]:
            record["Sessions"] = [user_sid[ids["entry"]]]
        if host == ids["it_workstation"]:
            record["Sessions"] = [user_sid[ids["admin_user"]]]
            if ids["app_server"] != ids["it_workstation"]:
                record["LocalAdmins"] = [computer_sid[ids["app_server"]]]
        if host == ids["app_server"]:
            record["LocalAdmins"] = [user_sid[ids["admin_user"]], dept_group_sid.get("IT", service_group_sid)]
            record["DcomUsers"] = [user_sid[ids["admin_user"]]]
            record["AllowedToAct"] = [user_sid[ids["admin_user"]]]
        if host == ids["dc_primary"]:
            record["RemoteDesktopUsers"] = [user_sid[ids["admin_user"]]]
        if host == ids["it_workstation"]:
            record["AllowedToDelegate"] = [computer_sid[ids["dc_secondary"]]]
        if host == ids["app_server"]:
            record["AllowedToDelegate"] = [computer_sid[ids["dc_tertiary"]]]
        computers.append(record)

    ous: list[dict[str, Any]] = []
    for name, child_hosts in ou_specs:
        ous.append(
            {
                "ObjectIdentifier": ou_sid[name],
                "Properties": {
                    "name": name,
                    "domain": DOMAIN_NAME,
                    "distinguishedname": f"{name},DC={DOMAIN_NAME.split('.')[0]},DC={DOMAIN_NAME.split('.')[1]}",
                    "description": "Organizational unit",
                },
                "ChildObjects": [computer_sid[host] for host in child_hosts],
            }
        )

    gpos: list[dict[str, Any]] = []
    for name, link_sid in gpo_specs:
        gpos.append(
            {
                "ObjectIdentifier": gpo_sid[name],
                "Properties": {
                    "name": name,
                    "domain": DOMAIN_NAME,
                    "gpcpath": f"\\\\{DOMAIN_NAME}\\sysvol\\Policies\\{name}",
                    "description": "Group policy object",
                },
                "Links": [link_sid],
            }
        )

    domains = [
        {
            "ObjectIdentifier": domain_sid,
            "Properties": {
                "name": DOMAIN_NAME,
                "domain": DOMAIN_NAME,
                "is_tier0": True,
                "highvalue": True,
                "description": "Active Directory domain",
            },
            "Aces": [
                {"PrincipalSID": user_sid[ids["admin_user"]], "RightName": "GetChanges"},
                {"PrincipalSID": user_sid[ids["admin_user"]], "RightName": "GetChangesAll"},
            ],
            "ChildObjects": [computer_sid[host] for host in sorted(hosts)] + [ou_sid[name] for name, _ in ou_specs],
        }
    ]

    dataset = {
        "users.json": users,
        "groups.json": groups,
        "computers.json": computers,
        "gpos.json": gpos,
        "ous.json": ous,
        "domains.json": domains,
    }
    manifest = {
        "dataset": "cyber_simulation",
        "domain": DOMAIN_NAME,
        "stats": {
            "total_rows": scan["total_rows"],
            "attack_rows": scan["attack_rows"],
            "accounts": len(accounts),
            "human_users": len(ids["human_users"]),
            "service_accounts": len(ids["service_accounts"]),
            "hosts": len(hosts),
            "log_types": scan["log_types"],
        },
        "ground_truth_controls": GROUND_TRUTH_CONTROLS,
        "all_controls": ALL_CONTROLS,
        "entry_account": ids["entry"],
        "it_user": ids["it_user"],
        "admin_user": ids["admin_user"],
        "entry_object_ids": [user_sid[ids["entry"]]],
        "it_user_object_id": user_sid[ids["it_user"]],
        "admin_user_object_id": user_sid[ids["admin_user"]],
        "dc_object_ids": [computer_sid[host] for host in ids["dc_hosts"]],
        "expected_chain": [
            user_sid[ids["entry"]],
            user_sid[ids["it_user"]],
            user_sid[ids["admin_user"]],
        ],
        "expected_tier0_targets": sorted(
            {
                domain_admins_sid,
                enterprise_admins_sid,
                schema_admins_sid,
                domain_sid,
                krbtgt_sid,
                *[user_sid[name] for name in ids["admin_accounts"]],
                *[computer_sid[host] for host in ids["dc_hosts"]],
            }
        ),
        "expected_control_effects": {
            "LAPS": {"blocked_min": 1},
            "EDR": {"blocked_min": 1},
            "PAM_TIERING": {"blocked_min": 1},
            "MFA": {"blocked_min": 1},
            "SIEM": {"blocked": 0, "detected_min": 1},
        },
        "counts": {name: len(records) for name, records in dataset.items()},
        "files": FILE_ORDER,
    }
    return dataset, manifest


def _map_ids(value: Any, id_map: dict[str, str]) -> Any:
    if isinstance(value, str):
        return id_map.get(value, value)
    if isinstance(value, list):
        return [_map_ids(item, id_map) for item in value]
    if isinstance(value, dict):
        return {key: _map_ids(item, id_map) for key, item in value.items()}
    return value


def blind_rename_dataset(
    dataset: dict[str, list[dict[str, Any]]],
    manifest: dict[str, Any],
    seed: int,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    cloned = copy.deepcopy(dataset)
    all_ids: list[str] = []
    for records in cloned.values():
        for record in records:
            object_id = record.get("ObjectIdentifier")
            if isinstance(object_id, str) and object_id not in all_ids:
                all_ids.append(object_id)
    id_map: dict[str, str] = {}
    for index, old_id in enumerate(sorted(all_ids)):
        digest = hashlib.sha256(f"{seed}|{old_id}".encode("utf-8")).hexdigest()
        id_map[old_id] = f"S-1-5-21-{seed}-{index}-{int(digest[:10], 16)}"
    new_domain = f"renamed-domain-{seed}.local"
    name_map: dict[tuple[str, str], str] = {}
    kind_by_file = {
        "users.json": "USER",
        "groups.json": "GROUP",
        "computers.json": "COMPUTER",
        "gpos.json": "GPO",
        "ous.json": "OU",
        "domains.json": "DOMAIN",
    }
    for filename, records in cloned.items():
        kind = kind_by_file.get(filename, "USER")
        for index, record in enumerate(records):
            props = record.get("Properties") if isinstance(record.get("Properties"), dict) else {}
            old_name = str(props.get("name") or "")
            if kind == "DOMAIN":
                new_name = new_domain
            elif kind == "OU":
                new_name = f"OU=renamed-ou-{seed}-{index},DC=renamed-domain-{seed},DC=local"
            else:
                new_name = f"renamed-{kind.lower()}-{seed}-{index}"
            name_map[(kind, old_name)] = new_name
    for filename, records in cloned.items():
        kind = kind_by_file.get(filename, "USER")
        for index, record in enumerate(records):
            props = record.get("Properties") if isinstance(record.get("Properties"), dict) else {}
            old_name = str(props.get("name") or "")
            new_name = name_map.get((kind, old_name), f"renamed-{kind.lower()}-{seed}-{index}")
            record["ObjectIdentifier"] = id_map.get(str(record.get("ObjectIdentifier")), record.get("ObjectIdentifier"))
            props["name"] = new_name
            if "domain" in props:
                props["domain"] = new_domain
            if "samaccountname" in props:
                props["samaccountname"] = new_name
            if "distinguishedname" in props:
                props["distinguishedname"] = new_name if kind == "OU" else f"CN={new_name},DC=renamed-domain-{seed},DC=local"
            if "description" in props:
                props["description"] = "renamed"
            if "serviceprincipalnames" in props:
                props["serviceprincipalnames"] = [f"spn/{new_name}"]
            if "service_principal_names" in props:
                props["service_principal_names"] = [f"spn/{new_name}"]
            if "gpcpath" in props:
                props["gpcpath"] = f"\\\\{new_domain}\\sysvol\\Policies\\{new_name}"
            for key in ("allowed_to_delegate", "allowed_to_act", "member_ids"):
                if key in props:
                    props[key] = _map_ids(props[key], id_map)
            for key in (
                "PrimaryGroupSID",
                "Sessions",
                "LocalAdmins",
                "RemoteDesktopUsers",
                "PSRemoteUsers",
                "DcomUsers",
                "AllowedToDelegate",
                "AllowedToAct",
                "Members",
                "Links",
                "ChildObjects",
            ):
                if key in record:
                    record[key] = _map_ids(record[key], id_map)
            if isinstance(record.get("Aces"), list):
                for ace in record["Aces"]:
                    if isinstance(ace, dict) and "PrincipalSID" in ace:
                        ace["PrincipalSID"] = id_map.get(str(ace["PrincipalSID"]), ace["PrincipalSID"])
            if isinstance(record.get("Trusts"), list):
                for trust in record["Trusts"]:
                    if not isinstance(trust, dict):
                        continue
                    for key in ("TargetDomainSid", "target_domain_sid", "ObjectIdentifier", "object_id", "SID", "sid"):
                        if key in trust:
                            trust[key] = id_map.get(str(trust[key]), trust[key])
                    for key in ("TargetDomainName", "target_domain_name", "TargetDomain", "target_domain"):
                        if key in trust:
                            trust[key] = new_domain
            record["Properties"] = props
    new_manifest = copy.deepcopy(manifest)
    new_manifest["domain"] = new_domain
    new_manifest["blind_rename_seed"] = seed
    new_manifest["blind_rename_applied"] = True
    new_manifest["entry_account"] = name_map.get(("USER", str(manifest.get("entry_account"))), manifest.get("entry_account"))
    new_manifest["it_user"] = name_map.get(("USER", str(manifest.get("it_user"))), manifest.get("it_user"))
    new_manifest["admin_user"] = name_map.get(("USER", str(manifest.get("admin_user"))), manifest.get("admin_user"))
    for key in ("entry_object_ids", "dc_object_ids", "expected_chain", "expected_tier0_targets"):
        new_manifest[key] = _map_ids(manifest.get(key, []), id_map)
    for key in ("it_user_object_id", "admin_user_object_id"):
        new_manifest[key] = id_map.get(str(manifest.get(key)), manifest.get(key))
    return cloned, new_manifest


def write_bloodhound_files(
    dataset: dict[str, list[dict[str, Any]]],
    manifest: dict[str, Any],
    out_dir: str | Path,
) -> Path:
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    for filename in FILE_ORDER:
        records = dataset.get(filename, [])
        (target / filename).write_text(
            json.dumps({"data": records}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    manifest = dict(manifest)
    manifest["counts"] = {filename: len(dataset.get(filename, [])) for filename in FILE_ORDER}
    manifest["files"] = FILE_ORDER
    (target / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description="Convert cyber_simulation logs into BloodHound JSON files")
    parser.add_argument("--data-zip", default=str(DEFAULT_DATA_ZIP))
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    parser.add_argument("--blind-rename-seed", type=int, default=None)
    args = parser.parse_args()
    scan = scan_dataset(args.data_zip)
    dataset, manifest = build_bloodhound_dataset(scan)
    if args.blind_rename_seed is not None:
        dataset, manifest = blind_rename_dataset(dataset, manifest, args.blind_rename_seed)
    target = write_bloodhound_files(dataset, manifest, args.out_dir)
    print(
        json.dumps(
            {
                "out_dir": str(target),
                "stats": manifest["stats"],
                "entry_account": manifest["entry_account"],
                "it_user": manifest["it_user"],
                "admin_user": manifest["admin_user"],
                "counts": manifest["counts"],
                "blind_rename_seed": args.blind_rename_seed,
            },
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
