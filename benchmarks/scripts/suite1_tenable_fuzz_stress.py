from __future__ import annotations
import csv, hashlib, io, json, os, random, re, shutil, subprocess, sys, time, xml.etree.ElementTree as ET
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sac_api import SacApi, cleanup_projects, ROOT

BASE = ROOT / "benchmarks/datasets/django-DefectDojo/unittests/scans/tenable"
OUT = ROOT / "benchmarks/reports/suite_1_tenable_fuzz_stress.json"
WORK = Path("/tmp/sac_bench_s1")
WORK.mkdir(parents=True, exist_ok=True)
CM_NS = "http://www.nessus.org/cm"
SEV = {"1": "Low", "2": "Medium", "3": "High", "4": "Critical"}
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def parse_cvss_vector(vector: str):
    m = {}
    for part in (vector or "").replace("#", "/").split("/"):
        if ":" in part:
            k, v = part.split(":", 1); m[k.strip().upper()] = v.strip().upper()
    av = m.get("AV") if m.get("AV") in {"N", "A", "L", "P"} else None
    pr = m.get("PR") if m.get("PR") in {"N", "L", "H"} else None
    if pr is None and m.get("AU") in {"N", "S", "M"}:
        pr = {"N": "N", "S": "L", "M": "H"}[m["AU"]]
    return av, pr

def child_text(el, name):
    for c in el:
        if c.tag == name or c.tag == f"{{{CM_NS}}}{name}":
            return (c.text or "").strip()
    return ""

def independent_nessus(raw: bytes):
    root = ET.fromstring(raw)
    if root.tag != "NessusClientData_v2":
        raise ValueError("bad root")
    hosts = set(); records = 0; items = 0; compliance = 0; va = 0; cvss3 = 0
    seen = set()
    for h in root.findall(".//ReportHost"):
        hname = (h.get("name") or "").strip()
        props = {}
        for tag in h.findall("HostProperties/tag"):
            if tag.get("name"):
                props[tag.get("name")] = (tag.text or "").strip()
        host = props.get("host-ip") or props.get("host-fqdn") or hname
        if host: hosts.add(host.lower())
        if hname: hosts.add(hname.lower())
        for it in h.findall("ReportItem"):
            items += 1
            sev = (it.get("severity") or "").strip()
            plugin_id = (it.get("pluginID") or "unknown").strip()
            comp = child_text(it, "compliance-result").upper()
            if comp:
                compliance += 1
                if comp in {"PASSED", "FAILED", "WARNING"}:
                    cid = child_text(it, "compliance-check-id")[:12] or child_text(it, "compliance-functional-id")
                    fid = f"NESSUS-{plugin_id}-{cid}" if cid else f"NESSUS-{plugin_id}"
                    key = (host.lower(), fid)
                    if key not in seen:
                        seen.add(key); records += 1
                continue
            if sev not in SEV:
                continue
            va += 1
            if child_text(it, "cvss3_vector"):
                cvss3 += 1
            cves = [c.text.strip() for c in it.findall("cve") if c.text and c.text.strip()]
            if cves:
                for cve in cves:
                    key = (host.lower(), cve)
                    if key not in seen:
                        seen.add(key); records += 1
            else:
                cid = child_text(it, "compliance-check-id")[:12] or child_text(it, "compliance-functional-id")
                fid = f"NESSUS-{plugin_id}-{cid}" if cid else f"NESSUS-{plugin_id}"
                key = (host.lower(), fid)
                if key not in seen:
                    seen.add(key); records += 1
    return {"hosts": sorted(hosts), "records": records, "items": items, "compliance_items": compliance, "va_items": va, "cvss3_items": cvss3}

def independent_csv(raw: bytes):
    text = raw.decode("utf-8-sig", errors="replace")
    rows = list(csv.DictReader(text.splitlines()))
    cols = list(rows[0].keys()) if rows else []
    supported = any(c in cols for c in ("cve_id", "finding_id"))
    expected = sum(1 for r in rows if (r.get("cve_id") or r.get("finding_id") or "").strip()) if supported else 0
    return {"rows": len(rows), "columns": cols[:12], "supported": supported, "expected_records": expected, "hosts": []}

def create_host_assets(api, pid, hosts, prefix="h"):
    created = []
    for i, host in enumerate(hosts):
        key = f"{prefix}-{i}"
        sel = {"ips": [host]} if re.match(r"^[0-9a-fA-F:.]+$", host) and (":" in host or host.count(".") == 3) else {"fqdns": [host]}
        st, body, _ = api.request("POST", f"/projects/{pid}/assets", json_body={
            "asset_key": key, "owner_team": "Bench-S1", "zone": "APP", "selectors": sel, "exposure_flags": {}
        })
        if st == 201:
            created.append(key)
    return created

def list_findings(api, pid):
    st, body, _ = api.request("GET", f"/projects/{pid}/findings")
    return body if st == 200 and isinstance(body, list) else []

def upload_file(api, pid, path, filename=None):
    return api.upload_va(pid, path, filename=filename)

def run_corpus(api):
    files = sorted([p for p in BASE.rglob("*") if p.is_file()])
    results = []
    for idx, path in enumerate(files):
        raw = path.read_bytes()
        is_xml = b"<NessusClientData_v2" in raw[:4096]
        meta = independent_nessus(raw) if is_xml else independent_csv(raw)
        pid = api.create_project(f"Bench S1 {idx:02d} {int(time.time()*1000)}")
        try:
            if meta.get("hosts"):
                create_host_assets(api, pid, meta["hosts"])
            st, body, _ = upload_file(api, pid, path)
            findings = list_findings(api, pid) if st == 200 else []
            st2, body2, _ = upload_file(api, pid, path)
            cvss_checked = 0; cvss_mismatch = []
            for f in findings:
                md = f.get("va_metadata") or {}
                vec = md.get("cvss3_vector") or md.get("cvss_vector")
                if vec:
                    cvss_checked += 1
                    av, pr = parse_cvss_vector(vec)
                    if md.get("attack_vector") != av or md.get("privileges_required") != pr:
                        cvss_mismatch.append({"rule_id": f.get("rule_id"), "vector": vec, "expected": [av, pr], "actual": [md.get("attack_vector"), md.get("privileges_required")]})
            compliance_findings = sum(1 for f in findings if f.get("jira_tag") == "COMPLIANCE")
            va_findings = sum(1 for f in findings if f.get("jira_tag") == "VA-CVE")
            results.append({
                "path": str(path.relative_to(BASE)), "bytes": len(raw), "format": "nessus-xml" if is_xml else "csv",
                "independent": meta, "http_status": st, "sac_records": body.get("records") if isinstance(body, dict) else None,
                "records_match": (body.get("records") == meta.get("records")) if is_xml else (body.get("records") == meta.get("expected_records")),
                "findings_created": (body.get("findings") or {}).get("created") if isinstance(body, dict) else None,
                "findings_total": len(findings), "va_cve_findings": va_findings, "compliance_findings": compliance_findings,
                "compliance_failed": body.get("compliance_failed") if isinstance(body, dict) else None,
                "compliance_warning": body.get("compliance_warning") if isinstance(body, dict) else None,
                "compliance_passed": body.get("compliance_passed") if isinstance(body, dict) else None,
                "unmapped_groups": body.get("unmapped_groups") if isinstance(body, dict) else None,
                "cvss_vectors_checked": cvss_checked, "cvss_mismatches": cvss_mismatch,
                "reingest_status": st2, "reingest_created": (body2.get("findings") or {}).get("created") if isinstance(body2, dict) else None,
                "reingest_updated": (body2.get("findings") or {}).get("updated") if isinstance(body2, dict) else None,
                "reingest_idempotent": isinstance(body2, dict) and (body2.get("findings") or {}).get("created") == 0,
            })
        finally:
            cleanup_projects([pid])
    return results

def mutate_text(raw: bytes, idx: int, is_xml: bool):
    text = raw.decode("utf-8", errors="replace")
    counter = [0]
    def repl_ip(m):
        counter[0] += 1
        return f"10.{(idx * 7 + counter[0]) % 250 + 1}.{(counter[0] * 13) % 250 + 1}.{(counter[0] * 29) % 250 + 1}"
    text = IPV4.sub(repl_ip, text)
    if is_xml:
        hc = [0]
        def repl_host(m):
            hc[0] += 1
            return f'<ReportHost name="renamed-{idx}-{hc[0]}.example.test"'
        text = re.sub(r'<ReportHost name="[^"]*"', repl_host, text)
        text = re.sub(r'(<tag name="host-fqdn">)[^<]*(</tag>)', lambda m: m.group(1) + f"renamed-{idx}-fqdn.example.test" + m.group(2), text)
    return text.encode("utf-8")

def run_blind_rename(api, corpus_results):
    files = sorted([p for p in BASE.rglob("*") if p.is_file()])
    details = []
    for idx, path in enumerate(files):
        raw = path.read_bytes()
        is_xml = b"<NessusClientData_v2" in raw[:4096]
        mutated = mutate_text(raw, idx, is_xml)
        ext = ".nessus" if path.suffix.lower() == ".nessus" else (".xml" if path.suffix.lower() == ".xml" else ".csv")
        mpath = WORK / f"mut_{idx:02d}_{random.Random(20261227 + idx).randint(1000,9999)}{ext}"
        mpath.write_bytes(mutated)
        meta = independent_nessus(mutated) if is_xml else independent_csv(mutated)
        pid = api.create_project(f"Bench S1 Rename {idx:02d} {int(time.time()*1000)}")
        try:
            if meta.get("hosts"):
                create_host_assets(api, pid, meta["hosts"], prefix="m")
            st, body, _ = upload_file(api, pid, mpath, filename=mpath.name)
            orig = corpus_results[idx]
            details.append({
                "original": orig["path"], "mutated_file": mpath.name, "http_status": st,
                "original_records": orig["sac_records"], "mutated_records": body.get("records") if isinstance(body, dict) else None,
                "original_findings_created": orig["findings_created"], "mutated_findings_created": (body.get("findings") or {}).get("created") if isinstance(body, dict) else None,
                "records_match": (body.get("records") == orig["sac_records"]) if isinstance(body, dict) else False,
                "findings_match": ((body.get("findings") or {}).get("created") == orig["findings_created"]) if isinstance(body, dict) else False,
            })
        finally:
            cleanup_projects([pid])
            mpath.unlink(missing_ok=True)
    return details

def make_fuzz_cases():
    cases = []
    def add(name, data, filename, expected):
        cases.append((name, data if isinstance(data, bytes) else data.encode("utf-8"), filename, expected))
    valid_xml = '''<?xml version="1.0" encoding="UTF-8"?><NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.1"><HostProperties><tag name="host-ip">10.0.0.1</tag></HostProperties><ReportItem pluginID="1" pluginName="P" severity="2"><cve>CVE-2024-0001</cve><cvss3_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector><cvss3_base_score>9.8</cvss3_base_score></ReportItem></ReportHost></Report></NessusClientData_v2>'''
    add("valid_baseline", valid_xml, "valid.nessus", 200)
    add("truncated_50pct", valid_xml[: len(valid_xml)//2], "trunc.nessus", 422)
    add("truncated_90pct", valid_xml[: int(len(valid_xml)*0.9)], "trunc90.nessus", 422)
    add("xxe_doctype", '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="1" severity="2"><cve>&xxe;</cve></ReportItem></ReportHost></Report></NessusClientData_v2>', "xxe.nessus", 422)
    add("xxe_entity_lower", '<!entity x SYSTEM "file:///etc/passwd"><NessusClientData_v2/>', "xxe2.nessus", 422)
    add("empty_file", b"", "empty.nessus", 422)
    add("whitespace_only", b"   \n\t ", "ws.nessus", 422)
    add("zero_hosts", '<?xml version="1.0"?><NessusClientData_v2><Report name="r"></Report></NessusClientData_v2>', "nohosts.nessus", 200)
    add("zero_findings", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"><HostProperties><tag name="host-ip">10.0.0.2</tag></HostProperties></ReportHost></Report></NessusClientData_v2>', "nofindings.nessus", 200)
    add("missing_cvss3_vector", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="2" pluginName="P" severity="3"><cve>CVE-2024-0002</cve></ReportItem></ReportHost></Report></NessusClientData_v2>', "nocvss3.nessus", 200)
    add("unknown_severity_9", valid_xml.replace('severity="2"', 'severity="9"'), "sev9.nessus", 200)
    add("severity_zero", valid_xml.replace('severity="2"', 'severity="0"'), "sev0.nessus", 200)
    add("ipv6_host", valid_xml.replace("10.0.0.1", "2001:db8::1"), "ipv6.nessus", 200)
    add("fqdn_duplicate_host", valid_xml.replace("10.0.0.1", "dup.example.test"), "fqdn.nessus", 200)
    add("utf8_vietnamese", valid_xml.replace("pluginName=\"P\"", 'pluginName="Kiểm tra bảo mật — tiếng Việt đặc biệt"'), "utf8.nessus", 200)
    add("binary_renamed_nessus", bytes(range(256)) * 20, "binary.nessus", 422)
    add("csv_empty", b"", "empty.csv", 422)
    add("csv_missing_columns", b"foo,bar\n1,2\n", "badcols.csv", 200)
    add("csv_bad_utf8", b"cve_id,severity,host\n\xff\xfe,Critical,10.0.0.3\n", "badutf8.csv", 422)
    add("csv_header_only", b"cve_id,severity,host\n", "header.csv", 200)
    add("csv_valid_cve", b"cve_id,severity,host\nCVE-2024-1000,High,10.0.0.4\n", "valid.csv", 200)
    add("csv_valid_finding_id", b"finding_id,severity,host\nFIND-1,Medium,10.0.0.5\n", "findingid.csv", 200)
    add("csv_quoted_commas", b'cve_id,severity,host,title\n"CVE-2024-1001","High","10.0.0.6","a, b, c"\n', "quoted.csv", 200)
    add("csv_semicolon", b"cve_id;severity;host\nCVE-2024-1002;High;10.0.0.7\n", "semi.csv", 200)
    add("csv_bom_crlf", b"\xef\xbb\xbfcve_id,severity,host\r\nCVE-2024-1003,Low,10.0.0.8\r\n", "bom.csv", 200)
    add("csv_duplicate_rows", b"cve_id,severity,host\nCVE-2024-1004,High,10.0.0.9\nCVE-2024-1004,High,10.0.0.9\n", "dup.csv", 200)
    add("csv_empty_cve", b"cve_id,severity,host\n,High,10.0.0.10\n", "emptycve.csv", 200)
    add("csv_invalid_severity", b"cve_id,severity,host\nCVE-2024-1005,SUPER,10.0.0.11\n", "badsev.csv", 200)
    add("xml_wrong_root", '<?xml version="1.0"?><OtherRoot><Report/></OtherRoot>', "wrongroot.nessus", 422)
    add("xml_malformed_tag", '<NessusClientData_v2><Report><ReportHost name="h"></Report></NessusClientData_v2>', "malformed.nessus", 422)
    add("xml_duplicate_host", valid_xml.replace("</Report>", '<ReportHost name="10.0.0.1"><ReportItem pluginID="1" pluginName="P" severity="2"><cve>CVE-2024-0001</cve></ReportItem></ReportHost></Report>'), "duphost.nessus", 200)
    add("xml_duplicate_cve", valid_xml.replace("</ReportHost>", '<ReportItem pluginID="1" pluginName="P" severity="2"><cve>CVE-2024-0001</cve></ReportItem></ReportHost>'), "dupcve.nessus", 200)
    add("xml_compliance_passed", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="10" pluginName="C" severity="0"><cm:compliance-result xmlns:cm="http://www.nessus.org/cm">PASSED</cm:compliance-result><cm:compliance-check-id xmlns:cm="http://www.nessus.org/cm">CID1</cm:compliance-check-id></ReportItem></ReportHost></Report></NessusClientData_v2>', "comp_pass.nessus", 200)
    add("xml_compliance_failed", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="11" pluginName="C" severity="3"><cm:compliance-result xmlns:cm="http://www.nessus.org/cm">FAILED</cm:compliance-result><cm:compliance-check-id xmlns:cm="http://www.nessus.org/cm">CID2</cm:compliance-check-id></ReportItem></ReportHost></Report></NessusClientData_v2>', "comp_fail.nessus", 200)
    add("xml_compliance_warning", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="12" pluginName="C" severity="1"><cm:compliance-result xmlns:cm="http://www.nessus.org/cm">WARNING</cm:compliance-result><cm:compliance-check-id xmlns:cm="http://www.nessus.org/cm">CID3</cm:compliance-check-id></ReportItem></ReportHost></Report></NessusClientData_v2>', "comp_warn.nessus", 200)
    add("xml_compliance_unknown", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="13" pluginName="C" severity="1"><cm:compliance-result xmlns:cm="http://www.nessus.org/cm">UNKNOWN_RESULT</cm:compliance-result></ReportItem></ReportHost></Report></NessusClientData_v2>', "comp_unknown.nessus", 200)
    add("xml_cvss3_malformed", valid_xml.replace("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:Z/PR:Q"), "badcvss.nessus", 200)
    add("xml_cvss2_au", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="14" pluginName="P" severity="2"><cve>CVE-2024-2000</cve><cvss_vector>AV:N/AC:L/Au:S/C:P/I:P/A:P</cvss_vector></ReportItem></ReportHost></Report></NessusClientData_v2>', "cvss2.nessus", 200)
    add("xml_cdata", valid_xml.replace("pluginName=\"P\"", 'pluginName="<![CDATA[P & <x>]]>"'), "cdata.nessus", 422)
    add("xml_null_bytes", valid_xml.encode() + b"\x00\x00", "nulls.nessus", 422)
    add("xml_bom", b"\xef\xbb\xbf" + valid_xml.encode(), "bom.nessus", 200)
    add("xml_comments", valid_xml.replace("<Report ", "<!-- comment --><Report "), "comments.nessus", 200)
    add("xml_processing_instruction", valid_xml.replace("?>", "?><!-- pi -->"), "pi.nessus", 200)
    add("xml_invalid_utf8", valid_xml.encode().replace(b"pluginName=\"P\"", b"pluginName=\"\xff\xfe\""), "badutf8.nessus", 422)
    add("xml_unclosed_host", '<NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="1" severity="2"><cve>CVE-2024-3000</cve></ReportItem></Report></NessusClientData_v2>', "unclosed.nessus", 422)
    add("xml_empty_host", '<NessusClientData_v2><Report><ReportHost name=""></ReportHost></Report></NessusClientData_v2>', "emptyhost.nessus", 200)
    add("xml_host_ip_empty", valid_xml.replace("<tag name=\"host-ip\">10.0.0.1</tag>", "<tag name=\"host-ip\"></tag>"), "emptyip.nessus", 200)
    add("xml_host_fqdn_only", valid_xml.replace("<tag name=\"host-ip\">10.0.0.1</tag>", "<tag name=\"host-fqdn\">fqdn.example.test</tag>"), "fqdnonly.nessus", 200)
    add("xml_missing_plugin_id", valid_xml.replace('pluginID="1"', ''), "nopluginid.nessus", 200)
    add("xml_missing_plugin_name", valid_xml.replace('pluginName="P"', ''), "nopluginname.nessus", 200)
    add("xml_severity4_no_cve", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="15" pluginName="P" severity="4"></ReportItem></ReportHost></Report></NessusClientData_v2>', "sev4nocve.nessus", 200)
    add("xml_multiple_cves", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="16" pluginName="P" severity="3"><cve>CVE-2024-4000</cve><cve>CVE-2024-4001</cve></ReportItem></ReportHost></Report></NessusClientData_v2>', "multicve.nessus", 200)
    add("xml_compliance_no_check_id", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"><ReportItem pluginID="17" pluginName="C" severity="2"><cm:compliance-result xmlns:cm="http://www.nessus.org/cm">FAILED</cm:compliance-result></ReportItem></ReportHost></Report></NessusClientData_v2>', "compnoid.nessus", 200)
    add("xml_dtd_lowercase", '<!doctype foo><NessusClientData_v2/>', "dtdlower.nessus", 422)
    add("xml_entity_lowercase", '<!entity x "y"><NessusClientData_v2/>', "entitylower.nessus", 422)
    add("xml_only_policy", '<?xml version="1.0"?><NessusClientData_v2><Policy><policyName>p</policyName></Policy></NessusClientData_v2>', "onlypolicy.nessus", 200)
    add("xml_report_no_hosts", '<?xml version="1.0"?><NessusClientData_v2><Report name="r"/></NessusClientData_v2>', "reportnohosts.nessus", 200)
    add("xml_host_no_items", '<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h"/></Report></NessusClientData_v2>', "hostnoitems.nessus", 200)
    add("xml_large_plugin_output", valid_xml.replace("</ReportItem>", "<plugin_output>" + ("A" * 200000) + "</plugin_output></ReportItem>"), "largeoutput.nessus", 200)
    add("xml_doctype_after_2k", valid_xml.replace("<Report ", (" " * 3000) + "<!DOCTYPE x><Report "), "dtdlate.nessus", 422)
    add("csv_binary_renamed", bytes(range(256)) * 10, "binary.csv", 422)
    add("csv_single_column", b"cve_id\nCVE-2024-5000\n", "singlecol.csv", 200)
    add("csv_extra_columns", b"cve_id,severity,host,extra\nCVE-2024-5001,High,10.0.0.12,x\n", "extracol.csv", 200)
    add("csv_quoted_newline", b'cve_id,severity,host,title\nCVE-2024-5002,High,10.0.0.13,"line1\nline2"\n', "quotednl.csv", 200)
    add("csv_trailing_comma", b"cve_id,severity,host,\nCVE-2024-5003,High,10.0.0.14,\n", "trailing.csv", 200)
    add("csv_unicode_title", "cve_id,severity,host,title\nCVE-2024-5004,High,10.0.0.15,Kiểm tra tiếng Việt\n".encode("utf-8"), "unicode.csv", 200)
    return cases

def run_fuzzing(api):
    cases = make_fuzz_cases()
    pid = api.create_project(f"Bench S1 Fuzz {int(time.time()*1000)}")
    results = []
    try:
        for name, data, filename, expected in cases:
            st, body, _ = api.request("POST", f"/projects/{pid}/ingest/va/upload", files={"file": (filename, data, "application/octet-stream")}, timeout=120)
            results.append({"name": name, "filename": filename, "bytes": len(data), "expected_status": expected, "actual_status": st,
                            "ok": st == expected, "is_500": st >= 500, "detail": (body.get("detail") if isinstance(body, dict) else str(body)[:200]) if st != 200 else {"records": body.get("records"), "findings": body.get("findings")}})
    finally:
        cleanup_projects([pid])
    return results

def make_stress_files():
    sdir = WORK / "stress"
    sdir.mkdir(parents=True, exist_ok=True)
    files = []
    # 5 files x ~60MB = ~300MB, mix VA-CVE + Compliance
    for fi in range(5):
        path = sdir / f"stress_{fi+1}.nessus"
        if path.exists() and path.stat().st_size > 50_000_000:
            files.append(path); continue
        with path.open("w", encoding="utf-8") as out:
            out.write('<?xml version="1.0" encoding="UTF-8"?>\n<NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm">\n<Report name="Stress">\n')
            pad = "x" * 700
            for h in range(12):
                ip = f"10.77.{fi}.{h+1}"
                out.write(f'<ReportHost name="{ip}"><HostProperties><tag name="host-ip">{ip}</tag></HostProperties>\n')
                for i in range(5000):
                    n = fi * 100000 + h * 5000 + i
                    if i % 2 == 0:
                        out.write(f'<ReportItem pluginID="21157" pluginName="VA Stress" severity="{(i%4)+1}" port="443" protocol="tcp"><cve>CVE-2025-{n:06d}</cve><cvss3_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector><cvss3_base_score>8.8</cvss3_base_score><plugin_output>{pad}</plugin_output></ReportItem>\n')
                    else:
                        res = ["FAILED", "WARNING", "PASSED"][i % 3]
                        out.write(f'<ReportItem pluginID="21158" pluginName="Compliance Stress" severity="0" port="0" protocol="tcp"><cm:compliance-check-name>Bulk {n}</cm:compliance-check-name><cm:compliance-check-id>{n:012x}</cm:compliance-check-id><cm:compliance-result>{res}</cm:compliance-result><plugin_output>{pad}</plugin_output></ReportItem>\n')
                out.write("</ReportHost>\n")
            out.write("</Report>\n</NessusClientData_v2>\n")
        files.append(path)
    return files

def docker_mem_mb():
    try:
        out = subprocess.check_output(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", "sac-tm-platform-backend-1"], text=True, timeout=10).strip()
        part = out.split("/")[0].strip()
        m = re.match(r"([\d.]+)\s*([KMGT]?i?B)", part)
        if not m: return None
        val = float(m.group(1)); unit = m.group(2)
        factor = {"B": 1/1024/1024, "KiB": 1/1024, "MiB": 1, "GiB": 1024, "KB": 1/1000, "MB": 1, "GB": 1000}.get(unit, 1)
        return round(val * factor, 1)
    except Exception:
        return None

def backend_temp_entries():
    try:
        out = subprocess.check_output(["docker", "compose", "-f", str(ROOT / "deploy/docker-compose.yml"), "--env-file", str(ROOT / "deploy/.env"), "exec", "-T", "backend", "sh", "-lc", "ls -A /tmp/sac_va_ingest 2>/dev/null || true"], cwd=ROOT, text=True, timeout=20).strip()
        return out
    except Exception as exc:
        return f"ERR:{exc}"

def upload_job_curl(token, pid, files):
    cmd = ["curl", "-sS", "-X", "POST", "-H", f"Authorization: Bearer {token}", "-H", "Accept: application/json"]
    for f in files:
        cmd += ["-F", f"files[]=@{f}"]
    cmd.append(f"http://localhost:18080/api/v1/projects/{pid}/ingest/va/jobs")
    out = subprocess.check_output(cmd, text=True, timeout=600)
    return json.loads(out)

def wait_job(api, pid, job_id, timeout=900):
    start = time.time(); last = None; peak = 0
    while time.time() - start < timeout:
        st, body, _ = api.request("GET", f"/projects/{pid}/ingest/va/jobs/{job_id}")
        if st == 200:
            last = body
            mem = docker_mem_mb()
            if mem: peak = max(peak, mem)
            if body.get("status") in ("COMPLETED", "FAILED", "CANCELLED"):
                return body, time.time() - start, peak
        time.sleep(1)
    return last, time.time() - start, peak

def run_stress(api):
    files = make_stress_files()
    total_bytes = sum(p.stat().st_size for p in files)
    pid = api.create_project(f"Bench S1 Stress {int(time.time()*1000)}")
    result = {"files": [{"name": p.name, "bytes": p.stat().st_size} for p in files], "total_bytes": total_bytes}
    try:
        api._refresh_if_needed(force=True)
        t0 = time.time()
        job = upload_job_curl(api.tokens["access_token"], pid, files)
        result["job_id"] = job.get("job_id"); result["upload_status"] = job.get("status")
        final, elapsed, peak = wait_job(api, pid, job["job_id"], timeout=1200)
        result.update({"final_status": final.get("status") if final else None, "duration_s": round(elapsed, 2), "peak_backend_ram_mb": peak,
                       "records_processed": final.get("records_processed") if final else None, "files_total": final.get("files_total") if final else None,
                       "temp_entries_after_complete": backend_temp_entries(), "job": final})
        # cancel run
        job2 = upload_job_curl(api.tokens["access_token"], pid, files)
        result["cancel_job_id"] = job2.get("job_id")
        time.sleep(1.5)
        st, cancel_body, _ = api.request("POST", f"/projects/{pid}/ingest/va/jobs/{job2['job_id']}/cancel")
        result["cancel_http_status"] = st
        final2, elapsed2, peak2 = wait_job(api, pid, job2["job_id"], timeout=300)
        result["cancel"] = {"final_status": final2.get("status") if final2 else None, "duration_s": round(elapsed2, 2), "peak_backend_ram_mb": peak2,
                            "records_processed": final2.get("records_processed") if final2 else None, "temp_entries_after_cancel": backend_temp_entries(), "job": final2}
    finally:
        cleanup_projects([pid])
        shutil.rmtree(WORK / "stress", ignore_errors=True)
    return result

def main():
    api = SacApi()
    report = {"suite": 1, "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    try:
        print("corpus...", flush=True)
        corpus = run_corpus(api)
        report["corpus"] = corpus
        print("blind rename...", flush=True)
        report["blind_rename"] = run_blind_rename(api, corpus)
        print("fuzzing...", flush=True)
        report["fuzzing"] = run_fuzzing(api)
        print("stress...", flush=True)
        report["stress"] = run_stress(api)
    finally:
        api.close()
    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print("WROTE", OUT, flush=True)

if __name__ == "__main__":
    main()
