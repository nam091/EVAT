#!/usr/bin/env python3
"""Anti-hardcode, zero-eval and air-gap scan for EVAT.

Scans backend/app/ and frontend/src/ for dataset fixture tokens, dynamic code
evaluation and non-local URLs. When frontend/dist/ exists, also verifies the
built assets contain no external resource loads.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
SCAN_DIRS = [ROOT / "backend" / "app", ROOT / "frontend" / "src"]
DIST_DIR = ROOT / "frontend" / "dist"
TEXT_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".jsx", ".css", ".html", ".json", ".yaml", ".yml"}

# Tokens that belong to the sample datasets or demo fixture, never to application code.
DATASET_TOKENS = [
    "corp.evat.local",
    "evat.local",
    "10.10.",
    "web-01",
    "web-02",
    "web-03",
    "web-04",
    "api-01",
    "api-02",
    "api-03",
    "api-04",
    "db-01",
    "dc-01",
    "dc01",
    "fw-edge",
    "public-gateway",
    "web-svc",
    "legacy-admin",
    "node-agent",
    "svc-sql",
    "svc-backup",
    "helpdesk1",
    "oldadmin",
    "jdoe",
    "adm.lead",
    "webadmin",
    "bloodhound.json",
    "scan.nessus",
    "live_snapshot.json",
    "enterprise-network.yaml",
    "kalm-benchmark",
    "demo evat",
]

# Built-in platform namespaces / syntax namespaces that are not dataset fixtures.
ALLOWED_URL_HOSTS = {
    "localhost",
    "127.0.0.1",
    "www.w3.org",
    "www.eclipse.org",
    "tailwindcss.com",
    "reactjs.org",
    "react.dev",
}

EVAL_PATTERNS = [
    (re.compile(r"\beval\s*\("), "dynamic eval()"),
    (re.compile(r"\bnew\s+Function\s*\("), "new Function()"),
    (re.compile(r"\bsetTimeout\s*\(\s*[\"']"), "string setTimeout"),
    (re.compile(r"\bsetInterval\s*\(\s*[\"']"), "string setInterval"),
]
URL_RE = re.compile(r"https?://[^\s\"'`<>\\){}]+")


def url_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def iter_files(base: Path):
    if not base.exists():
        return
    for path in sorted(base.rglob("*")):
        if path.is_file() and path.suffix.lower() in TEXT_SUFFIXES:
            yield path


def scan_source() -> list[str]:
    violations: list[str] = []
    files = [p for base in SCAN_DIRS for p in iter_files(base)]
    for path in files:
        rel = path.relative_to(ROOT)
        text = path.read_text(encoding="utf-8", errors="replace")
        lower = text.lower()
        for token in DATASET_TOKENS:
            if token in lower:
                for lineno, line in enumerate(text.splitlines(), 1):
                    if token in line.lower():
                        violations.append(f"{rel}:{lineno}: dataset token '{token}': {line.strip()[:140]}")
        for lineno, line in enumerate(text.splitlines(), 1):
            for pattern, label in EVAL_PATTERNS:
                if pattern.search(line):
                    violations.append(f"{rel}:{lineno}: forbidden {label}: {line.strip()[:140]}")
            for match in URL_RE.finditer(line):
                url = match.group(0).rstrip(".,;:")
                host = url_host(url)
                if host not in ALLOWED_URL_HOSTS and not (host == "" and "/org/eclipse/" in url):
                    violations.append(f"{rel}:{lineno}: external URL '{url}'")
    print(f"[scan] Đã quét {len(files)} tệp nguồn trong backend/app + frontend/src")
    return violations


def scan_dist() -> list[str]:
    if not DIST_DIR.exists():
        print("[scan] Bỏ qua frontend/dist (chưa build)")
        return []
    violations: list[str] = []
    checked = 0
    for path in sorted(DIST_DIR.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".html", ".css", ".js", ".json", ".svg"}:
            continue
        checked += 1
        rel = path.relative_to(ROOT)
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix.lower() == ".html":
            for match in re.finditer(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", text):
                target = match.group(1).strip()
                if re.match(r"^(https?:)?//", target, re.IGNORECASE):
                    violations.append(f"{rel}: external resource '{target}'")
            if re.search(r"<script[^>]*>[\s\S]*?eval\s*\(", text):
                violations.append(f"{rel}: inline eval in HTML")
        if path.suffix.lower() == ".css":
            for match in re.finditer(r"url\(\s*['\"]?(https?:)?//[^)]+", text, re.IGNORECASE):
                violations.append(f"{rel}: external CSS url {match.group(0)[:100]}")
            for match in re.finditer(r"@import\s+(?:url\()?['\"]?(https?:)?//[^;]+", text, re.IGNORECASE):
                violations.append(f"{rel}: external CSS import {match.group(0)[:100]}")
        if path.suffix.lower() in {".js", ".css"}:
            for match in URL_RE.finditer(text):
                url = match.group(0).rstrip(".,;:")
                host = url_host(url)
                if host not in ALLOWED_URL_HOSTS and not (host == "" and "/org/eclipse/" in url):
                    violations.append(f"{rel}: external URL string '{url[:120]}'")
            if path.suffix.lower() == ".js" and re.search(r"\beval\s*\(", text):
                violations.append(f"{rel}: eval() found in built JS")
    print(f"[scan] Đã kiểm tra {checked} tệp trong frontend/dist (air-gap asset check)")
    return violations


def main() -> int:
    violations = scan_source() + scan_dist()
    if violations:
        print(f"[scan] THẤT BẠI: {len(violations)} vi phạm")
        for item in violations[:80]:
            print("  - " + item)
        if len(violations) > 80:
            print(f"  ... và {len(violations) - 80} vi phạm khác")
        return 1
    print("[scan] ĐẠT: 0 hardcode dữ liệu mẫu, 0 eval/new Function, 0 tài nguyên ngoài air-gap")
    return 0


if __name__ == "__main__":
    sys.exit(main())
