from __future__ import annotations
import re, shutil, subprocess, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MIRROR = Path("/tmp/sac_phase2_repo")
OUT_DIR = ROOT / "benchmarks/integrity"
OUT_DIR.mkdir(parents=True, exist_ok=True)
OUT_TXT = OUT_DIR / "anti_hardcode_scan.txt"
OUT_STAT = OUT_DIR / "git_diff_stat.txt"

PATTERNS = [
    ("kalm", re.compile(r"kalm", re.I)),
    ("aqagc", re.compile(r"aqagc", re.I)),
    ("microsecend", re.compile(r"microsecend", re.I)),
    ("defectdojo", re.compile(r"defectdojo", re.I)),
    ("CSE_CIC", re.compile(r"CSE_CIC", re.I)),
    ("issue_6992", re.compile(r"issue_6992", re.I)),
    ("nessus_with_cvssv3", re.compile(r"nessus_with_cvssv3", re.I)),
    ("Kalm check ID (RBAC/POD/NP/CM/WL-###)", re.compile(r"\b(?:RBAC|POD|NP|CM|WL)-\d{3}\b")),
]


def sync_mirror() -> None:
    if not (MIRROR / ".git").exists():
        return
    for rel in ("backend/app", "frontend/src"):
        src = ROOT / rel
        dst = MIRROR / rel
        shutil.copytree(src, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


def main() -> None:
    sync_mirror()
    lines: list[str] = []
    lines.append("Phase 2 anti-hardcode scan")
    lines.append(f"generated_at: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
    lines.append("scope: git diff backend/app frontend/src (Python/TypeScript source only)")
    lines.append("patterns: " + ", ".join(name for name, _ in PATTERNS))
    lines.append("")
    if (MIRROR / ".git").exists():
        pathspec = ["backend/app", "frontend/src", ":(exclude)**/__pycache__/**", ":(exclude)*.pyc"]
        cmd = ["git", "-C", str(MIRROR), "diff", "--", *pathspec]
        diff = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
        stat = subprocess.run(
            ["git", "-C", str(MIRROR), "diff", "--stat", "--", *pathspec],
            capture_output=True, text=True, check=True,
        ).stdout
        lines.append("command: " + " ".join(cmd))
        lines.append(f"diff_lines: {len(diff.splitlines())}")
        added = [line for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++")]
        lines.append(f"added_lines: {len(added)}")
        violations = []
        for line in diff.splitlines():
            if line.startswith(("+++", "---", "diff --git", "index ", "@@")):
                continue
            for name, pattern in PATTERNS:
                if pattern.search(line):
                    violations.append((name, line[:240]))
        lines.append(f"full_diff_violations: {len(violations)}")
        added_violations = []
        for line in added:
            for name, pattern in PATTERNS:
                if pattern.search(line):
                    added_violations.append((name, line[:240]))
        lines.append(f"added_line_violations: {len(added_violations)}")
        for name, text in violations[:50]:
            lines.append(f"VIOLATION [{name}] {text}")
        lines.append("")
        lines.append("RESULT: " + ("PASS (0 violations)" if not violations and not added_violations else "FAIL"))
        OUT_STAT.write_text(stat, encoding="utf-8")
    else:
        lines.append("mirror_missing: /tmp/sac_phase2_repo/.git not found; fallback full-tree scan")
        violations = []
        for rel in ("backend/app", "frontend/src"):
            for path in sorted((ROOT / rel).rglob("*")):
                if path.suffix not in (".py", ".ts", ".tsx") or "__pycache__" in path.parts:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                for lineno, line in enumerate(text.splitlines(), 1):
                    for name, pattern in PATTERNS:
                        if pattern.search(line):
                            violations.append((name, f"{path.relative_to(ROOT)}:{lineno}: {line[:200]}"))
        lines.append(f"full_tree_violations: {len(violations)}")
        for name, text in violations[:50]:
            lines.append(f"VIOLATION [{name}] {text}")
        lines.append("")
        lines.append("RESULT: " + ("PASS (0 violations)" if not violations else "FAIL"))
        OUT_STAT.write_text("mirror unavailable; no git diff stat\n", encoding="utf-8")
    OUT_TXT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("WROTE", OUT_TXT, OUT_STAT)
    print("\n".join(lines[-8:]))


if __name__ == "__main__":
    main()
