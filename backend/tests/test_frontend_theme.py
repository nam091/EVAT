from __future__ import annotations

import json
import re
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
FRONTEND = ROOT_DIR / "frontend"
THEME_CSS = FRONTEND / "src" / "styles" / "theme.css"
THEME_STORE = FRONTEND / "src" / "stores" / "theme.ts"
MAIN_TSX = FRONTEND / "src" / "main.tsx"
APP_TSX = FRONTEND / "src" / "App.tsx"
INDEX_HTML = FRONTEND / "index.html"


def test_frontend_stack_matches_section_4_7() -> None:
    pkg = json.loads((FRONTEND / "package.json").read_text(encoding="utf-8"))
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    assert deps["tailwindcss"] == "4.1.8"
    assert deps["@tailwindcss/vite"] == "4.1.8"
    assert "zustand" in deps
    assert "lucide-react" in deps
    assert "@fontsource-variable/inter" in deps
    forbidden = ("antd", "@mui/material", "@chakra-ui/react", "@radix-ui/react-dialog", "@headlessui/react", "shadcn")
    for name in forbidden:
        assert name not in deps, f"forbidden UI library present: {name}"


def test_theme_css_defines_tokens_light_dark_and_special_regions() -> None:
    css = THEME_CSS.read_text(encoding="utf-8")
    assert "@import \"tailwindcss\";" in css
    assert "@custom-variant dark (&:where(.dark, .dark *));" in css
    assert "@theme {" in css
    # Typography scale
    for token in ("--text-body: 13.5px", "--text-badge: 11px", "--text-card-title: 15px", "--text-kpi: 24px", "--text-page-title: 26px", "--radius-card: 10px"):
        assert token in css, f"missing token {token}"
    # Font stacks (local Inter + monospace stack)
    assert '"Inter Variable", system-ui, sans-serif' in css
    assert '"Cascadia Code", Consolas, ui-monospace, SFMono-Regular, monospace' in css
    # Light palette
    for color in ("#f7f8fa", "#ffffff", "#e5e7eb", "#1f2937", "#6b7280", "#2563eb", "#1d4ed8", "#3b82f6", "#059669", "#d97706", "#e11d48", "#881337", "#7c3aed"):
        assert color in css, f"missing light color {color}"
    # Dark palette
    for color in ("#0f172a", "#1e293b", "#111827", "#334155", "#e2e8f0", "#94a3b8", "#60a5fa", "#93c5fd", "#be123c"):
        assert color in css, f"missing dark color {color}"
    # Special regions
    assert ".word-page" in css and "background: #ffffff !important" in css and "color: #111827 !important" in css
    assert ".dark .sidebar-logo" in css and "filter: brightness(0) invert(1);" in css
    assert ".drawio-frame" in css and "border-radius: 10px" in css and "border: 1px solid var(--border-subtle)" in css


def test_theme_store_contract() -> None:
    ts = THEME_STORE.read_text(encoding="utf-8")
    assert 'THEME_STORAGE_KEY = "vaa.theme"' in ts
    assert 'window.matchMedia("(prefers-color-scheme: dark)")' in ts
    assert 'document.documentElement.classList.toggle("dark", resolved === "dark")' in ts
    assert "applyResolved(initialResolved);" in ts  # applied at module init, before React renders
    assert 'addEventListener("change"' in ts
    assert "create<ThemeState>" in ts
    assert '"light" | "dark" | "system"' in ts


def test_fonts_are_bundled_locally_and_no_inline_bootstrap_script() -> None:
    main = MAIN_TSX.read_text(encoding="utf-8")
    assert 'import "@fontsource-variable/inter";' in main
    assert 'import "./stores/theme";' in main
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "fonts.googleapis" not in html and "fonts.gstatic" not in html
    assert "cdn." not in html
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, flags=re.DOTALL | re.IGNORECASE)
    assert scripts == [""], "no inline script allowed in index.html (CSP script-src 'self')"
    # No external font/CDN URLs anywhere in frontend sources.
    for path in (FRONTEND / "src").rglob("*"):
        if path.is_file() and path.suffix in (".ts", ".tsx", ".css", ".html"):
            text = path.read_text(encoding="utf-8")
            assert "fonts.googleapis" not in text and "fonts.gstatic" not in text and "cdn.jsdelivr" not in text and "unpkg.com" not in text, f"external CDN reference in {path}"


def test_lucide_icons_use_consistent_stroke_width() -> None:
    app = APP_TSX.read_text(encoding="utf-8")
    assert "lucide-react" in app
    assert app.count("strokeWidth={1.75}") >= 3
