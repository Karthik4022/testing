"""Detection of optional external tooling with honest availability reporting."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from functools import lru_cache

from backend.app.core.config import get_settings


@dataclass(frozen=True)
class ToolAvailability:
    name: str
    available: bool
    detail: str
    required_for: str


@lru_cache
def _which(binary: str) -> str | None:
    return shutil.which(binary)


@lru_cache
def _has_module(module: str) -> bool:
    try:
        __import__(module)
        return True
    except Exception:  # noqa: BLE001
        return False


@lru_cache
def _playwright_browser_path() -> tuple[bool, str]:
    try:
        from playwright._impl._driver import compute_driver_executable  # noqa: F401
    except Exception:  # noqa: BLE001
        return False, "playwright package not importable"
    import os
    from pathlib import Path

    candidates = []
    if os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        candidates.append(Path(os.environ["PLAYWRIGHT_BROWSERS_PATH"]))
    candidates.append(Path.home() / ".cache" / "ms-playwright")
    candidates.append(Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright")
    for root in candidates:
        if root and root.exists():
            for child in root.glob("chromium-*"):
                for exe in ("chrome-linux/chrome", "chrome-win/chrome.exe", "chrome-mac/Chromium.app/Contents/MacOS/Chromium"):
                    if (child / exe).exists():
                        return True, str(child / exe)
    if shutil.which("chromium"):
        return True, shutil.which("chromium") or ""
    if shutil.which("google-chrome"):
        return True, shutil.which("google-chrome") or ""
    if shutil.which("chromium-browser"):
        return True, shutil.which("chromium-browser") or ""
    return False, "Chromium browser not installed (run: playwright install chromium)"


@lru_cache
def _chrome_path() -> tuple[bool, str]:
    ok, detail = _playwright_browser_path()
    return ok, detail


def tool_availability(refresh: bool = False) -> list[ToolAvailability]:
    if refresh:
        _which.cache_clear()
        _has_module.cache_clear()
        _playwright_browser_path.cache_clear()
    settings = get_settings()
    browser_ok, browser_detail = _playwright_browser_path()
    zap_ok = bool(settings.zap_api_url)
    semgrep_bin = _which("semgrep")
    lighthouse_bin = _which("lighthouse")
    tools = [
        ToolAvailability(
            "Playwright Chromium",
            browser_ok,
            browser_detail,
            "real browser automation, responsive testing, screenshots",
        ),
        ToolAvailability(
            "OWASP ZAP",
            zap_ok,
            settings.zap_api_url or "ZAP_API_URL not configured (passive scan mode)",
            "baseline web security scanning",
        ),
        ToolAvailability(
            "Semgrep",
            bool(semgrep_bin) and settings.semgrep_enabled,
            semgrep_bin or "semgrep binary not found on PATH",
            "SAST when source code is supplied",
        ),
        ToolAvailability("Bandit", _has_module("bandit"), "python module bandit", "Python SAST"),
        ToolAvailability("pip-audit", _has_module("pip_audit"), "python module pip_audit", "dependency audits"),
        ToolAvailability(
            "Lighthouse",
            bool(lighthouse_bin) and settings.lighthouse_enabled,
            lighthouse_bin or "node CLI 'lighthouse' not installed / disabled",
            "Core Web Vitals",
        ),
        ToolAvailability("scikit-learn / XGBoost", _has_module("sklearn") and _has_module("xgboost"), "ml stack", "ML inference"),
        ToolAvailability("ONNX Runtime", _has_module("onnxruntime"), "onnxruntime", "DL inference"),
        ToolAvailability("PyTorch", _has_module("torch"), "torch CPU", "DL training/inference"),
        ToolAvailability("ReportLab", _has_module("reportlab"), "reportlab", "PDF reports"),
    ]
    return tools


def browser_available() -> bool:
    return _playwright_browser_path()[0]
