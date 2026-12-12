"""Accessibility Testing Engine.

Two complementary layers:
1. Deterministic HTML analysis (BeautifulSoup): images without alt text, form
   controls without labels, missing lang/title, heading order, generic link text,
   duplicate ids, tabindex misuse, ARIA role validity, positive tabindex,
   autoplay media, and colour-contrast proxy from inline styles.
2. When Chromium is available, a real keyboard-navigation + focus-visibility
   test and an axe-core run (if axe is vendored). Results always state which
   layer produced them.
"""

from __future__ import annotations

import re
import time
from collections import Counter

from bs4 import BeautifulSoup

from backend.app.core.logging_config import get_logger
from engines.common.context import EngineContext
from engines.common.tools import _playwright_browser_path
from engines.common.types import EngineReport, Finding, PageSnapshot, TestCaseRecord

logger = get_logger(__name__)

VALID_ARIA_ROLES = {
    "alert", "alertdialog", "application", "article", "banner", "button", "cell", "checkbox", "columnheader",
    "combobox", "complementary", "contentinfo", "definition", "dialog", "directory", "document", "feed",
    "figure", "form", "grid", "gridcell", "group", "heading", "img", "link", "list", "listbox", "listitem",
    "log", "main", "marquee", "math", "menu", "menubar", "menuitem", "menuitemcheckbox", "menuitemradio",
    "navigation", "none", "note", "option", "presentation", "progressbar", "radio", "radiogroup", "region",
    "row", "rowgroup", "rowheader", "scrollbar", "search", "searchbox", "separator", "slider", "spinbutton",
    "status", "switch", "tab", "table", "tablist", "tabpanel", "term", "textbox", "timer", "toolbar",
    "tooltip", "tree", "treegrid", "treeitem",
}

GENERIC_LINK_TEXT = {"click here", "here", "read more", "more", "link", "this", "learn more"}


class AccessibilityEngine:
    name = "accessibility"

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx

    async def run(self) -> EngineReport:
        report = EngineReport(engine=self.name)
        started = time.perf_counter()
        ctx = self.ctx
        pages: list[PageSnapshot] = ctx.recall("pages", [])
        html_pages = [p for p in pages if p.html]
        if not html_pages:
            report.status = "skipped"
            report.summary = "No HTML pages available for accessibility analysis"
            report.note_not_performed("Accessibility checks - no HTML pages were retrieved by discovery")
            return report

        await ctx.progress("Accessibility: static WCAG checks", 0.1, self.name)
        all_issues: list[dict] = []
        for page in html_pages[:6]:
            issues = self._analyse_page(page)
            for issue in issues:
                issue["url"] = page.url
            all_issues.extend(issues)

        counts = Counter(issue["rule"] for issue in all_issues)
        report.metrics["issues_by_rule"] = dict(counts)
        report.metrics["pages_analysed"] = len(html_pages[:6])
        report.metrics["total_issues"] = len(all_issues)
        report.data["issues"] = all_issues[:200]

        rule_specs = {
            "img-alt": ("Images missing alternative text", "medium", "WCAG 1.1.1 (A)", "CWE-1089"),
            "form-label": ("Form control without accessible label", "medium", "WCAG 1.3.1 (A)", "CWE-1089"),
            "html-lang": ("Page language not declared", "low", "WCAG 3.1.1 (A)", "CWE-1089"),
            "page-title": ("Missing or empty page title", "low", "WCAG 2.4.2 (A)", "CWE-1089"),
            "heading-order": ("Heading hierarchy is not sequential", "low", "WCAG 1.3.1 (A)", "CWE-1089"),
            "link-text": ("Non-descriptive link text", "low", "WCAG 2.4.4 (A)", "CWE-1089"),
            "duplicate-id": ("Duplicate element IDs", "low", "WCAG 4.1.1 (A)", "CWE-1089"),
            "positive-tabindex": ("Positive tabindex disrupts focus order", "low", "WCAG 2.4.3 (A)", "CWE-1089"),
            "invalid-role": ("Invalid ARIA role value", "medium", "WCAG 4.1.2 (A)", "CWE-1089"),
            "aria-hidden-focusable": ("aria-hidden element contains focusable content", "medium", "WCAG 4.1.2 (A)", "CWE-1089"),
            "autoplay-media": ("Media autoplays without controls", "low", "WCAG 1.4.2 (A)", "CWE-1089"),
            "low-contrast": ("Potential low text contrast (inline style)", "medium", "WCAG 1.4.3 (AA)", "CWE-1089"),
        }
        for rule, count in counts.items():
            name, severity, guideline, cwe = rule_specs.get(rule, (rule, "low", "WCAG", "CWE-1089"))
            examples = [i for i in all_issues if i["rule"] == rule][:5]
            report.findings.append(
                Finding(
                    name=f"Accessibility: {name}",
                    slug=f"a11y-{rule}",
                    severity=severity,  # type: ignore[arg-type]
                    affected_url=examples[0]["url"] if examples else ctx.target_url,
                    description=f"{count} occurrence(s) detected. Guideline: {guideline}.",
                    evidence="\n".join(str(e.get("detail", ""))[:200] for e in examples),
                    cwe=cwe,
                    owasp_category=None,
                    detection_method="static HTML accessibility analysis",
                    confidence=0.85 if rule != "low-contrast" else 0.55,
                    validation_status="confirmed" if rule in {"img-alt", "form-label", "html-lang", "duplicate-id"} else "potential",
                    reproduction_steps=f"Inspect the page HTML for rule '{rule}' (see evidence).",
                    remediation={
                        "img-alt": "Provide meaningful alt text for informative images and alt=\"\" for decorative ones.",
                        "form-label": "Associate every input with a <label for> or aria-label/aria-labelledby.",
                        "html-lang": "Add lang=\"<code>\" to the <html> element.",
                        "page-title": "Give each page a unique, descriptive <title>.",
                        "heading-order": "Use headings in order (h1 -> h2 -> h3) without skipping levels.",
                        "link-text": "Rewrite link text to describe the destination out of context.",
                        "duplicate-id": "Ensure element IDs are unique per document.",
                        "positive-tabindex": "Use tabindex=\"0\" or natural DOM order; avoid positive values.",
                        "invalid-role": "Use a valid WAI-ARIA role value.",
                        "aria-hidden-focusable": "Remove focusable elements from aria-hidden subtrees or use inert.",
                        "autoplay-media": "Do not autoplay audio/video; add controls and respect prefers-reduced-motion.",
                        "low-contrast": "Ensure a contrast ratio of at least 4.5:1 for normal text.",
                    }.get(rule, "Review the accessibility guideline."),
                    references=[f"https://www.w3.org/WAI/WCAG22/quickref/"],
                    tags=["accessibility", "wcag"],
                )
            )

        report.add_test(
            suite="wcag",
            name="Static accessibility analysis",
            status="passed" if not all_issues else "failed",
            expected_result="No WCAG rule violations in static HTML",
            actual_result=f"{len(all_issues)} violation(s) across {len(html_pages[:6])} page(s): "
            + ", ".join(f"{k}={v}" for k, v in counts.items()),
            details={"by_rule": dict(counts)},
            priority="medium",
        )

        # ------------------------------------------------- keyboard + axe via browser
        browser_ok, browser_detail = _playwright_browser_path()
        if browser_ok:
            await ctx.progress("Accessibility: keyboard navigation and axe-core", 0.6, self.name)
            keyboard = await self._keyboard_test(html_pages[0].url)
            report.metrics["keyboard_navigation"] = keyboard
            report.add_test(
                suite="wcag",
                name="Keyboard navigation & focus visibility",
                status=keyboard.get("status", "error"),
                expected_result="Interactive elements reachable by Tab with a visible focus indicator",
                actual_result=keyboard.get("detail", ""),
                target_url=html_pages[0].url,
                details=keyboard,
            )
            for issue in keyboard.get("issues", []):
                report.findings.append(
                    Finding(
                        name=f"Accessibility: {issue['title']}",
                        slug=f"a11y-{issue['slug']}",
                        severity="medium",  # type: ignore[arg-type]
                        affected_url=html_pages[0].url,
                        description=issue["description"],
                        evidence=issue.get("evidence", ""),
                        cwe="CWE-1089",
                        detection_method="browser keyboard navigation test",
                        confidence=0.8,
                        reproduction_steps="Navigate the page using only the Tab key and observe focus.",
                        remediation=issue.get("remediation", "Ensure visible focus styles and logical tab order."),
                        tags=["accessibility", "keyboard"],
                    )
                )
            axe = await self._axe_audit(html_pages[0].url)
            report.metrics["axe_core"] = axe
            if axe.get("available"):
                report.add_test(
                    suite="wcag",
                    name="axe-core automated audit",
                    status="passed" if not axe.get("violations") else "failed",
                    expected_result="No axe-core violations",
                    actual_result=f"{len(axe.get('violations', []))} violation type(s), "
                    f"{axe.get('violation_nodes', 0)} node(s)",
                    target_url=html_pages[0].url,
                    details={"violations": axe.get("violations", [])[:20]},
                )
                for violation in axe.get("violations", [])[:25]:
                    impact = str(violation.get("impact", "minor"))
                    report.findings.append(
                        Finding(
                            name=f"axe-core: {violation.get('id')} - {violation.get('help')}",
                            slug=f"axe-{violation.get('id')}",
                            severity={"critical": "high", "serious": "high", "moderate": "medium", "minor": "low"}.get(impact, "low"),  # type: ignore[arg-type]
                            affected_url=html_pages[0].url,
                            description=str(violation.get("description", ""))[:500],
                            evidence="\n".join(str(n.get("html", ""))[:160] for n in violation.get("nodes", [])[:3]),
                            detection_method="axe-core in Chromium",
                            confidence=0.95,
                            validation_status="confirmed",
                            reproduction_steps=str(violation.get("helpUrl", "")),
                            remediation=str(violation.get("help", ""))[:400],
                            references=[str(violation.get("helpUrl", ""))] if violation.get("helpUrl") else [],
                            tags=["accessibility", "axe"],
                        )
                    )
            else:
                report.note_not_performed(f"axe-core audit - {axe.get('reason')}")
        else:
            report.note_not_performed(
                f"Keyboard navigation & axe-core audit - Chromium unavailable ({browser_detail})"
            )
            report.add_test(
                suite="wcag",
                name="Keyboard navigation & axe-core",
                status="not_performed",
                expected_result="Real-browser keyboard/axe audit",
                actual_result=f"Chromium unavailable: {browser_detail}",
            )

        severity_counts = Counter(f.severity for f in report.findings)
        report.metrics["findings_by_severity"] = dict(severity_counts)
        report.summary = (
            f"{len(all_issues)} static WCAG issue(s) across {len(html_pages[:6])} page(s); "
            f"{len(report.findings)} accessibility finding(s) recorded"
        )
        report.duration_seconds = time.perf_counter() - started
        report.metrics["accessibility"] = {
            "pages_analysed": report.metrics.get("pages_analysed"),
            "total_issues": report.metrics.get("total_issues"),
            "issues_by_rule": report.metrics.get("issues_by_rule"),
            "keyboard_navigation": report.metrics.get("keyboard_navigation"),
            "axe_core": {k: v for k, v in (report.metrics.get("axe_core") or {}).items() if k != "violations"},
            "findings_by_severity": report.metrics.get("findings_by_severity"),
        }
        ctx.store("accessibility_metrics", report.metrics["accessibility"])
        return report

    # ------------------------------------------------------------------ helpers
    def _analyse_page(self, page: PageSnapshot) -> list[dict]:
        assert page.html is not None
        soup = BeautifulSoup(page.html, "lxml")
        issues: list[dict] = []

        for img in soup.find_all("img"):
            if not img.has_attr("alt") and img.get("role") != "presentation":
                issues.append({"rule": "img-alt", "detail": f"<img src='{str(img.get('src', ''))[:120]}'> without alt"})

        labeled_ids = {
            label.get("for") for label in soup.find_all("label") if label.get("for")
        }
        for field in soup.find_all(["input", "select", "textarea"]):
            input_type = (field.get("type") or "text").lower()
            if input_type in {"hidden", "submit", "button", "reset", "image"}:
                continue
            has_label = (
                (field.get("id") and field.get("id") in labeled_ids)
                or field.get("aria-label")
                or field.get("aria-labelledby")
                or field.get("title")
                or (field.parent and field.parent.name == "label")
            )
            if not has_label:
                issues.append(
                    {
                        "rule": "form-label",
                        "detail": f"<{field.name} name='{field.get('name')}' type='{input_type}'> has no label",
                    }
                )

        html_tag = soup.find("html")
        if html_tag is not None and not (html_tag.get("lang") or "").strip():
            issues.append({"rule": "html-lang", "detail": "<html> element has no lang attribute"})
        if not soup.title or not soup.title.get_text(strip=True):
            issues.append({"rule": "page-title", "detail": "Document has no <title> text"})

        levels = [int(h.name[1]) for h in soup.find_all(re.compile(r"^h[1-6]$"))]
        previous = 0
        for level in levels:
            if previous and level > previous + 1:
                issues.append({"rule": "heading-order", "detail": f"Heading jumps from h{previous} to h{level}"})
                break
            previous = level

        for anchor in soup.find_all("a", href=True):
            text = anchor.get_text(strip=True).lower()
            if text in GENERIC_LINK_TEXT or (not text and not anchor.get("aria-label") and not anchor.find("img")):
                issues.append({"rule": "link-text", "detail": f"Link '{text or '(empty)'}' -> {str(anchor['href'])[:80]}"})

        ids = [tag.get("id") for tag in soup.find_all(attrs={"id": True})]
        for element_id, count in Counter(ids).items():
            if count > 1:
                issues.append({"rule": "duplicate-id", "detail": f"id='{element_id}' used {count} times"})

        for tag in soup.find_all(attrs={"tabindex": True}):
            try:
                value = int(str(tag.get("tabindex")))
            except ValueError:
                continue
            if value > 0:
                issues.append({"rule": "positive-tabindex", "detail": f"tabindex={value} on <{tag.name}>"})

        for tag in soup.find_all(attrs={"role": True}):
            role = str(tag.get("role")).split()[0].lower()
            if role and role not in VALID_ARIA_ROLES:
                issues.append({"rule": "invalid-role", "detail": f"role='{role}' is not a valid ARIA role"})

        for media in soup.find_all(["video", "audio"]):
            if media.has_attr("autoplay") and not media.has_attr("controls"):
                issues.append({"rule": "autoplay-media", "detail": f"<{media.name} autoplay> without controls"})

        for tag in soup.find_all(style=True):
            style = str(tag.get("style"))
            colour = re.search(r"(?<!background-)color:\s*([#a-zA-Z0-9(),.\s]+)", style)
            background = re.search(r"background(?:-color)?:\s*([#a-zA-Z0-9(),.\s]+)", style)
            if colour and background:
                ratio = estimate_contrast(colour.group(1).strip(), background.group(1).strip())
                if ratio is not None and ratio < 3.0:
                    issues.append(
                        {
                            "rule": "low-contrast",
                            "detail": f"Estimated contrast {ratio:.1f}:1 for '{tag.get_text(strip=True)[:40]}'",
                        }
                    )
        return issues

    async def _keyboard_test(self, url: str) -> dict:
        try:
            from playwright.async_api import async_playwright

            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    headless=True,
                    args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
                )
                context = await browser.new_context(viewport={"width": 1366, "height": 900})
                page = await context.new_page()
                await page.goto(url, wait_until="domcontentloaded", timeout=25_000)
                focusables = await page.evaluate(
                    """() => document.querySelectorAll(
                        'a[href], button, input:not([type=hidden]), select, textarea, [tabindex]:not([tabindex="-1"])'
                    ).length"""
                )
                reached = 0
                invisible = 0
                max_tabs = min(int(focusables), 25)
                for _ in range(max_tabs):
                    await page.keyboard.press("Tab")
                    state = await page.evaluate(
                        """() => {
                            const el = document.activeElement;
                            if (!el || el === document.body) return null;
                            const style = getComputedStyle(el);
                            const outline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
                            const shadow = style.boxShadow && style.boxShadow !== 'none';
                            return {tag: el.tagName, visible: outline || shadow};
                        }"""
                    )
                    if state is None:
                        break
                    reached += 1
                    if not state["visible"]:
                        invisible += 1
                await browser.close()
                issues = []
                if invisible:
                    issues.append(
                        {
                            "title": "Missing visible focus indicator",
                            "slug": "focus-not-visible",
                            "description": f"{invisible} of {reached} tab-reached elements had no outline/box-shadow focus style.",
                            "evidence": f"Tabbed through {reached} elements; {invisible} lacked visible focus styling.",
                        }
                    )
                if reached == 0 and focusables:
                    issues.append(
                        {
                            "title": "Keyboard focus does not reach interactive elements",
                            "slug": "keyboard-unreachable",
                            "description": "Tab key did not move focus to any interactive element.",
                            "evidence": f"{focusables} focusable elements present but 0 reached.",
                        }
                    )
                return {
                    "status": "passed" if not issues else "failed",
                    "detail": f"{focusables} focusable element(s); {reached} reached by Tab; {invisible} without visible focus",
                    "focusables": focusables,
                    "reached": reached,
                    "invisible_focus": invisible,
                    "issues": issues,
                }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "detail": f"keyboard test failed: {str(exc)[:300]}", "issues": []}

    async def _axe_audit(self, url: str) -> dict:
        from pathlib import Path

        axe_path = self.ctx.settings.path("frontend/assets/vendor/axe.min.js")
        if not axe_path.exists():
            return {"available": False, "reason": "axe.min.js not vendored in frontend/assets/vendor"}
        try:
            from playwright.async_api import async_playwright

            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    headless=True, args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"]
                )
                page = await browser.new_page(viewport={"width": 1366, "height": 900})
                await page.goto(url, wait_until="domcontentloaded", timeout=25_000)
                await page.add_script_tag(path=str(axe_path))
                result = await page.evaluate(
                    """async () => {
                        if (!window.axe) return null;
                        const r = await axe.run(document, {resultTypes: ['violations']});
                        return r.violations.map(v => ({
                            id: v.id, impact: v.impact, help: v.help, description: v.description,
                            helpUrl: v.helpUrl,
                            nodes: v.nodes.slice(0, 5).map(n => ({html: n.html, target: n.target}))
                        }));
                    }"""
                )
                await browser.close()
                if result is None:
                    return {"available": False, "reason": "axe-core did not load in the page"}
                return {
                    "available": True,
                    "violations": result,
                    "violation_nodes": sum(len(v.get("nodes", [])) for v in result),
                }
        except Exception as exc:  # noqa: BLE001
            return {"available": False, "reason": f"axe run failed: {str(exc)[:200]}"}


# ---------------------------------------------------------------------- colour maths
NAMED_COLOURS = {"white": "#ffffff", "black": "#000000", "red": "#ff0000", "green": "#008000", "blue": "#0000ff", "gray": "#808080", "grey": "#808080"}


def _parse_colour(value: str) -> tuple[int, int, int] | None:
    value = value.strip().lower()
    value = NAMED_COLOURS.get(value, value)
    if value.startswith("#"):
        hex_value = value[1:]
        if len(hex_value) == 3:
            hex_value = "".join(ch * 2 for ch in hex_value)
        if len(hex_value) != 6:
            return None
        try:
            return tuple(int(hex_value[i : i + 2], 16) for i in (0, 2, 4))  # type: ignore[return-value]
        except ValueError:
            return None
    match = re.match(r"rgba?\((\d+),\s*(\d+),\s*(\d+)", value)
    if match:
        return tuple(int(match.group(i)) for i in (1, 2, 3))  # type: ignore[return-value]
    return None


def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    channels = []
    for channel in rgb:
        value = channel / 255.0
        channels.append(value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4)
    r, g, b = channels
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def estimate_contrast(foreground: str, background: str) -> float | None:
    fg = _parse_colour(foreground)
    bg = _parse_colour(background)
    if not fg or not bg:
        return None
    l1, l2 = _relative_luminance(fg), _relative_luminance(bg)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)
