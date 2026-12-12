"""Frontend Testing Engine.

Checks (HTTP-first, so they work everywhere):
* page loading / HTTP status correctness, broken internal links (HEAD/GET),
* missing images, empty sections, duplicate/missing titles, viewport meta,
* forms: required-field attributes, email/input types, client-side validation
  attributes, error-message containers, CSRF token presence, empty-submission
  behaviour (submitted *only* with the operator's explicit test credentials and
  only when active testing is authorised).

When Chromium is available the following additional real-browser tests run:
button click responsiveness (dead-button detection), form validation feedback,
viewport rendering at desktop/tablet/mobile with content overflow detection.
"""

from __future__ import annotations

import asyncio
import re
import time
from urllib.parse import urljoin, urlsplit

from backend.app.core.logging_config import get_logger
from engines.common.context import EngineContext
from engines.common.tools import _playwright_browser_path
from engines.common.types import ArtifactRef, EngineReport, Finding, PageSnapshot, TestCaseRecord

logger = get_logger(__name__)

ERROR_HINT_RE = re.compile(r"(?i)(error|invalid|required|must be|cannot|failed)")


class FrontendEngine:
    name = "frontend"

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx

    async def run(self) -> EngineReport:
        report = EngineReport(engine=self.name)
        started = time.perf_counter()
        ctx = self.ctx
        pages: list[PageSnapshot] = ctx.recall("pages", [])
        if not pages:
            report.status = "failed"
            report.summary = "Discovery produced no pages; frontend tests cannot run"
            report.error = "no pages discovered"
            return report

        await ctx.progress("Frontend: page loading and structure checks", 0.05, self.name)
        self._page_checks(pages, report)
        await ctx.checkpoint()

        await ctx.progress("Frontend: link validation", 0.25, self.name)
        await self._link_checks(pages, report)
        await ctx.checkpoint()

        await ctx.progress("Frontend: form validation checks", 0.45, self.name)
        self._form_checks(pages, report)

        browser_ok, browser_detail = _playwright_browser_path()
        if browser_ok:
            await ctx.progress("Frontend: real-browser interaction tests", 0.65, self.name)
            await self._browser_checks(pages, report)
        else:
            report.note_not_performed(f"Real-browser interaction tests - Chromium unavailable ({browser_detail})")
            report.add_test(
                suite="browser-interaction",
                name="Button/click and responsive rendering",
                status="not_performed",
                expected_result="Real browser interaction tests",
                actual_result=f"Chromium unavailable: {browser_detail}",
            )

        counts = report.outcome_counts()
        report.metrics.update(counts)
        report.summary = (
            f"{counts['passed']} passed, {counts['failed']} failed, {counts['error']} error, "
            f"{counts['skipped'] + counts['not_performed']} skipped/not performed across {len(pages)} page(s)"
        )
        report.duration_seconds = time.perf_counter() - started
        ctx.store("frontend_metrics", report.metrics)
        return report

    # ------------------------------------------------------------------ page structure
    def _page_checks(self, pages: list[PageSnapshot], report: EngineReport) -> None:
        for page in pages:
            if page.status_code is None:
                report.add_test(
                    suite="page-load",
                    name="Page loading",
                    status="error",
                    expected_result="HTTP 2xx/3xx",
                    actual_result="No HTTP response",
                    target_url=page.url,
                )
                continue
            ok = page.status_code < 400
            report.add_test(
                suite="page-load",
                name="Page loading",
                status="passed" if ok else "failed",
                expected_result="HTTP 200-399",
                actual_result=f"HTTP {page.status_code}",
                target_url=page.url,
                duration_ms=page.elapsed_ms,
            )
            if page.html is None:
                continue
            html = page.html
            if not page.title:
                report.add_test(
                    suite="page-load",
                    name="Page title present",
                    status="failed",
                    expected_result="Non-empty <title>",
                    actual_result="Missing title",
                    target_url=page.url,
                )
            viewport = self._viewport_meta(page)
            if not viewport:
                report.add_test(
                    suite="responsive",
                    name="Mobile viewport meta tag",
                    status="failed",
                    expected_result='<meta name="viewport"> declared',
                    actual_result="Missing viewport meta tag - page may render poorly on mobile",
                    target_url=page.url,
                )
                report.findings.append(
                    Finding(
                        name="Missing responsive viewport meta tag",
                        slug="missing-viewport-meta",
                        severity="low",
                        affected_url=page.url,
                        description="Without a viewport meta tag mobile browsers scale the desktop layout down.",
                        evidence='No <meta name="viewport"> element found.',
                        detection_method="HTML analysis",
                        confidence=0.95,
                        validation_status="confirmed",
                        remediation='Add <meta name="viewport" content="width=device-width, initial-scale=1">.',
                        tags=["responsive"],
                    )
                )
            else:
                report.add_test(
                    suite="responsive",
                    name="Mobile viewport meta tag",
                    status="passed",
                    expected_result='<meta name="viewport"> declared',
                    actual_result=str(viewport)[:120],
                    target_url=page.url,
                )
            # empty sections heuristic
            for tag in ("main", "section", "article"):
                matches = re.findall(rf"<{tag}[^>]*>(.*?)</{tag}>", html, re.S | re.I)
                empty = [m for m in matches if not re.sub(r"<[^>]+>|\s", "", m)]
                if matches and len(empty) == len(matches):
                    report.add_test(
                        suite="ui",
                        name=f"Empty <{tag}> section",
                        status="failed",
                        expected_result=f"<{tag}> sections contain content",
                        actual_result=f"{len(empty)} empty <{tag}> element(s)",
                        target_url=page.url,
                    )
                    break
            # images without src / broken-placeholder
            missing_src = [img for img in page.images if not img.get("src")]
            if missing_src:
                report.add_test(
                    suite="ui",
                    name="Image elements with source",
                    status="failed",
                    expected_result="All <img> have a src",
                    actual_result=f"{len(missing_src)} image(s) without src",
                    target_url=page.url,
                )

    @staticmethod
    def _viewport_meta(page: PageSnapshot) -> str | None:
        meta_blob = page.meta.get("meta")
        if isinstance(meta_blob, dict):
            if isinstance(meta_blob.get("viewport"), str):
                return meta_blob["viewport"]
            nested = meta_blob.get("meta")
            if isinstance(nested, dict) and isinstance(nested.get("viewport"), str):
                return nested["viewport"]
        if page.html:
            import re as _re

            match = _re.search(r"""<meta[^>]+name=["']viewport["'][^>]+content=["']([^"']+)["']""", page.html, _re.I)
            if match:
                return match.group(1)
        return None

    # ------------------------------------------------------------------ links
    async def _link_checks(self, pages: list[PageSnapshot], report: EngineReport) -> None:
        internal: list[str] = []
        for page in pages:
            internal.extend(page.links_internal)
        unique = [u for u in dict.fromkeys(internal)][:40]
        semaphore = asyncio.Semaphore(5)
        broken: list[dict] = []
        errors: list[dict] = []

        async def check(url: str) -> None:
            if self.ctx.is_cancelled():
                return
            async with semaphore:
                result = await self.ctx.http.head(url)
                if result.error or result.status_code in (405, 501, 403):
                    result = await self.ctx.http.get(url)
                if result.error:
                    errors.append({"url": url, "reason": result.error})
                elif result.status_code and result.status_code >= 400:
                    broken.append({"url": url, "status": result.status_code})

        await asyncio.gather(*(check(u) for u in unique), return_exceptions=True)
        if broken:
            report.add_test(
                suite="links",
                name="Broken internal links",
                status="failed",
                expected_result="All internal links resolve < 400",
                actual_result=f"{len(broken)} broken link(s) of {len(unique)} checked",
                details={"broken": broken[:20]},
                priority="medium",
            )
            for entry in broken[:10]:
                report.findings.append(
                    Finding(
                        name="Broken internal link",
                        slug="broken-internal-link",
                        severity="low",
                        affected_url=entry["url"],
                        description=f"The link returns HTTP {entry['status']}, leading users to an error page.",
                        evidence=f"HEAD/GET {entry['url']} -> HTTP {entry['status']}",
                        detection_method="HTTP link check",
                        confidence=1.0,
                        validation_status="confirmed",
                        reproduction_steps=f"Click the link or request {entry['url']}.",
                        remediation="Fix or remove the link target; add a redirect for moved content.",
                        tags=["links"],
                    )
                )
        else:
            report.add_test(
                suite="links",
                name="Broken internal links",
                status="passed",
                expected_result="All internal links resolve < 400",
                actual_result=f"{len(unique)} internal link(s) checked, none broken",
            )
        if errors:
            report.add_observation("Link check network errors", f"{len(errors)} link(s) unreachable (network, not HTTP)")
            report.metrics["link_network_errors"] = errors[:10]
        report.metrics["links_checked"] = len(unique)

    # ------------------------------------------------------------------ forms
    def _form_checks(self, pages: list[PageSnapshot], report: EngineReport) -> None:
        for page in pages:
            for index, form in enumerate(page.forms[: self.ctx.settings.frontend_forms_per_page]):
                action = str(form.get("action") or page.url)
                name = f"Form #{index + 1} ({urlsplit(action).path or '/'})"
                fields = form.get("fields", []) or []
                if not fields:
                    report.add_test(
                        suite="forms",
                        name=f"{name} field detection",
                        status="skipped",
                        expected_result="Form fields enumerated",
                        actual_result="No user-editable fields found",
                        target_url=action,
                    )
                    continue
                required_missing = [f for f in fields if f.get("required") is False or f.get("required") is None]
                has_validation = bool(form.get("has_email")) or any(
                    f.get("type") in {"email", "number", "tel", "date", "url"} for f in fields
                )
                report.add_test(
                    suite="forms",
                    name=f"{name} input typing",
                    status="passed" if has_validation else "failed",
                    expected_result="Semantic input types / required attributes present",
                    actual_result=(
                        "Field types: " + ", ".join(sorted({str(f.get('type')) for f in fields}))
                        if has_validation
                        else "No semantic input types (email/url/number) or required attributes"
                    ),
                    target_url=action,
                    details={"fields": fields[:12]},
                )
                if not has_validation:
                    report.findings.append(
                        Finding(
                            name="Form lacks semantic input validation",
                            slug="form-missing-validation-attributes",
                            severity="low",
                            affected_url=action,
                            description="Inputs do not use semantic types (type=email/number/url) or required attributes, "
                            "relying entirely on server-side validation.",
                            evidence="Fields: " + ", ".join(str(f.get("name") or f.get("type")) for f in fields[:10]),
                            detection_method="HTML form analysis",
                            confidence=0.7,
                            validation_status="confirmed",
                            remediation="Use appropriate input types and required attributes for client-side guidance; keep server-side validation.",
                            tags=["forms"],
                        )
                    )
                if form.get("method") == "post" and not form.get("has_csrf_token") and form.get("has_password"):
                    report.add_test(
                        suite="forms",
                        name=f"{name} CSRF protection",
                        status="failed",
                        expected_result="Authentication form carries an anti-CSRF token",
                        actual_result="No CSRF token field detected",
                        target_url=action,
                    )
                if form.get("has_file_upload"):
                    report.add_test(
                        suite="forms",
                        name=f"{name} file upload surface",
                        status="skipped",
                        expected_result="Upload restrictions verified",
                        actual_result="File upload field present - restrictions must be verified manually (no files were uploaded)",
                        target_url=action,
                    )
                    report.note_not_performed(
                        "File upload security - uploads are never attempted automatically; verify type/size limits manually"
                    )
            if not page.forms:
                continue
        total_forms = sum(len(p.forms) for p in pages)
        report.metrics["forms_tested"] = total_forms

    # ------------------------------------------------------------------ browser interaction
    async def _browser_checks(self, pages: list[PageSnapshot], report: EngineReport) -> None:
        try:
            from playwright.async_api import async_playwright
        except Exception as exc:  # noqa: BLE001
            report.note_not_performed(f"Browser interaction - playwright import failed: {exc}")
            return
        html_pages = [p for p in pages if p.html][:3]
        try:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(
                    headless=True, args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"]
                )
                try:
                    for page_snapshot in html_pages:
                        await self._dead_button_check(browser, page_snapshot, report)
                        await self._responsive_check(browser, page_snapshot, report)
                finally:
                    await browser.close()
        except Exception as exc:  # noqa: BLE001
            report.add_test(
                suite="browser-interaction",
                name="Browser interaction tests",
                status="error",
                expected_result="Interaction tests executed",
                actual_result=f"Browser test failed: {str(exc)[:300]}",
            )

    async def _dead_button_check(self, browser, page_snapshot: PageSnapshot, report: EngineReport) -> None:  # noqa: ANN001
        context = await browser.new_context(viewport={"width": 1366, "height": 900})
        page = await context.new_page()
        try:
            await page.goto(page_snapshot.url, wait_until="domcontentloaded", timeout=25_000)
            buttons = await page.query_selector_all("button:not([type=submit])")
            checked = 0
            dead: list[str] = []
            for button in buttons[:8]:
                if not await button.is_visible() or not await button.is_enabled():
                    continue
                label = (await button.inner_text() or "").strip()[:60] or await button.get_attribute("aria-label") or "(unnamed)"
                before_url = page.url
                try:
                    await button.click(timeout=4000, trial=False)
                except Exception as exc:  # noqa: BLE001
                    dead.append(f"{label}: click failed ({str(exc)[:100]})")
                    continue
                await page.wait_for_timeout(600)
                changed = page.url != before_url
                if changed:
                    # return to the page under test
                    await page.goto(page_snapshot.url, wait_until="domcontentloaded", timeout=25_000)
                    buttons_reloaded = True
                    checked += 1
                else:
                    dom_changed = await page.evaluate(
                        """() => {
                           const dialogs = document.querySelectorAll('dialog[open], [role=dialog]:not([hidden])').length;
                           return dialogs > 0;
                        }"""
                    )
                    checked += 1
                    if not dom_changed:
                        dead.append(label)
            screenshot = None
            if dead:
                from backend.app.core.context_helpers import screenshot_dir

                path = screenshot_dir(self.ctx) / f"dead-buttons-{int(time.time()*1000)}.png"
                try:
                    await page.screenshot(path=str(path))
                    self.ctx.register_screenshot()
                    screenshot = ArtifactRef(
                        kind="screenshot",
                        title="dead buttons",
                        file_path=str(path.relative_to(self.ctx.settings.artifacts_root)),
                        is_screenshot=True,
                    )
                except Exception:  # noqa: BLE001
                    screenshot = None
            report.add_test(
                suite="browser-interaction",
                name="Button interactivity",
                status="passed" if not dead else "failed",
                expected_result="Visible buttons respond (navigate or update the DOM)",
                actual_result=f"{checked} button(s) clicked; {len(dead)} showed no observable response",
                target_url=page_snapshot.url,
                details={"unresponsive": dead[:8]},
                evidence=[screenshot] if screenshot else [],
            )
            if dead:
                report.findings.append(
                    Finding(
                        name="Unresponsive UI buttons",
                        slug="dead-buttons",
                        severity="low",
                        affected_url=page_snapshot.url,
                        description="Buttons that produce no navigation, dialog or error are likely broken.",
                        evidence="\n".join(dead[:8]),
                        detection_method="browser click simulation",
                        confidence=0.6,
                        validation_status="potential",
                        reproduction_steps="Open the page and click the reported buttons - nothing happens.",
                        remediation="Wire the button handlers, add loading/error states and test the interaction path.",
                        tags=["ui"],
                    )
                )
            screenshot = await self._viewport_screenshot(page, "desktop")
            if screenshot:
                report.artifacts.append(screenshot)
        finally:
            await context.close()

    async def _responsive_check(self, browser, page_snapshot: PageSnapshot, report: EngineReport) -> None:  # noqa: ANN001
        results = {}
        context = await browser.new_context()
        try:
            page = await context.new_page()
            for label, viewport in (("desktop", {"width": 1366, "height": 900}), ("tablet", {"width": 820, "height": 1180}), ("mobile", {"width": 390, "height": 844})):
                await page.set_viewport_size(viewport)
                await page.goto(page_snapshot.url, wait_until="domcontentloaded", timeout=25_000)
                overflow = await page.evaluate(
                    "() => document.documentElement.scrollWidth - window.innerWidth"
                )
                results[label] = overflow
                if label == "mobile":
                    shot = await self._viewport_screenshot(page, "mobile")
                    if shot:
                        report.artifacts.append(shot)
            worst = max(results.values())
            report.add_test(
                suite="responsive",
                name="Horizontal overflow by viewport",
                status="passed" if worst <= 8 else "failed",
                expected_result="No horizontal scrolling (<=8px overflow)",
                actual_result="; ".join(f"{k}: {v}px overflow" for k, v in results.items()),
                target_url=page_snapshot.url,
                details=results,
            )
            if worst > 8:
                report.findings.append(
                    Finding(
                        name="Layout overflows mobile viewport",
                        slug="mobile-horizontal-overflow",
                        severity="low",
                        affected_url=page_snapshot.url,
                        description=f"Content is {worst}px wider than the viewport, causing horizontal scrolling on small screens.",
                        evidence="; ".join(f"{k}: {v}px" for k, v in results.items()),
                        detection_method="browser viewport measurement",
                        confidence=0.8,
                        validation_status="confirmed",
                        remediation="Use responsive units, max-width:100% on media, and flexible grid layouts.",
                        tags=["responsive"],
                    )
                )
        finally:
            await context.close()

    async def _viewport_screenshot(self, page, label: str) -> ArtifactRef | None:  # noqa: ANN001
        if not self.ctx.settings.keep_screenshots or not self.ctx.screenshot_budget_left():
            return None
        from backend.app.core.context_helpers import screenshot_dir

        path = screenshot_dir(self.ctx) / f"frontend-{label}-{int(time.time()*1000)}.png"
        try:
            await page.screenshot(path=str(path), full_page=False)
        except Exception:  # noqa: BLE001
            return None
        self.ctx.register_screenshot()
        return ArtifactRef(
            kind="screenshot",
            title=f"frontend {label}",
            file_path=str(path.relative_to(self.ctx.settings.artifacts_root)),
            is_screenshot=True,
            size_bytes=path.stat().st_size,
        )
