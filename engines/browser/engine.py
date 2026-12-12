"""Browser Automation Engine (Playwright + Chromium).

Provides real browser navigation, JS error collection, failed-request capture,
screenshots, responsive viewports and structured interactive testing. When
Chromium is unavailable (e.g. not installed) the engine degrades to the HTTP
rendering path and *clearly reports* the limitation - it never fabricates
browser results.

Security: every browser request is intercepted and validated by the same
outbound policy as the HTTP engines (private ranges, metadata endpoints and
forbidden ports blocked); off-scope navigation is aborted after redirects.
Note: DNS pinning is enforced for all HTTP-engine traffic; Chromium resolves DNS
itself, so for browser traffic we rely on full route-level policy validation
(host/IP range re-checking on every request) rather than IP pinning.
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from backend.app.core.logging_config import get_logger
from backend.app.core.netguard import OutboundBlockedError, same_registrable_domain, url_origin
from engines.common.context import EngineContext, ScanCancelled
from engines.common.tools import _playwright_browser_path
from engines.common.types import ArtifactRef, EngineReport, PageSnapshot

logger = get_logger(__name__)

VIEWPORTS = {
    "desktop": {"width": 1366, "height": 900},
    "tablet": {"width": 820, "height": 1180},
    "mobile": {"width": 390, "height": 844},
}


@dataclass
class PageVisit:
    url: str
    status: int | None = None
    title: str | None = None
    console_errors: list[str] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)
    failed_requests: list[dict[str, Any]] = field(default_factory=list)
    loaded_ms: float | None = None
    dom_content_ms: float | None = None
    screenshot: ArtifactRef | None = None
    timing: dict[str, Any] = field(default_factory=dict)


class BrowserSession:
    """One Chromium instance with an isolated context (never shared across scans)."""

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx
        self._playwright = None
        self._browser = None
        self._context = None
        self.available = False
        self.reason = "browser not started"

    async def __aenter__(self) -> "BrowserSession":
        ok, detail = _playwright_browser_path()
        if not ok:
            self.reason = detail
            self.available = False
            return self
        try:
            from playwright.async_api import async_playwright

            self._playwright = await async_playwright().start()
            launch_args = [
                "--disable-dev-shm-usage",
                "--no-first-run",
                "--disable-background-networking",
                "--disable-extensions",
                "--disable-sync",
                "--metrics-recording-only",
                "--mute-audio",
                "--no-default-browser-check",
            ]
            if self.ctx.settings.environment in {"development", "test"}:
                # sandboxed CI containers frequently lack user namespaces
                launch_args.extend(["--no-sandbox", "--disable-gpu"])
            launch_kwargs: dict[str, Any] = {"headless": self.ctx.settings.browser_headless, "args": launch_args}
            if self.ctx.settings.browser_proxy:
                launch_kwargs["proxy"] = {"server": self.ctx.settings.browser_proxy}
            self._browser = await self._playwright.chromium.launch(**launch_kwargs)
            self._context = await self._browser.new_context(
                viewport={
                    "width": self.ctx.settings.browser_viewport_width,
                    "height": self.ctx.settings.browser_viewport_height,
                },
                ignore_https_errors=False,
                user_agent=self.ctx.settings.crawl_user_agent,
                java_script_enabled=True,
                service_workers="block",
            )
            await self._context.route("**/*", self._guard_route)
            self._context.set_default_navigation_timeout(self.ctx.settings.browser_navigation_timeout_ms)
            self._context.set_default_timeout(self.ctx.settings.browser_page_timeout_ms)
            self.available = True
            self.reason = "chromium ready"
        except Exception as exc:  # noqa: BLE001
            self.reason = f"chromium launch failed: {exc}"
            logger.warning("browser unavailable: %s", self.reason)
            await self.close()
            self.available = False
        return self

    async def _guard_route(self, route, request) -> None:  # noqa: ANN001
        url = request.url
        if url.startswith(("data:", "blob:", "about:", "chrome-extension:")):
            await route.continue_()
            return
        try:
            target = self.ctx.http.policy.validate(
                url, allow_private=self.ctx.settings.allow_private_targets or None
            )
        except OutboundBlockedError as exc:
            self.ctx.log("warning", f"browser request blocked: {url[:120]} ({exc})")
            await route.abort(error_code="blockedbyclient")
            return
        if not same_registrable_domain(target.hostname, self.ctx.domain):
            # Third-party assets are allowed to load (needed for real rendering) but only
            # if they resolve publicly - never internal hosts. Navigation is restricted
            # separately in goto().
            await route.continue_()
            return
        await route.continue_()

    async def new_page(self):  # noqa: ANN201
        assert self._context is not None
        return await self._context.new_page()

    async def set_viewport(self, name: str) -> None:
        if self._context is not None:
            await self._context.set_viewport_size(VIEWPORTS[name])

    async def screenshot(self, page, label: str) -> ArtifactRef | None:  # noqa: ANN001
        settings = self.ctx.settings
        if not settings.keep_screenshots or not self.ctx.screenshot_budget_left():
            return None
        from backend.app.core.context_helpers import screenshot_dir  # local import to avoid cycle

        directory = screenshot_dir(self.ctx)
        path = directory / f"{label}-{int(time.time() * 1000)}.png"
        try:
            await page.screenshot(path=str(path), full_page=False)
        except Exception as exc:  # noqa: BLE001
            logger.debug("screenshot failed: %s", exc)
            return None
        self.ctx.register_screenshot()
        rel = path.relative_to(settings.artifacts_root)
        size = path.stat().st_size
        return ArtifactRef(
            kind="screenshot",
            title=label,
            file_path=str(rel),
            size_bytes=size,
            is_screenshot=True,
        )

    async def close(self) -> None:
        try:
            if self._context is not None:
                await self._context.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            if self._browser is not None:
                await self._browser.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            if self._playwright is not None:
                await self._playwright.stop()
        except Exception:  # noqa: BLE001
            pass

    async def __aexit__(self, *exc: object) -> None:
        await self.close()


class BrowserEngine:
    name = "browser"

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx

    async def run(self) -> EngineReport:
        report = EngineReport(engine=self.name)
        started = time.perf_counter()
        ctx = self.ctx
        pages = ctx.options.get("_browser_pages") or [ctx.target_url]
        max_pages = min(len(pages), int(ctx.options.get("frontend_max_pages") or ctx.settings.frontend_max_pages))

        await ctx.progress("Browser: launching Chromium session", 0.02, self.name)
        visits: list[PageVisit] = []
        async with BrowserSession(ctx) as session:
            if not session.available:
                report.status = "unavailable"
                report.note_not_performed(f"Browser rendering - {session.reason}")
                report.metrics["browser"] = {"available": False, "reason": session.reason}
                report.add_test(
                    suite="browser",
                    name="Browser automation",
                    status="not_performed",
                    expected_result="Chromium-driven page rendering",
                    actual_result=f"Unavailable: {session.reason}",
                    target_url=ctx.target_url,
                )
                report.summary = (
                    "Chromium is not available on this host; browser-based checks were not performed "
                    "(HTTP-based engines still ran). Install with: playwright install chromium"
                )
                report.duration_seconds = time.perf_counter() - started
                ctx.store("browser_available", False)
                return report

            ctx.store("browser_available", True)
            report.metrics["browser"] = {"available": True, "reason": session.reason}
            for index, url in enumerate(pages[:max_pages]):
                await ctx.checkpoint()
                await ctx.progress(
                    f"Browser: rendering {url}", 0.1 + 0.8 * (index / max(1, max_pages)), self.name
                )
                visits.append(await self._visit(session, url, f"page-{index + 1}"))
            # mobile render of the landing page for responsive evidence
            if pages:
                await session.set_viewport("mobile")
                mobile_visit = await self._visit(session, pages[0], "mobile-landing")
                mobile_visit.screenshot = mobile_visit.screenshot
                visits.append(mobile_visit)
                await session.set_viewport("desktop")

        ctx.store("browser_visits", visits)
        js_errors_total = sum(len(v.console_errors) + len(v.page_errors) for v in visits)
        failed_requests_total = sum(len(v.failed_requests) for v in visits)
        report.metrics.update(
            {
                "pages_rendered": len(visits),
                "js_console_errors": js_errors_total,
                "failed_requests": failed_requests_total,
                "screenShots": sum(1 for v in visits if v.screenshot),
                "page_timings": {
                    v.url: {"load_ms": v.loaded_ms, "dom_content_ms": v.dom_content_ms} for v in visits
                },
            }
        )
        for visit in visits:
            if visit.console_errors or visit.page_errors:
                report.add_test(
                    suite="browser",
                    name=f"JavaScript errors on {visit.url}",
                    status="failed",
                    expected_result="No uncaught JavaScript errors",
                    actual_result=f"{len(visit.console_errors)} console error(s), {len(visit.page_errors)} uncaught exception(s)",
                    target_url=visit.url,
                    details={"console": visit.console_errors[:10], "page_errors": visit.page_errors[:10]},
                    evidence=[visit.screenshot] if visit.screenshot else [],
                )
            else:
                report.add_test(
                    suite="browser",
                    name="JavaScript execution",
                    status="passed",
                    expected_result="No uncaught JavaScript errors",
                    actual_result="No JavaScript errors observed",
                    target_url=visit.url,
                )
            if visit.failed_requests:
                report.add_test(
                    suite="browser",
                    name="Network resource loading",
                    status="failed",
                    expected_result="All resources load successfully",
                    actual_result=f"{len(visit.failed_requests)} failed request(s)",
                    target_url=visit.url,
                    details={"failed": visit.failed_requests[:10]},
                )
            if visit.loaded_ms is not None:
                report.observations.append(
                    {
                        "title": f"Load time {visit.url}",
                        "detail": f"load={visit.loaded_ms}ms domContentLoaded={visit.dom_content_ms}ms",
                        "url": visit.url,
                    }
                )
            if visit.screenshot is not None:
                report.artifacts.append(visit.screenshot)

        report.summary = (
            f"Rendered {len(visits)} page(s) in Chromium; {js_errors_total} JS error(s), "
            f"{failed_requests_total} failed request(s)"
        )
        report.data["visits"] = [self._serialise_visit(v) for v in visits]
        report.duration_seconds = time.perf_counter() - started
        return report

    # ------------------------------------------------------------------ internals
    async def _visit(self, session: BrowserSession, url: str, label: str) -> PageVisit:
        visit = PageVisit(url=url)
        page = await session.new_page()
        console_errors: list[str] = []
        page_errors: list[str] = []
        failed: list[dict[str, Any]] = []

        def on_console(message) -> None:  # noqa: ANN001
            if message.type in {"error", "warning"}:
                text = (message.text or "")[:500]
                console_errors.append(text)

        def on_page_error(error) -> None:  # noqa: ANN001
            page_errors.append(str(error)[:500])

        def on_request_failed(request) -> None:  # noqa: ANN001
            failure = request.failure
            failed.append(
                {
                    "url": request.url[:500],
                    "method": request.method,
                    "error": (failure.get("errorText") if isinstance(failure, dict) else str(failure))[:200]
                    if failure
                    else "unknown",
                }
            )

        page.on("console", on_console)
        page.on("pageerror", on_page_error)
        page.on("requestfailed", on_request_failed)
        try:
            started = time.perf_counter()
            response = await page.goto(url, wait_until="domcontentloaded", timeout=self.ctx.settings.browser_navigation_timeout_ms)
            try:
                await page.wait_for_load_state("load", timeout=self.ctx.settings.browser_page_timeout_ms)
            except Exception:  # noqa: BLE001 - slow third-party assets shouldn't fail the visit
                pass
            visit.loaded_ms = round((time.perf_counter() - started) * 1000, 1)
            if response is not None:
                visit.status = response.status
                final = page.url
                visit.url = final
                if not same_registrable_domain(urlsplit(final).hostname or "", self.ctx.domain):
                    raise OutboundBlockedError(f"Navigation redirected off-scope to {final}")
            visit.title = await page.title()
            visit.timing = await page.evaluate(
                """() => {
                    const nav = performance.getEntriesByType('navigation')[0];
                    const paints = {};
                    for (const p of performance.getEntriesByType('paint')) paints[p.name] = Math.round(p.startTime);
                    const resources = performance.getEntriesByType('resource');
                    const transfer = resources.reduce((a, r) => a + (r.transferSize || 0), 0);
                    return {
                        domContentLoaded: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
                        loadEvent: nav ? Math.round(nav.loadEventEnd) : null,
                        ttfb: nav ? Math.round(nav.responseStart) : null,
                        domInteractive: nav ? Math.round(nav.domInteractive) : null,
                        paints,
                        resourceCount: resources.length,
                        transferBytes: transfer,
                    };
                }"""
            )
            visit.dom_content_ms = (visit.timing or {}).get("domContentLoaded")
            visit.screenshot = await session.screenshot(page, label)
        except (OutboundBlockedError, ScanCancelled):
            raise
        except Exception as exc:  # noqa: BLE001
            visit.page_errors.append(f"navigation failed: {str(exc)[:400]}")
        finally:
            visit.console_errors = console_errors[:20]
            visit.page_errors = (visit.page_errors + page_errors)[:20]
            visit.failed_requests = failed[:20]
            await page.close()
        return visit

    @staticmethod
    def _serialise_visit(visit: PageVisit) -> dict[str, Any]:
        return {
            "url": visit.url,
            "status": visit.status,
            "title": visit.title,
            "console_errors": visit.console_errors,
            "page_errors": visit.page_errors,
            "failed_requests": visit.failed_requests,
            "load_ms": visit.loaded_ms,
            "timing": visit.timing,
            "screenshot": visit.screenshot.file_path if visit.screenshot else None,
        }
