"""Website Discovery Engine.

Crawls the authorized target (bounded by depth/page/rate limits), respects
robots.txt, reads sitemaps, fingerprints technologies, maps structure
(pages, forms, inputs, buttons, links), finds API hints and stores a website map.
"""

from __future__ import annotations

import time
from collections import deque
from urllib.parse import urljoin, urlsplit

from backend.app.core.logging_config import get_logger
from backend.app.core.netguard import normalise_url, same_registrable_domain, url_origin
from engines.common.context import EngineContext
from engines.common.types import EngineReport, PageSnapshot
from engines.discovery.page_analyzer import analyze_html, extract_api_hints, is_asset_url
from engines.discovery.robots import fetch_robots, fetch_sitemaps, parse_robots, RobotsRules
from engines.discovery.tech_fingerprint import (
    detect_backend_hints,
    detect_frontend_frameworks,
    detect_payment_providers,
    detect_technologies,
)

logger = get_logger(__name__)

ENTITY_EXTENSIONS = (".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".do")


def base_scope(url: str) -> str:
    """Crawl scope = hostname of the authorized target (never other domains)."""
    return (urlsplit(url).hostname or "").lower()


def looks_like_page(url: str) -> bool:
    path = urlsplit(url).path.lower()
    if not path or path == "/":
        return True
    if path.endswith(ENTITY_EXTENSIONS):
        return True
    last = path.rsplit("/", 1)[-1]
    return "." not in last  # extensionless routes


class DiscoveryEngine:
    name = "discovery"

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx
        opts = ctx.options
        self.max_pages = int(opts.get("crawl_max_pages") or ctx.settings.effective_crawl_pages())
        self.max_depth = int(opts.get("crawl_max_depth") or ctx.settings.crawl_max_depth)
        self.respect_robots = bool(opts.get("respect_robots", ctx.settings.crawl_respect_robots))
        self.max_concurrency = ctx.settings.crawl_max_concurrency

    async def run(self) -> EngineReport:
        report = EngineReport(engine=self.name)
        started = time.perf_counter()
        ctx = self.ctx
        root = ctx.target_url
        scope = base_scope(root)

        await ctx.progress("Checking target availability", 0.02, self.name)
        head = await ctx.http.get(root, follow_redirects=True)
        report.metrics["requested_url"] = root
        report.metrics["final_url"] = head.final_url or root
        report.metrics["http_status"] = head.status_code
        report.metrics["response_time_ms"] = round(head.elapsed_ms, 1)
        report.metrics["redirect_chain"] = head.redirect_chain
        report.metrics["scheme"] = head.final_url.split(":", 1)[0] if head.final_url else ""

        if head.error:
            report.status = "failed"
            report.error = f"Target unreachable: {head.error}"
            report.add_test(
                suite="availability",
                name="Website availability",
                status="error",
                expected_result="HTTP 200-399 response",
                actual_result=head.error,
                target_url=root,
            )
            report.summary = f"Target unreachable: {head.error[:200]}"
            report.duration_seconds = time.perf_counter() - started
            return report

        reachable = head.status_code is not None and head.status_code < 500
        report.add_test(
            suite="availability",
            name="Website availability",
            status="passed" if reachable else "failed",
            expected_result="HTTP 200-399 response",
            actual_result=f"HTTP {head.status_code}",
            target_url=root,
            duration_ms=round(head.elapsed_ms, 1),
        )
        if head.redirect_chain:
            report.add_test(
                suite="availability",
                name="Redirection detection",
                status="passed",
                expected_result="Document final destination",
                actual_result=f"Redirected {len(head.redirect_chain)} time(s) to {head.final_url}",
                target_url=root,
                details={"chain": head.redirect_chain},
            )

        # ---------------------------------------------------------------- robots
        robots: RobotsRules = RobotsRules()
        sitemap_pages: list[str] = []
        sitemap_files: list[str] = []
        try:
            await ctx.checkpoint()
            robots = await fetch_robots(ctx.http, root)
            if robots.found:
                report.metrics["robots_txt"] = {
                    "found": True,
                    "disallow_rules": robots.disallow[:25],
                    "allow_rules": robots.allow[:25],
                    "sitemaps": robots.sitemaps[:10],
                    "crawl_delay": robots.crawl_delay,
                }
                if robots.crawl_delay:
                    ctx.http.limiter = type(ctx.http.limiter)(1.0 / max(robots.crawl_delay, 0.1))
                report.add_test(
                    suite="discovery",
                    name="robots.txt analysis",
                    status="passed",
                    expected_result="robots.txt parsed",
                    actual_result=f"{len(robots.disallow)} disallow, {len(robots.allow)} allow rules",
                    target_url=urljoin(url_origin(root), "/robots.txt"),
                )
                sitemap_pages, sitemap_files = await fetch_sitemaps(ctx.http, root, robots, limit=self.max_pages * 4)
                if sitemap_files:
                    report.metrics["sitemaps"] = sitemap_files
                    report.add_test(
                        suite="discovery",
                        name="sitemap.xml discovery",
                        status="passed",
                        expected_result="Valid sitemap found",
                        actual_result=f"{len(sitemap_pages)} URLs listed in {len(sitemap_files)} sitemap file(s)",
                        target_url=sitemap_files[0],
                    )
            else:
                report.metrics["robots_txt"] = {"found": False}
                report.add_test(
                    suite="discovery",
                    name="robots.txt analysis",
                    status="skipped",
                    expected_result="robots.txt parsed",
                    actual_result=f"robots.txt not published (HTTP {robots.status_code})",
                    target_url=urljoin(url_origin(root), "/robots.txt"),
                )
        except Exception as exc:  # noqa: BLE001 - robots failures must not abort discovery
            logger.warning("robots/sitemap handling failed: %s", exc)
            report.add_observation("robots/sitemap", f"Could not process robots/sitemap: {exc}")

        # ---------------------------------------------------------------- crawl
        queue: deque[tuple[str, int]] = deque()
        seen: set[str] = set()
        normalized_root = normalise_url(head.final_url or root)
        queue.append((normalized_root, 0))
        seen.add(normalized_root)
        for sitemap_url in sitemap_pages:
            norm = normalise_url(sitemap_url)
            if norm not in seen and self._in_scope(norm, scope) and looks_like_page(norm):
                seen.add(norm)
                queue.append((norm, 1))
                if len(queue) >= self.max_pages * 2:
                    break

        pages: list[PageSnapshot] = []
        broken: list[dict] = []
        unreachable: list[dict] = []
        robots_blocked = 0
        external_links: set[str] = set()

        while queue and len(pages) < self.max_pages:
            await ctx.checkpoint()
            url, depth = queue.popleft()
            allowed = True
            if self.respect_robots and robots.found:
                allowed = robots.is_allowed(url)
            if not allowed:
                robots_blocked += 1
                report.add_observation("robots", f"Skipped (robots.txt disallow): {url}", url=url)
                continue
            await ctx.progress(f"Crawling page {len(pages) + 1}/{self.max_pages}: {url}", None, self.name)
            result = await ctx.http.get(url)
            if result.error:
                # network-level failure: distinguish it from a broken (HTTP error) link
                unreachable.append({"url": url, "reason": result.error})
                continue
            snapshot = PageSnapshot(
                url=url,
                status_code=result.status_code,
                content_type=result.content_type,
                headers=result.headers,
                elapsed_ms=result.elapsed_ms,
                size_bytes=len(result.raw or b""),
                depth=depth,
                robots_allowed=allowed,
            )
            if result.status_code and result.status_code >= 400:
                snapshot.broken_resources.append(url)
                broken.append({"url": url, "reason": f"HTTP {result.status_code}"})
                pages.append(snapshot)
                continue
            if result.content_type and "html" in result.content_type.lower():
                info = analyze_html(result.text, result.final_url or url)
                snapshot.html = result.text
                snapshot.title = info["title"]  # type: ignore[assignment]
                snapshot.links_internal = info["links_internal"]  # type: ignore[assignment]
                snapshot.links_external = info["links_external"]  # type: ignore[assignment]
                snapshot.forms = info["forms"]  # type: ignore[assignment]
                snapshot.inputs = info["inputs"]  # type: ignore[assignment]
                snapshot.buttons = info["buttons"]  # type: ignore[assignment]
                snapshot.images = info["images"]  # type: ignore[assignment]
                snapshot.scripts = info["scripts"]  # type: ignore[assignment]
                snapshot.stylesheets = info["stylesheets"]  # type: ignore[assignment]
                snapshot.is_login_page = bool(info["is_login_page"])
                snapshot.is_registration_page = bool(info["is_registration_page"])
                snapshot.is_checkout_page = bool(info["is_checkout_page"])
                snapshot.meta = {
                    "meta": info["meta"],
                    "headings": info["headings"],
                    "h1_texts": info["h1_texts"],
                    "is_sensitive_path": info["is_sensitive_path"],
                    "inline_scripts_sample": info["inline_scripts_sample"],
                    "api_hints": extract_api_hints(result.text, snapshot.scripts),
                }
                external_links.update(snapshot.links_external[:50])
                if depth < self.max_depth:
                    for link in snapshot.links_internal:
                        if len(seen) >= self.max_pages * 6:
                            break
                        norm = normalise_url(link)
                        if norm in seen or not self._in_scope(norm, scope) or is_asset_url(norm):
                            continue
                        if not looks_like_page(norm):
                            continue
                        seen.add(norm)
                        queue.append((norm, depth + 1))
            else:
                snapshot.meta = {"non_html": True}
            if result.content_type and "image/" in result.content_type.lower():
                snapshot.meta["image_bytes"] = len(result.raw or b"")
            pages.append(snapshot)

        ctx.store("pages", pages)
        report.metrics["pages_crawled"] = len(pages)
        report.metrics["unique_urls_seen"] = len(seen)
        report.metrics["robots_blocked"] = robots_blocked
        report.metrics["broken_links"] = broken[:50]
        report.metrics["unreachable_urls"] = unreachable[:25]
        report.metrics["external_links"] = sorted(external_links)[:50]

        # ------------------------------------------------------------- analysis
        await ctx.progress("Analysing site structure and technologies", 0.8, self.name)
        root_snapshot = next((p for p in pages if p.url == normalized_root), pages[0] if pages else None)
        if root_snapshot is None:
            report.status = "completed"
            report.summary = "No pages could be retrieved"
            report.note_not_performed("Technology detection - no HTML pages retrieved")
            report.duration_seconds = time.perf_counter() - started
            return report

        technologies = detect_technologies(root_snapshot)
        for page in pages[1:5]:
            for tech in detect_technologies(page):
                if tech["name"] not in {t["name"] for t in technologies}:
                    technologies.append(tech)
        ctx.store("technologies", technologies)
        report.data["technologies"] = technologies
        report.metrics["technologies_detected"] = len(technologies)
        report.metrics["frontend_frameworks"] = detect_frontend_frameworks(technologies)
        report.metrics["backend_hints"] = detect_backend_hints(root_snapshot, technologies)
        payment_providers = detect_payment_providers(root_snapshot, technologies)
        for page in pages[1:5]:
            for provider in detect_payment_providers(page, detect_technologies(page)):
                if provider["provider"] not in {p["provider"] for p in payment_providers}:
                    payment_providers.append(provider)
        ctx.store("payment_providers", payment_providers)
        report.data["payment_providers"] = payment_providers
        report.metrics["payment_providers"] = [p["provider"] for p in payment_providers]

        login_pages = [p.url for p in pages if p.is_login_page]
        registration_pages = [p.url for p in pages if p.is_registration_page]
        checkout_pages = [p.url for p in pages if p.is_checkout_page]
        forms_total = sum(len(p.forms) for p in pages)
        buttons_total = sum(len(p.buttons) for p in pages)
        inputs_total = sum(len(p.inputs) for p in pages)
        internal_links = {lk for p in pages for lk in p.links_internal}
        report.metrics.update(
            {
                "forms_found": forms_total,
                "buttons_found": buttons_total,
                "input_fields_found": inputs_total,
                "internal_links": len(internal_links),
                "external_links_count": len(external_links),
                "login_pages": login_pages,
                "registration_pages": registration_pages,
                "checkout_pages": checkout_pages,
                "page_titles": {p.url: p.title for p in pages if p.title},
            }
        )

        api_hints: list[str] = []
        for page in pages:
            hints = page.meta.get("api_hints") or []
            for hint in hints:
                absolute = urljoin(page.url, hint) if hint.startswith("/") else hint
                if absolute not in api_hints:
                    api_hints.append(absolute)
        ctx.store("api_hints", api_hints)
        report.metrics["api_hints"] = api_hints[:40]

        # structured test records for the discovery phase
        report.add_test(
            suite="discovery",
            name="Page discovery",
            status="passed" if pages else "failed",
            expected_result="Reachable pages discovered",
            actual_result=f"{len(pages)} page(s) crawled to depth {self.max_depth}",
            target_url=root,
        )
        report.add_test(
            suite="discovery",
            name="Technology identification",
            status="passed" if technologies else "skipped",
            expected_result="Technologies fingerprinted",
            actual_result=", ".join(str(t["name"]) for t in technologies[:12]) or "No signatures matched",
            target_url=root,
            details={"technologies": technologies[:20]},
        )
        report.add_test(
            suite="discovery",
            name="Form and control inventory",
            status="passed",
            expected_result="Forms/buttons/inputs enumerated",
            actual_result=f"{forms_total} forms, {buttons_total} buttons, {inputs_total} inputs",
            target_url=root,
        )
        if broken:
            report.add_test(
                suite="discovery",
                name="Broken link detection",
                status="failed",
                expected_result="No broken internal links",
                actual_result=f"{len(broken)} broken URL(s)",
                target_url=broken[0]["url"],
                details={"broken": broken[:25]},
            )
        if payment_providers:
            report.add_observation(
                "Payment integrations",
                "Detected: " + ", ".join(str(p["provider"]) for p in payment_providers),
            )

        if unreachable:
            report.add_observation(
                "Unreachable URLs",
                f"{len(unreachable)} URL(s) could not be reached due to network errors (not counted as broken links)",
            )
        report.summary = (
            f"Crawled {len(pages)} page(s); detected {len(technologies)} technologies; "
            f"{forms_total} forms, {len(login_pages)} login and {len(checkout_pages)} checkout page(s)"
        )
        report.duration_seconds = time.perf_counter() - started
        ctx.store("discovery_metrics", report.metrics)
        return report

    @staticmethod
    def _in_scope(url: str, scope: str) -> bool:
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            return False
        return host == scope
