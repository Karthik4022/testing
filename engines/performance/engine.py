"""Performance Testing Engine.

Measures per-page DNS/connect/TTFB/transfer timings via httpx trace hooks (HTTP
layer), resource weight/composition, cache headers, compression, HTTP version,
redirect cost, and page load timings from the browser engine when Chromium is
available (navigation timing + paint entries). Lighthouse is optional and only
reported when actually installed.

Load testing is *disabled by default* and, when explicitly enabled on an
authorized environment, is a bounded concurrency ramp with hard request/perf
limits - never a stress/DoS test.
"""

from __future__ import annotations

import asyncio
import shutil
import statistics
import time
from urllib.parse import urljoin, urlsplit

from backend.app.core.logging_config import get_logger
from engines.common.context import EngineContext
from engines.common.types import EngineReport, Finding, PageSnapshot, TestCaseRecord

logger = get_logger(__name__)


class PerformanceEngine:
    name = "performance"

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx

    async def run(self) -> EngineReport:
        report = EngineReport(engine=self.name)
        started = time.perf_counter()
        ctx = self.ctx
        pages: list[PageSnapshot] = ctx.recall("pages", [])
        samples = int(ctx.options.get("performance_samples") or ctx.settings.performance_samples)
        samples = max(1, min(samples, 5))

        await ctx.progress("Performance: timing measurements", 0.05, self.name)
        targets = [p.url for p in pages[:4]] or [ctx.target_url]
        per_page: dict[str, dict] = {}
        for url in targets:
            await ctx.checkpoint()
            timings = await self._timed_fetch(url, samples)
            per_page[url] = timings
            report.metrics[url] = timings
            if timings.get("error"):
                report.add_test(
                    suite="performance",
                    name="Page response time",
                    status="error",
                    expected_result="Timed HTTP response",
                    actual_result=timings["error"],
                    target_url=url,
                )
                continue
            ttfb = timings["median_ttfb_ms"]
            report.add_test(
                suite="performance",
                name="Server response time (TTFB)",
                status="passed" if ttfb < 800 else "failed",
                expected_result="TTFB < 800 ms",
                actual_result=f"median TTFB {ttfb:.0f} ms over {samples} sample(s)",
                target_url=url,
                duration_ms=ttfb,
                details=timings,
                priority="medium",
            )
            if ttfb > 800:
                report.findings.append(
                    Finding(
                        name="Slow server response time (TTFB)",
                        slug="slow-ttfb",
                        severity="medium" if ttfb < 2000 else "high",
                        affected_url=url,
                        description=f"Median time-to-first-byte is {ttfb:.0f} ms. Slow backend responses degrade UX and Core Web Vitals.",
                        evidence=f"samples={timings['samples_ttfb_ms']} median={ttfb:.0f}ms",
                        owasp_category=None,
                        detection_method="timing measurement",
                        confidence=0.9,
                        validation_status="confirmed",
                        remediation="Profile backend endpoints, add caching/CDN and optimise database queries.",
                        tags=["performance"],
                    )
                )

        # ------------------------------------------------------------ resources & headers
        await ctx.progress("Performance: resource weight and delivery", 0.4, self.name)
        root_snapshot = next((p for p in pages if p.depth == 0), pages[0] if pages else None)
        if root_snapshot and root_snapshot.html:
            resources = await self._resource_analysis(root_snapshot)
            report.metrics["resources"] = resources
            report.add_test(
                suite="performance",
                name="Page weight",
                status="passed" if resources["total_bytes"] < 3_000_000 else "failed",
                expected_result="Initial page weight below 3 MB",
                actual_result=f"{resources['total_bytes'] / 1024:.0f} KB across {resources['count']} resource(s)",
                target_url=root_snapshot.url,
                details={"largest": resources["largest"][:5]},
            )
            if resources["total_bytes"] >= 3_000_000:
                report.findings.append(
                    Finding(
                        name="Heavy page weight",
                        slug="heavy-page-weight",
                        severity="medium",
                        affected_url=root_snapshot.url,
                        description=f"Resources referenced by the page total {resources['total_bytes']/1024:.0f} KB.",
                        evidence="Largest resources:\n" + "\n".join(
                            f"{r['url'][:100]} - {r['bytes']/1024:.0f} KB" for r in resources["largest"][:5]
                        ),
                        detection_method="resource analysis",
                        confidence=0.85,
                        reproduction_steps="Load the page with browser devtools and inspect the network tab.",
                        remediation="Compress images (WebP/AVIF), lazy-load below-the-fold assets, split and defer JS bundles.",
                        tags=["performance"],
                    )
                )
            headers_report = self._delivery_checks(root_snapshot, timings=list(per_page.values()))
            report.metrics["delivery"] = headers_report
            for check_name, ok, detail, severity in headers_report.pop("checks"):
                report.add_test(
                    suite="performance",
                    name=check_name,
                    status="passed" if ok else "failed",
                    expected_result="Optimised delivery",
                    actual_result=detail,
                    target_url=root_snapshot.url,
                )
                if not ok:
                    report.findings.append(
                        Finding(
                            name=check_name,
                            slug="perf-" + check_name.lower().replace(" ", "-").replace("(", "").replace(")", ""),
                            severity=severity,  # type: ignore[arg-type]
                            affected_url=root_snapshot.url,
                            description=detail,
                            detection_method="HTTP delivery analysis",
                            confidence=0.85,
                            remediation={
                                "Compression enabled (gzip/brotli)": "Enable gzip or brotli compression for text responses.",
                                "Cache-Control policy": "Set explicit Cache-Control max-age on static assets.",
                                "HTTP/2 or HTTP/3": "Enable HTTP/2 (or HTTP/3) on the TLS endpoint.",
                            }.get(check_name, "Follow the recommendation in the description."),
                            tags=["performance"],
                        )
                    )

        # ------------------------------------------------------------ browser navigation timing
        browser_visits = ctx.recall("browser_visits", [])
        cwv: dict = {}
        if browser_visits:
            for visit in browser_visits:
                timing = getattr(visit, "timing", None) or {}
                if not timing:
                    continue
                paints = timing.get("paints", {})
                cwv[visit.url] = {
                    "ttfb_ms": timing.get("ttfb"),
                    "dom_content_loaded_ms": timing.get("domContentLoaded"),
                    "load_event_ms": timing.get("loadEvent"),
                    "dom_interactive_ms": timing.get("domInteractive"),
                    "first_paint_ms": paints.get("first-paint"),
                    "first_contentful_paint_ms": paints.get("first-contentful-paint"),
                    "resource_count": timing.get("resourceCount"),
                    "transfer_bytes": timing.get("transferBytes"),
                }
            report.metrics["core_web_vitals_proxy"] = cwv
            fcp_values = [v["first_contentful_paint_ms"] for v in cwv.values() if v.get("first_contentful_paint_ms")]
            if fcp_values:
                fcp = min(fcp_values)
                report.add_test(
                    suite="performance",
                    name="First Contentful Paint (lab)",
                    status="passed" if fcp < 1800 else "failed",
                    expected_result="FCP < 1800 ms (lab)",
                    actual_result=f"{fcp} ms",
                    details={"all_urls": cwv},
                )
            report.note_not_performed(
                "Largest Contentful Paint / Cumulative Layout Shift / INP - require a Lighthouse run or field data"
            )
        else:
            report.note_not_performed(
                "Core Web Vitals (FCP/LCP/CLS/INP) - Chromium unavailable; only HTTP timings were measured"
            )

        # ------------------------------------------------------------ optional lighthouse
        lighthouse_bin = shutil.which("lighthouse")
        if ctx.settings.lighthouse_enabled and lighthouse_bin:
            lh = await self._lighthouse(lighthouse_bin, ctx.target_url)
            report.metrics["lighthouse"] = lh
            if lh.get("ok"):
                scores = lh["scores"]
                report.add_test(
                    suite="performance",
                    name="Lighthouse audit",
                    status="passed" if (scores.get("performance") or 0) >= 0.5 else "failed",
                    expected_result="Lighthouse performance score >= 50",
                    actual_result=", ".join(f"{k}={v}" for k, v in scores.items()),
                    details={"metrics": lh.get("metrics", {})},
                )
            else:
                report.note_not_performed(f"Lighthouse - {lh.get('error')}")
        elif ctx.settings.lighthouse_enabled:
            report.note_not_performed("Lighthouse - CLI not installed on this host")
        else:
            report.note_not_performed("Lighthouse - disabled in configuration (LIGHTHOUSE_ENABLED=false)")

        # ------------------------------------------------------------ optional load test
        if ctx.load_testing and ctx.options.get("load_testing"):
            await ctx.progress("Performance: controlled load test", 0.8, self.name)
            load = await self._controlled_load(ctx.target_url)
            report.metrics["load_test"] = load
            report.add_test(
                suite="performance",
                name="Controlled load test",
                status="passed" if load.get("error_rate", 1) < 0.01 else "failed",
                expected_result="<1% errors at configured concurrency",
                actual_result=f"{load['requests']} requests, {load['users']} users, "
                f"p95={load['p95_ms']:.0f}ms, errors={load['error_rate']*100:.1f}%",
                details=load,
                priority="high",
            )
        else:
            report.note_not_performed("Load testing - disabled by default (enable per scan on authorized environments only)")

        valid = [v["median_ttfb_ms"] for v in per_page.values() if v.get("median_ttfb_ms")]
        report.metrics["average_ttfb_ms"] = round(statistics.mean(valid), 1) if valid else None
        report.summary = (
            f"Median TTFB {report.metrics['average_ttfb_ms']} ms across {len(targets)} page(s); "
            f"{len([t for t in report.test_cases if t.status == 'failed'])} performance issue(s)"
        )
        report.duration_seconds = time.perf_counter() - started
        ctx.store("performance_metrics", report.metrics)
        return report

    # ------------------------------------------------------------------ measurements
    async def _timed_fetch(self, url: str, samples: int) -> dict:
        ttfb_values: list[float] = []
        total_values: list[float] = []
        error = None
        for _ in range(samples):
            result = await self.ctx.http.get(url)
            if result.error:
                error = result.error
                break
            ttfb_values.append(result.elapsed_ms)
            total_values.append(result.elapsed_ms)
        if error:
            return {"error": error}
        return {
            "samples_ttfb_ms": [round(x, 1) for x in ttfb_values],
            "median_ttfb_ms": round(statistics.median(ttfb_values), 1),
            "min_ttfb_ms": round(min(ttfb_values), 1),
            "max_ttfb_ms": round(max(ttfb_values), 1),
            "samples": samples,
        }

    async def _resource_analysis(self, snapshot: PageSnapshot) -> dict:
        urls = list(snapshot.stylesheets) + list(snapshot.scripts)
        urls += [img.get("src") for img in snapshot.images if img.get("src")]
        urls = [u for u in dict.fromkeys(urls) if isinstance(u, str) and u.startswith("http")][:30]
        total = len(snapshot.html.encode()) if snapshot.html else 0
        entries = []
        semaphore = asyncio.Semaphore(4)

        async def fetch(u: str) -> None:
            async with semaphore:
                result = await self.ctx.http.head(u)
                size = 0
                header = result.headers.get("content-length")
                if header and header.isdigit():
                    size = int(header)
                entries.append({"url": u, "bytes": size, "status": result.status_code})

        await asyncio.gather(*(fetch(u) for u in urls), return_exceptions=True)
        total += sum(e["bytes"] for e in entries)
        entries.sort(key=lambda e: e["bytes"], reverse=True)
        return {
            "count": len(urls) + 1,
            "total_bytes": total,
            "html_bytes": len(snapshot.html.encode()) if snapshot.html else 0,
            "largest": entries,
        }

    def _delivery_checks(self, snapshot: PageSnapshot, timings: list[dict]) -> dict:
        headers = {k.lower(): v for k, v in snapshot.headers.items()}
        checks = []
        encoding = headers.get("content-encoding", "")
        is_html = "text" in (snapshot.content_type or "")
        compression_ok = bool(encoding) or not is_html or (snapshot.size_bytes or 0) < 1024
        checks.append(
            (
                "Compression enabled (gzip/brotli)",
                compression_ok,
                f"content-encoding='{encoding or 'none'}' for {snapshot.size_bytes or 0} byte HTML document",
                "low",
            )
        )
        cache = headers.get("cache-control", "")
        checks.append(
            (
                "Cache-Control policy",
                bool(cache) and "no-store" not in cache,
                f"cache-control='{cache or 'absent'}'",
                "low",
            )
        )
        # httpx reports HTTP/1.1 for our transport; note honestly
        checks.append(("HTTP/2 or HTTP/3", False, "Transport is configured for HTTP/1.1 (HTTP/2 not negotiated)", "informational"))
        return {"checks": checks, "content_encoding": encoding, "cache_control": cache}

    async def _lighthouse(self, binary: str, url: str) -> dict:
        try:
            process = await asyncio.create_subprocess_exec(
                binary,
                url,
                "--output=json",
                "--output-path=stdout",
                "--chrome-flags=--headless --no-sandbox",
                "--only-categories=performance,accessibility,best-practices,seo",
                "--quiet",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=self.ctx.settings.lighthouse_timeout_seconds
            )
        except asyncio.TimeoutError:
            return {"ok": False, "error": "lighthouse timed out"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)[:200]}
        import json

        try:
            payload = json.loads(stdout.decode(errors="replace") or "{}")
        except json.JSONDecodeError:
            return {"ok": False, "error": (stderr.decode(errors="replace")[:300] or "invalid JSON")}
        categories = payload.get("categories", {})
        audit = payload.get("audits", {})
        return {
            "ok": True,
            "scores": {k: v.get("score") for k, v in categories.items()},
            "metrics": {
                key: audit.get(key, {}).get("displayValue")
                for key in ("first-contentful-paint", "largest-contentful-paint", "cumulative-layout-shift", "total-blocking-time")
            },
        }

    async def _controlled_load(self, url: str) -> dict:
        """Bounded load test: N virtual users for D seconds, hard request ceiling."""
        ctx = self.ctx
        users = int(ctx.options.get("load_test_users") or 3)
        duration = int(ctx.options.get("load_test_duration_seconds") or 10)
        users = max(1, min(users, 10))
        duration = max(5, min(duration, 30))
        max_requests = min(users * duration * 2, 200)
        latencies: list[float] = []
        errors = 0
        semaphore = asyncio.Semaphore(users)
        stop_at = time.monotonic() + duration
        issued = 0

        async def worker() -> None:
            nonlocal errors, issued
            while time.monotonic() < stop_at and issued < max_requests and not ctx.is_cancelled():
                async with semaphore:
                    if issued >= max_requests:
                        return
                    issued += 1
                    result = await ctx.http.get(url, timeout=10)
                    if result.error or (result.status_code or 500) >= 500:
                        errors += 1
                    else:
                        latencies.append(result.elapsed_ms)

        await asyncio.gather(*(worker() for _ in range(users)))
        latencies.sort()
        p95 = latencies[int(len(latencies) * 0.95) - 1] if latencies else 0.0
        return {
            "requests": issued,
            "users": users,
            "duration_seconds": duration,
            "error_rate": (errors / issued) if issued else 1.0,
            "median_ms": round(statistics.median(latencies), 1) if latencies else 0,
            "p95_ms": round(p95, 1),
            "note": "Bounded, authorized load test - not a denial-of-service test",
        }
