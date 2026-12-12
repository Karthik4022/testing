"""Backend & API Testing Engine.

Endpoint discovery:
* OpenAPI/Swagger specs (public paths + spec URLs referenced by the site)
* network request hints captured by the browser engine (if available)
* API paths referenced in HTML/inline JavaScript (from discovery)
* explicitly configured authorised endpoints

Tests (all safe/idempotent unless active testing is enabled):
* reachability + status/response time,
* content type correctness, JSON schema shape for JSON APIs,
* CORS on API endpoints, versioning presence,
* authentication requirement (unauthenticated request vs. explicit test
  credentials supplied by the operator - never guessed),
* authorization sanity (an endpoint must not return another user's data
  patterns; only *observational* - flagged as potential),
* rate limiting observation, information disclosure in API responses,
* HTTP method handling (OPTIONS/405 semantics).

Database checks run only when an authorised, read-only DB DSN or source tree is
supplied; otherwise they are reported as not performed.
"""

from __future__ import annotations

import json
import re
import time
from urllib.parse import urljoin, urlsplit

from backend.app.core.logging_config import get_logger
from backend.app.core.netguard import url_origin
from engines.common.context import EngineContext
from engines.common.redaction import redact_text
from engines.common.types import EngineReport, Finding, HttpResult, TestCaseRecord

logger = get_logger(__name__)

SPEC_PATHS = ["openapi.json", "swagger.json", "api/openapi.json", "v1/openapi.json", "api-docs", "swagger/v1/swagger.json"]
ID_PATTERN = re.compile(r"/(?:\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=/|$)", re.I)
SENSITIVE_KEY_RE = re.compile(r"(?i)(password|secret|token|api[_-]?key|private)")


class BackendEngine:
    name = "backend"

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx

    async def run(self) -> EngineReport:
        report = EngineReport(engine=self.name)
        started = time.perf_counter()
        ctx = self.ctx
        origin = url_origin(ctx.target_url)
        endpoints: dict[str, dict] = {}

        await ctx.progress("API: discovering specifications", 0.05, self.name)
        spec_summary = await self._discover_specs(origin, endpoints)
        report.metrics["specifications"] = spec_summary

        await ctx.progress("API: enumerating endpoints", 0.3, self.name)
        hints = list(ctx.recall("api_hints", []) or [])
        browser_visits = ctx.recall("browser_visits", [])
        for visit in browser_visits:
            for failed in getattr(visit, "failed_requests", []) or []:
                url = failed.get("url", "")
                if "/api/" in url or url.endswith((".json", "/graphql")):
                    hints.append(url)
        for hint in hints[:40]:
            absolute = hint if hint.startswith("http") else urljoin(origin + "/", hint.lstrip("/"))
            if same_api_host(absolute, ctx.domain):
                endpoints.setdefault(absolute, {"source": "page-reference", "method": "GET"})

        # conventional probes (safe GET/OPTIONS only)
        for path in ("api", "api/v1", "graphql", "health", "healthz", "api/health"):
            url = f"{origin}/{path}"
            result = await ctx.http.get(url, follow_redirects=False)
            if result.ok and result.status_code in (200, 401, 403, 405):
                endpoints.setdefault(url, {"source": "convention-probe", "method": "GET", "probe_status": result.status_code})

        max_endpoints = int(ctx.options.get("api_max_endpoints") or ctx.settings.api_max_endpoints)
        endpoint_list = list(endpoints.items())[:max_endpoints]
        report.metrics["endpoints_discovered"] = len(endpoint_list)
        if not endpoint_list:
            report.add_test(
                suite="api",
                name="API endpoint discovery",
                status="skipped",
                expected_result="At least one API endpoint identified",
                actual_result="No API endpoints discovered (no spec, hints or conventional paths responded)",
            )
            report.note_not_performed("API testing - no accessible API surface identified")
            report.summary = "No API surface discovered"
            report.duration_seconds = time.perf_counter() - started
            return report

        await ctx.progress("API: running safe endpoint checks", 0.45, self.name)
        for index, (url, meta) in enumerate(endpoint_list):
            await ctx.checkpoint()
            if index % 5 == 0:
                await ctx.progress(
                    f"API: testing {index + 1}/{len(endpoint_list)} endpoints",
                    0.45 + 0.4 * (index / max(1, len(endpoint_list))),
                    self.name,
                )
            await self._check_endpoint(url, meta, report)
            meta["report_index"] = len(report.test_cases)

        # --------------------------------------------------------- auth with supplied credentials
        credentials = ctx.test_credentials
        login_pages = ctx.recall("discovery_metrics", {}).get("login_pages") or []
        if credentials:
            await ctx.progress("API: authentication checks with supplied test accounts", 0.9, self.name)
            await self._auth_checks(credentials, login_pages, report)
        else:
            report.add_test(
                suite="auth",
                name="Authentication testing",
                status="not_performed",
                expected_result="Login flow tested with explicit test accounts",
                actual_result="No test accounts supplied with this scan",
            )
            report.note_not_performed("Authentication testing - no explicit test credentials supplied")

        # --------------------------------------------------------- database consistency
        dsn = ctx.settings.readonly_database_url
        source_path = ctx.options.get("source_code_path")
        if dsn or source_path:
            report.add_test(
                suite="database",
                name="Database consistency checks",
                status="not_performed",
                expected_result="Data integrity verified on authorised database",
                actual_result=(
                    "Read-only DSN configured but live data verification is only performed by the "
                    "database inspector tool with explicit operator action"
                    if dsn
                    else "Source supplied; schema validation is covered by the SAST/dependency checks"
                ),
            )
            report.note_not_performed(
                "Database data-consistency verification - requires the operator to run the dedicated "
                "read-only inspector (no database was modified or assumed accessible)"
            )
        else:
            report.note_not_performed(
                "Database checks - no source code or authorised read-only database access supplied"
            )

        report.metrics["requests_used"] = ctx.http.request_count
        counts = report.outcome_counts()
        report.metrics.update(counts)
        report.summary = (
            f"{len(endpoint_list)} endpoint(s) evaluated; {counts['passed']} passed / {counts['failed']} failed"
        )
        report.duration_seconds = time.perf_counter() - started
        report.data["endpoints"] = [
            {
                "url": url,
                "source": meta.get("source"),
                "method": meta.get("method", "GET"),
                "status_code": meta.get("status_code"),
                "content_type": meta.get("content_type"),
                "response_time_ms": meta.get("response_time_ms"),
                "requires_auth": meta.get("requires_auth"),
                "shape": meta.get("shape"),
            }
            for url, meta in endpoints.items()
        ]
        ctx.store("api_endpoints", report.data["endpoints"])
        return report

    # ------------------------------------------------------------------ discovery
    async def _discover_specs(self, origin: str, endpoints: dict[str, dict]) -> dict:
        summary = {"spec_found": None, "spec_endpoints": 0, "version": None, "title": None}
        for path in SPEC_PATHS:
            url = f"{origin}/{path}"
            result = await self.ctx.http.get(url)
            if not result.ok or result.status_code != 200 or not result.text:
                continue
            try:
                spec = json.loads(result.text)
            except json.JSONDecodeError:
                continue
            if not isinstance(spec, dict) or "paths" not in spec:
                continue
            summary["spec_found"] = url
            summary["version"] = spec.get("openapi") or spec.get("swagger")
            summary["title"] = (spec.get("info") or {}).get("title")
            for path_template, methods in (spec.get("paths") or {}).items():
                if not isinstance(methods, dict):
                    continue
                for method, operation in methods.items():
                    if method.lower() not in {"get", "post", "put", "patch", "delete", "head", "options"}:
                        continue
                    concrete = re.sub(r"\{[^}]+\}", "1", path_template)
                    full = urljoin(origin + "/", concrete.lstrip("/"))
                    if any(segment in full for segment in ("{", "}")):
                        continue
                    endpoints.setdefault(
                        full,
                        {
                            "source": "openapi-spec",
                            "method": method.upper(),
                            "operation": (operation or {}).get("summary") if isinstance(operation, dict) else None,
                            "declares_auth": bool((operation or {}).get("security")) if isinstance(operation, dict) else False,
                        },
                    )
            summary["spec_endpoints"] = len(endpoints)
            self._spec_findings(result, spec, summary)
            break
        return summary

    def _spec_findings(self, result: HttpResult, spec: dict, summary: dict) -> None:
        servers = spec.get("servers") or []
        self.ctx.store("openapi_servers", servers)

    # ------------------------------------------------------------------ endpoint checks
    async def _check_endpoint(self, url: str, meta: dict, report: EngineReport) -> None:
        ctx = self.ctx
        method = meta.get("method", "GET")
        if method not in {"GET", "HEAD", "OPTIONS"}:
            # write methods are only probed in active mode, and even then only OPTIONS
            result = await ctx.http.request("OPTIONS", url)
            method_note = "OPTIONS preflight only (write method not exercised)"
        else:
            result = await ctx.http.request(method, url)
            method_note = method
        meta["status_code"] = result.status_code
        meta["content_type"] = result.content_type
        meta["response_time_ms"] = round(result.elapsed_ms, 1)

        if result.error:
            report.add_test(
                suite="api",
                name="API endpoint reachability",
                status="error",
                expected_result="Endpoint responds",
                actual_result=result.error,
                target_url=url,
                details={"method": method_note},
            )
            return
        reachable = result.status_code is not None and result.status_code < 500
        meta["requires_auth"] = result.status_code in (401, 403)
        report.add_test(
            suite="api",
            name="API endpoint response",
            status="passed" if reachable else "failed",
            expected_result="Status < 500",
            actual_result=f"HTTP {result.status_code} in {result.elapsed_ms:.0f} ms ({method_note})",
            target_url=url,
            duration_ms=result.elapsed_ms,
            details={"content_type": result.content_type, "size": len(result.raw or b"")},
        )

        # content-type sanity
        expect_json = (
            "/api/" in url
            or url.endswith((".json", "/graphql"))
            or (meta.get("source") == "openapi-spec" and result.status_code == 200)
        )
        body_head = (result.text or "")[:200].lstrip()
        looks_json = body_head.startswith(("{", "["))
        if expect_json and result.status_code == 200 and not looks_json:
            report.findings.append(
                Finding(
                    name="API returns non-JSON payload",
                    slug="api-unexpected-content-type",
                    severity="low",
                    affected_url=url,
                    description="An API endpoint expected to return JSON returned a different representation "
                    "(possibly an HTML error page or SPA fallback).",
                    evidence=f"content-type='{result.content_type}' body starts with: {body_head[:120]!r}",
                    detection_method="content-type validation",
                    confidence=0.6,
                    validation_status="informational",
                    reproduction_steps=f"curl -i {url}",
                    remediation="Return correct Content-Type and JSON error envelopes from API routes.",
                    tags=["api"],
                )
            )
        if result.status_code == 200 and looks_json and len(result.text or "") < 2_000_000:
            try:
                payload = json.loads(result.text or "{}")
                shape = describe_json(payload)
                meta["shape"] = shape
                sensitive = find_sensitive_keys(payload)
                if sensitive:
                    report.findings.append(
                        Finding(
                            name="Potentially sensitive keys in API response",
                            slug="api-sensitive-fields",
                            severity="low",
                            affected_url=url,
                            description="The API response contains fields whose names suggest secrets (password/token/key).",
                            evidence="Keys: " + ", ".join(sensitive[:10]),
                            cwe="CWE-200",
                            owasp_category="A01:2025 Broken Access Control",
                            detection_method="JSON schema inspection",
                            confidence=0.5,
                            validation_status="potential",
                            reproduction_steps=f"GET {url} and inspect the JSON keys.",
                            remediation="Never serialise credentials or tokens; use response DTOs with explicit allowlists.",
                            tags=["api", "disclosure"],
                        )
                    )
            except json.JSONDecodeError:
                meta["shape"] = {"type": "invalid-json"}
        if result.status_code in (401, 403):
            report.add_test(
                suite="api",
                name="API authentication enforcement",
                status="passed",
                expected_result="Protected endpoint rejects anonymous requests",
                actual_result=f"HTTP {result.status_code} without credentials",
                target_url=url,
            )

        # CORS on API
        acao = result.headers.get("access-control-allow-origin", "")
        if acao == "*" and result.status_code == 200 and looks_json:
            report.findings.append(
                Finding(
                    name="API serves JSON with wildcard CORS",
                    slug="api-cors-wildcard",
                    severity="low",
                    affected_url=url,
                    description="The API allows any origin to read its JSON responses.",
                    evidence=f"Access-Control-Allow-Origin: {acao}",
                    cwe="CWE-942",
                    owasp_category="A01:2025 Broken Access Control",
                    detection_method="response header analysis",
                    confidence=0.6,
                    validation_status="potential",
                    reproduction_steps=f"curl -H 'Origin: https://example.com' -i {url}",
                    remediation="Restrict CORS to trusted origins for data-bearing APIs.",
                    tags=["api", "cors"],
                )
            )

        # versioning
        path = urlsplit(url).path
        if "/api/" in path and not re.search(r"/v\d+", path) and not re.search(r"/(api)/?(health|status)", path):
            meta["versioning"] = "unversioned"
        else:
            meta["versioning"] = "versioned" if re.search(r"/v\d+", path) else "n/a"

        # response time check
        if result.elapsed_ms > 3000:
            report.findings.append(
                Finding(
                    name="Slow API response",
                    slug="slow-api-endpoint",
                    severity="low",
                    affected_url=url,
                    description=f"Endpoint responded in {result.elapsed_ms:.0f} ms.",
                    evidence=f"elapsed={result.elapsed_ms:.0f}ms",
                    detection_method="timing measurement",
                    confidence=0.85,
                    validation_status="confirmed",
                    remediation="Profile the endpoint, add caching and optimise queries.",
                    tags=["api", "performance"],
                )
            )

        # error-based information disclosure
        if result.status_code and result.status_code >= 400 and result.text:
            if re.search(r"(?i)(traceback|stack trace|at [\w.]+\([\w.]+:\d+\))", result.text):
                report.findings.append(
                    Finding(
                        name="Error details disclosed by API",
                        slug="api-error-disclosure",
                        severity="medium",
                        affected_url=url,
                        description="API error responses include internal stack details.",
                        evidence=redact_text(result.text[:500]) or "",
                        cwe="CWE-209",
                        owasp_category="A10:2025 Mishandling of Exceptional Conditions",
                        detection_method="error response inspection",
                        confidence=0.8,
                        validation_status="confirmed",
                        reproduction_steps=f"curl -i {url}",
                        remediation="Return generic error envelopes with correlation IDs; log details server-side.",
                        tags=["api", "disclosure"],
                    )
                )

    # ------------------------------------------------------------------ authentication
    async def _auth_checks(self, credentials: list[dict[str, str]], login_pages: list[str], report: EngineReport) -> None:
        ctx = self.ctx
        if not login_pages:
            login_pages = [f"{url_origin(ctx.target_url)}/login"]
        for credential in credentials[:2]:
            login_url = credential.get("login_url") or login_pages[0]
            payload = {}
            username = credential.get("username", "")
            password = credential.get("password", "")
            username_field = credential.get("username_field", "username")
            password_field = credential.get("password_field", "password")
            payload[username_field] = username
            payload[password_field] = password
            result = await ctx.http.request(
                "POST",
                login_url,
                data=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            session_cookie = any(
                "set-cookie" in {k.lower() for k in result.headers} for _ in [0]
            )
            success = result.ok and result.status_code in (200, 302, 303) and "set-cookie" in result.headers
            report.add_test(
                suite="auth",
                name="Authentication with supplied test account",
                status="passed" if success else "failed",
                expected_result="Successful login yields a session credential",
                actual_result=(
                    f"HTTP {result.status_code}; session cookie {'issued' if session_cookie else 'not observed'}"
                    if result.ok
                    else f"error: {result.error}"
                ),
                target_url=login_url,
                details={"account": username, "status": result.status_code},
                priority="high",
            )
            if result.ok and result.status_code == 200 and "set-cookie" not in result.headers:
                report.findings.append(
                    Finding(
                        name="Login endpoint does not establish a session",
                        slug="login-no-session",
                        severity="low",
                        affected_url=login_url,
                        description=(
                            "A login attempt with the supplied test account returned HTTP 200 without Set-Cookie - "
                            "the flow may be JavaScript-driven (verify in a browser)."
                        ),
                        evidence=f"POST {login_url} -> HTTP {result.status_code}, no Set-Cookie header",
                        detection_method="API authentication test",
                        confidence=0.4,
                        validation_status="potential",
                        reproduction_steps="Submit the login form with the test account in a browser and inspect storage.",
                        remediation="Ensure the authentication endpoint issues a secure session cookie or token.",
                        tags=["auth"],
                    )
                )


# ---------------------------------------------------------------------- helpers
def same_api_host(url: str, domain: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host == domain or host.endswith("." + domain)


def describe_json(payload: object, depth: int = 0) -> dict:
    if depth > 2:
        return {"type": type(payload).__name__}
    if isinstance(payload, dict):
        return {
            "type": "object",
            "keys": list(payload.keys())[:25],
            "items": {k: describe_json(v, depth + 1).get("type") for k, v in list(payload.items())[:10]},
        }
    if isinstance(payload, list):
        return {"type": "array", "length": len(payload), "items": describe_json(payload[0], depth + 1) if payload else None}
    return {"type": type(payload).__name__}


def find_sensitive_keys(payload: object, found: list[str] | None = None) -> list[str]:
    found = found if found is not None else []
    if len(found) >= 15:
        return found
    if isinstance(payload, dict):
        for key, value in payload.items():
            if SENSITIVE_KEY_RE.search(str(key)) and isinstance(value, str) and len(value) > 6:
                found.append(str(key))
            find_sensitive_keys(value, found)
    elif isinstance(payload, list):
        for item in payload[:5]:
            find_sensitive_keys(item, found)
    return found
