"""CSRF token hygiene and non-destructive rate-limit observation."""

from __future__ import annotations

import re

from engines.common.types import Finding, HttpResult, PageSnapshot, TestCaseRecord

CSRF_FIELD_RE = re.compile(
    r"<input[^>]+name=[\"'](?:_?csrf[_-]?token|_token|csrfmiddlewaretoken|authenticity_token|__RequestVerificationToken)[\"']",
    re.I,
)
STATE_CHANGING_FORM_HINTS = re.compile(r"(?i)(action=[\"'][^\"']*(login|signin|register|checkout|pay|update|delete|admin))")


def check_csrf(snapshots: list[PageSnapshot]) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    risky: list[str] = []
    inspected_forms = 0
    for snapshot in snapshots:
        if not snapshot.html:
            continue
        for form in snapshot.forms:
            method = str(form.get("method", "get")).lower()
            action = str(form.get("action", ""))
            if method not in {"post", "put", "patch", "delete"}:
                continue
            inspected_forms += 1
            needs_token = bool(form.get("has_password")) or bool(STATE_CHANGING_FORM_HINTS.search(f"action='{action}'"))
            if needs_token and not form.get("has_csrf_token"):
                # confirm from raw HTML in case the token is generated client-side
                form_html = snapshot.html or ""
                if form.get("id"):
                    regex = re.compile(rf"<form[^>]*id=[\"']{re.escape(str(form['id']))}[\"'](.*?)</form>", re.I | re.S)
                    match = regex.search(form_html)
                    if match:
                        form_html = match.group(0)
                if CSRF_FIELD_RE.search(form_html):
                    continue
                risky.append(str(form.get("action") or snapshot.url))
                findings.append(
                    Finding(
                        name="State-changing form without anti-CSRF token",
                        slug="missing-csrf-token",
                        severity="medium",
                        affected_url=str(form.get("action") or snapshot.url),
                        description=(
                            "A state-changing form (authentication/payment/update) does not include a CSRF token, "
                            "so cross-site requests may be accepted on behalf of authenticated users."
                        ),
                        evidence=(
                            f"<form method='{method}' action='{action}'> with {len(form.get('fields', []))} fields; "
                            "no CSRF token field found"
                        ),
                        cwe="CWE-352",
                        owasp_category="A01:2025 Broken Access Control",
                        detection_method="passive form analysis",
                        confidence=0.6,
                        validation_status="potential",
                        reproduction_steps=(
                            "1. Inspect the form\n2. Note absence of a synchroniser token / Origin check\n"
                            "3. (Manual) craft a cross-site POST with the user's cookies and verify acceptance"
                        ),
                        remediation=(
                            "Implement synchroniser CSRF tokens or SameSite=Lax cookies plus Origin header validation."
                        ),
                        references=["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
                        tags=["csrf"],
                    )
                )
    tests = [
        TestCaseRecord(
            engine="security",
            suite="csrf",
            name="CSRF token presence",
            status="passed" if not risky else "failed",
            expected_result="State-changing forms carry anti-CSRF tokens",
            actual_result=(
                f"{len(risky)} form(s) without CSRF token"
                if risky
                else f"{inspected_forms} state-changing form(s) inspected; all carry tokens or no such forms found"
            ),
            details={"state_changing_forms": inspected_forms},
        )
    ]
    return findings, tests


def check_rate_limiting(url: str, responses: list[HttpResult], threshold: int = 8) -> tuple[list[Finding], list[TestCaseRecord]]:
    """Observe whether repeated identical requests get throttled. Read-only GETs."""
    usable = [r for r in responses if r.status_code is not None and not r.error]
    if len(usable) < 4:
        return [], [
            TestCaseRecord(
                engine="security",
                suite="rate-limit",
                name="Rate limiting observation",
                status="skipped",
                expected_result="Throttling after repeated requests",
                actual_result=f"Only {len(usable)} usable responses - not enough to judge",
                target_url=url,
            )
        ]
    statuses = [r.status_code for r in usable]
    throttled = [s for s in statuses if s == 429]
    times = [r.elapsed_ms for r in usable]
    slowdown = times[-1] > max(times[0] * 3, times[0] + 500)
    if throttled:
        return [], [
            TestCaseRecord(
                engine="security",
                suite="rate-limit",
                name="Rate limiting observation",
                status="passed",
                expected_result="Throttling after repeated requests",
                actual_result=f"HTTP 429 observed after {statuses.index(429) + 1} requests",
                target_url=url,
                details={"statuses": statuses},
            )
        ]
    finding = Finding(
        name="No rate limiting observed on repeated requests",
        slug="missing-rate-limiting",
        severity="low",
        affected_url=url,
        description=(
            f"{len(usable)} rapid identical requests were served without HTTP 429; authentication and "
            "resource-intensive endpoints may be brute-forced. Only GET was used - no attempt to overwhelm the service."
        ),
        evidence=f"Status sequence: {statuses[:threshold]}\nLatency ms: {[round(t) for t in times[:threshold]]}",
        cwe="CWE-770",
        owasp_category="A07:2025 Authentication Failures",
        detection_method="passive sequential request observation",
        confidence=0.5,
        validation_status="informational",
        reproduction_steps=f"Send {len(usable)} sequential GET requests to {url} and observe no throttling.",
        remediation="Add per-IP/per-account rate limits with exponential backoff on authentication endpoints.",
        tags=["rate-limit"],
    )
    if slowdown:
        finding.validation_status = "false_positive"
        finding.description += " (Response latency increased sharply, suggesting soft throttling exists.)"
    return [finding], [
        TestCaseRecord(
            engine="security",
            suite="rate-limit",
            name="Rate limiting observation",
            status="failed" if finding.validation_status != "false_positive" else "passed",
            expected_result="Throttling after repeated requests",
            actual_result="No HTTP 429 observed" + (" but latency increased" if slowdown else ""),
            target_url=url,
            details={"statuses": statuses, "latencies_ms": [round(t) for t in times]},
        )
    ]


def check_http_methods(url: str, options_result: HttpResult | None, trace_result: HttpResult | None) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    allow = (options_result.headers.get("allow", "") if options_result else "") or ""
    tests: list[TestCaseRecord] = []
    if options_result and options_result.status_code and options_result.status_code < 400:
        risky = [m for m in {x.strip().upper() for x in allow.split(",")} if m in {"TRACE", "DELETE", "PUT", "CONNECT"}]
        if risky:
            findings.append(
                Finding(
                    name="Unnecessary HTTP methods advertised",
                    slug="excessive-http-methods",
                    severity="low",
                    affected_url=url,
                    description="The server advertises potentially dangerous HTTP methods.",
                    evidence=f"OPTIONS Allow: {allow}",
                    cwe="CWE-650",
                    owasp_category="A05:2025 Security Misconfiguration",
                    detection_method="OPTIONS probe",
                    confidence=0.7,
                    reproduction_steps=f"curl -X OPTIONS -i {url}",
                    remediation="Disable unused methods at the web server / framework level.",
                    tags=["methods"],
                )
            )
        tests.append(
            TestCaseRecord(
                engine="security",
                suite="methods",
                name="HTTP methods advertised",
                status="failed" if risky else "passed",
                expected_result="Only required methods (GET/POST/HEAD/OPTIONS)",
                actual_result=f"Allow: {allow or 'not disclosed'}",
                target_url=url,
            )
        )
    if trace_result and trace_result.status_code == 200 and "TRACE" in (trace_result.text or "").upper()[:200]:
        findings.append(
            Finding(
                name="HTTP TRACE method enabled",
                slug="trace-enabled",
                severity="medium",
                affected_url=url,
                description="TRACE reflects requests and can be used in cross-site tracing attacks.",
                evidence=f"TRACE {url} -> HTTP 200, request echoed in body",
                cwe="CWE-693",
                owasp_category="A05:2025 Security Misconfiguration",
                detection_method="TRACE probe",
                confidence=0.9,
                reproduction_steps=f"curl -X TRACE -i {url}",
                remediation="Disable TRACE (TraceEnable Off).",
                tags=["methods"],
            )
        )
        tests.append(
            TestCaseRecord(
                engine="security",
                suite="methods",
                name="TRACE method disabled",
                status="failed",
                expected_result="HTTP 405 for TRACE",
                actual_result="TRACE returned HTTP 200",
                target_url=url,
            )
        )
    return findings, tests
