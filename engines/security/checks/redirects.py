"""Open-redirect detection using a reserved, non-resolving canary host.

We probe common redirect parameters with a URL pointing at
``sentinel-open-redirect.invalid`` (RFC 2606 reserved TLD - never resolvable).
If the server issues a redirect whose Location points to that host, the app is
reflecting user input into redirects: an open redirect. No external system is
contacted, nothing is destroyed, and the check is idempotent.
"""

from __future__ import annotations

from urllib.parse import quote, urlsplit

from engines.common.types import Finding, HttpResult, TestCaseRecord

CANARY_HOST = "sentinel-open-redirect.invalid"
REDIRECT_PARAMS = ["next", "url", "redirect", "redirect_uri", "return", "returnTo", "continue", "dest", "target"]


def redirect_checks(
    target_url: str, results: dict[str, HttpResult]
) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    confirmed: list[str] = []
    for param, result in results.items():
        if result.error or result.status_code is None:
            continue
        if result.status_code not in (301, 302, 303, 307, 308):
            continue
        location = result.headers.get("location", "")
        if CANARY_HOST in location:
            confirmed.append(param)
            findings.append(
                Finding(
                    name="Open redirect",
                    slug="open-redirect",
                    severity="medium",
                    affected_url=result.url,
                    parameter=param,
                    description=(
                        "The application redirects to a user-controlled host. Attackers can abuse trusted "
                        "links for phishing and token theft."
                    ),
                    evidence=f"GET {result.url}\nHTTP {result.status_code}\nLocation: {location}",
                    cwe="CWE-601",
                    owasp_category="A01:2025 Broken Access Control",
                    detection_method="active canary redirect probe",
                    confidence=0.95,
                    reproduction_steps=(
                        f"1. Request {result.url} (parameter '{param}' set to the canary URL)\n"
                        f"2. Observe a redirect to {CANARY_HOST}"
                    ),
                    remediation=(
                        "Resolve redirect targets against an allowlist of internal paths; never redirect to "
                        "absolute user-supplied URLs."
                    ),
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
                    tags=["redirect", "active"],
                )
            )
    tests = [
        TestCaseRecord(
            engine="security",
            suite="redirects",
            name="Open redirect check",
            status="passed" if not confirmed else "failed",
            expected_result="Redirect parameters do not honour arbitrary external hosts",
            actual_result=(
                f"Vulnerable parameters: {', '.join(confirmed)}"
                if confirmed
                else f"{len(results)} redirect parameter probes rejected the canary host"
            ),
            target_url=target_url,
            details={"canary": CANARY_HOST, "params_tested": list(results.keys())},
        )
    ]
    return findings, tests


def canary_url() -> str:
    return f"https://{CANARY_HOST}/sentinel"


def build_redirect_probe_urls(target_url: str) -> dict[str, str]:
    """Return {param: url}. Each URL sets one redirect parameter to the canary."""
    parts = urlsplit(target_url)
    base = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
    probes: dict[str, str] = {}
    for param in REDIRECT_PARAMS:
        sep = "&" if parts.query else "?"
        query = f"{parts.query}{sep}{param}={quote(canary_url(), safe='')}" if parts.query else f"{param}={quote(canary_url(), safe='')}"
        probes[param] = f"{base}?{query}"
    return probes
