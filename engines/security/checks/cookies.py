"""Cookie attribute analysis (Secure, HttpOnly, SameSite, scope)."""

from __future__ import annotations

from engines.common.types import Finding, PageSnapshot, TestCaseRecord


def _parse_set_cookie(raw: str) -> dict[str, str | bool]:
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    if not parts:
        return {}
    name_value = parts[0]
    name = name_value.split("=", 1)[0].strip()
    attrs: dict[str, str | bool] = {"name": name, "raw": raw}
    for attr in parts[1:]:
        key, _, value = attr.partition("=")
        attrs[key.strip().lower()] = value.strip() if value else True
    return attrs


def check_cookies(snapshots: list[PageSnapshot]) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    seen: dict[str, dict] = {}
    for snapshot in snapshots:
        raw_cookie = snapshot.headers.get("set-cookie")
        if not raw_cookie:
            continue
        # multiple Set-Cookie headers are joined by the transport
        for raw in _split_combined(raw_cookie):
            parsed = _parse_set_cookie(raw)
            name = str(parsed.get("name") or "")
            if not name or name in seen:
                continue
            parsed["url"] = snapshot.url
            parsed["https"] = snapshot.url.startswith("https://")
            seen[name] = parsed

    if not seen:
        return findings, [
            TestCaseRecord(
                engine="security",
                suite="cookies",
                name="Cookie security attributes",
                status="skipped",
                expected_result="Session cookies hardened",
                actual_result="No Set-Cookie headers observed on crawled pages",
            )
        ]

    problems: list[str] = []
    for name, attrs in seen.items():
        url = str(attrs["url"])
        is_https = bool(attrs["https"])
        if not attrs.get("secure") and is_https:
            problems.append(f"{name}: missing Secure")
            findings.append(
                Finding(
                    name="Cookie without Secure flag",
                    slug="cookie-missing-secure",
                    severity="medium",
                    affected_url=url,
                    parameter=name,
                    description="The cookie can be transmitted over unencrypted HTTP, exposing it to interception.",
                    evidence=f"Set-Cookie: {attrs['raw'][:300]}",
                    cwe="CWE-614",
                    owasp_category="A02:2025 Cryptographic Failures",
                    detection_method="passive cookie analysis",
                    confidence=0.95,
                    reproduction_steps=f"1. Load {url}\n2. Inspect the '{name}' cookie - no Secure attribute",
                    remediation="Add the Secure attribute to all cookies.",
                    tags=["cookies"],
                )
            )
        if not attrs.get("httponly"):
            problems.append(f"{name}: missing HttpOnly")
            findings.append(
                Finding(
                    name="Cookie without HttpOnly flag",
                    slug="cookie-missing-httponly",
                    severity="medium",
                    affected_url=url,
                    parameter=name,
                    description="The cookie is readable by JavaScript, so XSS can steal it.",
                    evidence=f"Set-Cookie: {attrs['raw'][:300]}",
                    cwe="CWE-1004",
                    owasp_category="A02:2025 Cryptographic Failures",
                    detection_method="passive cookie analysis",
                    confidence=0.95,
                    reproduction_steps=f"1. Load {url}\n2. Inspect the '{name}' cookie - no HttpOnly attribute",
                    remediation="Add the HttpOnly attribute to session cookies.",
                    tags=["cookies"],
                )
            )
        samesite = str(attrs.get("samesite", "")).lower()
        if samesite not in {"lax", "strict"}:
            problems.append(f"{name}: SameSite={samesite or 'unset'}")
            findings.append(
                Finding(
                    name="Cookie without explicit SameSite protection",
                    slug="cookie-missing-samesite",
                    severity="low",
                    affected_url=url,
                    parameter=name,
                    description="Without SameSite=Lax/Strict the cookie may be sent on cross-site requests (CSRF risk).",
                    evidence=f"Set-Cookie: {attrs['raw'][:300]}",
                    cwe="CWE-1275",
                    owasp_category="A01:2025 Broken Access Control",
                    detection_method="passive cookie analysis",
                    confidence=0.9,
                    reproduction_steps=f"Inspect the '{name}' cookie SameSite attribute.",
                    remediation="Set SameSite=Lax (or Strict for sensitive cookies).",
                    tags=["cookies", "csrf"],
                )
            )
        if samesite == "none" and not attrs.get("secure"):
            findings.append(
                Finding(
                    name="SameSite=None cookie without Secure",
                    slug="cookie-samesite-none-insecure",
                    severity="high",
                    affected_url=url,
                    parameter=name,
                    description="Browsers reject SameSite=None cookies that lack Secure, and without Secure they travel in the clear.",
                    evidence=f"Set-Cookie: {attrs['raw'][:300]}",
                    cwe="CWE-614",
                    owasp_category="A02:2025 Cryptographic Failures",
                    detection_method="passive cookie analysis",
                    confidence=0.9,
                    reproduction_steps=f"Inspect the '{name}' cookie attributes.",
                    remediation="Use SameSite=Lax/Strict, or add Secure when SameSite=None is required.",
                    tags=["cookies"],
                )
            )

    tests = [
        TestCaseRecord(
            engine="security",
            suite="cookies",
            name="Cookie security attributes",
            status="passed" if not problems else "failed",
            expected_result="All cookies set Secure, HttpOnly and SameSite=Lax/Strict",
            actual_result=(
                f"{len(seen)} cookie(s) inspected; issues: " + "; ".join(problems[:6])
                if problems
                else f"{len(seen)} cookie(s) inspected, all hardened"
            ),
            details={"cookies": {k: {kk: vv for kk, vv in v.items() if kk != "raw"} for k, v in seen.items()}},
        )
    ]
    return findings, tests


def _split_combined(raw: str) -> list[str]:
    # transports join repeated Set-Cookie headers with ", " which is ambiguous;
    # split on ", " only when followed by a token that looks like 'Name='
    import re

    parts = re.split(r",\s*(?=[A-Za-z0-9_\-\.]+=)", raw)
    return [p for p in parts if p.strip()]
