"""HTTP security header analysis (OWASP A05:2025 Security Misconfiguration)."""

from __future__ import annotations

from engines.common.types import Finding, PageSnapshot, TestCaseRecord

SECURITY_HEADERS: dict[str, dict[str, str]] = {
    "content-security-policy": {
        "name": "Missing Content-Security-Policy",
        "severity": "medium",
        "remediation": (
            "Deploy a Content-Security-Policy that restricts script sources (avoid 'unsafe-inline'), "
            "e.g. default-src 'self'; script-src 'self' https://trusted.cdn; object-src 'none'."
        ),
        "desc": "No CSP is set, removing the primary browser-side mitigation against XSS and injection.",
        "cwe": "CWE-693",
    },
    "strict-transport-security": {
        "name": "Missing Strict-Transport-Security (HSTS)",
        "severity": "medium",
        "remediation": "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS.",
        "desc": "HSTS is absent, allowing protocol downgrade and cookie hijacking over plain HTTP.",
        "cwe": "CWE-319",
    },
    "x-content-type-options": {
        "name": "Missing X-Content-Type-Options",
        "severity": "low",
        "remediation": "Send 'X-Content-Type-Options: nosniff' on all responses.",
        "desc": "MIME sniffing can let attackers execute uploaded content as script.",
        "cwe": "CWE-693",
    },
    "x-frame-options": {
        "name": "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
        "severity": "medium",
        "remediation": "Send 'X-Frame-Options: DENY' or CSP 'frame-ancestors 'none''.",
        "desc": "The page can be framed by third parties, enabling clickjacking.",
        "cwe": "CWE-1021",
    },
    "referrer-policy": {
        "name": "Missing Referrer-Policy",
        "severity": "low",
        "remediation": "Send 'Referrer-Policy: strict-origin-when-cross-origin' (or stricter).",
        "desc": "Referrer leakage can expose internal URLs and tokens to third parties.",
        "cwe": "CWE-200",
    },
    "permissions-policy": {
        "name": "Missing Permissions-Policy",
        "severity": "informational",
        "remediation": "Restrict powerful browser APIs, e.g. 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.",
        "desc": "Powerful browser features are not restricted for embedded/third-party content.",
        "cwe": "CWE-693",
    },
}

HSTS_WEAK_MAX_AGE = 15_552_000  # 180 days


def check_security_headers(snapshot: PageSnapshot) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    tests: list[TestCaseRecord] = []
    headers = {k.lower(): v for k, v in snapshot.headers.items()}
    csp = headers.get("content-security-policy", "") or headers.get("content-security-policy-report-only", "")
    present = {name: name in headers for name in SECURITY_HEADERS}
    # frame protection can be satisfied by CSP frame-ancestors
    if "frame-ancestors" in csp:
        present["x-frame-options"] = True

    missing = [name for name, ok in present.items() if not ok]
    tests.append(
        TestCaseRecord(
            engine="security",
            suite="headers",
            name="Security header presence",
            status="passed" if not missing else "failed",
            expected_result="All recommended security headers present",
            actual_result="Missing: " + ", ".join(missing) if missing else "All recommended headers present",
            target_url=snapshot.url,
            details={"present": present, "headers_seen": sorted(headers.keys())},
            priority="high" if "content-security-policy" in missing else "medium",
        )
    )
    for name in missing:
        spec = SECURITY_HEADERS[name]
        findings.append(
            Finding(
                name=spec["name"],
                slug=f"missing-{name}",
                severity=spec["severity"],  # type: ignore[arg-type]
                affected_url=snapshot.url,
                description=spec["desc"],
                evidence=f"Response headers for {snapshot.url} (HTTP {snapshot.status_code}) do not include '{name}'.",
                cwe=spec["cwe"],
                owasp_category="A05:2025 Security Misconfiguration",
                detection_method="passive header analysis",
                confidence=0.97,
                validation_status="confirmed",
                reproduction_steps=f"1. Request {snapshot.url}\n2. Inspect response headers\n3. Observe '{name}' is absent",
                remediation=spec["remediation"],
                references=["https://owasp.org/www-project-secure-headers/"],
                tags=["headers", "misconfiguration"],
            )
        )

    # header sanity checks
    if csp:
        issues = []
        if "unsafe-inline" in csp:
            issues.append("allows 'unsafe-inline'")
        if "unsafe-eval" in csp:
            issues.append("allows 'unsafe-eval'")
        if "*" in csp.replace("'self'", ""):
            issues.append("uses wildcard sources")
        if "http:" in csp:
            issues.append("allows plain-HTTP sources")
        if issues:
            findings.append(
                Finding(
                    name="Weak Content-Security-Policy",
                    slug="weak-csp",
                    severity="medium" if "unsafe-inline" in csp or "uses wildcard sources" in issues else "low",
                    affected_url=snapshot.url,
                    description="The CSP is present but contains directives that weaken XSS protection.",
                    evidence=f"CSP: {csp[:400]}\nIssues: {', '.join(issues)}",
                    cwe="CWE-693",
                    owasp_category="A05:2025 Security Misconfiguration",
                    detection_method="passive header analysis",
                    confidence=0.9,
                    reproduction_steps="Inspect the Content-Security-Policy response header.",
                    remediation="Remove 'unsafe-inline'/'unsafe-eval', wildcards and http: sources; use nonces or hashes.",
                    tags=["headers", "csp"],
                )
            )

    hsts = headers.get("strict-transport-security", "")
    if hsts:
        max_age = 0
        for part in hsts.split(";"):
            part = part.strip()
            if part.lower().startswith("max-age="):
                try:
                    max_age = int(part.split("=", 1)[1])
                except ValueError:
                    max_age = 0
        if max_age < HSTS_WEAK_MAX_AGE:
            findings.append(
                Finding(
                    name="Short HSTS max-age",
                    slug="short-hsts-max-age",
                    severity="low",
                    affected_url=snapshot.url,
                    description="HSTS is enabled but the max-age is shorter than 180 days, reducing protection.",
                    evidence=f"Strict-Transport-Security: {hsts}",
                    cwe="CWE-319",
                    owasp_category="A05:2025 Security Misconfiguration",
                    detection_method="passive header analysis",
                    confidence=0.92,
                    reproduction_steps="Inspect the Strict-Transport-Security header.",
                    remediation="Use max-age of at least 15552000 seconds (6 months), ideally 1 year.",
                    tags=["headers", "hsts"],
                )
            )

    powered = headers.get("x-powered-by")
    if powered:
        findings.append(
            Finding(
                name="Technology disclosure via X-Powered-By",
                slug="x-powered-by-disclosure",
                severity="informational",
                affected_url=snapshot.url,
                description="The X-Powered-By header reveals server-side technology and possibly version details.",
                evidence=f"X-Powered-By: {powered}",
                cwe="CWE-200",
                owasp_category="A05:2025 Security Misconfiguration",
                detection_method="passive header analysis",
                confidence=0.95,
                reproduction_steps="Inspect response headers for technology identifiers.",
                remediation="Remove the X-Powered-By header (e.g. 'app.disable(\"x-powered-by\")' in Express, "
                "'expose_php = Off' in PHP).",
                tags=["headers", "disclosure"],
            )
        )
    server = headers.get("server", "")
    if server and any(ch.isdigit() for ch in server):
        findings.append(
            Finding(
                name="Server version disclosure",
                slug="server-version-disclosure",
                severity="informational",
                affected_url=snapshot.url,
                description="The Server header exposes an exact software version.",
                evidence=f"Server: {server}",
                cwe="CWE-200",
                owasp_category="A05:2025 Security Misconfiguration",
                detection_method="passive header analysis",
                confidence=0.9,
                reproduction_steps="Inspect the Server response header.",
                remediation="Configure the server to omit version details (server_tokens off / ServerTokens Prod).",
                tags=["headers", "disclosure"],
            )
        )
    return findings, tests
