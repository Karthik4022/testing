"""Configuration-level authentication observations (JWT, exposed auth docs, default creds hints).

IMPORTANT: these checks are *passive/observational*. We never attempt login
brute force, never submit credentials that were not explicitly supplied by the
operator, and never parse real tokens beyond structural analysis of tokens found
in publicly served pages.
"""

from __future__ import annotations

import base64
import json
import re

from engines.common.types import Finding, PageSnapshot, TestCaseRecord

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
DOC_PATHS = ["swagger.json", "openapi.json", "api-docs", "swagger/v1/swagger.json", ".well-known/security.txt"]


def decode_jwt_header(token: str) -> dict | None:
    try:
        header_b64 = token.split(".")[0]
        padded = header_b64 + "=" * (-len(header_b64) % 4)
        return json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, json.JSONDecodeError):
        return None


def check_jwt_configuration(snapshots: list[PageSnapshot]) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    tokens_seen: list[tuple[str, str]] = []  # (url, token)
    for snapshot in snapshots:
        blobs = [snapshot.html or "", snapshot.meta.get("inline_scripts_sample") or ""]
        for blob in blobs:
            for match in JWT_RE.finditer(blob):
                token = match.group(0)
                if all(token != t for _, t in tokens_seen):
                    tokens_seen.append((snapshot.url, token))

    tests: list[TestCaseRecord] = []
    if not tokens_seen:
        tests.append(
            TestCaseRecord(
                engine="security",
                suite="jwt",
                name="JWT configuration analysis",
                status="skipped",
                expected_result="No weak JWT usage",
                actual_result="No JWTs found in public page content",
            )
        )
        return findings, tests

    for url, token in tokens_seen[:5]:
        header = decode_jwt_header(token)
        if not header:
            continue
        alg = str(header.get("alg", "")).lower()
        if alg == "none":
            findings.append(
                Finding(
                    name="JWT using 'none' algorithm",
                    slug="jwt-alg-none",
                    severity="critical",
                    affected_url=url,
                    description="A JWT declares alg=none, allowing forgery if the server accepts unsigned tokens.",
                    evidence=f"JWT header: {header}",
                    cwe="CWE-347",
                    owasp_category="A04:2025 Cryptographic Failures",
                    detection_method="passive JWT decoding",
                    confidence=0.6,
                    validation_status="potential",
                    reproduction_steps="Decode the JWT header and observe alg=none. A forged token must be rejected server-side.",
                    remediation="Reject alg=none; enforce a fixed algorithm allowlist server-side.",
                    tags=["jwt", "auth"],
                )
            )
        elif alg in {"hs256"}:
            findings.append(
                Finding(
                    name="JWT uses HMAC algorithm (HS256)",
                    slug="jwt-hs256",
                    severity="informational",
                    affected_url=url,
                    description=(
                        "HMAC-signed tokens are acceptable if a strong secret is used and the algorithm is pinned; "
                        "verify that 'none'/RS/HS confusion attacks are blocked."
                    ),
                    evidence=f"JWT header: {header}",
                    cwe="CWE-347",
                    owasp_category="A07:2025 Authentication Failures",
                    detection_method="passive JWT decoding",
                    confidence=0.5,
                    validation_status="informational",
                    reproduction_steps="Decode the JWT header.",
                    remediation="Pin the accepted algorithm server-side and rotate signing secrets.",
                    tags=["jwt"],
                )
            )
        tests.append(
            TestCaseRecord(
                engine="security",
                suite="jwt",
                name="JWT configuration analysis",
                status="failed" if alg == "none" else "passed",
                expected_result="Strong, pinned signing algorithm",
                actual_result=f"alg={alg or 'unknown'}, typ={header.get('typ')}",
                target_url=url,
            )
        )
    return findings, tests


def check_auth_docs(target_url: str, docs_results: dict[str, object]) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    exposed: list[str] = []
    for path, result in docs_results.items():
        status = getattr(result, "status_code", None)
        text = getattr(result, "text", "") or ""
        if status != 200:
            continue
        if path.endswith(("swagger.json", "openapi.json")) and '"paths"' in text:
            exposed.append(path)
        elif path == "api-docs" and ("swagger" in text.lower() or "openapi" in text.lower()):
            exposed.append(path)
    if exposed:
        findings.append(
            Finding(
                name="API specification publicly exposed",
                slug="exposed-api-specification",
                severity="informational",
                affected_url=f"{target_url.rsplit('/', 1)[0]}/{exposed[0]}" if target_url.endswith("/") else target_url,
                description=(
                    "An OpenAPI/Swagger specification is publicly readable. This can assist attackers and should "
                    "be restricted to trusted networks in production."
                ),
                evidence="Publicly reachable: " + ", ".join(exposed),
                cwe="CWE-200",
                owasp_category="A05:2025 Security Misconfiguration",
                detection_method="path probe",
                confidence=0.85,
                reproduction_steps="Request the documented API specification path.",
                remediation="Require authentication for API documentation, or publish only sanitized specs.",
                tags=["api", "disclosure"],
            )
        )
    return findings, [
        TestCaseRecord(
            engine="security",
            suite="api-docs",
            name="API documentation exposure",
            status="passed" if not exposed else "failed",
            expected_result="API docs not anonymous (or intentionally public)",
            actual_result=", ".join(exposed) if exposed else "No public OpenAPI specification found",
            target_url=target_url,
        )
    ]
