"""CORS policy and information-disclosure checks."""

from __future__ import annotations

import re

from engines.common.redaction import redact_text
from engines.common.types import Finding, HttpResult, PageSnapshot, TestCaseRecord

# Non-invasive probe origin used for the OPTIONS preflight check.
PROBE_ORIGIN = "https://sentinel-probe.example"

SECRET_PATTERNS_FOR_PAGES = [
    ("API key", re.compile(r"(?i)api[_-]?key\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private key block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Database connection string", re.compile(r"(?i)(mysql|postgres|mongodb(?:\+srv)?)://[^:\s]+:[^@\s]+@")),
    ("Internal IP address", re.compile(r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])")),
]

STACK_TRACE_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"at [\w.$]+\([\w.]+\.java:\d+\)"),
    re.compile(r"(?i)panic: runtime error"),
    re.compile(r"(?i)stack trace:"),
    re.compile(r"SQLSTATE\[\d+\]"),
    re.compile(r"(?i)You have an error in your SQL syntax"),
    re.compile(r"Warning: (mysql_|pg_|oci_)\w+\(\)"),
    re.compile(r"Unhandled Exception|NullReferenceException|Fatal error:"),
]

# (path, severity, description, validator-kind). Safe GET probes for files that
# should never be publicly served.
SENSITIVE_FILES: list[tuple[str, str, str, str]] = [
    (".env", "critical", "Environment file exposed (may contain credentials)", "env"),
    (".git/config", "high", "Git repository metadata exposed", "git"),
    ("server-status", "medium", "Apache server-status page exposed", "status"),
    ("actuator/env", "high", "Spring Boot actuator environment exposed", "json"),
    ("phpinfo.php", "medium", "phpinfo() page exposed", "php"),
    ("db.sql", "critical", "SQL dump exposed", "sql"),
    ("swagger-ui.html", "informational", "Swagger UI publicly reachable", "swagger"),
]


def analyze_cors(
    target_url: str, options_result: HttpResult | None, get_headers: dict[str, str]
) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    headers = {**(options_result.headers if options_result else {}), **get_headers}
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "")
    methods = headers.get("access-control-allow-methods", "")

    tests = []
    if not acao and not (options_result and options_result.status_code):
        tests.append(
            TestCaseRecord(
                engine="security",
                suite="cors",
                name="CORS policy",
                status="skipped",
                expected_result="Restrictive CORS policy",
                actual_result="No CORS headers observed and preflight probe unavailable",
                target_url=target_url,
            )
        )
        return findings, tests

    problematic = False
    if acao.strip() == "*" and acac.lower() == "true":
        problematic = True
        findings.append(
            Finding(
                name="CORS wildcard with credentials",
                slug="cors-wildcard-with-credentials",
                severity="high",
                affected_url=target_url,
                description="Access-Control-Allow-Origin '*' combined with credentials lets any site read authenticated responses.",
                evidence=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                cwe="CWE-942",
                owasp_category="A01:2025 Broken Access Control",
                detection_method="OPTIONS preflight probe",
                confidence=0.95,
                reproduction_steps=f"Send OPTIONS {target_url} with Origin: {PROBE_ORIGIN} and inspect CORS headers.",
                remediation="Never combine '*' with credentials; reflect only trusted origins from an allowlist.",
                tags=["cors"],
            )
        )
    elif acao.strip() == "*":
        problematic = True
        findings.append(
            Finding(
                name="Permissive CORS policy (wildcard origin)",
                slug="cors-wildcard-origin",
                severity="low",
                affected_url=target_url,
                description="Any origin may read cross-origin responses. Risky for authenticated or sensitive APIs.",
                evidence=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Methods: {methods}",
                cwe="CWE-942",
                owasp_category="A01:2025 Broken Access Control",
                detection_method="OPTIONS preflight probe",
                confidence=0.85,
                reproduction_steps=f"Send OPTIONS {target_url} with Origin: {PROBE_ORIGIN}.",
                remediation="Restrict Access-Control-Allow-Origin to known front-end origins.",
                tags=["cors"],
            )
        )
    elif acao and acao.strip() == PROBE_ORIGIN:
        problematic = True
        findings.append(
            Finding(
                name="CORS reflects arbitrary Origin",
                slug="cors-origin-reflection",
                severity="high",
                affected_url=target_url,
                description="The server reflects whichever Origin is supplied. With credentials enabled this enables data theft.",
                evidence=f"Request Origin: {PROBE_ORIGIN}\nResponse Access-Control-Allow-Origin: {acao}",
                cwe="CWE-942",
                owasp_category="A01:2025 Broken Access Control",
                detection_method="OPTIONS preflight probe",
                confidence=0.95,
                reproduction_steps=f"Send OPTIONS {target_url} with Origin: {PROBE_ORIGIN}.",
                remediation="Validate Origin against an explicit allowlist before reflecting it.",
                tags=["cors"],
            )
        )
    tests.append(
        TestCaseRecord(
            engine="security",
            suite="cors",
            name="CORS policy",
            status="passed" if not problematic else "failed",
            expected_result="CORS restricted to trusted origins",
            actual_result=(
                f"ACAO='{acao}' ACAC='{acac}'"
                if acao
                else "No permissive CORS headers returned for a foreign Origin"
            ),
            target_url=target_url,
            details={"allow_origin": acao, "allow_credentials": acac, "allow_methods": methods},
        )
    )
    return findings, tests


def check_information_disclosure(
    target_url: str, snapshots: list[PageSnapshot]
) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    tests: list[TestCaseRecord] = []
    secrets_found: list[str] = []
    stack_traces: list[str] = []
    comments_leak: list[str] = []

    for snapshot in snapshots:
        body = snapshot.html or ""
        if not body:
            continue
        for label, pattern in SECRET_PATTERNS_FOR_PAGES:
            match = pattern.search(body)
            if match and label not in secrets_found:
                secrets_found.append(label)
                findings.append(
                    Finding(
                        name=f"Potential secret disclosure in page content ({label})",
                        slug=f"secret-disclosure-{label.lower().replace(' ', '-')}",
                        severity="high"
                        if label in {"AWS access key", "Private key block", "Database connection string"}
                        else "medium",
                        affected_url=snapshot.url,
                        description="Content matching a secret pattern was found in publicly served HTML/JavaScript.",
                        evidence=redact_text(f"Match: {match.group(0)[:120]}", max_length=400) or "",
                        cwe="CWE-200",
                        owasp_category="A02:2025 Cryptographic Failures",
                        detection_method="pattern scanning",
                        confidence=0.7,
                        reproduction_steps=f"Fetch {snapshot.url} and search for the reported pattern.",
                        remediation="Remove secrets from client-side code; rotate any exposed credential.",
                        tags=["disclosure", "secrets"],
                    )
                )
        for pattern in STACK_TRACE_PATTERNS:
            match = pattern.search(body)
            if match:
                snippet = body[max(0, match.start() - 80) : match.start() + 240]
                stack_traces.append(redact_text(snippet, 400) or "")
                break
        for comment in re.findall(r"<!--(.*?)-->", body, re.S):
            if (
                re.search(r"(?i)todo|fixme|password|secret|internal|debug|api[_-]?key", comment)
                and len(comment) < 500
            ):
                comments_leak.append(comment.strip()[:200])

    if stack_traces:
        findings.append(
            Finding(
                name="Stack trace / error details exposed",
                slug="stack-trace-disclosure",
                severity="medium",
                affected_url=snapshots[0].url if snapshots else target_url,
                description="Detailed error traces are returned to users, aiding attackers with implementation knowledge.",
                evidence="\n---\n".join(stack_traces[:3]),
                cwe="CWE-209",
                owasp_category="A10:2025 Mishandling of Exceptional Conditions",
                detection_method="pattern scanning",
                confidence=0.75,
                reproduction_steps="Trigger an application error and inspect the response body for stack traces.",
                remediation="Return generic error pages; log details server-side only.",
                tags=["disclosure", "errors"],
            )
        )
    if comments_leak:
        findings.append(
            Finding(
                name="Sensitive information in HTML comments",
                slug="html-comment-disclosure",
                severity="low",
                affected_url=snapshots[0].url if snapshots else target_url,
                description="HTML comments contain development notes or sensitive words.",
                evidence="\n---\n".join(comments_leak[:5]),
                cwe="CWE-200",
                owasp_category="A05:2025 Security Misconfiguration",
                detection_method="pattern scanning",
                confidence=0.65,
                reproduction_steps="View page source and inspect HTML comments.",
                remediation="Strip comments from production builds.",
                tags=["disclosure"],
            )
        )

    status = "passed" if not (secrets_found or stack_traces or comments_leak) else "failed"
    tests.append(
        TestCaseRecord(
            engine="security",
            suite="disclosure",
            name="Information disclosure scan",
            status=status,
            expected_result="No secrets, stack traces or sensitive comments in public content",
            actual_result=(
                f"secrets={len(secrets_found)} traces={len(stack_traces)} comments={len(comments_leak)}"
                if status == "failed"
                else "No disclosure patterns found"
            ),
            target_url=snapshots[0].url if snapshots else target_url,
        )
    )
    return findings, tests


def check_sensitive_files(
    results: dict[str, tuple[HttpResult, tuple[str, str, str, str]]]
) -> tuple[list[Finding], list[TestCaseRecord]]:
    """Evaluate results of the safe GET probes for well-known sensitive files."""
    findings: list[Finding] = []
    exposed: list[str] = []
    for path, (result, spec) in results.items():
        severity, description, kind = spec[1], spec[2], spec[3]
        if result.error or result.status_code != 200:
            continue
        body = (result.text or "")[:4000]
        if not body:
            continue
        confirmed = False
        evidence = f"GET /{path} -> HTTP 200 ({len(result.text or '')} bytes)"
        if kind == "env":
            confirmed = "=" in body and not re.search(r"<html", body, re.I)
        elif kind == "git":
            confirmed = "[core]" in body or "repositoryformatversion" in body
        elif kind == "status":
            confirmed = "Server Status" in body
        elif kind == "json":
            confirmed = "propertySources" in body or "activeProfiles" in body
        elif kind == "php":
            confirmed = "phpinfo()" in body or "PHP Version" in body
        elif kind == "sql":
            confirmed = bool(re.search(r"(?i)(INSERT INTO|CREATE TABLE|-- MySQL dump)", body))
        elif kind == "swagger":
            confirmed = "swagger" in body.lower()
        if not confirmed:
            continue
        exposed.append(path)
        findings.append(
            Finding(
                name=f"Exposed sensitive resource: /{path}",
                slug=f"exposed-{path.replace('/', '-').replace('.', '-')}",
                severity=severity,  # type: ignore[arg-type]
                affected_url=result.final_url or result.url,
                description=description + ". The file was retrieved anonymously with HTTP 200.",
                evidence=redact_text(evidence + "\n" + body[:300], 500) or evidence,
                cwe="CWE-538",
                owasp_category="A05:2025 Security Misconfiguration",
                detection_method="passive retrieval of public path",
                confidence=0.95,
                reproduction_steps=f"1. GET {result.url}\n2. Observe HTTP 200 with sensitive content.",
                remediation=f"Remove /{path} from the web root and block direct access.",
                tags=["exposure"],
            )
        )
    tests = [
        TestCaseRecord(
            engine="security",
            suite="exposure",
            name="Sensitive file exposure",
            status="passed" if not exposed else "failed",
            expected_result="No sensitive files publicly served",
            actual_result=(
                f"Exposed: {', '.join(exposed)}" if exposed else f"{len(results)} paths probed, none exposed"
            ),
            details={"probed": list(results.keys())},
        )
    ]
    return findings, tests
