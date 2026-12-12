"""Controlled, non-destructive active injection probes.

Design constraints (requirement 8 / 18):
* only run when the scan has explicit authorization *and* active testing enabled,
* only on same-origin GET endpoints that already respond with HTTP 200,
* unique random canaries so a reflected marker can be traced to *our* probe,
* no destructive payloads (no DROP/DELETE/UPDATE, no stacked statements),
* full payload/output is covered by the deterministic engines; the ML/DL layers
  only *prioritise* candidates and never confirm a finding alone.

Detection logic deliberately minimises false positives:
* SQLi  -> requires a *differential* response change between a quoted/unbalanced
           probe and a benign control string (error or behaviour difference),
* XSS   -> requires the exact canary token to be reflected in an executable context,
* LFI/path traversal -> requires an internal-file signature in the response.
"""

from __future__ import annotations

import random
import re
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from engines.common.types import Finding, HttpResult, TestCaseRecord

SQL_ERROR_SIGNATURES = [
    re.compile(r"SQL syntax.*?MySQL", re.I),
    re.compile(r"Warning.*?\Wmysqli?_", re.I),
    re.compile(r"PostgreSQL.*?ERROR", re.I),
    re.compile(r"ORA-\d{5}", re.I),
    re.compile(r"Microsoft OLE DB Provider for SQL Server", re.I),
    re.compile(r"Unclosed quotation mark after the character string", re.I),
    re.compile(r"SQLITE_ERROR|sqlite3\.OperationalError", re.I),
    re.compile(r"syntax error at or near", re.I),
    re.compile(r"quoted string not properly terminated", re.I),
    re.compile(r"unrecognized token:\s*['\"]", re.I),                    # sqlite3.OperationalError
    re.compile(r"unterminated quoted string", re.I),
    re.compile(r"(?:near|at) ['\"][^'\"]{0,40}['\"]:\s*syntax error", re.I),
    re.compile(r"You have an error in your SQL syntax", re.I),
    re.compile(r"java\.sql\.SQLSyntaxErrorException|SQLSyntaxErrorException", re.I),
    re.compile(r"psycopg2?\.[\w.]*SyntaxError|sqlalchemy\.exc\.ProgrammingError", re.I),
    re.compile(r"SQLSTATE\[[0-9A-Z]{5}\]", re.I),
    re.compile(r"(?:pg_query\(\)|PostgreSQL query failed)", re.I),
    re.compile(r"ODBC SQL Server Driver", re.I),
    re.compile(r"\bSQL\s+error\b", re.I),
    re.compile(r"\bSQL\b[^.\n]{0,24}\bsyntax\s+error", re.I),
    re.compile(r"\bsyntax\s+error\b[^.\n]{0,40}\b(?:SQL|query|statement)\b", re.I),
]

FILE_SIGNATURES = [
    re.compile(r"root:x?:0:0:"),                 # /etc/passwd
    re.compile(r"\[boot loader\]", re.I),         # boot.ini
    re.compile(r"<title>Index of /", re.I),
    re.compile(r"\[versions\]", re.I),            # win.ini
]

XSS_CONTEXT_PATTERNS = [
    re.compile(r"<script[^>]*>\s*alert\('(?P<canary>SNTLXSS[0-9a-f]+)'\)", re.I),
    re.compile(r"onerror\s*=\s*[\"']?alert\('(?P<canary>SNTLXSS[0-9a-f]+)'\)", re.I),
    re.compile(r"<img[^>]+alert\('(?P<canary>SNTLXSS[0-9a-f]+)'\)", re.I),
]

MAX_PARAMS_PER_URL = 6


def _with_param(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    qs = dict(parse_qsl(parts.query, keep_blank_values=True))
    qs[param] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(qs), ""))


def candidate_parameters(url: str) -> list[str]:
    parts = urlsplit(url)
    params = [name for name, _ in parse_qsl(parts.query, keep_blank_values=True) if name]
    if not params:
        # fall back to conventional parameters for GET endpoints
        params = ["q", "id", "search", "page"]
    return params[:MAX_PARAMS_PER_URL]


def sql_injection_probes(target_url: str) -> dict[tuple[str, str], str]:
    probes: dict[tuple[str, str], str] = {}
    for param in candidate_parameters(target_url):
        probes[(param, "control")] = _with_param(target_url, param, "sentinel" + str(random.randint(1000, 9999)))
        probes[(param, "quote")] = _with_param(target_url, param, "sentinel'")
        probes[(param, "balanced")] = _with_param(target_url, param, "sentinel''")
        probes[(param, "numeric")] = _with_param(target_url, param, "-1 OR 1=1")
    return probes


def xss_probes(target_url: str) -> dict[tuple[str, str], str]:
    probes: dict[tuple[str, str], str] = {}
    for param in candidate_parameters(target_url):
        canary = "SNTLXSS" + secrets.token_hex(4)
        payload = f"<script>alert('{canary}')</script>"
        probes[(param, canary)] = _with_param(target_url, param, payload)
    return probes


def traversal_probes(target_url: str) -> dict[tuple[str, str], str]:
    probes: dict[tuple[str, str], str] = {}
    for param in candidate_parameters(target_url):
        probes[(param, "passwd")] = _with_param(target_url, param, "../../../../../../../../etc/passwd")
        probes[(param, "boot")] = _with_param(target_url, param, "..\\..\\..\\..\\windows\\win.ini")
    return probes


def evaluate_sql_injection(
    target_url: str, results: dict[tuple[str, str], HttpResult]
) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    params = {param for param, _ in results}
    vulnerable: list[str] = []
    quote_mark = "sentinel'"
    for param in params:
        control = results.get((param, "control"))
        quote = results.get((param, "quote"))
        balanced = results.get((param, "balanced"))
        if not control or not quote or control.error or quote.error:
            continue
        if control.status_code is None or quote.status_code is None:
            continue
        # signal 1: SQL error text appears only with the unbalanced quote
        quote_error = next((p.pattern for p in SQL_ERROR_SIGNATURES if p.search(quote.text or "")), None)
        control_error = next((p.pattern for p in SQL_ERROR_SIGNATURES if p.search(control.text or "")), None)
        evidence_bits = []
        confidence = 0.0
        if quote_error and not control_error:
            evidence_bits.append(f"payload '{quote.url}' -> SQL error signature /{quote_error}/")
            confidence = 0.85
        # signal 2: status/behaviour change (500 vs 200) only on the unbalanced quote
        if balanced and balanced.status_code is not None:
            if (
                quote.status_code in (500, 502, 503)
                and control.status_code < 400
                and balanced.status_code < 400
            ):
                evidence_bits.append(
                    f"control HTTP {control.status_code}, quote' HTTP {quote.status_code}, quote'' HTTP {balanced.status_code}"
                )
                confidence = max(confidence, 0.7)
        # signal 3: content-length/content differential - the quoted probe changes the
        # rendered payload versus both the benign control *and* the balanced quote,
        # which indicates the parameter alters query semantics rather than echoing bytes.
        if not evidence_bits and balanced is not None and not balanced.error:
            control_len = len(control.text or "")
            quote_len = len(quote.text or "")
            balanced_len = len(balanced.text or "")
            if control_len and abs(quote_len - control_len) > max(24, 0.01 * control_len):
                differs_from_balanced = abs(quote_len - balanced_len) > max(24, 0.01 * balanced_len)
                quote_has_markup = bool(re.search(r"(?i)(syntax|error|warning|exception|traceback|fatal)", quote.text or ""))
                control_clean = not re.search(r"(?i)(syntax|error|warning|exception|traceback|fatal)", control.text or "")
                if differs_from_balanced and (quote_has_markup or control_clean):
                    evidence_bits.append(
                        f"response body changed: control {control_len}B, quote' {quote_len}B, quote'' {balanced_len}B"
                    )
                    confidence = max(confidence, 0.55)
        if not evidence_bits:
            continue
        vulnerable.append(param)
        findings.append(
            Finding(
                name="SQL injection (candidate)",
                slug="sql-injection",
                severity="high",
                affected_url=target_url,
                parameter=param,
                description=(
                    "A malformed SQL string in this parameter changes server behaviour compared with a benign "
                    "control string, indicating user input reaches a SQL statement unsafely."
                ),
                evidence="\n".join(evidence_bits)[:1500],
                cwe="CWE-89",
                owasp_category="A03:2025 Injection",
                detection_method="differential active probe",
                confidence=confidence,
                validation_notes=(
                    "Deterministic differential probe (not ML). Confirmed only if the replay in the validation "
                    "engine reproduces the behavioural change."
                ),
                validation_status="potential",
                reproduction_steps=(
                    f"1. Request {_with_param(target_url, param, 'sentinel')} (benign control)\n"
                    f"2. Request {_with_param(target_url, param, quote_mark)}\n"
                    "3. Compare status/error output - the quote changes behaviour."
                ),
                remediation="Use parameterised queries / prepared statements with bound parameters.",
                references=["https://owasp.org/Top10/A03_2025-Injection/"],
                tags=["injection", "sqli", "active"],
            )
        )
    tests = [
        TestCaseRecord(
            engine="security",
            suite="injection",
            name="SQL injection probe (differential)",
            status="passed" if not vulnerable else "failed",
            expected_result="No behavioural change to SQL metacharacters",
            actual_result=(
                f"Candidate parameters: {', '.join(vulnerable)}"
                if vulnerable
                else f"{len(results)} probes across {len(params)} parameter(s) showed no SQL error differential"
            ),
            target_url=target_url,
            details={"parameters_tested": sorted(params)},
            priority="high",
        )
    ]
    return findings, tests


def evaluate_xss(
    target_url: str, results: dict[tuple[str, str], HttpResult]
) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    vulnerable: list[str] = []
    reflected_but_encoded: list[str] = []
    for (param, canary), result in results.items():
        if result.error or not result.text:
            continue
        executable = None
        for pattern in XSS_CONTEXT_PATTERNS:
            match = pattern.search(result.text)
            if match and match.group("canary") == canary:
                executable = match.group(0)
                break
        if executable:
            vulnerable.append(param)
            findings.append(
                Finding(
                    name="Reflected cross-site scripting (XSS)",
                    slug="reflected-xss",
                    severity="high",
                    affected_url=result.url,
                    parameter=param,
                    description=(
                        "The injected script payload is reflected into the response in an executable context, "
                        "allowing arbitrary JavaScript execution in victims' browsers."
                    ),
                    evidence=f"Payload reflected verbatim:\n{executable[:400]}",
                    cwe="CWE-79",
                    owasp_category="A03:2025 Injection",
                    detection_method="active reflected-canary probe",
                    confidence=0.92,
                    validation_status="potential",
                    reproduction_steps=(
                        f"1. Open {result.url}\n2. Observe the injected <script> payload present unencoded."
                    ),
                    remediation=(
                        "Context-aware output encoding, a strict Content-Security-Policy, and input validation."
                    ),
                    references=["https://owasp.org/Top10/A03_2025-Injection/"],
                    tags=["injection", "xss", "active"],
                )
            )
        elif canary in (result.text or ""):
            reflected_but_encoded.append(param)
    tests = [
        TestCaseRecord(
            engine="security",
            suite="injection",
            name="Reflected XSS probe",
            status="passed" if not vulnerable else "failed",
            expected_result="Injected script is encoded or rejected",
            actual_result=(
                f"Executable reflection in: {', '.join(sorted(set(vulnerable)))}"
                if vulnerable
                else (
                    f"Payload reflected but HTML-encoded in: {', '.join(sorted(set(reflected_but_encoded)))}"
                    if reflected_but_encoded
                    else f"{len(results)} probes showed no executable reflection"
                )
            ),
            target_url=target_url,
            details={"probes": len(results), "encoded_reflections": sorted(set(reflected_but_encoded))},
            priority="high",
        )
    ]
    return findings, tests


def evaluate_traversal(
    target_url: str, results: dict[tuple[str, str], HttpResult]
) -> tuple[list[Finding], list[TestCaseRecord]]:
    findings: list[Finding] = []
    vulnerable: list[str] = []
    for (param, label), result in results.items():
        if result.error or not result.text:
            continue
        match = next((p for p in FILE_SIGNATURES if p.search(result.text)), None)
        if not match:
            continue
        vulnerable.append(param)
        findings.append(
            Finding(
                name="Path traversal / local file inclusion",
                slug="path-traversal",
                severity="high",
                affected_url=result.url,
                parameter=param,
                description="Traversal sequences in this parameter cause internal file contents to be returned.",
                evidence=f"Sequence {label} returned a protected-file signature /{match.pattern}/",
                cwe="CWE-22",
                owasp_category="A03:2025 Injection",
                detection_method="active traversal probe",
                confidence=0.8,
                validation_status="potential",
                reproduction_steps=f"1. Request {result.url}\n2. Observe internal file content in the response.",
                remediation="Resolve and validate file paths against an allowlisted base directory; never trust path input.",
                tags=["traversal", "active"],
            )
        )
    tests = [
        TestCaseRecord(
            engine="security",
            suite="injection",
            name="Path traversal probe",
            status="passed" if not vulnerable else "failed",
            expected_result="Traversal sequences do not expose files",
            actual_result=f"Exposed via: {', '.join(vulnerable)}" if vulnerable else "No file signatures returned",
            target_url=target_url,
            priority="high",
        )
    ]
    return findings, tests
