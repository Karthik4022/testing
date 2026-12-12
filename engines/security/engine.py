"""Security Testing Engine.

Runs passive checks by default (headers, cookies, TLS, CORS, disclosure, CSRF,
JWT, exposed files, auth docs, dependency/SAST evidence) and *opt-in* controlled
active probes (open-redirect canary, differential SQLi, reflected XSS, traversal)
only when the scan has explicit authorization + active testing enabled.

Every finding carries evidence, CWE/OWASP mapping, confidence and a validation
status. Nothing is ever marked "confirmed" from a probabilistic source; the
deterministic validation engine re-checks each candidate afterwards.
"""

from __future__ import annotations

import asyncio
import re
import time
from urllib.parse import urlsplit

from backend.app.core.logging_config import get_logger
from backend.app.core.netguard import url_origin
from engines.common.context import EngineContext
from engines.common.types import EngineReport, PageSnapshot
from engines.security.checks.auth_config import check_auth_docs, check_jwt_configuration
from engines.security.checks.cookies import check_cookies
from engines.security.checks.code_audit import run_bandit, run_pip_audit, run_semgrep
from engines.security.checks.cors_info import (
    PROBE_ORIGIN,
    SENSITIVE_FILES,
    analyze_cors,
    check_information_disclosure,
    check_sensitive_files,
)
from engines.security.checks.csrf_rate import check_csrf, check_http_methods, check_rate_limiting
from engines.security.checks.headers import check_security_headers
from engines.security.checks.injection import (
    evaluate_sql_injection,
    evaluate_traversal,
    evaluate_xss,
    sql_injection_probes,
    traversal_probes,
    xss_probes,
)
from engines.security.checks.redirects import build_redirect_probe_urls, redirect_checks
from engines.security.checks.tls import check_transport, inspect_tls
from engines.security.zap import run_zap_passive

logger = get_logger(__name__)


class SecurityEngine:
    name = "security"

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx
        self.active = bool(ctx.active_testing and ctx.options.get("active_security_testing", ctx.active_testing))

    async def run(self) -> EngineReport:
        report = EngineReport(engine=self.name)
        started = time.perf_counter()
        ctx = self.ctx
        pages: list[PageSnapshot] = ctx.recall("pages", [])
        target = ctx.target_url
        origin = url_origin(target)
        hostname = ctx.domain

        await ctx.progress("Security: analysing headers, cookies and transport", 0.05, self.name)

        # ---------------------------------------------------- header / cookie / TLS
        header_targets = pages[:1] + [p for p in pages[1:3] if p.url.endswith(("/login", "/admin", "/account"))]
        for snapshot in header_targets:
            findings, tests = check_security_headers(snapshot)
            report.findings.extend(findings)
            report.test_cases.extend(tests)
        if len(pages) > 1:
            report.metrics["header_pages_checked"] = [p.url for p in header_targets]
        findings, tests = check_cookies(pages)
        report.findings.extend(findings)
        report.test_cases.extend(tests)

        tls_info = None
        if target.startswith("https://"):
            tls_info = await inspect_tls(hostname)
        findings, tests = check_transport(target, tls_info, pages)
        report.findings.extend(findings)
        report.test_cases.extend(tests)
        report.metrics["tls"] = tls_info

        # ---------------------------------------------------- cors + discovery
        await ctx.progress("Security: CORS policy and information disclosure", 0.25, self.name)
        options_result = await ctx.http.request(
            "OPTIONS", target, headers={"Origin": PROBE_ORIGIN, "Access-Control-Request-Method": "GET"}
        )
        get_headers = pages[0].headers if pages else {}
        findings, tests = analyze_cors(target, options_result, get_headers)
        report.findings.extend(findings)
        report.test_cases.extend(tests)

        findings, tests = check_information_disclosure(target, pages)
        report.findings.extend(findings)
        report.test_cases.extend(tests)

        # ---------------------------------------------------- sensitive files
        await ctx.progress("Security: probing well-known sensitive paths", 0.4, self.name)
        sensitive_results: dict[str, tuple] = {}
        for path, severity, description, kind in SENSITIVE_FILES:
            if self.ctx.is_cancelled():
                break
            result = await ctx.http.get(f"{origin}/{path}")
            sensitive_results[path] = (result, (path, severity, description, kind))
        findings, tests = check_sensitive_files(sensitive_results)  # type: ignore[arg-type]
        report.findings.extend(findings)
        report.test_cases.extend(tests)

        # ---------------------------------------------------- csrf / jwt / docs
        findings, tests = check_csrf(pages)
        report.findings.extend(findings)
        report.test_cases.extend(tests)
        findings, tests = check_jwt_configuration(pages)
        report.findings.extend(findings)
        report.test_cases.extend(tests)
        docs_results = {}
        for path in ("swagger.json", "openapi.json", "api-docs"):
            docs_results[path] = await ctx.http.get(f"{origin}/{path}")
        findings, tests = check_auth_docs(origin, docs_results)  # type: ignore[arg-type]
        report.findings.extend(findings)
        report.test_cases.extend(tests)

        # ---------------------------------------------------- methods + rate limit
        trace_result = await ctx.http.request("TRACE", target)
        findings, tests = check_http_methods(target, options_result, trace_result)
        report.findings.extend(findings)
        report.test_cases.extend(tests)

        await ctx.progress("Security: rate limiting observation", 0.5, self.name)
        repeated = []
        for _ in range(6):
            if self.ctx.is_cancelled():
                break
            repeated.append(await ctx.http.get(target))
        findings, tests = check_rate_limiting(target, repeated)
        for finding in findings:
            finding.engine = self.name
        report.findings.extend(findings)
        report.test_cases.extend(tests)

        # ---------------------------------------------------- active probes
        active_executed = False
        if self.active:
            await ctx.progress("Security: controlled active probes (authorised)", 0.6, self.name)
            probe_targets = self._active_targets(pages, target)
            for probe_url in probe_targets[:3]:
                await ctx.checkpoint()
                # open redirect
                redirect_results = {}
                for param, url in build_redirect_probe_urls(probe_url).items():
                    redirect_results[param] = await ctx.http.get(url)
                findings, tests = redirect_checks(probe_url, redirect_results)
                report.findings.extend(findings)
                report.test_cases.extend(tests)

                # SQLi differential
                sqli_results = {}
                for key, url in sql_injection_probes(probe_url).items():
                    sqli_results[key] = await ctx.http.get(url)
                findings, tests = evaluate_sql_injection(probe_url, sqli_results)
                report.findings.extend(findings)
                report.test_cases.extend(tests)

                # XSS canary
                xss_results = {}
                for key, url in xss_probes(probe_url).items():
                    xss_results[key] = await ctx.http.get(url)
                findings, tests = evaluate_xss(probe_url, xss_results)
                report.findings.extend(findings)
                report.test_cases.extend(tests)

                # traversal
                trav_results = {}
                for key, url in traversal_probes(probe_url).items():
                    trav_results[key] = await ctx.http.get(url)
                findings, tests = evaluate_traversal(probe_url, trav_results)
                report.findings.extend(findings)
                report.test_cases.extend(tests)
                active_executed = True
            report.metrics["active_probe_targets"] = probe_targets[:3]
        else:
            report.note_not_performed(
                "Active injection/redirect probes - requiring explicit authorization and active testing enabled"
            )
            report.add_test(
                suite="injection",
                name="Active injection probes",
                status="not_performed",
                expected_result="Controlled active probes",
                actual_result="Skipped: active testing not enabled for this scan (passive mode only)",
                target_url=target,
            )
        report.metrics["active_testing"] = active_executed

        # ---------------------------------------------------- optional evidence tools
        await ctx.progress("Security: optional SAST / dependency evidence", 0.85, self.name)
        source_path = ctx.options.get("source_code_path")
        requirements_path = ctx.options.get("requirements_path")
        sast_notes = []
        bandit_findings, bandit_tests, bandit_note = await run_bandit(source_path)
        report.findings.extend(bandit_findings)
        report.test_cases.extend(bandit_tests)
        if bandit_note:
            sast_notes.append(bandit_note)
        semgrep_findings, semgrep_tests, semgrep_note = await run_semgrep(source_path)
        report.findings.extend(semgrep_findings)
        report.test_cases.extend(semgrep_tests)
        if semgrep_note:
            sast_notes.append(semgrep_note)
        dep_payload, dep_tests, dep_note = await run_pip_audit(requirements_path)
        report.test_cases.extend(dep_tests)
        if dep_note:
            sast_notes.append(dep_note)
        report.metrics["sast_notes"] = sast_notes
        if dep_payload and isinstance(dep_payload, dict):
            deps = dep_payload.get("dependencies", [])
            vulns = [d for d in deps if d.get("vulns")]
            for dep in vulns[:30]:
                for vuln in dep.get("vulns", [])[:5]:
                    report.add_finding(
                        name=f"Vulnerable dependency: {dep.get('name')} {dep.get('version')} ({vuln.get('id')})",
                        slug="dependency-vulnerability",
                        severity="high" if "RCE" in str(vuln.get("description", "")).upper() else "medium",
                        affected_url=target,
                        description=str(vuln.get("description", ""))[:800],
                        evidence=f"{dep.get('name')}=={dep.get('version')} affected by {vuln.get('id')}: "
                        f"{', '.join(vuln.get('fix_versions', [])) or 'no fix listed'}",
                        owasp_category="A06:2025 Software Supply Chain Failures",
                        detection_method="pip-audit dependency audit",
                        confidence=0.95,
                        validation_status="confirmed",
                        reproduction_steps="Review the advisory and dependency manifest.",
                        remediation=f"Upgrade {dep.get('name')} to a fixed version.",
                        references=[f"https://osv.dev/vulnerability/{vuln.get('id')}"],
                        tags=["dependency"],
                    )
            report.metrics["dependencies_audited"] = len(deps)

        # ---------------------------------------------------- ZAP passive
        zap_findings, zap_tests, zap_meta = await run_zap_passive([p.url for p in pages[:5]] or [target])
        report.findings.extend(zap_findings)
        report.test_cases.extend(zap_tests)
        report.metrics["zap"] = zap_meta
        if not zap_meta.get("configured"):
            report.note_not_performed("OWASP ZAP passive scan - ZAP daemon not configured (ZAP_API_URL)")

        # ---------------------------------------------------- dedupe + summary
        report.findings = self._dedupe(report.findings)
        by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
        for finding in report.findings:
            by_sev[finding.severity] = by_sev.get(finding.severity, 0) + 1
        report.metrics["findings_by_severity"] = by_sev
        report.metrics["findings_total"] = len(report.findings)
        report.metrics["requests_used"] = ctx.http.request_count
        report.summary = (
            f"{len(report.findings)} potential finding(s): "
            + ", ".join(f"{k}={v}" for k, v in by_sev.items() if v)
            + f"; {len(report.test_cases)} check(s) executed"
            if report.findings
            else f"No findings across {len(report.test_cases)} checks (all tested controls passed)"
        )
        report.duration_seconds = time.perf_counter() - started
        ctx.store("security_findings", report.findings)
        return report

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _active_targets(pages: list[PageSnapshot], target: str) -> list[str]:
        """Pick same-origin GET targets with query parameters first."""
        candidates: list[str] = []
        for page in pages:
            if page.status_code and page.status_code < 400 and urlsplit(page.url).query:
                candidates.append(page.url)
        if target not in candidates:
            candidates.append(target)
        return list(dict.fromkeys(candidates))

    @staticmethod
    def _dedupe(findings: list) -> list:
        """Collapse repeated site-level issues into one finding (keeps evidence of first)."""
        seen: dict[str, object] = {}
        output = []
        for finding in findings:
            key = f"{finding.slug}|{finding.parameter or ''}"
            if key in seen:
                other = seen[key]
                if len(other.extra.get("also_seen_on", [])) < 5:  # type: ignore[union-attr]
                    other.extra.setdefault("also_seen_on", []).append(finding.affected_url)  # type: ignore[union-attr]
                continue
            seen[key] = finding
            output.append(finding)
        return output
