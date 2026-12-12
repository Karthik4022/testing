"""Optional SAST / dependency-audit evidence integration.

These tools are *optional evidence sources*; the platform never pretends they
ran. If the binary/module or the required input (source tree / requirements
file) is absent, the check reports ``not_performed`` with the precise reason.
"""

from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path

from engines.common.types import Finding, TestCaseRecord


async def _run(cmd: list[str], cwd: str | None = None, timeout: int = 120) -> tuple[int, str, str]:
    process = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=cwd,
    )
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
        return process.returncode or 0, stdout.decode(errors="replace"), stderr.decode(errors="replace")
    except asyncio.TimeoutError:
        process.kill()
        return -1, "", f"timed out after {timeout}s"


async def run_bandit(source_path: str, timeout: int = 120) -> tuple[list[Finding], list[TestCaseRecord], str | None]:
    if not source_path:
        return [], [
            TestCaseRecord(
                engine="security",
                suite="sast",
                name="Static analysis (Bandit)",
                status="not_performed",
                expected_result="Python source scanned",
                actual_result="No source code supplied with this scan",
            )
        ], "Bandit not run - no authorised source code supplied"
    if not Path(source_path).exists():
        return [], [
            TestCaseRecord(
                engine="security",
                suite="sast",
                name="Static analysis (Bandit)",
                status="not_performed",
                expected_result="Python source scanned",
                actual_result=f"Source path '{source_path}' does not exist",
            )
        ], "Bandit not run - source path missing"
    code, stdout, stderr = await _run(
        ["python", "-m", "bandit", "-r", source_path, "-f", "json", "-q"], timeout=timeout
    )
    if code == -1:
        return [], [
            TestCaseRecord(
                engine="security",
                suite="sast",
                name="Static analysis (Bandit)",
                status="error",
                expected_result="Bandit report",
                actual_result=stderr,
            )
        ], "Bandit timed out"
    try:
        payload = json.loads(stdout or "{}")
    except json.JSONDecodeError:
        return [], [
            TestCaseRecord(
                engine="security",
                suite="sast",
                name="Static analysis (Bandit)",
                status="error",
                expected_result="Bandit JSON report",
                actual_result=(stderr or stdout)[:500],
            )
        ], "Bandit output unreadable"
    findings: list[Finding] = []
    issues = payload.get("results", [])
    severity_map = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    for issue in issues[:60]:
        findings.append(
            Finding(
                name=f"SAST: {issue.get('test_name', 'issue')}",
                slug=f"bandit-{issue.get('test_id', 'unknown')}",
                severity=severity_map.get(str(issue.get("issue_severity", "low")).upper(), "low"),  # type: ignore[arg-type]
                affected_url=f"file://{issue.get('filename')}",
                description=issue.get("issue_text", ""),
                evidence=f"{issue.get('filename')}:{issue.get('line_number')} - {issue.get('code', '')[:400]}",
                cwe=f"CWE-{issue.get('issue_cwe', {}).get('id')}" if issue.get("issue_cwe") else None,
                owasp_category="A06:2025 Software Supply Chain Failures" if "import" in str(issue.get("test_id")) else "A05:2025 Security Misconfiguration",
                detection_method="Bandit SAST",
                confidence=0.8,
                validation_status="potential",
                reproduction_steps=f"Review {issue.get('filename')}:{issue.get('line_number')}",
                remediation=issue.get("more_info", "Review and remediate the reported code pattern."),
                tags=["sast"],
            )
        )
    return findings, [
        TestCaseRecord(
            engine="security",
            suite="sast",
            name="Static analysis (Bandit)",
            status="passed" if not issues else "failed",
            expected_result="No high/medium findings in supplied source",
            actual_result=f"{len(issues)} Bandit issue(s)",
            details={"issues": len(issues)},
        )
    ], None


async def run_semgrep(source_path: str, timeout: int = 120) -> tuple[list[Finding], list[TestCaseRecord], str | None]:
    binary = shutil.which("semgrep")
    if not binary:
        return [], [
            TestCaseRecord(
                engine="security",
                suite="sast",
                name="Static analysis (Semgrep)",
                status="not_performed",
                expected_result="Semgrep scan",
                actual_result="semgrep binary not installed on this host",
            )
        ], "Semgrep not installed"
    if not source_path:
        return [], [
            TestCaseRecord(
                engine="security",
                suite="sast",
                name="Static analysis (Semgrep)",
                status="not_performed",
                expected_result="Semgrep scan",
                actual_result="No source code supplied with this scan",
            )
        ], "Semgrep not run - no authorised source code supplied"
    code, stdout, stderr = await _run(
        [binary, "--config", "auto", "--json", "--quiet", source_path], timeout=timeout
    )
    if code == -1:
        return [], [], "Semgrep timed out"
    try:
        payload = json.loads(stdout or "{}")
    except json.JSONDecodeError:
        return [], [], "Semgrep output unreadable"
    findings = []
    for result in payload.get("results", [])[:60]:
        severity = str(result.get("extra", {}).get("severity", "WARNING")).upper()
        findings.append(
            Finding(
                name=f"Semgrep: {result.get('check_id', 'rule')}",
                slug=f"semgrep-{str(result.get('check_id', 'rule'))[-40:]}",
                severity={"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(severity, "low"),  # type: ignore[arg-type]
                affected_url=f"file://{result.get('path')}",
                description=result.get("extra", {}).get("message", ""),
                evidence=f"{result.get('path')}:{result.get('start', {}).get('line')}",
                owasp_category="A03:2025 Injection" if "injection" in str(result.get("check_id")).lower() else "A05:2025 Security Misconfiguration",
                detection_method="Semgrep SAST",
                confidence=0.75,
                reproduction_steps="Open the referenced file/line and review the rule match.",
                remediation=result.get("extra", {}).get("message", "Address the reported pattern."),
                tags=["sast"],
            )
        )
    return findings, [
        TestCaseRecord(
            engine="security",
            suite="sast",
            name="Static analysis (Semgrep)",
            status="passed" if not findings else "failed",
            expected_result="No Semgrep rule matches",
            actual_result=f"{len(findings)} match(es)",
        )
    ], None


async def run_pip_audit(requirements_path: str | None, timeout: int = 180) -> tuple[dict, list[TestCaseRecord], str | None]:
    from engines.common.tools import _has_module

    if not _has_module("pip_audit"):
        return {}, [
            TestCaseRecord(
                engine="security",
                suite="dependencies",
                name="Dependency vulnerability audit (pip-audit)",
                status="not_performed",
                expected_result="Known vulnerable packages listed",
                actual_result="pip-audit module not installed",
            )
        ], "pip-audit not installed"
    if not requirements_path or not Path(requirements_path).exists():
        return {}, [
            TestCaseRecord(
                engine="security",
                suite="dependencies",
                name="Dependency vulnerability audit (pip-audit)",
                status="not_performed",
                expected_result="Known vulnerable packages listed",
                actual_result="No requirements file supplied with this scan",
            )
        ], "pip-audit not run - no dependency manifest supplied"
    args = ["python", "-m", "pip_audit", "-r", requirements_path, "-f", "json", "--progress-spinner", "off"]
    code, stdout, stderr = await _run(args, timeout=timeout)
    if code == -1:
        return {}, [], "pip-audit timed out"
    try:
        payload = json.loads(stdout or "[]")
    except json.JSONDecodeError:
        return {}, [], "pip-audit output unreadable (offline or resolver error)"
    deps = payload.get("dependencies", []) if isinstance(payload, dict) else payload
    vulnerable = [d for d in deps if d.get("vulns")]
    return payload, [
        TestCaseRecord(
            engine="security",
            suite="dependencies",
            name="Dependency vulnerability audit (pip-audit)",
            status="passed" if not vulnerable else "failed",
            expected_result="No known-vulnerable dependencies",
            actual_result=f"{len(vulnerable)} package(s) with known vulnerabilities" if vulnerable else "All dependencies clean",
            details={"vulnerable": [d.get("name") for d in vulnerable]},
        )
    ], None
