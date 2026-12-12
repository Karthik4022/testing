"""Vulnerability Validation Engine.

Purpose: eliminate false positives and *earn* the "confirmed" label.

Rules enforced here (requirement 8/9 - deterministic engines are authoritative):
* A finding is CONFIRMED only when a deterministic, reproducible observation
  exists (observed header absence, observed file content, reproduced probe).
* Algorithmic/probabilistic sources (ML, DL, heuristics) start at POTENTIAL and
  are re-verified by replaying the deterministic check where possible.
* Informational observations remain INFORMATIONAL.
* Anything that cannot be re-verified keeps its lower status and gets a note.
* Per (slug, url, parameter) duplicates are merged and confidence-boosted when
  multiple independent engines agree (never above 0.99).
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import replace

from backend.app.core.logging_config import get_logger
from engines.common.context import EngineContext
from engines.common.types import EngineReport, Finding

logger = get_logger(__name__)

# Findings whose confirmation requires only the already-observed response.
SELF_EVIDENT = {
    "missing-content-security-policy", "missing-strict-transport-security", "missing-x-content-type-options",
    "missing-x-frame-options", "missing-referrer-policy", "missing-permissions-policy",
    "weak-csp", "short-hsts-max-age", "x-powered-by-disclosure", "server-version-disclosure",
    "cookie-missing-secure", "cookie-missing-httponly", "cookie-missing-samesite",
    "cookie-samesite-none-insecure", "no-https", "mixed-content", "tls-certificate-error",
    "deprecated-tls-version", "expired-certificate", "certificate-expiring",
    "cors-wildcard-with-credentials", "cors-wildcard-origin", "cors-origin-reflection",
    "exposed-api-specification", "stack-trace-disclosure", "html-comment-disclosure",
    "trace-enabled", "excessive-http-methods", "missing-viewport-meta",
    "broken-internal-link", "mobile-horizontal-overflow", "payment-checkout-http",
    "exposed-env", "exposed-git-config", "exposed-db-sql", "exposed-server-status",
    "exposed-actuator-env", "exposed-phpinfo-php", "exposed-swagger-ui-html",
    "api-error-disclosure", "slow-api-endpoint", "slow-ttfb", "heavy-page-weight",
    "perf-compression-enabled-gzip-brotli", "perf-cache-control-policy", "perf-http2-or-http3",
    "dependency-vulnerability",
}

# Findings that require replay-based verification.
REPLAY_VERIFIABLE = {
    "open-redirect": "redirect",
    "reflected-xss": "xss",
    "sql-injection": "sqli",
    "path-traversal": "traversal",
}

ML_ASSISTED = {"sql-injection", "reflected-xss", "path-traversal", "open-redirect", "cors-wildcard-with-credentials", "missing-csrf-token", "dead-buttons"}


class ValidationEngine:
    name = "validation"

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx

    async def run(self, findings: list[Finding] | None = None) -> EngineReport:
        report = EngineReport(engine=self.name)
        started = time.perf_counter()
        ctx = self.ctx
        findings = findings if findings is not None else ctx.recall("security_findings", []) or []
        # include findings produced by other engines (frontend, accessibility, payment, performance)
        for key in ("frontend_findings", "accessibility_findings", "payment_findings", "performance_findings", "backend_findings"):
            findings.extend(ctx.recall(key, []) or [])

        await ctx.progress("Validation: re-verifying candidates", 0.1, self.name)
        merged = self._merge(list(findings))
        report.metrics["input_findings"] = len(findings)
        report.metrics["after_dedup"] = len(merged)

        validated: list[Finding] = []
        stats = {"confirmed": 0, "potential": 0, "informational": 0, "false_positive": 0, "upgraded": 0, "downgraded": 0}
        for index, finding in enumerate(merged):
            await ctx.checkpoint()
            if index % 5 == 0:
                await ctx.progress(
                    f"Validation: {index + 1}/{len(merged)} findings", 0.1 + 0.8 * index / max(1, len(merged)), self.name
                )
            original_status = finding.validation_status
            finding = await self._validate_one(finding)
            if finding.validation_status == "confirmed" and original_status != "confirmed":
                stats["upgraded"] += 1
            if finding.validation_status in {"false_positive", "potential"} and original_status == "confirmed":
                stats["downgraded"] += 1
            stats[finding.validation_status] = stats.get(finding.validation_status, 0) + 1
            validated.append(finding)

        # apply ML triage (advisory, recorded but never changing status)
        self._attach_ml_signals(validated)

        report.metrics["validation_stats"] = stats
        report.metrics["false_positive_rate"] = (
            round(stats.get("false_positive", 0) / len(validated), 4) if validated else 0.0
        )
        for finding in validated:
            report.add_test(
                suite="validation",
                name=f"Validation: {finding.name}",
                status="passed" if finding.validation_status in {"confirmed", "informational"} else "skipped",
                expected_result=f"Reproducible evidence for {finding.slug}",
                actual_result=f"{finding.validation_status} (confidence {finding.confidence:.2f}) - {finding.validation_notes or ''}"[:220],
                target_url=finding.affected_url,
                details={"status": finding.validation_status, "method": finding.detection_method},
            )
        ctx.store("validated_findings", validated)
        report.summary = (
            f"Validated {len(validated)} finding(s): {stats.get('confirmed', 0)} confirmed, "
            f"{stats.get('potential', 0)} potential, {stats.get('informational', 0)} informational, "
            f"{stats.get('false_positive', 0)} filtered as false positive"
        )
        report.duration_seconds = time.perf_counter() - started
        report.data["findings"] = [self._serialise(f) for f in validated]
        return report

    # ------------------------------------------------------------------ merging
    @staticmethod
    def _merge(findings: list[Finding]) -> list[Finding]:
        merged: dict[str, Finding] = {}
        for finding in findings:
            key = f"{finding.slug}|{finding.affected_url.split('?')[0]}|{finding.parameter or ''}"
            if key in merged:
                existing = merged[key]
                # multiple independent engines agree -> stronger confidence
                existing.confidence = min(0.99, existing.confidence + 0.08)
                if finding.severity in {"critical", "high"} and existing.severity not in {"critical", "high"}:
                    existing.severity = finding.severity
                existing.extra.setdefault("corroborated_by", []).append(finding.engine)
                if finding.evidence and (not existing.evidence or len(finding.evidence) > len(existing.evidence)):
                    existing.evidence = finding.evidence
                continue
            merged[key] = finding
        return sorted(merged.values(), key=lambda f: f.sort_key())

    # ------------------------------------------------------------------ per-finding logic
    async def _validate_one(self, finding: Finding) -> Finding:
        slug = finding.slug
        if slug in SELF_EVIDENT or finding.validation_status == "informational":
            if finding.confidence >= 0.85 or slug in SELF_EVIDENT:
                finding.validation_status = "confirmed" if finding.severity != "informational" else "informational"
                finding.validation_notes = "Evidence observed directly in the live response (deterministic, reproducible)."
            else:
                finding.validation_status = "potential"
                finding.validation_notes = "Evidence observed but confidence below the confirmation threshold."
            return finding
        if slug in REPLAY_VERIFIABLE:
            return await self._replay(finding)
        if slug in ML_ASSISTED:
            finding.validation_notes = "Heuristic candidate; requires manual confirmation with the reproduction steps."
            if finding.validation_status == "confirmed":
                finding.validation_status = "potential"
            return finding
        if finding.severity == "informational":
            finding.validation_status = "informational"
            return finding
        # default: deterministic check where the evidence is a direct observation
        if finding.detection_method and any(
            token in finding.detection_method for token in ("header", "cookie", "form", "pattern", "static", "HTML")
        ):
            finding.validation_status = "confirmed" if finding.confidence >= 0.8 else "potential"
            finding.validation_notes = "Deterministic observation of served content/headers."
        else:
            finding.validation_status = "potential"
        return finding

    async def _replay(self, finding: Finding) -> Finding:
        """Re-request the affected URL and look for the same evidence."""
        url = finding.affected_url
        try:
            if finding.slug == "open-redirect":
                result = await self.ctx.http.get(url, follow_redirects=False)
                location = result.headers.get("location", "")
                if "sentinel-open-redirect.invalid" in location:
                    finding.validation_status = "confirmed"
                    finding.confidence = min(0.99, finding.confidence + 0.05)
                    finding.validation_notes = "Replayed the probe and reproduced the external redirect."
                else:
                    finding.validation_status = "false_positive"
                    finding.validation_notes = "Replay did not reproduce the redirect (state-dependent or fixed)."
                return finding
            if finding.slug == "reflected-xss":
                result = await self.ctx.http.get(url)
                canary = re.search(r"SNTLXSS[0-9a-f]{8}", url)
                if canary and canary.group(0) in (result.text or ""):
                    executable = re.search(
                        rf"<script[^>]*>\s*alert\('{canary.group(0)}'\)", result.text or "", re.I
                    )
                    if executable:
                        finding.validation_status = "confirmed"
                        finding.validation_notes = "Replayed the payload; script context reflection reproduced."
                    else:
                        finding.validation_status = "potential"
                        finding.validation_notes = "Payload reflected but no executable context on replay."
                else:
                    finding.validation_status = "false_positive"
                    finding.validation_notes = "Replay did not reflect the payload."
                return finding
            if finding.slug in {"sql-injection", "path-traversal"}:
                result = await self.ctx.http.get(url)
                if finding.slug == "sql-injection":
                    has_error = re.search(
                        r"(?i)(sql syntax|sqlstate|unclosed quotation|syntax error at or near)", result.text or ""
                    )
                    if has_error:
                        finding.validation_status = "confirmed"
                        finding.validation_notes = "Replayed the quote payload; SQL error reproduced."
                    else:
                        finding.validation_status = "potential"
                        finding.validation_notes = (
                            "Replay did not reproduce the signature: behaviour may be stateful or WAF-filtered. "
                            "Kept as potential for manual review."
                        )
                else:
                    if re.search(r"root:x?:0:0:", result.text or ""):
                        finding.validation_status = "confirmed"
                        finding.validation_notes = "Replayed traversal; file signature reproduced."
                    else:
                        finding.validation_status = "potential"
                        finding.validation_notes = "Replay did not return the file signature; kept as potential."
                return finding
        except Exception as exc:  # noqa: BLE001
            finding.validation_notes = f"Replay failed ({str(exc)[:150]}); status left at potential."
            finding.validation_status = "potential"
        return finding

    # ------------------------------------------------------------------ ML triage (advisory)
    def _attach_ml_signals(self, findings: list[Finding]) -> None:
        if not self.ctx.settings.ai_enabled:
            return
        try:
            from ai.inference.engine import get_inference_engine
            from ai.ml.features import extract_vulnerability_features

            engine = get_inference_engine()
            for finding in findings:
                if finding.severity == "informational":
                    continue
                features = extract_vulnerability_features(
                    url=finding.affected_url,
                    status_code=500 if finding.slug in {"sql-injection", "api-error-disclosure"} else 200,
                    body=finding.evidence or "",
                    headers={},
                    param_count=1 if finding.parameter else 0,
                    reflected_input=finding.slug in {"reflected-xss", "sql-injection"},
                )
                prediction = engine.predict_vulnerability(features)
                if prediction.available and prediction.label != "error":
                    finding.ml_prediction = f"{prediction.label}:{prediction.confidence:.2f}"
                    finding.ml_confidence = prediction.confidence
                    # The ML signal can *order* findings but never promotes status.
                    finding.extra["ml_advisory"] = prediction.to_dict()
                    if prediction.label == "likely_vulnerable" and finding.validation_status == "potential":
                        finding.confidence = min(0.95, finding.confidence + 0.05)
        except Exception as exc:  # noqa: BLE001
            logger.warning("ML triage skipped: %s", exc)

    # ------------------------------------------------------------------ serialisation
    @staticmethod
    def _serialise(finding: Finding) -> dict:
        return {
            "name": finding.name,
            "slug": finding.slug,
            "severity": finding.severity,
            "validation_status": finding.validation_status,
            "confidence": round(finding.confidence, 3),
            "cwe": finding.cwe,
            "owasp_category": finding.owasp_category,
            "affected_url": finding.affected_url,
            "parameter": finding.parameter,
            "description": finding.description,
            "evidence": finding.evidence,
            "detection_method": finding.detection_method,
            "reproduction_steps": finding.reproduction_steps,
            "remediation": finding.remediation,
            "references": finding.references,
            "ml_prediction": finding.ml_prediction,
            "ml_confidence": finding.ml_confidence,
            "validation_notes": finding.validation_notes,
            "tags": finding.tags,
            "engine": finding.engine,
            "also_seen_on": finding.extra.get("also_seen_on", []),
            "corroborated_by": finding.extra.get("corroborated_by", []),
        }
