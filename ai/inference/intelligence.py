"""AI Intelligence aggregation.

Produces the "AI Analysis" section of the report and the dashboard AI page from
real engine data:

* model inventory + metrics (from model metadata files),
* anomaly scores for the requests the scan actually made,
* behaviour sequence verdict,
* error-signature classification of observed error responses,
* risk prioritisation (deterministic severity x confidence x validation) with ML
  as a tie-breaker only,
* similarity grouping of findings by (CWE + tag) so recurring issue classes are
  surfaced, and
* test-case prioritisation for the *next* scan.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import Counter, defaultdict

from backend.app.core.logging_config import get_logger
from engines.common.context import EngineContext
from engines.common.types import EngineReport, Finding

logger = get_logger(__name__)

SEVERITY_WEIGHT = {"critical": 10.0, "high": 6.0, "medium": 3.0, "low": 1.0, "informational": 0.2}
STATUS_WEIGHT = {"confirmed": 1.0, "potential": 0.7, "informational": 0.55, "false_positive": 0.0, "not_tested": 0.3}


class IntelligenceEngine:
    name = "ai"

    def __init__(self, ctx: EngineContext) -> None:
        self.ctx = ctx

    async def run(self, findings: list[Finding] | None = None) -> EngineReport:
        report = EngineReport(engine=self.name)
        started = time.perf_counter()
        ctx = self.ctx
        findings = findings if findings is not None else ctx.recall("validated_findings", []) or []
        if not ctx.settings.ai_enabled:
            report.status = "skipped"
            report.summary = "AI analysis disabled in configuration"
            report.note_not_performed("AI/ML analysis - disabled (AI_ENABLED=false)")
            return report

        await ctx.progress("AI: loading models and scoring scan data", 0.1, self.name)
        try:
            from ai.inference.engine import get_inference_engine

            engine = get_inference_engine()
        except Exception as exc:  # noqa: BLE001
            report.status = "unavailable"
            report.summary = f"ML/DL stack unavailable: {str(exc)[:200]}"
            report.note_not_performed(f"AI analysis - inference stack failed to import: {exc}")
            return report

        status = engine.status()
        report.metrics["model_inventory"] = status
        report.data["models"] = status

        # ------------------------------------------------------- build request feature rows
        request_rows: list[dict[str, float]] = []
        for snapshot in ctx.pages[:20]:
            request_rows.append(
                engine.http_features(
                    method="GET",
                    url=snapshot.url,
                    status_code=snapshot.status_code,
                    body=(snapshot.html or "")[:5000],
                    elapsed_ms=snapshot.elapsed_ms or 0.0,
                    headers=snapshot.headers,
                    time_since_prev=0.4,
                )
            )
        if not request_rows:
            request_rows.append(
                engine.http_features(method="GET", url=ctx.target_url, status_code=200, body="", elapsed_ms=0.0, headers={})
            )

        await ctx.progress("AI: anomaly + behaviour inference", 0.35, self.name)
        anomaly = engine.detect_anomaly(request_rows)
        behaviour = engine.behaviour_sequence(request_rows)
        report.metrics["anomaly"] = anomaly.to_dict()
        report.metrics["behaviour"] = behaviour.to_dict()

        # error signatures from actual error responses
        error_rows = [
            {
                "error_keyword_count": len(re.findall(r"(?i)(error|exception|fatal|warning)", snap.html or "")),
                "sql_signature": 1.0 if re.search(r"(?i)(sql syntax|sqlstate)", snap.html or "") else 0.0,
                "trace_signature": 1.0 if re.search(r"(?i)(traceback|stack trace)", snap.html or "") else 0.0,
                "auth_signature": 1.0 if snap.status_code in (401, 403) else 0.0,
                "validation_signature": 1.0 if snap.status_code in (400, 422) else 0.0,
                "status_code": float(snap.status_code or 0),
                "body_len_log": float(len((snap.html or "").encode()) and __import__("math").log1p(len((snap.html or "").encode()))),
            }
            for snap in ctx.pages
            if (snap.status_code or 0) >= 400
        ][:10]
        error_predictions = [engine.classify_error_signature(row).to_dict() for row in error_rows]
        report.metrics["error_signatures"] = error_predictions

        # ------------------------------------------------------- per-finding ML triage summary
        await ctx.progress("AI: prioritising findings and test scenarios", 0.7, self.name)
        triage = []
        for finding in findings:
            triage.append(
                {
                    "name": finding.name,
                    "slug": finding.slug,
                    "severity": finding.severity,
                    "validation_status": finding.validation_status,
                    "risk_points": round(self._risk_points(finding), 2),
                    "ml_prediction": finding.ml_prediction,
                    "ml_confidence": finding.ml_confidence,
                    "advisory_only": True,
                }
            )
        triage.sort(key=lambda item: item["risk_points"], reverse=True)
        report.metrics["prioritisation"] = triage[:25]

        # ------------------------------------------------------- similarity clustering
        clusters: dict[str, list[str]] = defaultdict(list)
        for finding in findings:
            key = (finding.cwe or "CWE-0") + "|" + ",".join(sorted(finding.tags[:2]))
            clusters[key].append(finding.name)
        similarity = [
            {"cluster": key, "count": len(names), "examples": sorted(set(names))[:4], "digest": hashlib.sha1(key.encode()).hexdigest()[:8]}
            for key, names in sorted(clusters.items(), key=lambda kv: len(kv[1]), reverse=True)
            if len(names) >= 2
        ]
        report.metrics["similarity_clusters"] = similarity[:10]

        # ------------------------------------------------------- next-scan prioritisation
        recommendations = self._test_priorities(findings, ctx)
        report.metrics["test_prioritisation"] = recommendations

        # ------------------------------------------------------- narrative
        report.data["narrative"] = self._narrative(findings, anomaly, behaviour, triage)
        report.metrics["findings_scored"] = len(triage)
        report.summary = (
            f"{status['available_count']}/{status['total_count']} models active; "
            f"anomaly={anomaly.label}; behaviour={behaviour.label}; "
            f"{len(similarity)} recurring issue class(es); {len(recommendations)} recommended next-scan priorities"
        )
        report.duration_seconds = time.perf_counter() - started
        ctx.store("ai_analysis", report.metrics)
        return report

    # ------------------------------------------------------------------ scoring
    @staticmethod
    def _risk_points(finding: Finding) -> float:
        base = SEVERITY_WEIGHT.get(finding.severity, 1.0)
        status = STATUS_WEIGHT.get(finding.validation_status, 0.5)
        points = base * status * (0.5 + finding.confidence / 2)
        if finding.ml_confidence is not None and finding.ml_prediction:
            points *= 0.95 + 0.1 * float(finding.ml_confidence)
        return points

    def _test_priorities(self, findings: list[Finding], ctx: EngineContext) -> list[dict]:
        counts = Counter(f.slug for f in findings)
        priorities = []
        not_performed = []
        for report_key in ("frontend_metrics", "performance_metrics"):
            _ = report_key
        # known gaps from engine reports
        for reason in ctx.recall("not_performed_reasons", []) or []:
            not_performed.append(reason)
        suggestions = {
            "missing-content-security-policy": "Verify XSS exploitation paths manually; CSP absence amplifies reflected payloads.",
            "missing-csrf-token": "Test CSRF with an authorised test account using same-site and cross-site requests.",
            "cors-wildcard-origin": "Confirm whether authenticated endpoints are readable cross-origin.",
            "exposed-api-specification": "Enumerate the documented API with authorised test accounts for BOLA/IDOR.",
            "slow-ttfb": "Profile backend endpoints and enable caching.",
            "broken-internal-link": "Fix link targets; re-scan to confirm.",
        }
        for slug, advice in suggestions.items():
            if counts.get(slug):
                priorities.append({"test": slug, "occurrences": counts[slug], "priority": "high" if slug in {
                    "missing-content-security-policy", "missing-csrf-token", "cors-wildcard-origin"
                } else "medium", "reason": advice})
        if not counts.get("reflected-xss"):
            priorities.append(
                {
                    "test": "active-injection-suite",
                    "occurrences": 0,
                    "priority": "medium",
                    "reason": "No active injection probes have confirmed/denied injection on parameterised endpoints yet.",
                }
            )
        for reason in not_performed[:5]:
            priorities.append({"test": "coverage-gap", "occurrences": 0, "priority": "informational", "reason": reason})
        return priorities[:12]

    @staticmethod
    def _narrative(findings: list[Finding], anomaly, behaviour, triage: list[dict]) -> str:
        confirmed = [f for f in findings if f.validation_status == "confirmed"]
        potential = [f for f in findings if f.validation_status == "potential"]
        top = triage[0] if triage else None
        lines = [
            f"The deterministic engines produced {len(findings)} findings ({len(confirmed)} confirmed, "
            f"{len(potential)} potential). ML/DL models are advisory: they re-order and contextualise these "
            "findings but never create or confirm them.",
            f"Request-anomaly model verdict: {anomaly.label} (score {anomaly.probabilities.get('anomaly_score', 0):.3f} "
            f"vs p95 calibration {anomaly.probabilities.get('threshold_p95', 0):.3f}). "
            "The baseline was trained on synthetic traffic, so treat false positives as expected."
            if anomaly.available
            else "Anomaly model unavailable; anomaly scoring skipped.",
            f"Behaviour sequence model verdict: {behaviour.label} ({behaviour.confidence:.2f} confidence)"
            if behaviour.available
            else "Behaviour sequence model unavailable.",
        ]
        if top:
            lines.append(
                f"Highest prioritised issue: {top['name']} at {top['severity']} severity "
                f"({top['validation_status']}, risk points {top['risk_points']})."
            )
        return "\n".join(lines)
