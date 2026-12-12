"""Report Generation Engine: Markdown, JSON, HTML and PDF.

Every number in the report comes from persisted scan data. Missing sections are
explicitly labelled "Not performed" with the reason rather than omitted, and no
finding is described as confirmed unless the validation engine confirmed it.

Risk score (0-100) is a documented deterministic formula:
    points = sum(severity_weight * validation_weight * confidence) over findings
    score  = min(100, round(points * 6, 1))
with weights critical=10, high=6, medium=3, low=1, info=0.2 and validation
confirmed=1.0, potential=0.7, informational=0.55.
"""

from __future__ import annotations

import html
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SEVERITY_WEIGHT = {"critical": 10.0, "high": 6.0, "medium": 3.0, "low": 1.0, "informational": 0.2}
VALIDATION_WEIGHT = {"confirmed": 1.0, "potential": 0.7, "informational": 0.55, "false_positive": 0.0, "not_tested": 0.3}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]


@dataclass
class ReportPayload:
    """Everything the generator needs, assembled from the database by the service layer."""

    scan: dict[str, Any]
    website: dict[str, Any]
    technologies: list[dict[str, Any]]
    pages: list[dict[str, Any]]
    endpoints: list[dict[str, Any]]
    payments: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    tests: list[dict[str, Any]]
    engine_runs: list[dict[str, Any]]
    performance: dict[str, Any] = field(default_factory=dict)
    accessibility: dict[str, Any] = field(default_factory=dict)
    ai: dict[str, Any] = field(default_factory=dict)
    not_performed: list[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(tz=timezone.utc))


def compute_risk(findings: list[dict[str, Any]]) -> tuple[float, str, dict[str, int]]:
    counts = {level: 0 for level in SEVERITY_ORDER}
    points = 0.0
    for finding in findings:
        severity = finding.get("severity", "informational")
        status = finding.get("validation_status", "potential")
        confidence = float(finding.get("confidence") or 0.5)
        counts[severity] = counts.get(severity, 0) + 1
        points += SEVERITY_WEIGHT.get(severity, 1.0) * VALIDATION_WEIGHT.get(status, 0.5) * (0.5 + confidence / 2)
    score = round(min(100.0, points * 6.0), 1)
    if counts["critical"] or score >= 70:
        level = "critical"
    elif counts["high"] or score >= 45:
        level = "high"
    elif counts["medium"] or score >= 20:
        level = "medium"
    elif counts["low"]:
        level = "low"
    else:
        level = "informational" if findings else "none"
    return score, level, counts


class ReportBuilder:
    def __init__(self, payload: ReportPayload) -> None:
        self.p = payload
        self.risk_score, self.risk_level, self.severity_counts = compute_risk(payload.findings)
        self.confirmed = [f for f in payload.findings if f.get("validation_status") == "confirmed"]
        self.potential = [f for f in payload.findings if f.get("validation_status") == "potential"]
        self.informational = [f for f in payload.findings if f.get("validation_status") == "informational"]
        self.false_positives = [f for f in payload.findings if f.get("validation_status") == "false_positive"]
        self.test_counts = self._test_counts()

    def _test_counts(self) -> dict[str, int]:
        counts = {"passed": 0, "failed": 0, "error": 0, "skipped": 0, "not_performed": 0, "total": len(self.p.tests)}
        for test in self.p.tests:
            status = test.get("status", "skipped")
            counts[status] = counts.get(status, 0) + 1
        return counts

    # ------------------------------------------------------------------ JSON
    def to_json(self) -> str:
        document = {
            "report": {
                "format_version": "1.0",
                "generator": "SENTINEL AI",
                "generated_at": self.p.generated_at.isoformat(),
                "scan_id": self.p.scan.get("uuid"),
                "risk": {"score": self.risk_score, "level": self.risk_level, "severity_counts": self.severity_counts},
            },
            "website": self.p.website,
            "scan": self.p.scan,
            "executive_summary": self._executive_summary_text(),
            "technologies": self.p.technologies,
            "pages": self.p.pages,
            "api_endpoints": self.p.endpoints,
            "payment_integrations": self.p.payments,
            "findings": {
                "confirmed": self.confirmed,
                "potential": self.potential,
                "informational": self.informational,
                "false_positive_filtered": self.false_positives,
            },
            "tests": {
                "counts": self.test_counts,
                "failure_details": [t for t in self.p.tests if t.get("status") in {"failed", "error"}],
            },
            "performance": self.p.performance,
            "accessibility": self.p.accessibility,
            "ai_analysis": self.p.ai,
            "engines": self.p.engine_runs,
            "not_performed": self.p.not_performed,
            "recommendations": self._recommendations(),
        }
        return json.dumps(document, indent=2, default=str)

    # ------------------------------------------------------------------ Markdown
    def to_markdown(self) -> str:
        p = self.p
        scan = p.scan
        lines: list[str] = []
        add = lines.append
        add(f"# SENTINEL AI - Security & Quality Assessment Report")
        add("")
        add(f"**Target:** {p.website.get('url')}  ")
        add(f"**Scan ID:** `{scan.get('uuid')}`  ")
        add(f"**Generated:** {p.generated_at.strftime('%Y-%m-%d %H:%M UTC')}  ")
        add(f"**Risk score:** **{self.risk_score}/100** ({self.risk_level.upper()})  ")
        add(f"**Authorisation:** {scan.get('authorization_name') or 'operator-confirmed'} "
            f"({'active testing enabled' if scan.get('active_testing_enabled') else 'passive mode'})")
        add("")
        add("---")
        add("")
        add("## 1. Executive Summary")
        add("")
        add(self._executive_summary_text())
        add("")
        add("| Severity | Count |")
        add("|---|---|")
        for level in SEVERITY_ORDER:
            add(f"| {level.capitalize()} | {self.severity_counts.get(level, 0)} |")
        add("")
        add(f"Test results: **{self.test_counts['passed']} passed**, {self.test_counts['failed']} failed, "
            f"{self.test_counts['error']} errored, {self.test_counts['skipped']} skipped, "
            f"{self.test_counts['not_performed']} not performed (of {self.test_counts['total']}).")
        add("")
        add("## 2. Website Information")
        add("")
        for key in ("url", "final_url", "hostname", "scheme", "title", "server_header", "ip_address", "redirect_count"):
            if p.website.get(key) is not None:
                add(f"- **{key.replace('_', ' ').title()}:** {p.website.get(key)}")
        add(f"- **Pages discovered:** {len(p.pages)}")
        add(f"- **API endpoints discovered:** {len(p.endpoints)}")
        add("")
        add("## 3. Technologies Detected")
        add("")
        if p.technologies:
            add("| Technology | Category | Version | Confidence |")
            add("|---|---|---|---|")
            for tech in p.technologies:
                add(f"| {tech.get('name')} | {tech.get('category')} | {tech.get('version') or '-'} | {tech.get('confidence')} |")
        else:
            add("_No technologies fingerprinted._")
        add("")
        add("## 4. Website Map (Top Pages)")
        add("")
        if p.pages:
            add("| URL | Status | Depth | Title | Forms | Login | Checkout |")
            add("|---|---|---|---|---|---|---|")
            for page in p.pages[:40]:
                add(f"| {page.get('url')} | {page.get('status_code') or '-'} | {page.get('depth')} | "
                    f"{(page.get('title') or '')[:50]} | {len(page.get('forms') or [])} | "
                    f"{'yes' if page.get('is_login_page') else 'no'} | {'yes' if page.get('is_checkout_page') else 'no'} |")
        else:
            add("_No pages were retrievable._")
        add("")
        add("## 5. Frontend Test Results")
        add("")
        self._test_section(lines, "frontend")
        add("## 6. Backend & API Test Results")
        add("")
        if p.endpoints:
            add("| Method | Endpoint | Status | Auth required | Response (ms) |")
            add("|---|---|---|---|---|")
            for endpoint in p.endpoints[:40]:
                add(f"| {endpoint.get('method', 'GET')} | {endpoint.get('url')} | {endpoint.get('status_code') or '-'} | "
                    f"{endpoint.get('requires_auth')} | {endpoint.get('response_time_ms') or '-'} |")
            add("")
        else:
            add("_No API endpoints were identified._")
            add("")
        self._test_section(lines, "api")
        add("## 7. Payment Test Results")
        add("")
        if p.payments:
            add("| Provider | Page | Mode | Method | Confidence |")
            add("|---|---|---|---|---|")
            for payment in p.payments:
                add(f"| {payment.get('provider')} | {payment.get('detected_on')} | {payment.get('mode') or 'unknown'} | "
                    f"{payment.get('detection_method')} | {payment.get('confidence')} |")
        else:
            add("_No payment integrations detected._")
        add("")
        add("> No real financial transactions are ever performed. Sandbox API verification only runs with the "
            "operator's own provider test credentials.")
        add("")
        add("## 8. Security Findings")
        add("")
        self._findings_section(lines, "Confirmed vulnerabilities", self.confirmed)
        self._findings_section(lines, "Potential vulnerabilities (manual verification required)", self.potential)
        self._findings_section(lines, "Informational observations", self.informational)
        add("## 9. False Positive Analysis")
        add("")
        if self.false_positives:
            add(f"{len(self.false_positives)} candidate(s) were re-tested and did not reproduce. They are listed "
                "for transparency and excluded from the risk score:")
            add("")
            for finding in self.false_positives:
                add(f"- **{finding.get('name')}** at `{finding.get('affected_url')}` - {finding.get('validation_notes') or 'replay did not reproduce'}")
        else:
            add("No findings were reclassified as false positives in this scan. Candidate findings produced by "
                "probabilistic sources are replayed deterministically before being reported as confirmed.")
        add("")
        add("## 10. Performance Results")
        add("")
        perf = p.performance or {}
        if perf:
            add(f"- **Average TTFB:** {perf.get('average_ttfb_ms') or 'n/a'} ms")
            resources = perf.get("resources") or {}
            if resources:
                add(f"- **Initial page weight:** {round((resources.get('total_bytes') or 0)/1024)} KB across "
                    f"{resources.get('count')} resource(s)")
            cwv = perf.get("core_web_vitals_proxy") or {}
            if cwv:
                add("- **Lab navigation timings (Chromium):**")
                for url, values in list(cwv.items())[:5]:
                    add(f"  - `{url}`: FCP={values.get('first_contentful_paint_ms')} ms, "
                        f"DOMContentLoaded={values.get('dom_content_loaded_ms')} ms, load={values.get('load_event_ms')} ms")
            else:
                add("- Core Web Vitals: not measured (Chromium browser unavailable); HTTP timings only.")
        else:
            add("_Performance engine produced no measurements._")
        add("")
        add("## 11. Accessibility Results")
        add("")
        a11y = p.accessibility or {}
        if a11y:
            add(f"- **Pages analysed:** {a11y.get('pages_analysed')}")
            add(f"- **Static WCAG issues:** {a11y.get('total_issues')}")
            by_rule = a11y.get("issues_by_rule") or {}
            if by_rule:
                add("")
                add("| Rule | Occurrences |")
                add("|---|---|")
                for rule, count in sorted(by_rule.items(), key=lambda kv: -kv[1]):
                    add(f"| {rule} | {count} |")
            keyboard = a11y.get("keyboard_navigation") or {}
            if keyboard:
                add("")
                add(f"- **Keyboard navigation (Chromium):** {keyboard.get('detail', keyboard.get('status'))}")
        else:
            add("_Accessibility engine produced no data._")
        add("")
        add("## 12. AI Analysis (advisory)")
        add("")
        ai = p.ai or {}
        narrative = ai.get("narrative")
        if narrative:
            add(narrative)
            add("")
        inventory = ai.get("model_inventory") or {}
        if inventory.get("models"):
            add("| Model | Task | Available | Metrics |")
            add("|---|---|---|---|")
            for name, meta in inventory["models"].items():
                metrics = meta.get("metrics") or {}
                compact = ", ".join(f"{k}={v}" for k, v in list(metrics.items())[:3])
                add(f"| {name} | {meta.get('task')} | {'yes' if meta.get('available') else 'no'} | {compact or '-'} |")
            add("")
        prioritisation = ai.get("prioritisation") or []
        if prioritisation:
            add("Prioritised findings (deterministic score, ML only as tie-breaker):")
            add("")
            add("| Finding | Severity | Validation | Risk points |")
            add("|---|---|---|---|")
            for item in prioritisation[:15]:
                add(f"| {item['name']} | {item['severity']} | {item['validation_status']} | {item['risk_points']} |")
            add("")
        add("## 13. Evidence")
        add("")
        evidence_any = False
        for finding in (self.confirmed + self.potential)[:40]:
            if finding.get("evidence"):
                evidence_any = True
                add(f"### {finding.get('name')} - `{finding.get('affected_url')}`")
                add("")
                add("```")
                add(str(finding.get("evidence"))[:1500])
                add("```")
                add("")
        if not evidence_any:
            add("_No finding evidence was recorded._")
            add("")
        add("## 14. Recommended Fixes")
        add("")
        for index, rec in enumerate(self._recommendations(), start=1):
            add(f"{index}. **{rec['title']}** ({rec['severity']}) - {rec['action']}")
        add("")
        add("## 15. Coverage & Tests Not Performed")
        add("")
        if p.not_performed:
            for reason in p.not_performed:
                add(f"- {reason}")
        else:
            add("- All configured engines completed.")
        add("")
        add("## 16. Overall Risk Assessment")
        add("")
        add(self._risk_assessment_text())
        add("")
        add("---")
        add("")
        add(f"_Generated by SENTINEL AI v1.0.0 at {p.generated_at.isoformat()}. This report describes testing of "
            f"{p.website.get('url')} with operator-confirmed authorization. Findings marked 'potential' require manual "
            "verification before remediation planning._")
        return "\n".join(lines) + "\n"

    # ------------------------------------------------------------------ HTML
    def to_html(self) -> str:
        md = self.to_markdown()
        body = self._markdown_to_html(md)
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SENTINEL AI Report - {html.escape(str(self.p.website.get('hostname', '')))}</title>
<style>
:root {{ color-scheme: dark; }}
body {{ margin:0; padding:0; background:#0b0b14; color:#e6e6f0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }}
.wrap {{ max-width:1100px; margin:0 auto; padding:40px 24px 80px; }}
header.hero {{ background:linear-gradient(135deg,#3b1d7a 0%,#1e3a8a 100%); padding:36px 32px; border-radius:16px; margin-bottom:32px; }}
header.hero h1 {{ margin:0 0 8px; font-size:30px; }}
header.hero .meta {{ color:#c9c9e8; font-size:14px; line-height:1.8; }}
.risk {{ display:inline-block; padding:6px 14px; border-radius:999px; font-weight:700; letter-spacing:.5px; background:#7c3aed; }}
h2 {{ color:#a78bfa; border-bottom:1px solid #2a2a44; padding-bottom:8px; margin-top:44px; font-size:22px; }}
h3 {{ color:#93c5fd; margin-top:28px; }}
table {{ width:100%; border-collapse:collapse; margin:14px 0; font-size:14px; }}
th {{ text-align:left; background:#1a1a2e; color:#c4b5fd; padding:9px 10px; }}
td {{ border-bottom:1px solid #23233a; padding:8px 10px; vertical-align:top; word-break:break-word; }}
code, pre {{ background:#141422; color:#c4f1f9; border-radius:6px; }}
code {{ padding:2px 5px; font-size:12.5px; }}
pre {{ padding:14px; overflow-x:auto; font-size:12.5px; border:1px solid #23233a; }}
blockquote {{ border-left:3px solid #7c3aed; margin:16px 0; padding:8px 16px; color:#b8b8d0; background:#141422; border-radius:0 8px 8px 0; }}
a {{ color:#93c5fd; }}
ul li, ol li {{ line-height:1.7; }}
footer {{ margin-top:48px; color:#8a8aa8; font-size:12.5px; }}
</style>
</head>
<body><div class="wrap">
<header class="hero">
<h1>SENTINEL AI - Assessment Report</h1>
<div class="meta">
<div><strong>Target:</strong> {html.escape(str(self.p.website.get('url', '')))}</div>
<div><strong>Scan:</strong> {html.escape(str(self.p.scan.get('uuid', '')))} &nbsp;|&nbsp; <strong>Generated:</strong> {self.p.generated_at.strftime('%Y-%m-%d %H:%M UTC')}</div>
<div><strong>Risk:</strong> <span class="risk">{self.risk_level.upper()} - {self.risk_score}/100</span></div>
</div>
</header>
{body}
<footer>Generated by SENTINEL AI. Findings marked "potential" require manual verification. Machine-readable data:
FINAL_REPORT.json in the same report folder.</footer>
</div></body></html>"""

    @staticmethod
    def _markdown_to_html(md: str) -> str:
        lines = md.splitlines()
        output: list[str] = []
        in_code = False
        in_table = False
        in_list = False
        for line in lines:
            stripped = line.rstrip()
            if stripped.startswith("```"):
                if in_code:
                    output.append("</pre>")
                    in_code = False
                else:
                    output.append("<pre>")
                    in_code = True
                continue
            if in_code:
                output.append(html.escape(line))
                continue
            if stripped.startswith("|") and stripped.endswith("|"):
                cells = [c.strip() for c in stripped.strip("|").split("|")]
                if all(re.fullmatch(r":?-{2,}:?", c) for c in cells):
                    continue
                if not in_table:
                    output.append("<table>")
                    in_table = True
                    output.append("<tr>" + "".join(f"<th>{_inline(c)}</th>" for c in cells) + "</tr>")
                else:
                    output.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in cells) + "</tr>")
                continue
            if in_table:
                output.append("</table>")
                in_table = False
            if stripped.startswith(("- ", "* ")):
                if not in_list:
                    output.append("<ul>")
                    in_list = True
                output.append(f"<li>{_inline(stripped[2:])}</li>")
                continue
            if re.match(r"^\d+\.\s", stripped):
                if not in_list:
                    output.append("<ol>")
                    in_list = True
                item_text = re.sub(r"^\d+\.\s+", "", stripped)
                output.append(f"<li>{_inline(item_text)}</li>")
                continue
            if in_list and not stripped.startswith(("- ", "* ")) and not re.match(r"^\d+\.\s", stripped):
                output.append("</ul>" if output and output[-1].startswith("<li>") and "<ol>" not in "".join(output[-200:]) else "</ol>")
                in_list = False
            if stripped.startswith("#"):
                level = len(stripped) - len(stripped.lstrip("#"))
                text = stripped[level:].strip()
                if level == 1:
                    continue  # hero already renders the title
                output.append(f"<h{min(level, 6)}>{_inline(text)}</h{min(level, 6)}>")
                continue
            if stripped.startswith(">"):
                output.append(f"<blockquote>{_inline(stripped[1:].strip())}</blockquote>")
                continue
            if stripped in {"---", "***", "___"}:
                output.append("<hr>")
                continue
            if not stripped:
                output.append("")
                continue
            output.append(f"<p>{_inline(stripped)}</p>")
        if in_table:
            output.append("</table>")
        if in_list:
            output.append("</ul>")
        if in_code:
            output.append("</pre>")
        return "\n".join(output)

    # ------------------------------------------------------------------ PDF
    def to_pdf(self, target: Path) -> Path:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            Paragraph,
            Preformatted,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )

        target.parent.mkdir(parents=True, exist_ok=True)
        doc = SimpleDocTemplate(
            str(target), pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
            title="SENTINEL AI Report", author="SENTINEL AI",
        )
        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle("H1x", parent=styles["Heading1"], textColor=colors.HexColor("#4c1d95"), fontSize=20))
        styles.add(ParagraphStyle("H2x", parent=styles["Heading2"], textColor=colors.HexColor("#5b21b6"), fontSize=14, spaceBefore=14))
        styles.add(ParagraphStyle("H3x", parent=styles["Heading3"], textColor=colors.HexColor("#1d4ed8"), fontSize=11.5, spaceBefore=10))
        styles.add(ParagraphStyle("Bodyx", parent=styles["BodyText"], fontSize=9, leading=13))
        styles.add(ParagraphStyle("Codex", parent=styles["Code"], fontSize=7.6, leading=9.6, backColor=colors.HexColor("#f4f4f8")))

        story: list[Any] = []
        story.append(Paragraph("SENTINEL AI - Assessment Report", styles["H1x"]))
        story.append(Paragraph(html.escape(str(self.p.website.get("url", ""))), styles["Bodyx"]))
        story.append(Paragraph(
            f"Scan {self.p.scan.get('uuid')} &nbsp;|&nbsp; {self.p.generated_at.strftime('%Y-%m-%d %H:%M UTC')} &nbsp;|&nbsp; "
            f"<b>Risk: {self.risk_level.upper()} ({self.risk_score}/100)</b>", styles["Bodyx"]))
        story.append(Spacer(1, 8))

        severity_table = Table(
            [["Severity", "Count"]] + [[level.capitalize(), str(self.severity_counts.get(level, 0))] for level in SEVERITY_ORDER],
            colWidths=[60 * mm, 30 * mm],
        )
        severity_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4c1d95")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d8d8e8")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f5ff")]),
                ]
            )
        )
        story.append(severity_table)
        story.append(Spacer(1, 10))

        md = self.to_markdown()
        in_code = False
        for raw_line in md.splitlines():
            line = raw_line.rstrip()
            if line.startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                if line.strip():
                    story.append(Preformatted(line[:200], styles["Codex"]))
                continue
            if not line.strip():
                story.append(Spacer(1, 3))
                continue
            if line.startswith("# "):
                continue
            if line.startswith("## "):
                story.append(Paragraph(_pdf_inline(line[3:]), styles["H2x"]))
                continue
            if line.startswith("### "):
                story.append(Paragraph(_pdf_inline(line[4:]), styles["H3x"]))
                continue
            if line.startswith("|"):
                # tables are rendered as monospaced rows to keep PDF layout simple and readable
                if set(line.replace("|", "").strip()) <= set("-: "):
                    continue
                cells = [c.strip() for c in line.strip("|").split("|")]
                if all(c == "" for c in cells):
                    continue
                story.append(Paragraph(" | ".join(_pdf_inline(c) for c in cells), styles["Bodyx"]))
                continue
            if line.startswith(("- ", "* ", "> ")):
                story.append(Paragraph("&bull; " + _pdf_inline(line[2:]), styles["Bodyx"]))
                continue
            if re.match(r"^\d+\.\s", line):
                story.append(Paragraph(_pdf_inline(line), styles["Bodyx"]))
                continue
            if line in {"---", "***"}:
                story.append(Spacer(1, 6))
                continue
            story.append(Paragraph(_pdf_inline(line), styles["Bodyx"]))
        doc.build(story)
        return target

    # ------------------------------------------------------------------ shared text
    def _executive_summary_text(self) -> str:
        p = self.p
        confirmed_high = [f for f in self.confirmed if f.get("severity") in {"critical", "high"}]
        lines = [
            f"SENTINEL AI assessed **{p.website.get('url')}** with operator-confirmed authorization "
            f"({'active testing enabled' if p.scan.get('active_testing_enabled') else 'passive testing only'}).",
            "",
            f"- **Overall risk:** {self.risk_level.upper()} ({self.risk_score}/100)",
            f"- **Findings:** {len(self.confirmed)} confirmed, {len(self.potential)} potential, "
            f"{len(self.informational)} informational, {len(self.false_positives)} filtered false positive(s)",
            f"- **Highest severity confirmed:** {(confirmed_high[0].get('severity') if confirmed_high else 'none')}",
            f"- **Tests executed:** {self.test_counts['total']} ({self.test_counts['passed']} passed / "
            f"{self.test_counts['failed']} failed / {self.test_counts['not_performed']} not performed)",
            f"- **Pages mapped:** {len(p.pages)}; **API endpoints:** {len(p.endpoints)}; "
            f"**payment providers:** {len(p.payments)}",
        ]
        if confirmed_high:
            lines.append("")
            lines.append("Immediate attention items:")
            for finding in confirmed_high[:5]:
                lines.append(f"- **{finding.get('name')}** - `{finding.get('affected_url')}`")
        return "\n".join(lines)

    def _risk_assessment_text(self) -> str:
        if self.risk_level in {"critical", "high"}:
            verdict = (
                "The target exhibits issues that can be exploited with realistic attacker effort. Confirmed "
                "high-severity findings should be remediated before further feature work."
            )
        elif self.risk_level == "medium":
            verdict = (
                "No confirmed critical exposure was identified, but multiple medium issues weaken defence in depth. "
                "Address the confirmed findings and verify the potential ones."
            )
        elif self.risk_level == "low":
            verdict = "Only low-severity hygiene issues were confirmed. Maintain patching and monitoring discipline."
        else:
            verdict = (
                "No significant issues were confirmed by the deterministic checks. Coverage gaps listed in section 15 "
                "still apply; absence of evidence is not proof of absence."
            )
        gaps = len(self.p.not_performed)
        return (
            f"{verdict}\n\nRisk score {self.risk_score}/100 uses the documented formula "
            "(severity x validation status x confidence x 6, capped at 100). "
            f"{gaps} area(s) were not tested in this scan and are listed transparently in section 15."
        )

    def _findings_section(self, lines: list[str], title: str, findings: list[dict[str, Any]]) -> None:
        lines.append(f"### {title} ({len(findings)})")
        lines.append("")
        if not findings:
            lines.append("_None._")
            lines.append("")
            return
        for index, finding in enumerate(findings, start=1):
            lines.append(f"#### {index}. {finding.get('name')}")
            lines.append("")
            lines.append(f"- **Severity:** {str(finding.get('severity', '')).upper()}  ")
            lines.append(f"- **Validation:** {finding.get('validation_status')} (confidence {finding.get('confidence')})  ")
            if finding.get("cwe"):
                lines.append(f"- **CWE:** {finding.get('cwe')}  ")
            if finding.get("owasp_category"):
                lines.append(f"- **OWASP:** {finding.get('owasp_category')}  ")
            lines.append(f"- **URL:** `{finding.get('affected_url')}`  ")
            if finding.get("parameter"):
                lines.append(f"- **Parameter:** `{finding.get('parameter')}`  ")
            lines.append(f"- **Detection:** {finding.get('detection_method')}  ")
            if finding.get("ml_prediction"):
                lines.append(f"- **ML advisory (not authoritative):** {finding.get('ml_prediction')}  ")
            lines.append("")
            if finding.get("description"):
                lines.append(str(finding["description"]))
                lines.append("")
            if finding.get("evidence"):
                lines.append("**Evidence**")
                lines.append("")
                lines.append("```")
                lines.append(str(finding["evidence"])[:1200])
                lines.append("```")
                lines.append("")
            if finding.get("reproduction_steps"):
                lines.append(f"**Reproduction:** {finding['reproduction_steps']}")
                lines.append("")
            if finding.get("remediation"):
                lines.append(f"**Remediation:** {finding['remediation']}")
                lines.append("")

    def _test_section(self, lines: list[str], engine: str) -> None:
        tests = [t for t in self.p.tests if t.get("engine") == engine]
        if not tests:
            lines.append(f"_No {engine} tests were recorded._")
            lines.append("")
            return
        lines.append("| Test | Status | Expected | Actual |")
        lines.append("|---|---|---|---|")
        for test in tests[:80]:
            lines.append(
                f"| {test.get('name')} | {test.get('status')} | {str(test.get('expected_result') or '')[:60]} | "
                f"{str(test.get('actual_result') or '')[:80]} |"
            )
        lines.append("")

    def _recommendations(self) -> list[dict[str, str]]:
        recommendations = []
        seen = set()
        for finding in sorted(self.p.findings, key=lambda f: SEVERITY_ORDER.index(f.get("severity", "informational"))):
            if finding.get("validation_status") not in {"confirmed", "potential"}:
                continue
            remediation = finding.get("remediation")
            if not remediation:
                continue
            key = (finding.get("slug"), remediation[:60])
            if key in seen:
                continue
            seen.add(key)
            recommendations.append(
                {"title": finding.get("name", ""), "severity": finding.get("severity", ""), "action": remediation}
            )
        return recommendations[:25]


def _inline(text: str) -> str:
    escaped = html.escape(text)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    return escaped


def _pdf_inline(text: str) -> str:
    escaped = html.escape(text)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", escaped)
    escaped = re.sub(r"`([^`]+)`", r"<font face='Courier'>\1</font>", escaped)
    return escaped


def write_reports(builder: ReportBuilder, directory: Path, formats: list[str]) -> dict[str, dict]:
    """Write the requested report formats; returns {format: {path, sha256, size}}."""
    directory.mkdir(parents=True, exist_ok=True)
    outputs: dict[str, dict] = {}
    content_map = {"md": builder.to_markdown(), "json": builder.to_json(), "html": builder.to_html()}
    for fmt in formats:
        filename = f"FINAL_REPORT.{fmt}"
        path = directory / filename
        if fmt == "pdf":
            builder.to_pdf(path)
            data = path.read_bytes()
        elif fmt in content_map:
            data = content_map[fmt].encode("utf-8")
            path.write_bytes(data)
        else:
            continue
        outputs[fmt] = {
            "path": str(path),
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "filename": filename,
        }
    return outputs
