// Security Center: validated findings with evidence, filters, OWASP mapping, false-positive review.
import { api } from "../api.js";
import { esc, fmtNumber, pageHead, severityChartConfig, chart, statusBadge } from "./helpers.js";
import { bindSeverityFilters, findingCard, noScanView, resolveScan, scanHeader, severityFilterBar } from "./shared.js";

const OWASP_ORDER = [
  "A01:2025 Broken Access Control",
  "A02:2025 Cryptographic Failures",
  "A03:2025 Injection",
  "A04:2025 Insecure Design",
  "A05:2025 Security Misconfiguration",
  "A06:2025 Software Supply Chain Failures",
  "A07:2025 Authentication Failures",
  "A08:2025 Software and Data Integrity Failures",
  "A09:2025 Security Logging and Alerting Failures",
  "A10:2025 Mishandling of Exceptional Conditions",
];

export async function loadRoute(view, { query }) {
  const { uuid, scan, summary } = await resolveScan(query);
  if (!uuid) return noScanView(view, "Security Center", "Validated findings and OWASP Top 10 2025 mapping");
  const findings = await api.get(`/api/scans/${uuid}/findings`);
  const tests = await api.get(`/api/scans/${uuid}/tests?engine=security-passive`).catch(() => []);
  const securityRun = (scan.engine_runs || []).find((run) => run.engine === "security-passive") || {};
  const metrics = securityRun.metrics || {};
  const severities = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
  const validation = { confirmed: 0, potential: 0, informational: 0, false_positive: 0 };
  findings.forEach((finding) => {
    severities[finding.severity] = (severities[finding.severity] || 0) + 1;
    validation[finding.validation_status] = (validation[finding.validation_status] || 0) + 1;
  });
  const owaspCounts = {};
  findings.forEach((finding) => {
    const key = finding.owasp_category || "Unmapped";
    owaspCounts[key] = (owaspCounts[key] || 0) + 1;
  });
  const active = Boolean(scan.active_testing_enabled);
  const zap = metrics.zap || {};

  view.innerHTML = `
    ${pageHead("Security Center", `OWASP Top 10 2025 · WSTG-style checks · ${active ? "active testing was authorized" : "passive mode"}`,
      `<a class="btn btn-sm" href="/api/scans/${encodeURIComponent(uuid)}/report/md" target="_blank" rel="noopener">Markdown report</a>
       <a class="btn btn-sm" href="/api/scans/${encodeURIComponent(uuid)}/report/pdf" target="_blank" rel="noopener">PDF report</a>`)}
    ${scanHeader(scan)}
    ${active
      ? `<div class="banner warn"><span>⚡</span><span>This scan ran <strong>authorized active probes</strong>: open-redirect canary, differential SQL injection, reflected XSS canary and path traversal. All payloads are non-destructive and idempotent.</span></div>`
      : `<div class="banner info"><span>🛡</span><span>Passive mode: only non-invasive checks ran. Active injection probes require explicit authorization captured by the orchestrator.</span></div>`}
    <div class="grid cols-4" style="margin-bottom:16px">
      <div class="card card-accent"><div class="stat"><span class="label">Risk score</span>
        <span class="value ${scan.risk_level === "critical" || scan.risk_level === "high" ? "fail" : "grad"}">${Number(scan.risk_score || 0).toFixed(1)}</span>
        <span class="meta">${esc(scan.risk_level || "unknown")} · documented formula</span></div></div>
      <div class="card"><div class="stat"><span class="label">Confirmed</span><span class="value pass">${validation.confirmed}</span>
        <span class="meta">reproducible deterministic evidence</span></div></div>
      <div class="card"><div class="stat"><span class="label">Potential</span><span class="value medium">${validation.potential}</span>
        <span class="meta">needs manual verification</span></div></div>
      <div class="card"><div class="stat"><span class="label">Filtered false positives</span><span class="value">${validation.false_positive || 0}</span>
        <span class="meta">failed replay verification</span></div></div>
    </div>
    <div class="grid cols-3" style="align-items:start;margin-bottom:16px">
      <div class="card"><div class="card-head"><h2>Severity mix</h2></div>
        <div class="chart-box"><canvas id="sec-sev"></canvas></div></div>
      <div class="card span-2"><div class="card-head"><h2>OWASP Top 10 2025 coverage</h2></div>
        <div class="metric-list">${OWASP_ORDER.map((category) => {
          const count = owaspCounts[category] || 0;
          return `<div class="metric-row"><span class="k small">${esc(category.replace("2025 ", ""))}</span>
            <span class="v">${count ? `<span class="badge ${count > 0 ? "medium" : "passed"}">${count}</span>` : `<span class="badge passed">0</span>`}</span></div>`;
        }).join("")}${owaspCounts["Unmapped"] ? `<div class="metric-row"><span class="k small">Unmapped / informational</span><span class="v"><span class="badge informational">${owaspCounts["Unmapped"]}</span></span></div>` : ""}</div>
        <p class="tiny faint" style="margin-top:10px">Zero counts mean no findings were validated for that category — not that the category was exhaustively tested. Unavailable tooling is listed below.</p>
      </div>
    </div>
    <div class="grid cols-2" style="margin-bottom:16px">
      <div class="card"><div class="card-head"><h2>Tooling evidence</h2></div>
        <div class="metric-list">
          <div class="metric-row"><span class="k">OWASP ZAP passive scan</span><span class="v">${zap.configured ? (zap.reachable ? `<span class="badge passed">ran · ${zap.alerts || 0} alert(s)</span>` : `<span class="badge failed">unreachable</span>`) : `<span class="badge skipped">not configured</span>`}</span></div>
          <div class="metric-row"><span class="k">Active probes executed</span><span class="v">${metrics.active_testing ? `<span class="badge passed">yes</span>` : `<span class="badge skipped">disabled</span>`}</span></div>
          <div class="metric-row"><span class="k">Requests used</span><span class="v">${fmtNumber(metrics.requests_used || 0)}</span></div>
          <div class="metric-row"><span class="k">TLS negotiated</span><span class="v">${esc(metrics.tls?.version || "n/a")}</span></div>
        </div>
        ${(metrics.sast_notes || []).length ? `<div class="tiny faint" style="margin-top:10px">${metrics.sast_notes.map((note) => esc(note)).join("<br>")}</div>` : ""}
      </div>
      <div class="card"><div class="card-head"><h2>Security checks executed</h2><span class="small faint">${tests.length} checks</span></div>
        <div class="table-wrap" style="max-height:280px"><table><thead><tr><th>Check</th><th>Status</th><th>Actual</th></tr></thead>
        <tbody>${tests
          .map((test) => `<tr><td class="small">${esc(test.name)}</td><td>${statusBadge(test.status)}</td><td class="tiny faint">${esc((test.actual_result || "").slice(0, 130))}</td></tr>`)
          .join("") || `<tr><td colspan="3"><div class="table-empty">No security checks recorded</div></td></tr>`}</tbody></table></div>
      </div>
    </div>
    <div class="card">
      <div class="card-head"><h2>Validated findings</h2><span class="small faint" id="finding-count">${findings.length}</span></div>
      ${severityFilterBar()}
      <div id="finding-list"></div>
    </div>`;

  chart("sec-sev", severityChartConfig(severities));
  const list = document.getElementById("finding-list");
  bindSeverityFilters(view, findings, (filtered) => {
    document.getElementById("finding-count").textContent = `${filtered.length} shown of ${findings.length}`;
    list.innerHTML = filtered.length
      ? filtered.map((finding) => findingCard(finding, { open: false })).join("")
      : `<div class="table-empty">No findings match these filters.</div>`;
  });

  if (summary?.scan && !["completed", "failed", "cancelled", "timeout"].includes(summary.scan.status)) {
    view.insertAdjacentHTML(
      "afterbegin",
      `<div class="banner info" style="margin-top:-6px"><span>⏳</span><span>This scan is still ${esc(summary.scan.status)} — findings update as engines complete.</span></div>`,
    );
  }
}
