// Accessibility: static WCAG checks, axe-core (browser) when available, keyboard audit.
import { api } from "../api.js";
import { esc, pageHead, statusBadge, barChartConfig, chart } from "./helpers.js";
import { noScanView, resolveScan, scanHeader } from "./shared.js";

const RULE_LABELS = {
  "alt-text": "Images missing alternative text",
  "form-label": "Form controls without labels",
  "link-text": "Links without discernible text",
  "heading-order": "Skipped heading levels",
  "html-lang": "Missing document language",
  "duplicate-id": "Duplicate element IDs",
  "button-name": "Buttons without accessible names",
  "empty-heading": "Empty heading elements",
  "table-header": "Data tables without headers",
  "aria-role": "Invalid ARIA roles",
};

export async function loadRoute(view, { query }) {
  const { uuid, scan } = await resolveScan(query);
  if (!uuid) return noScanView(view, "Accessibility Analysis", "WCAG 2.2 static + browser audits");
  const run = (scan.engine_runs || []).find((item) => item.engine === "accessibility") || {};
  const metrics = run.metrics || {};
  const a11y = metrics.accessibility || metrics;
  const findings = (await api.get(`/api/scans/${uuid}/findings`)).filter(
    (finding) => (finding.tags || []).includes("accessibility") || /wcag|a11y/i.test(`${finding.slug} ${finding.name}`),
  );
  const tests = await api.get(`/api/scans/${uuid}/tests?engine=accessibility`).catch(() => []);
  const issuesByRule = a11y.issues_by_rule || {};
  const axe = a11y.axe_core || {};
  const keyboard = a11y.keyboard_navigation || null;
  const rules = Object.entries(issuesByRule).sort((a, b) => b[1] - a[1]);

  view.innerHTML = `
    ${pageHead("Accessibility Analysis", "WCAG 2.2 A/AA heuristics · axe-core & keyboard audit when Chromium is present")}
    ${scanHeader(scan)}
    ${Object.keys(axe).length
      ? `<div class="banner info"><span>◈</span><span>axe-core executed in Chromium: ${esc(axe.violations_count ?? Object.keys(axe).length)} rule violation(s) recorded.</span></div>`
      : `<div class="banner warn"><span>◌</span><span>axe-core and keyboard-navigation audits require Chromium and were recorded as <em>not performed</em>.
        Static WCAG heuristics below still ran against the fetched HTML.</span></div>`}
    <div class="grid cols-4" style="margin-bottom:16px">
      <div class="card card-accent"><div class="stat"><span class="label">Pages analysed</span><span class="value grad">${a11y.pages_analysed ?? 0}</span>
        <span class="meta">HTML documents inspected</span></div></div>
      <div class="card"><div class="stat"><span class="label">Static issues</span><span class="value">${a11y.total_issues ?? 0}</span>
        <span class="meta">WCAG heuristic violations</span></div></div>
      <div class="card"><div class="stat"><span class="label">Accessibility findings</span><span class="value medium">${findings.length}</span>
        <span class="meta">severity-scored, validation-gated</span></div></div>
      <div class="card"><div class="stat"><span class="label">Keyboard audit</span>
        <span class="value" style="font-size:1.2rem">${keyboard ? esc(keyboard.status || "ran") : "not performed"}</span>
        <span class="meta">${keyboard ? `${keyboard.focusable_elements ?? "—"} focusable elements` : "requires Chromium"}</span></div></div>
    </div>
    <div class="grid cols-2" style="align-items:start;margin-bottom:16px">
      <div class="card"><div class="card-head"><h2>Issues by rule</h2></div>
        <div class="chart-box" style="min-height:260px"><canvas id="a11y-chart"></canvas></div></div>
      <div class="card"><div class="card-head"><h2>Rule detail</h2></div>
        <div class="table-wrap" style="max-height:280px"><table><thead><tr><th>Rule</th><th class="num">Occurrences</th></tr></thead><tbody>
          ${rules.length
            ? rules.map(([rule, count]) => `<tr><td class="small">${esc(RULE_LABELS[rule] || rule)}<div class="tiny faint mono">${esc(rule)}</div></td>
                <td class="num"><span class="badge ${count > 10 ? "high" : count > 3 ? "medium" : "low"}">${count}</span></td></tr>`).join("")
            : `<tr><td colspan="2"><div class="table-empty">No static WCAG issues detected on analysed pages.</div></td></tr>`}
        </tbody></table></div>
        ${Object.keys(axe).length ? `<div class="tiny faint" style="margin-top:10px">axe-core: ${Object.entries(axe).map(([key, value]) => `${esc(key)}=${esc(value)}`).join(" · ")}</div>` : ""}
      </div>
    </div>
    <div class="card" style="margin-bottom:16px">
      <div class="card-head"><h2>Accessibility findings</h2><span class="small faint">${findings.length}</span></div>
      ${findings.length
        ? `<div class="table-wrap"><table><thead><tr><th>Finding</th><th>Severity</th><th>Page</th><th>Status</th><th class="num">Confidence</th></tr></thead><tbody>
          ${findings.map((finding) => `<tr><td class="small"><strong>${esc(finding.name)}</strong><div class="tiny faint">${esc(finding.cwe || "")}</div></td>
            <td><span class="badge ${esc(finding.severity)}">${esc(finding.severity)}</span></td>
            <td class="mono-break tiny" style="max-width:280px">${esc(finding.affected_url)}</td>
            <td class="small">${esc(String(finding.validation_status || "").replace(/_/g, " "))}</td>
            <td class="num small">${(Number(finding.confidence) * 100).toFixed(0)}%</td></tr>`).join("")}
        </tbody></table></div>`
        : `<div class="table-empty">No accessibility findings were raised for this scan.</div>`}
    </div>
    <div class="card">
      <div class="card-head"><h2>Checks</h2></div>
      <div class="table-wrap"><table><thead><tr><th>Check</th><th>Status</th><th>Actual</th></tr></thead><tbody>
        ${tests.length
          ? tests.map((test) => `<tr><td class="small">${esc(test.name)}</td><td>${statusBadge(test.status)}</td>
              <td class="tiny faint">${esc((test.actual_result || test.error_message || "").slice(0, 200))}</td></tr>`).join("")
          : `<tr><td colspan="3"><div class="table-empty">No accessibility checks recorded.</div></td></tr>`}
      </tbody></table></div>
    </div>`;

  chart(
    "a11y-chart",
    barChartConfig(
      rules.map(([rule]) => RULE_LABELS[rule] || rule),
      rules.map(([, count]) => count),
      "#22d3ee",
      true,
    ),
  );
}
