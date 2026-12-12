// Overview dashboard — all values come from /api/dashboard + /api/scans (real data only).
import { api, poll } from "../api.js";
import { store } from "../store.js";
import {
  barChartConfig,
  chart,
  esc,
  fmtMs,
  fmtNumber,
  lineChartConfig,
  pageHead,
  riskPill,
  severityChartConfig,
  statusBadge,
  severityBadge,
  relativeTime,
} from "../ui.js";

export async function loadRoute(view) {
  const [overview, { items: latest }, { items: activity }] = await Promise.all([
    api.get("/api/dashboard/overview"),
    api.get("/api/dashboard/latest"),
    api.get("/api/dashboard/activity?days=14"),
  ]);
  render(view, overview, latest, activity);
  const poller = poll(async () => {
    const fresh = await api.get("/api/dashboard/overview");
    updateLiveBits(fresh);
  }, 6000);
  return () => poller.stop();
}

function updateLiveBits(overview) {
  const set = (id, value) => {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
  };
  set("stat-scans", fmtNumber(overview.totals.scans));
  set("stat-running", fmtNumber(overview.totals.running));
  set("stat-passed", fmtNumber(overview.totals.passed_tests));
  set("stat-failed", fmtNumber(overview.totals.failed_tests));
  set("stat-critical", fmtNumber(overview.severity.critical));
  set("stat-high", fmtNumber(overview.severity.high));
  set("stat-ttfb", overview.average_response_time_ms === null ? "—" : fmtMs(overview.average_response_time_ms));
}

function render(view, overview, latest, activity) {
  const t = overview.totals;
  const sev = overview.severity;
  const totalFindings = Object.values(sev).reduce((a, b) => a + b, 0);
  const sevSegments = ["critical", "high", "medium", "low", "informational"]
    .map((level) => {
      const count = sev[level] || 0;
      const pct = totalFindings ? (count / totalFindings) * 100 : 0;
      const colors = { critical: "#f87171", high: "#fb923c", medium: "#fbbf24", low: "#3b82f6", informational: "#818cf8" };
      return `<span style="width:${pct}%;background:${colors[level]}" title="${level}: ${count}"></span>`;
    })
    .join("");

  view.innerHTML = `
    ${pageHead(
      "Security Overview",
      "Live platform telemetry computed from persisted scan data — no synthetic metrics",
      `<button class="btn btn-primary" id="quick-scan">Launch scan</button>
       <a class="btn" href="#/history">Scan history</a>`,
    )}
    <div class="grid cols-4" style="margin-bottom:16px">
      <div class="card card-accent"><div class="stat"><span class="label">Total scans</span>
        <span class="value grad" id="stat-scans">${fmtNumber(t.scans)}</span>
        <span class="meta">${fmtNumber(t.completed)} completed · ${fmtNumber(t.failed)} failed</span></div></div>
      <div class="card"><div class="stat"><span class="label">Tests passed</span>
        <span class="value pass" id="stat-passed">${fmtNumber(t.passed_tests)}</span>
        <span class="meta">of ${fmtNumber(t.tests)} executed · <span id="stat-running">${t.running}</span> scan(s) active</span></div></div>
      <div class="card"><div class="stat"><span class="label">Tests failed</span>
        <span class="value fail" id="stat-failed">${fmtNumber(t.failed_tests)}</span>
        <span class="meta">${fmtNumber(t.not_performed)} not performed</span></div></div>
      <div class="card"><div class="stat"><span class="label">Avg response (TTFB)</span>
        <span class="value" id="stat-ttfb">${overview.average_response_time_ms === null ? "—" : fmtMs(overview.average_response_time_ms)}</span>
        <span class="meta">last 30 completed scans</span></div></div>
    </div>
    <div class="grid cols-4" style="margin-bottom:16px">
      <div class="card"><div class="stat"><span class="label">Critical vulnerabilities</span>
        <span class="value critical" id="stat-critical">${fmtNumber(sev.critical)}</span>
        <span class="meta">confirmed + potential findings</span></div></div>
      <div class="card"><div class="stat"><span class="label">High vulnerabilities</span>
        <span class="value high" id="stat-high">${fmtNumber(sev.high)}</span>
        <span class="meta">${fmtNumber(sev.medium)} medium · ${fmtNumber(sev.low)} low</span></div></div>
      <div class="card"><div class="stat"><span class="label">Websites tracked</span>
        <span class="value">${fmtNumber(t.websites)}</span>
        <span class="meta">${fmtNumber(t.pages_discovered)} pages mapped</span></div></div>
      <div class="card"><div class="stat"><span class="label">Validated findings</span>
        <span class="value">${fmtNumber((overview.validation.confirmed || 0) + (overview.validation.potential || 0))}</span>
        <span class="meta">${fmtNumber(overview.validation.confirmed || 0)} confirmed · ${fmtNumber(overview.validation.potential || 0)} potential</span></div></div>
    </div>
    <div class="grid cols-3">
      <div class="card"><div class="card-head"><h2>Risk distribution</h2></div>
        <div class="chart-box" style="min-height:230px"><canvas id="risk-chart"></canvas></div>
        <div class="legend">${["critical","high","medium","low","informational","none"].map((level) => `<span><i style="background:${{critical:"#f87171",high:"#fb923c",medium:"#fbbf24",low:"#3b82f6",informational:"#818cf8",none:"#475569"}[level]}"></i>${level} · ${overview.risk_distribution[level] || 0}</span>`).join("")}</div>
      </div>
      <div class="card"><div class="card-head"><h2>Finding severity</h2></div>
        <div class="chart-box" style="min-height:230px"><canvas id="sev-chart"></canvas></div>
        <div class="sev-bar" style="margin-top:12px">${sevSegments}</div>
      </div>
      <div class="card"><div class="card-head"><h2>Test outcomes</h2></div>
        <div class="chart-box" style="min-height:230px"><canvas id="test-chart"></canvas></div>
      </div>
    </div>
    <div class="grid cols-2" style="margin-top:16px">
      <div class="card"><div class="card-head"><h2>Testing activity (14 days)</h2></div>
        <div class="chart-box"><canvas id="activity-chart"></canvas></div>
      </div>
      <div class="card"><div class="card-head"><h2>Latest scans</h2><a class="small" href="#/history">View all</a></div>
        <div class="table-wrap"><table><thead><tr><th>Target</th><th>Status</th><th>Risk</th><th>Findings</th><th></th></tr></thead>
        <tbody>${latest.length ? latest.map((scan) => `
          <tr><td><strong>${esc(scan.hostname)}</strong><div class="tiny faint">${esc(scan.url)}</div></td>
          <td>${statusBadge(scan.status)}<div class="tiny faint">${relativeTime(scan.created_at)}</div></td>
          <td>${riskPill(scan.risk_level, scan.risk_score)}</td>
          <td class="tiny">${severityBadge("critical")} ${scan.critical}<br>${severityBadge("high")} ${scan.high}</td>
          <td><a class="link-btn" href="#/security?scan=${encodeURIComponent(scan.uuid)}" data-open-scan="${esc(scan.uuid)}">Open</a></td></tr>`).join("")
          : `<tr><td colspan="5"><div class="table-empty">No scans yet. Launch your first authorized assessment.</div></td></tr>`}</tbody></table></div>
      </div>
    </div>
    <div class="grid cols-2" style="margin-top:16px">
      <div class="card"><div class="card-head"><h2>Engine health</h2></div><div id="tools-list" class="metric-list"><div class="skeleton"></div></div></div>
      <div class="card"><div class="card-head"><h2>How scoring works</h2></div>
        <p class="small muted">Risk score = Σ (severity weight × validation weight × confidence) × 6, capped at 100.
        Confirmed findings weigh fully; potential findings at 0.7; informational at 0.55. False positives are excluded.
        ML/DL predictions are advisory and never raise a finding's validation status.</p>
        <p class="small muted">Every metric on this page is derived from the scan database. Unavailable capabilities
        (e.g. missing Chromium, ZAP not configured) are shown as "not performed" instead of being simulated.</p>
      </div>
    </div>`;

  chart("risk-chart", {
    type: "doughnut",
    data: {
      labels: Object.keys(overview.risk_distribution),
      datasets: [
        {
          data: Object.values(overview.risk_distribution),
          backgroundColor: ["#f87171", "#fb923c", "#fbbf24", "#3b82f6", "#818cf8", "#475569", "#334155"],
          borderColor: "#0c0c16",
          borderWidth: 3,
        },
      ],
    },
    options: { responsive: true, maintainAspectRatio: false, cutout: "62%", plugins: { legend: { display: false } } },
  });
  chart("sev-chart", severityChartConfig(sev));
  chart(
    "test-chart",
    barChartConfig(
      ["Passed", "Failed", "Error", "Skipped", "Not performed"],
      [t.passed_tests, t.failed_tests, 0, Math.max(0, t.tests - t.passed_tests - t.failed_tests - t.not_performed), t.not_performed],
      "#8b5cf6",
      true,
    ),
  );
  chart(
    "activity-chart",
    lineChartConfig(
      activity.map((d) => d.date.slice(5)),
      [
        { label: "Scans", data: activity.map((d) => d.scans), color: "#8b5cf6" },
        { label: "Findings", data: activity.map((d) => d.findings), color: "#3b82f6" },
        { label: "High/Critical", data: activity.map((d) => d.high_critical), color: "#fb923c" },
      ],
    ),
  );

  document.getElementById("quick-scan").onclick = () => {
    location.hash = "#/scan/new";
  };
  document.querySelectorAll("[data-open-scan]").forEach((link) => {
    link.addEventListener("click", () => store.setActiveScan(link.dataset.openScan));
  });

  api
    .get("/api/dashboard/engine-status")
    .then(({ tools }) => {
      const target = document.getElementById("tools-list");
      if (!target) return;
      const labels = {
        "Playwright Chromium": "Real browser automation",
        "OWASP ZAP": "Passive web security scanning",
        Semgrep: "SAST (source supplied)",
        Bandit: "Python SAST",
        "pip-audit": "Dependency audit",
        Lighthouse: "Core Web Vitals",
        "scikit-learn / XGBoost": "ML inference",
        "ONNX Runtime": "DL inference",
        PyTorch: "DL training",
        ReportLab: "PDF reports",
      };
      target.innerHTML = tools
        .map(
          (tool) => `<div class="metric-row"><span class="k">${esc(labels[tool.name] || tool.name)}</span>
          <span class="v">${tool.available ? `<span class="badge passed">available</span>` : `<span class="badge skipped">unavailable</span>`}</span></div>
          ${tool.available ? "" : `<div class="tiny faint" style="margin:-4px 0 6px">${esc(tool.detail)}</div>`}`,
        )
        .join("");
    })
    .catch(() => {});
}
