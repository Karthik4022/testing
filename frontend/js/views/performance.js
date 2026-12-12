// Performance: measured TTFB per URL, delivery headers, resources, optional load test.
import { api } from "../api.js";
import { esc, fmtBytes, fmtMs, pageHead, barChartConfig, chart } from "./helpers.js";
import { noScanView, resolveScan, scanHeader } from "./shared.js";

export async function loadRoute(view, { query }) {
  const { uuid, scan, summary } = await resolveScan(query);
  if (!uuid) return noScanView(view, "Performance Analysis", "TTFB, payload and delivery measurements");
  const run = (scan.engine_runs || []).find((item) => item.engine === "performance") || {};
  const metrics = run.metrics || {};
  const tests = await api.get(`/api/scans/${uuid}/tests?engine=performance`).catch(() => []);
  const urlKeys = Object.keys(metrics).filter((key) => /^https?:\/\//i.test(key));
  const timings = urlKeys
    .map((url) => ({ url, ...metrics[url] }))
    .filter((item) => typeof item.median_ttfb_ms === "number")
    .sort((a, b) => b.median_ttfb_ms - a.median_ttfb_ms);
  const average = metrics.average_ttfb_ms;
  const resources = metrics.resources || {};
  const delivery = metrics.delivery || {};
  const cwv = metrics.core_web_vitals_proxy || null;
  const lighthouse = metrics.lighthouse || null;
  const load = metrics.load_test || null;
  const slowest = timings[0];

  view.innerHTML = `
    ${pageHead("Performance Analysis", "Server timing (TTFB) and payload measurements over real HTTP requests")}
    ${scanHeader(scan)}
    ${lighthouse && lighthouse.ok
      ? `<div class="banner info"><span>⏱</span><span>Lighthouse audit completed: ${Object.entries(lighthouse.scores || {}).map(([k, v]) => `${esc(k)} ${Math.round(Number(v) * 100)}`).join(" · ")}</span></div>`
      : `<div class="banner warn"><span>◌</span><span>Chromium unavailability means Core Web Vitals (FCP/LCP/CLS/INP) could not be measured.
        Only network-level TTFB and payload data are shown — never simulated values.</span></div>`}
    <div class="grid cols-4" style="margin-bottom:16px">
      <div class="card card-accent"><div class="stat"><span class="label">Average TTFB</span>
        <span class="value ${average && average > 800 ? "fail" : "grad"}">${fmtMs(average)}</span>
        <span class="meta">${timings.length} URL(s) sampled</span></div></div>
      <div class="card"><div class="stat"><span class="label">Slowest URL</span>
        <span class="value" style="font-size:1.05rem">${slowest ? fmtMs(slowest.median_ttfb_ms) : "—"}</span>
        <span class="meta mono-break">${slowest ? esc(slowest.url.replace(/^https?:\/\//, "").slice(0, 42)) : "no samples"}</span></div></div>
      <div class="card"><div class="stat"><span class="label">Transfer size (HTML)</span><span class="value">${fmtBytes(resources.html_bytes || 0)}</span>
        <span class="meta">${resources.count || 0} resource(s) referenced</span></div></div>
      <div class="card"><div class="stat"><span class="label">Content-Encoding</span>
        <span class="value" style="font-size:1.2rem">${esc(delivery.content_encoding || "none")}</span>
        <span class="meta">cache: ${esc((delivery.cache_control || "not set").slice(0, 30))}</span></div></div>
    </div>
    ${cwv && Object.keys(cwv).length
      ? `<div class="card" style="margin-bottom:16px"><div class="card-head"><h2>Browser paint timings (lab)</h2></div>
          <div class="table-wrap"><table><thead><tr><th>URL</th><th class="num">TTFB</th><th class="num">FCP</th><th class="num">DOM ready</th><th class="num">Load</th><th class="num">Resources</th></tr></thead><tbody>
          ${Object.entries(cwv).map(([url, t]) => `<tr><td class="mono-break small" style="max-width:320px">${esc(url)}</td>
            <td class="num small">${fmtMs(t.ttfb_ms)}</td><td class="num small">${fmtMs(t.first_contentful_paint_ms)}</td>
            <td class="num small">${fmtMs(t.dom_content_loaded_ms)}</td><td class="num small">${fmtMs(t.load_event_ms)}</td>
            <td class="num small">${t.resource_count ?? "—"}</td></tr>`).join("")}</tbody></table></div>
          <p class="tiny faint" style="margin-top:8px">Lab-only paint metrics captured via Navigation Timing. LCP/CLS/INP require a Lighthouse run or field data.</p></div>`
      : ""}
    <div class="grid cols-2" style="align-items:start;margin-bottom:16px">
      <div class="card"><div class="card-head"><h2>TTFB by URL</h2></div>
        <div class="chart-box" style="min-height:260px"><canvas id="perf-chart"></canvas></div></div>
      <div class="card"><div class="card-head"><h2>Samples</h2><span class="small faint">median of ${scan.options?.performance_samples || 1} sample(s)</span></div>
        <div class="table-wrap"><table><thead><tr><th>URL</th><th class="num">Median</th><th class="num">Min</th><th class="num">Max</th></tr></thead><tbody>
          ${timings.map((item) => `<tr><td class="mono-break small" style="max-width:300px">${esc(item.url)}</td>
            <td class="num ${item.median_ttfb_ms > 1000 ? "fail" : item.median_ttfb_ms > 400 ? "medium" : "pass"}">${fmtMs(item.median_ttfb_ms)}</td>
            <td class="num small">${fmtMs(item.min_ttfb_ms)}</td><td class="num small">${fmtMs(item.max_ttfb_ms)}</td></tr>`).join("")
            || `<tr><td colspan="4"><div class="table-empty">No timing samples were collected.</div></td></tr>`}
        </tbody></table></div>
      </div>
    </div>
    <div class="grid cols-2" style="align-items:start">
      <div class="card"><div class="card-head"><h2>Largest resources</h2></div>
        ${(resources.largest || []).length
          ? `<div class="metric-list">${(resources.largest || []).map((resource) => `<div class="metric-row">
              <span class="k mono-break" style="max-width:330px;font-size:.74rem">${esc(resource.url)}</span>
              <span class="v small">${resource.bytes ? fmtBytes(resource.bytes) : "size n/a"}</span></div>`).join("")}</div>`
          : `<p class="small faint">Resource sizes were not available (cross-origin or not fetched).</p>`}
      </div>
      <div class="card"><div class="card-head"><h2>Load test</h2><span class="small faint">${load ? "bounded, non-destructive" : "not requested"}</span></div>
        ${load
          ? `<div class="metric-list">
              <div class="metric-row"><span class="k">Concurrent users</span><span class="v">${esc(load.users ?? "—")}</span></div>
              <div class="metric-row"><span class="k">Duration</span><span class="v">${esc(load.duration_seconds ?? "—")} s</span></div>
              <div class="metric-row"><span class="k">Requests</span><span class="v">${esc(load.requests ?? "—")}</span></div>
              <div class="metric-row"><span class="k">p50 / p95</span><span class="v small">${fmtMs(load.p50_ms)} / ${fmtMs(load.p95_ms)}</span></div>
              <div class="metric-row"><span class="k">Error rate</span><span class="v">${load.error_rate !== undefined ? `${(load.error_rate * 100).toFixed(1)}%` : "—"}</span></div>
            </div>`
          : `<p class="small muted">Enable "Load testing" when creating a scan to run a capped ramp (≤10 users, ≤30 s).
              This is a latency probe under moderate load, never a denial-of-service test.</p>`}
        <h3 style="margin-top:16px">Performance checks</h3>
        <div class="metric-list" style="max-height:220px;overflow:auto">
          ${tests.length
            ? tests.map((test) => `<div class="metric-row"><span class="k small" style="max-width:210px">${esc(test.name)}</span>
                <span class="v"><span class="badge ${esc(test.status)}">${esc(test.status.replace(/_/g, " "))}</span></span></div>`).join("")
            : `<span class="small faint">No performance checks recorded.</span>`}
        </div>
      </div>
    </div>`;
}
