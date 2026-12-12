// Frontend testing: UI checks, forms, links, responsive evidence and per-engine test table.
import { api } from "../api.js";
import { esc, fmtMs, pageHead, statusBadge, barChartConfig, chart } from "./helpers.js";
import { noScanView, resolveScan, scanHeader, viewScreenshot } from "./shared.js";

export async function loadRoute(view, { query }) {
  const { uuid, scan, summary } = await resolveScan(query);
  if (!uuid) return noScanView(view, "Frontend Testing", "UI, forms, links and responsive behaviour");
  const [tests, pages, screenshots] = await Promise.all([
    api.get(`/api/scans/${uuid}/tests?engine=frontend`),
    api.get(`/api/scans/${uuid}/pages`),
    api.get(`/api/scans/${uuid}/screenshots`).catch(() => []),
  ]);
  const run = (scan.engine_runs || []).find((item) => item.engine === "frontend") || {};
  const metrics = run.metrics || {};
  const counts = { passed: 0, failed: 0, error: 0, skipped: 0, not_performed: 0 };
  tests.forEach((test) => {
    counts[test.status] = (counts[test.status] || 0) + 1;
  });
  const forms = pages.flatMap((page) => (page.forms || []).map((form) => ({ ...form, page: page.url })));
  const jsErrors = pages.flatMap((page) => (page.js_errors || []).map((error) => ({ error, page: page.url })));
  const brokenResources = pages.flatMap((page) => (page.broken_resources || []).map((resource) => ({ resource, page: page.url })));
  const desktopShots = screenshots.filter((shot) => (shot.label || "").toLowerCase().includes("desktop") || !/mobile|tablet/i.test(shot.label || ""));

  view.innerHTML = `
    ${pageHead("Frontend Testing", "Functional UI, form and responsive checks with explicit evidence",
      `<a class="btn btn-sm" href="#/discovery?scan=${encodeURIComponent(uuid)}">Site map</a>`)}
    ${scanHeader(scan)}
    <div class="grid cols-4" style="margin-bottom:16px">
      <div class="card"><div class="stat"><span class="label">Checks passed</span><span class="value pass">${counts.passed}</span>
        <span class="meta">${counts.failed} failed · ${counts.error} error</span></div></div>
      <div class="card"><div class="stat"><span class="label">Forms inspected</span><span class="value grad">${forms.length}</span>
        <span class="meta">${metrics.forms_tested || 0} submitted with test data</span></div></div>
      <div class="card"><div class="stat"><span class="label">Links validated</span><span class="value">${metrics.links_checked || 0}</span>
        <span class="meta">${(metrics.link_network_errors || []).length} network error(s)</span></div></div>
      <div class="card"><div class="stat"><span class="label">Skipped / not performed</span><span class="value">${counts.skipped + counts.not_performed}</span>
        <span class="meta">browser-only checks degrade honestly</span></div></div>
    </div>
    <div class="grid cols-2" style="margin-bottom:16px;align-items:start">
      <div class="card"><div class="card-head"><h2>Check outcomes</h2></div>
        <div class="chart-box" style="min-height:240px"><canvas id="fe-chart"></canvas></div></div>
      <div class="card"><div class="card-head"><h2>Rendering evidence</h2><span class="small faint">${screenshots.length} screenshot(s)</span></div>
        ${desktopShots.length
          ? `<div class="inline-chips" style="margin-bottom:10px">${desktopShots.slice(0, 8).map((shot) => `<button class="chip" data-shot="${esc(shot.file_path)}" title="${esc(shot.url)}">${esc((shot.label || shot.url || "shot").slice(0, 26))}</button>`).join("")}</div>`
          : `<div class="banner info" style="margin-bottom:10px"><span>◌</span><span>Screenshots require Chromium. Viewport rendering checks were skipped and recorded as "not performed".</span></div>`}
        <div class="metric-list">
          <div class="metric-row"><span class="k">Pages with meta viewport</span><span class="v">${pages.filter((p) => String(p.meta?.viewport || "").length > 0).length}/${pages.length}</span></div>
          <div class="metric-row"><span class="k">Pages with JS errors</span><span class="v">${new Set(jsErrors.map((e) => e.page)).size}</span></div>
          <div class="metric-row"><span class="k">Broken resources</span><span class="v">${brokenResources.length}</span></div>
          <div class="metric-row"><span class="k">Pages with forms</span><span class="v">${new Set(forms.map((f) => f.page)).size}</span></div>
        </div>
      </div>
    </div>
    <div class="card" style="margin-bottom:16px">
      <div class="card-head"><h2>Forms inventory</h2><span class="small faint">${forms.length} forms</span></div>
      ${forms.length
        ? `<div class="table-wrap"><table><thead><tr><th>Page</th><th>Action</th><th>Method</th><th>Inputs</th><th>CSRF</th><th>Password field</th></tr></thead><tbody>
          ${forms.map((form) => `<tr><td class="mono-break small">${esc(form.page)}</td>
            <td class="mono-break small">${esc(form.action || "(self)")}</td><td>${esc((form.method || "GET").toUpperCase())}</td>
            <td class="small">${(form.inputs || form.fields || []).length}</td>
            <td>${form.has_csrf_token ?? form.csrf ? `<span class="badge passed">yes</span>` : `<span class="badge skipped">no</span>`}</td>
            <td>${form.has_password ?? form.password ? `<span class="badge low">yes</span>` : "—"}</td></tr>`).join("")}
        </tbody></table></div>`
        : `<div class="table-empty">No forms discovered on crawled pages.</div>`}
    </div>
    <div class="card">
      <div class="card-head"><h2>Test results</h2><span class="small faint">${tests.length} checks</span></div>
      <div class="table-wrap" style="max-height:560px"><table><thead><tr><th>Check</th><th>Status</th><th>Expected</th><th>Actual</th><th class="num">Duration</th></tr></thead>
      <tbody>${tests.map((test) => `<tr>
        <td class="small"><strong>${esc(test.name)}</strong><div class="tiny faint mono-break">${esc(test.target_url || "")}</div></td>
        <td>${statusBadge(test.status)}</td>
        <td class="tiny faint" style="max-width:220px">${esc((test.expected_result || "").slice(0, 160))}</td>
        <td class="tiny" style="max-width:320px">${esc((test.actual_result || test.error_message || "").slice(0, 240))}</td>
        <td class="num small">${fmtMs(test.duration_ms)}</td></tr>`).join("")}
      </tbody></table></div>
    </div>`;

  chart(
    "fe-chart",
    barChartConfig(["Passed", "Failed", "Error", "Skipped", "Not performed"], [counts.passed, counts.failed, counts.error, counts.skipped, counts.not_performed], "#3b82f6", true),
  );
  document.querySelectorAll("[data-shot]").forEach((button) => {
    button.onclick = () => viewScreenshot(uuid, button.dataset.shot, "Rendering evidence");
  });
}
