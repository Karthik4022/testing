// Website Discovery: technology stack, site map, forms/APIs, robots + sitemap, payment hints.
import { api } from "../api.js";
import { esc, fmtBytes, fmtMs, pageHead, statusBadge, vt } from "./helpers.js";
import { noScanView, resolveScan, scanHeader, viewScreenshot } from "./shared.js";

export async function loadRoute(view, { query }) {
  const { uuid, scan, summary } = await resolveScan(query);
  if (!uuid) return noScanView(view, "Website Discovery", "Site map, technologies and structure");
  const [pages, screenshots] = await Promise.all([
    api.get(`/api/scans/${uuid}/pages`),
    api.get(`/api/scans/${uuid}/screenshots`).catch(() => []),
  ]);
  const discoveryRun = (scan.engine_runs || []).find((run) => run.engine === "discovery") || {};
  const metrics = discoveryRun.metrics || {};
  const technologies = (summary?.technologies || []).filter((tech) => tech.name);
  const shotsByUrl = new Map();
  screenshots.forEach((shot) => {
    if (shot.url) shotsByUrl.set(shot.url, shot);
  });

  const categoryGroups = technologies.reduce((acc, tech) => {
    acc[tech.category] = acc[tech.category] || [];
    acc[tech.category].push(tech);
    return acc;
  }, {});

  const robots = metrics.robots_txt || {};
  const sitemaps = metrics.sitemaps || [];
  const brokenLinks = metrics.broken_links || [];
  const unreachable = metrics.unreachable_urls || [];

  view.innerHTML = `
    ${pageHead("Website Discovery", "Breadth-first mapping within the authorized scope",
      `<a class="btn btn-sm" href="#/reports?scan=${encodeURIComponent(uuid)}">Reports</a>`)}
    ${scanHeader(scan)}
    <div class="grid cols-4" style="margin-bottom:16px">
      <div class="card"><div class="stat"><span class="label">Pages mapped</span><span class="value grad">${pages.length}</span>
        <span class="meta">${metrics.unique_urls_seen || 0} URLs seen · depth ${metrics.crawl_max_depth ?? "—"}</span></div></div>
      <div class="card"><div class="stat"><span class="label">Technologies</span><span class="value">${technologies.length}</span>
        <span class="meta">${Object.keys(categoryGroups).length} categories</span></div></div>
      <div class="card"><div class="stat"><span class="label">Forms / buttons</span>
        <span class="value">${metrics.forms_found || 0}<span class="faint" style="font-size:1rem"> / ${metrics.buttons_found || 0}</span></span>
        <span class="meta">${metrics.input_fields_found || 0} inputs · ${metrics.internal_links || 0} internal links</span></div></div>
      <div class="card"><div class="stat"><span class="label">Broken / unreachable</span>
        <span class="value ${brokenLinks.length ? "fail" : "pass"}">${brokenLinks.length} / ${unreachable.length}</span>
        <span class="meta">${robots.found ? `robots.txt parsed` : "no robots.txt"} · ${sitemaps.length} sitemap(s)</span></div></div>
    </div>
    <div class="grid cols-3" style="align-items:start">
      <div class="card span-2">
        <div class="card-head"><h2>Site map</h2><span class="small faint">${pages.length} pages</span></div>
        <div class="table-wrap" style="max-height:520px">
          <table><thead><tr><th>URL</th><th>Status</th><th>Depth</th><th>Title</th><th class="num">TTFB</th><th>Flags</th><th></th></tr></thead>
          <tbody>${pages
            .map((page) => {
              const shot = shotsByUrl.get(page.url);
              return `<tr>
                <td><div class="mono-break" style="max-width:420px">${esc(page.url)}</div></td>
                <td>${page.status_code ? `<span class="badge ${page.status_code < 400 ? "passed" : "failed"}">${page.status_code}</span>` : "—"}</td>
                <td class="num">${page.depth}</td>
                <td class="small">${esc((page.title || "").slice(0, 60)) || '<span class="faint">—</span>'}</td>
                <td class="num small">${fmtMs(page.response_time_ms)}</td>
                <td class="tiny">${page.is_login_page ? `<span class="badge low">login</span> ` : ""}${page.is_registration_page ? `<span class="badge low">register</span> ` : ""}${page.is_checkout_page ? `<span class="badge medium">checkout</span> ` : ""}${page.is_broken ? `<span class="badge failed">broken</span> ` : ""}${(page.forms || []).length ? `<span class="badge informational">${page.forms.length} form(s)</span>` : ""}</td>
                <td>${shot ? `<button class="link-btn" data-shot="${esc(shot.file_path)}">📷</button>` : ""}</td></tr>`;
            })
            .join("")}</tbody></table>
        </div>
      </div>
      <div>
        <div class="card" style="margin-bottom:16px">
          <div class="card-head"><h2>Technology stack</h2></div>
          ${technologies.length
            ? Object.entries(categoryGroups)
                .map(
                  ([category, items]) => `<div style="margin-bottom:12px">
                    <div class="label small faint" style="text-transform:uppercase;letter-spacing:.08em;margin-bottom:6px">${esc(category)}</div>
                    <div class="inline-chips">${items
                      .map((tech) => `<span class="chip" title="${esc(tech.evidence || "")}">${esc(tech.name)}${tech.version ? ` <span class="faint">${esc(tech.version)}</span>` : ""}</span>`)
                      .join("")}</div></div>`,
                )
                .join("")
            : `<p class="small faint">No technology signatures matched.</p>`}
        </div>
        <div class="card" style="margin-bottom:16px">
          <div class="card-head"><h2>Crawl policy</h2></div>
          <div class="metric-list">
            <div class="metric-row"><span class="k">robots.txt</span><span class="v">${robots.found ? `<span class="badge passed">found</span>` : `<span class="badge skipped">absent</span>`}</span></div>
            <div class="metric-row"><span class="k">Disallow rules</span><span class="v">${(robots.disallow_rules || []).length}</span></div>
            <div class="metric-row"><span class="k">Robots-skipped pages</span><span class="v">${metrics.robots_blocked ?? 0}</span></div>
            <div class="metric-row"><span class="k">Sitemaps</span><span class="v">${sitemaps.length}</span></div>
            <div class="metric-row"><span class="k">External links (not crawled)</span><span class="v">${(metrics.external_links || []).length}</span></div>
          </div>
          ${(robots.disallow_rules || []).length ? `<div class="tiny faint" style="margin-top:8px">Disallowed: ${esc((robots.disallow_rules || []).slice(0, 8).join(", "))}</div>` : ""}
        </div>
        <div class="card" style="margin-bottom:16px">
          <div class="card-head"><h2>API hints</h2></div>
          ${(metrics.api_hints || []).length
            ? `<div class="inline-chips">${metrics.api_hints.slice(0, 20).map((hint) => `<span class="chip mono">${esc(hint)}</span>`).join("")}</div>`
            : `<p class="small faint">No API references found in page source.</p>`}
        </div>
        <div class="card">
          <div class="card-head"><h2>Link health</h2></div>
          ${brokenLinks.length
            ? `<div class="table-wrap"><table><thead><tr><th>URL</th><th>Status</th></tr></thead><tbody>${brokenLinks
                .map((link) => `<tr><td class="mono-break">${esc(link.url)}</td><td>${esc(link.status ?? "")}</td></tr>`)
                .join("")}</tbody></table></div>`
            : `<p class="small faint">No broken links detected.</p>`}
          ${unreachable.length ? `<p class="tiny faint" style="margin-top:8px">${unreachable.length} URL(s) unreachable due to network errors (not HTTP 4xx/5xx).</p>` : ""}
        </div>
      </div>
    </div>`;

  document.querySelectorAll("[data-shot]").forEach((button) => {
    button.onclick = () => viewScreenshot(uuid, button.dataset.shot, "Page screenshot");
  });
}
