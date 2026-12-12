// Backend / API testing: discovered endpoints, contract checks, OpenAPI specs.
import { api } from "../api.js";
import { esc, fmtMs, pageHead, statusBadge } from "./helpers.js";
import { noScanView, resolveScan, scanHeader } from "./shared.js";

export async function loadRoute(view, { query }) {
  const { uuid, scan, summary } = await resolveScan(query);
  if (!uuid) return noScanView(view, "Backend / API Testing", "Endpoint discovery and contract validation");
  const tests = await api.get(`/api/scans/${uuid}/tests?engine=api`);
  const run = (scan.engine_runs || []).find((item) => item.engine === "api") || {};
  const metrics = run.metrics || {};
  const endpoints = summary?.endpoints || [];
  const specs = metrics.specifications || {};
  const counts = { passed: 0, failed: 0, error: 0, skipped: 0, not_performed: 0 };
  tests.forEach((test) => {
    counts[test.status] = (counts[test.status] || 0) + 1;
  });
  const authRequired = endpoints.filter((endpoint) => endpoint.requires_auth);
  const unreliable = endpoints.filter((endpoint) => endpoint.status_code === null || endpoint.status_code >= 500);

  view.innerHTML = `
    ${pageHead("Backend / API Testing", "Safe GET/OPTIONS discovery only — no state-changing API calls are issued",
      `<a class="btn btn-sm" href="#/security?scan=${encodeURIComponent(uuid)}">Security center</a>`)}
    ${scanHeader(scan)}
    <div class="banner info"><span>◇</span><span>Only idempotent <strong>GET/OPTIONS</strong> requests are used against APIs.
      Destructive verbs, fuzzing payloads and authenticated state changes are out of scope by design.</span></div>
    <div class="grid cols-4" style="margin-bottom:16px">
      <div class="card"><div class="stat"><span class="label">Endpoints discovered</span><span class="value grad">${endpoints.length}</span>
        <span class="meta">${Object.values(specs).filter((s) => s && s.found).length} API specification(s)</span></div></div>
      <div class="card"><div class="stat"><span class="label">Contract checks passed</span><span class="value pass">${counts.passed}</span>
        <span class="meta">${counts.failed} failed · ${counts.error} error</span></div></div>
      <div class="card"><div class="stat"><span class="label">Auth-protected</span><span class="value">${authRequired.length}</span>
        <span class="meta">of ${endpoints.length} endpoints (401/403)</span></div></div>
      <div class="card"><div class="stat"><span class="label">Unreliable endpoints</span><span class="value ${unreliable.length ? "fail" : "pass"}">${unreliable.length}</span>
        <span class="meta">5xx or unresolvable responses</span></div></div>
    </div>
    <div class="grid cols-3" style="align-items:start">
      <div class="card span-2">
        <div class="card-head"><h2>Discovered endpoints</h2><span class="small faint">${endpoints.length}</span></div>
        ${endpoints.length
          ? `<div class="table-wrap" style="max-height:520px"><table><thead><tr><th>Endpoint</th><th>Method</th><th>Source</th><th>Status</th><th class="num">Latency</th><th>Auth</th></tr></thead><tbody>
            ${endpoints.map((endpoint) => `<tr>
              <td class="mono-break small" style="max-width:340px">${esc(endpoint.url)}</td>
              <td><span class="chip">${esc(endpoint.method || "GET")}</span></td>
              <td class="tiny faint">${esc(endpoint.source || "—")}</td>
              <td>${endpoint.status_code ? `<span class="badge ${endpoint.status_code < 400 ? "passed" : endpoint.status_code === 401 || endpoint.status_code === 403 ? "medium" : "failed"}">${endpoint.status_code}</span>` : "—"}</td>
              <td class="num small">${fmtMs(endpoint.response_time_ms)}</td>
              <td>${endpoint.requires_auth ? `<span class="badge low">required</span>` : `<span class="badge passed">open</span>`}</td></tr>`).join("")}
          </tbody></table></div>`
          : `<div class="table-empty">No API endpoints were discovered. No OpenAPI/Swagger document, page reference or conventional path responded.</div>`}
      </div>
      <div>
        <div class="card" style="margin-bottom:16px">
          <div class="card-head"><h2>Specifications</h2></div>
          <div class="metric-list">
            ${Object.entries(specs).length
              ? Object.entries(specs).map(([name, info]) => `<div class="metric-row"><span class="k small">${esc(name)}</span>
                <span class="v">${info?.found ? `<span class="badge passed">found</span>` : `<span class="badge skipped">absent</span>`}</span></div>`).join("")
              : `<span class="small faint">No specification probes recorded.</span>`}
          </div>
          <p class="tiny faint" style="margin-top:10px">Probed paths include /openapi.json, /swagger.json, /api-docs and /swagger-ui.</p>
        </div>
        <div class="card">
          <div class="card-head"><h2>Contract checks</h2><span class="small faint">${tests.length}</span></div>
          <div class="metric-list" style="max-height:420px;overflow:auto">
            ${tests.length
              ? tests.map((test) => `<div class="metric-row"><span class="k small" style="max-width:190px">${esc(test.name)}</span><span class="v">${statusBadge(test.status)}</span></div>`).join("")
              : `<span class="small faint">No API checks recorded.</span>`}
          </div>
        </div>
      </div>
    </div>`;
}
