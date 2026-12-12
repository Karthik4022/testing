// Payment testing: provider detection + sandbox-API-only verification. Never real transactions.
import { api } from "../api.js";
import { esc, pageHead, statusBadge } from "./helpers.js";
import { noScanView, resolveScan, scanHeader } from "./shared.js";

export async function loadRoute(view, { query }) {
  const { uuid, scan, summary } = await resolveScan(query);
  if (!uuid) return noScanView(view, "Payment Testing", "Sandbox-only payment integration checks");
  const tests = await api.get(`/api/scans/${uuid}/tests?engine=payment`).catch(() => []);
  const run = (scan.engine_runs || []).find((item) => item.engine === "payment") || {};
  const metrics = run.metrics || {};
  const integrations = summary?.payment || [];
  const sandboxResults = metrics.sandbox_api_tests || {};

  view.innerHTML = `
    ${pageHead("Payment Testing", "Provider detection on public pages · sandbox API verification only")}
    ${scanHeader(scan)}
    <div class="banner warn"><span>⚠</span><span><strong>Sandbox only.</strong> The platform never performs real charges, never enters real card data
      and never tests refunds against live systems. Live transactions require a human operator.</span></div>
    <div class="grid cols-3" style="margin-bottom:16px">
      <div class="card"><div class="stat"><span class="label">Providers detected</span><span class="value grad">${integrations.length}</span>
        <span class="meta">from public checkout pages</span></div></div>
      <div class="card"><div class="stat"><span class="label">Sandbox APIs verified</span><span class="value">${Object.keys(sandboxResults).length}</span>
        <span class="meta">requires test keys in .env</span></div></div>
      <div class="card"><div class="stat"><span class="label">Checkout pages</span><span class="value">${(metrics.checkout_pages || []).length}</span>
        <span class="meta">flag-matched by URL/content heuristics</span></div></div>
    </div>
    <div class="grid cols-2" style="align-items:start;margin-bottom:16px">
      <div class="card">
        <div class="card-head"><h2>Detected integrations</h2></div>
        ${integrations.length
          ? `<div class="table-wrap"><table><thead><tr><th>Provider</th><th>Page</th><th>Mode</th><th>Confidence</th><th>Sandbox test</th></tr></thead><tbody>
            ${integrations.map((item) => `<tr>
              <td><strong>${esc(item.provider)}</strong></td>
              <td class="mono-break tiny" style="max-width:240px">${esc(item.detected_on || "—")}</td>
              <td>${item.mode ? `<span class="badge ${item.mode.includes("test") ? "passed" : item.mode === "live" ? "failed" : "informational"}">${esc(item.mode)}</span>` : "—"}</td>
              <td class="small">${(Number(item.confidence) * 100).toFixed(0)}%</td>
              <td>${item.sandbox_tested ? `<span class="badge ${item.test_outcome === "passed" ? "passed" : "failed"}">${esc(item.test_outcome || "tested")}</span>` : `<span class="badge skipped">not run</span>`}</td></tr>`).join("")}
          </tbody></table></div>`
          : `<div class="empty-state"><div class="big">▤</div><h3>No payment providers detected</h3>
            <p class="small">No Stripe, Razorpay, PayPal, Adyen or Paddle signatures were found on the crawled pages.</p></div>`}
        <h3 style="margin:18px 0 8px">Checkout pages inspected</h3>
        <div class="inline-chips">${(metrics.checkout_pages || []).length
          ? metrics.checkout_pages.map((url) => `<a class="chip mono" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url.slice(0, 70))}</a>`).join("")
          : `<span class="small faint">None identified.</span>`}</div>
      </div>
      <div>
        <div class="card" style="margin-bottom:16px">
          <div class="card-head"><h2>Sandbox verification</h2></div>
          ${Object.keys(sandboxResults).length
            ? Object.entries(sandboxResults).map(([provider, result]) => `<div class="metric-row">
                <span class="k">${esc(provider)}</span>
                <span class="v">${result?.ok ? `<span class="badge passed">verified</span>` : `<span class="badge failed">${esc(result?.status || "failed")}</span>`}</span></div>
                ${result?.detail ? `<div class="tiny faint" style="margin:-4px 0 8px">${esc(String(result.detail).slice(0, 220))}</div>` : ""}`).join("")
            : `<p class="small muted">No sandbox API keys configured. Set <code>STRIPE_TEST_SECRET_KEY</code> or
               <code>RAZORPAY_TEST_KEY_ID</code>/<code>RAZORPAY_TEST_KEY_SECRET</code> in <code>.env</code> to enable
               authenticated sandbox checks (test-mode only, no charges).</p>`}
        </div>
        <div class="card">
          <div class="card-head"><h2>Payment checks</h2></div>
          <div class="metric-list">
            ${tests.length
              ? tests.map((test) => `<div class="metric-row"><span class="k small" style="max-width:210px">${esc(test.name)}</span><span class="v">${statusBadge(test.status)}</span></div>
                  ${test.actual_result ? `<div class="tiny faint" style="margin:-4px 0 8px">${esc(test.actual_result.slice(0, 180))}</div>` : ""}`).join("")
              : `<span class="small faint">No payment checks recorded.</span>`}
          </div>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-head"><h2>What this engine will never do</h2></div>
      <div class="grid cols-2">
        <ul class="small muted" style="margin:0;padding-left:18px">
          <li>Submit real card numbers or test PANs to live gateways</li>
          <li>Trigger real charges, refunds or payouts</li>
          <li>Attempt webhook forgery against production endpoints</li>
        </ul>
        <ul class="small muted" style="margin:0;padding-left:18px">
          <li>Bypass 3-D Secure or payment authentication flows</li>
          <li>Exfiltrate any payment data encountered</li>
          <li>Test amount tampering beyond a non-destructive observation</li>
        </ul>
      </div>
    </div>`;
}
