// Scan history: server-paginated, filterable, with audit trail and per-engine test matrix.
import { api } from "../api.js";
import { store } from "../store.js";
import { esc, fmtDate, fmtMs, pageHead, riskPill, statusBadge, toast, confirmDialog } from "./helpers.js";

export async function loadRoute(view, { query }) {
  const state = {
    page: Math.max(1, Number(query.get("page") || 1)),
    size: 15,
    status: query.get("status") || "all",
    total: 0,
  };

  view.innerHTML = `
    ${pageHead("Scan History", "Every scan is immutable, audit-logged and reproducible",
      `<a class="btn btn-primary btn-sm" href="#/scan/new">New scan</a>`)}
    <div class="grid cols-3" style="align-items:start">
      <div class="card span-2">
        <div class="card-head"><h2>Scans</h2>
          <div style="display:flex;gap:8px;align-items:center">
            <select id="status-filter" aria-label="Filter by status" style="padding:6px 10px;border-radius:8px;background:#141423;color:var(--text);border:1px solid var(--line)">
              ${["all", "completed", "running", "queued", "paused", "failed", "cancelled"].map((s) => `<option value="${s}" ${s === state.status ? "selected" : ""}>${s === "all" ? "All statuses" : s}</option>`).join("")}
            </select>
            <button class="btn btn-sm" id="refresh">Refresh</button>
          </div>
        </div>
        <div id="scan-table"><div class="skeleton"></div></div>
        <div class="pager" id="pager"></div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Audit trail</h2><span class="small faint">latest 60</span></div>
        <div id="audit-list" class="metric-list" style="max-height:640px;overflow:auto"><div class="skeleton"></div></div>
      </div>
    </div>`;

  const loadScans = async () => {
    const params = new URLSearchParams({ page: state.page, page_size: state.size });
    if (state.status !== "all") params.set("status", state.status);
    const data = await api.get(`/api/scans?${params.toString()}`);
    state.total = data.total ?? (data.items || []).length;
    const items = data.items || [];
    document.getElementById("scan-table").innerHTML = items.length
      ? `<div class="table-wrap"><table><thead><tr><th>Target</th><th>Status</th><th>Risk</th><th>Findings</th><th>Auth</th><th>Duration</th><th>Started</th><th></th></tr></thead><tbody>
        ${items.map((scan) => `<tr>
          <td><strong class="small">${esc(scan.hostname || scan.website_url || scan.uuid)}</strong>
            <div class="tiny faint mono">${esc(scan.uuid.slice(0, 8))}${scan.active_testing_enabled ? ` · <span class="badge medium">active</span>` : ""}</div></td>
          <td>${statusBadge(scan.status)}<div class="tiny faint">${Math.round((scan.progress || 0) * 100)}%</div></td>
          <td>${riskPill(scan.risk_level, scan.risk_score)}</td>
          <td class="tiny"><span class="badge critical">${scan.critical_count ?? 0}</span>
            <span class="badge high">${scan.high_count ?? 0}</span>
            <span class="badge medium">${scan.medium_count ?? 0}</span>
            <span class="badge low">${scan.low_count ?? 0}</span></td>
          <td class="tiny faint">${esc((scan.authorization_name || "—").slice(0, 18))}</td>
          <td class="small">${scan.duration_seconds ? `${Math.round(scan.duration_seconds)}s` : "—"}</td>
          <td class="tiny faint">${fmtDate(scan.created_at)}</td>
          <td><div class="row-actions">
            <button class="link-btn" data-open="${esc(scan.uuid)}">Open</button>
            <button class="link-btn" data-retry="${esc(scan.uuid)}">Retry</button>
            <button class="link-btn danger" data-delete="${esc(scan.uuid)}">Delete</button>
          </div></td></tr>`).join("")}
      </tbody></table></div>`
      : `<div class="table-empty">No scans match this filter.</div>`;

    const pages = Math.max(1, Math.ceil(state.total / state.size));
    document.getElementById("pager").innerHTML = `
      <span class="small faint">${state.total} scan(s) · page ${state.page} of ${pages}</span>
      <div class="pager-buttons">
        <button class="btn btn-sm" ${state.page <= 1 ? "disabled" : ""} data-page="${state.page - 1}">Previous</button>
        <button class="btn btn-sm" ${state.page >= pages ? "disabled" : ""} data-page="${state.page + 1}">Next</button>
      </div>`;
    document.querySelectorAll("[data-page]").forEach((button) => {
      button.onclick = () => {
        state.page = Number(button.dataset.page);
        loadScans();
      };
    });
    document.querySelectorAll("[data-open]").forEach((button) => {
      button.onclick = () => {
        store.setActiveScan(button.dataset.open);
        location.hash = `#/security?scan=${encodeURIComponent(button.dataset.open)}`;
      };
    });
    document.querySelectorAll("[data-retry]").forEach((button) => {
      button.onclick = async () => {
        try {
          const created = await api.post(`/api/scans/${button.dataset.retry}/retry`);
          toast(`Re-queued scan ${String(created.uuid || "").slice(0, 8)}`, "success");
          store.setActiveScan(created.uuid);
          loadScans();
        } catch (err) {
          toast(err.message, "error");
        }
      };
    });
    document.querySelectorAll("[data-delete]").forEach((button) => {
      button.onclick = async () => {
        const ok = await confirmDialog({
          title: "Delete scan?",
          body: `<p class="small muted">The scan record, findings and generated reports are permanently removed. The audit entry remains.</p>`,
          confirmText: "Delete",
          danger: true,
        });
        if (!ok) return;
        try {
          await api.delete(`/api/scans/${button.dataset.delete}`);
          toast("Scan deleted", "success");
          loadScans();
        } catch (err) {
          toast(err.message, "error");
        }
      };
    });
  };

  const loadAudit = async () => {
    try {
      const rows = await api.get("/api/dashboard/audit?limit=60");
      document.getElementById("audit-list").innerHTML = rows.length
        ? rows.map((row) => `<div class="audit-row">
            <div style="display:flex;justify-content:space-between;gap:8px">
              <span class="small"><strong>${esc(row.action)}</strong></span>
              <span class="tiny faint">${fmtDate(row.created_at)}</span></div>
            <div class="tiny faint">${esc(row.actor || "system")}${row.target ? ` → ${esc(row.target)}` : ""}${row.scan_uuid ? ` · <span class="mono">${esc(String(row.scan_uuid).slice(0, 8))}</span>` : ""}</div>
            ${row.outcome && row.outcome !== "success" ? `<span class="badge failed">${esc(row.outcome)}</span>` : ""}
          </div>`).join("")
        : `<span class="small faint">No audit entries.</span>`;
    } catch (_) {
      document.getElementById("audit-list").innerHTML = `<span class="small faint">Audit unavailable.</span>`;
    }
  };

  document.getElementById("status-filter").onchange = (event) => {
    state.status = event.target.value;
    state.page = 1;
    loadScans();
  };
  document.getElementById("refresh").onclick = () => {
    loadScans();
    loadAudit();
  };
  await Promise.all([loadScans(), loadAudit()]);
}
