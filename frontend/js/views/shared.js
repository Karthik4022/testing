// Shared view helpers used by scan-scoped pages.
import { api } from "../api.js";
import { store } from "../store.js";
import { esc, fmtDate, pageHead, toast } from "../ui.js";

export function noScanView(view, title, subtitle) {
  view.innerHTML = `${pageHead(title, subtitle)}
    <div class="card"><div class="empty-state"><div class="big">◈</div><h3>No scan selected</h3>
    <p>Run a scan first, or select one in the header.</p><a class="btn btn-primary" href="#/scan/new">Start a scan</a></div></div>`;
}

export function scanHeader(scan, subtitle) {
  const state = scan ? scan.status : "no scan";
  return `<div class="banner info">
    <span>◈</span>
    <div style="flex:1;min-width:0">
      <strong>${esc(scan?.website_url || "—")}</strong>
      <div class="tiny faint mono">${esc(scan?.uuid || "")} · ${esc(state)} · started ${fmtDate(scan?.started_at)}</div>
    </div>
  </div>`;
}

export async function resolveScan(query) {
  const uuid = query?.get("scan") || store.activeScan;
  if (!uuid) return { uuid: null, scan: null, summary: null };
  if (query?.get("scan")) store.setActiveScan(uuid);
  try {
    const [scan, summary] = await Promise.all([
      api.get(`/api/scans/${uuid}`),
      api.get(`/api/scans/${uuid}/summary`).catch(() => null),
    ]);
    return { uuid, scan, summary };
  } catch (err) {
    if (err.status === 404) return { uuid: null, scan: null, summary: null };
    throw err;
  }
}

export function tabsHtml(tabs, active) {
  return `<div class="tabs" role="tablist">${tabs
    .map((tab) => `<button role="tab" data-tab="${esc(tab.id)}" class="${tab.id === active ? "active" : ""}">${esc(tab.label)}${tab.count !== undefined ? ` <span class="faint">(${tab.count})</span>` : ""}</button>`)
    .join("")}</div>`;
}

export function bindTabs(container, onChange) {
  const buttons = container.querySelectorAll("[data-tab]");
  buttons.forEach((button) => {
    button.addEventListener("click", () => {
      buttons.forEach((b) => b.classList.toggle("active", b === button));
      onChange(button.dataset.tab);
    });
  });
}

export function viewScreenshot(uuid, filePath, label) {
  const url = `/api/artifacts/${encodeURIComponent(uuid)}/${filePath.split("/").map(encodeURIComponent).join("/")}`;
  const root = document.getElementById("modal-root");
  root.innerHTML = `<div class="modal" role="dialog" aria-modal="true" aria-label="Screenshot">
    <h2>${esc(label || "Screenshot")}</h2>
    <img src="${url}" alt="${esc(label || "screenshot")}" style="max-width:100%;border-radius:10px;border:1px solid #23233a">
    <div class="modal-actions"><button class="btn" id="close-shot">Close</button></div></div>`;
  root.querySelector("#close-shot").onclick = () => {
    root.innerHTML = "";
  };
  root.onclick = (event) => {
    if (event.target === root) root.innerHTML = "";
  };
}

export function severityFilterBar(activeSeverity = "all", activeValidation = "all") {
  const severities = ["all", "critical", "high", "medium", "low", "informational"];
  const validations = ["all", "confirmed", "potential", "informational", "false_positive"];
  return `<div class="filter-bar">
    <select id="filter-severity" aria-label="Filter severity">${severities
      .map((s) => `<option value="${s}" ${s === activeSeverity ? "selected" : ""}>${s === "all" ? "All severities" : s}</option>`)
      .join("")}</select>
    <select id="filter-validation" aria-label="Filter validation">${validations
      .map((s) => `<option value="${s}" ${s === activeValidation ? "selected" : ""}>${s === "all" ? "All validation states" : s.replace(/_/g, " ")}</option>`)
      .join("")}</select>
    <input id="filter-search" placeholder="Search findings, URLs, CWE…" aria-label="Search">
  </div>`;
}

export function bindSeverityFilters(container, findings, renderFn) {
  const severitySelect = container.querySelector("#filter-severity");
  const validationSelect = container.querySelector("#filter-validation");
  const searchInput = container.querySelector("#filter-search");
  const apply = () => {
    const severity = severitySelect?.value || "all";
    const validation = validationSelect?.value || "all";
    const query = (searchInput?.value || "").trim().toLowerCase();
    const filtered = findings.filter((finding) => {
      if (severity !== "all" && finding.severity !== severity) return false;
      if (validation !== "all" && finding.validation_status !== validation) return false;
      if (query) {
        const haystack = `${finding.name} ${finding.slug} ${finding.affected_url} ${finding.cwe || ""} ${finding.owasp_category || ""} ${finding.parameter || ""}`.toLowerCase();
        if (!haystack.includes(query)) return false;
      }
      return true;
    });
    renderFn(filtered);
  };
  severitySelect?.addEventListener("change", apply);
  validationSelect?.addEventListener("change", apply);
  searchInput?.addEventListener("input", apply);
  apply();
}

export function findingCard(finding, { open = false } = {}) {
  const statusClass = String(finding.validation_status || "").replace(/_/g, "-");
  return `<details class="card tight" ${open ? "open" : ""} style="margin-bottom:12px">
    <summary style="cursor:pointer;list-style:none;display:flex;gap:10px;align-items:center;flex-wrap:wrap">
      <span class="badge ${esc(finding.severity)}">${esc(finding.severity)}</span>
      <strong style="flex:1;min-width:200px">${esc(finding.name)}</strong>
      <span class="badge ${esc(statusClass)}">${esc(String(finding.validation_status || "").replace(/_/g, " "))}</span>
      <span class="tiny faint">confidence ${(Number(finding.confidence) || 0).toFixed(2)}</span>
    </summary>
    <div style="margin-top:14px;display:grid;gap:10px">
      <div class="tiny faint mono-break">${esc(finding.affected_url)}${finding.parameter ? ` <span class="badge low">${esc(finding.parameter)}</span>` : ""}</div>
      <div class="inline-chips">${finding.cwe ? `<span class="chip">${esc(finding.cwe)}</span>` : ""}${
        finding.owasp_category ? `<span class="chip">${esc(finding.owasp_category)}</span>` : ""
      }${finding.detection_method ? `<span class="chip">${esc(finding.detection_method)}</span>` : ""}${
        finding.ml_prediction ? `<span class="chip">ML advisory: ${esc(finding.ml_prediction)}</span>` : ""
      }</div>
      ${finding.description ? `<p class="small">${esc(finding.description)}</p>` : ""}
      ${finding.validation_notes ? `<p class="small faint"><em>Validation:</em> ${esc(finding.validation_notes)}</p>` : ""}
      ${finding.evidence ? `<div><div class="label small faint">Evidence</div><pre>${esc(String(finding.evidence).slice(0, 2500))}</pre></div>` : ""}
      ${finding.reproduction_steps ? `<div><div class="label small faint">Reproduction</div><p class="small">${esc(finding.reproduction_steps)}</p></div>` : ""}
      ${finding.remediation ? `<div><div class="label small faint">Remediation</div><p class="small">${esc(finding.remediation)}</p></div>` : ""}
      ${Array.isArray(finding.references) && finding.references.length
        ? `<div class="tiny">${finding.references.map((ref) => `<a href="${esc(ref)}" target="_blank" rel="noopener noreferrer">${esc(ref.slice(0, 90))}</a>`).join(" · ")}</div>`
        : ""}
    </div></details>`;
}

export function copyToClipboard(text) {
  navigator.clipboard
    ?.writeText(text)
    .then(() => toast("Copied to clipboard", "success", 1500))
    .catch(() => toast("Clipboard unavailable", "error"));
}

export function downloadLink(scanUuid, format) {
  return `/api/scans/${encodeURIComponent(scanUuid)}/report/${format}`;
}
