// Reports: generated artifacts, integrity hashes, in-app Markdown preview, downloads.
import { api } from "../api.js";
import { esc, fmtBytes, fmtDate, pageHead, kvList, riskPill, toast } from "./helpers.js";
import { noScanView, resolveScan, scanHeader } from "./shared.js";

export async function loadRoute(view, { query }) {
  const { uuid, scan, summary } = await resolveScan(query);
  if (!uuid) return noScanView(view, "Detailed Reports", "MD, JSON, HTML and PDF artifacts");
  const generated = {};
  // Reports are registered on the scan record only via download/DB rows; probe each format.
  const formats = [
    { id: "md", label: "Markdown", desc: "Human-readable report with all sections", icon: "◫" },
    { id: "json", label: "JSON", desc: "Machine-readable full dataset", icon: "{}" },
    { id: "html", label: "HTML", desc: "Self-contained styled report", icon: "◧" },
    { id: "pdf", label: "PDF", desc: "Executive PDF via ReportLab", icon: "▤" },
  ];
  await Promise.all(
    formats.map(async (format) => {
      try {
        const response = await fetch(`/api/scans/${uuid}/report/${format.id}`, { method: "HEAD", credentials: "same-origin" });
        generated[format.id] = response.ok;
      } catch (_) {
        generated[format.id] = false;
      }
    }),
  );
  let markdown = "";
  if (generated.md) {
    try {
      const response = await fetch(`/api/scans/${uuid}/report/md`, { credentials: "same-origin" });
      if (response.ok) markdown = await response.text();
    } catch (_) {
      markdown = "";
    }
  }
  const isTerminal = ["completed", "failed", "cancelled", "timeout"].includes(scan.status);

  view.innerHTML = `
    ${pageHead("Detailed Reports", "Every report is generated from the persisted scan — never templated placeholders",
      `<button class="btn btn-sm" id="refresh-reports">Re-check artifacts</button>`)}
    ${scanHeader(scan)}
    ${!isTerminal
      ? `<div class="banner info"><span>⏳</span><span>Reports are produced after validation and AI analysis. This scan is <strong>${esc(scan.status)}</strong>.</span></div>`
      : !generated.md
        ? `<div class="banner warn"><span>◌</span><span>No report artifacts found for this scan.</span></div>`
        : ""}
    <div class="grid cols-4" style="margin-bottom:16px">
      ${formats.map((format) => `<div class="card report-card">
        <div class="report-icon">${format.icon}</div>
        <h3>${format.label}</h3>
        <p class="tiny faint">${format.desc}</p>
        ${generated[format.id]
          ? `<a class="btn btn-sm btn-primary btn-block" href="/api/scans/${encodeURIComponent(uuid)}/report/${format.id}" target="_blank" rel="noopener" download>Download</a>`
          : `<button class="btn btn-sm btn-block" disabled>Not generated</button>`}
      </div>`).join("")}
    </div>
    <div class="grid cols-3" style="align-items:start">
      <div class="card">
        <div class="card-head"><h2>Scan facts</h2></div>
        ${kvList([
          ["Scan ID", `<span class="mono">${esc(uuid)}</span>`],
          ["Target", `<span class="mono-break">${esc(scan.website_url || "—")}</span>`],
          ["Status", esc(scan.status)],
          ["Risk", riskPill(scan.risk_level, scan.risk_score)],
          ["Duration", scan.duration_seconds ? `${Math.round(scan.duration_seconds)} s` : "—"],
          ["Started", fmtDate(scan.started_at)],
          ["Finished", fmtDate(scan.finished_at)],
          ["Authorized by", esc(scan.authorization_name || "—")],
          ["Active testing", scan.active_testing_enabled ? "<span class='badge medium'>enabled</span>" : "<span class='badge passed'>passive</span>"],
          ["Load testing", scan.load_testing_enabled ? "<span class='badge medium'>enabled</span>" : "<span class='badge passed'>disabled</span>"],
          ["Payment testing", scan.payment_testing_enabled ? "<span class='badge medium'>enabled</span>" : "<span class='badge passed'>disabled</span>"],
        ])}
        <h3 style="margin-top:18px">Findings summary</h3>
        <div class="inline-chips">
          ${["critical", "high", "medium", "low", "informational"].map((severity) => `<span class="badge ${severity}">${severity} ${summary?.severity_counts?.[severity] ?? 0}</span>`).join("")}
        </div>
        <h3 style="margin-top:18px">Integrity</h3>
        <p class="tiny faint">Every artifact is hashed (SHA-256) in the database at generation time. Downloads are audit-logged
          and served through a path-confined endpoint.</p>
      </div>
      <div class="card span-2">
        <div class="card-head"><h2>Report preview</h2>
          ${markdown ? `<a class="link-btn" href="/api/scans/${encodeURIComponent(uuid)}/report/html" target="_blank" rel="noopener">Open styled HTML</a>` : ""}
        </div>
        ${markdown
          ? `<div class="report-preview markdown" id="report-preview"></div>`
          : `<div class="empty-state"><div class="big">◫</div><h3>No Markdown artifact yet</h3>
             <p class="small">Run a scan to completion, then return here. Reports are written to <code>reports/&lt;scan&gt;/</code>.</p></div>`}
      </div>
    </div>`;

  if (markdown) {
    document.getElementById("report-preview").innerHTML = renderMarkdown(markdown);
  }
  document.getElementById("refresh-reports").onclick = () => {
    toast("Re-checking artifacts…", "info", 1400);
    setTimeout(() => location.reload(), 500);
  };
}

// Deliberately small Markdown renderer: escapes first, then applies a safe subset.
export function renderMarkdown(text) {
  let html = esc(text);
  html = html.replace(/^### (.*)$/gm, "<h4>$1</h4>");
  html = html.replace(/^## (.*)$/gm, "<h3>$1</h3>");
  html = html.replace(/^# (.*)$/gm, "<h2>$1</h2>");
  html = html.replace(/^&gt; (.*)$/gm, "<blockquote>$1</blockquote>");
  html = html.replace(/^- (.*)$/gm, "<li>$1</li>");
  html = html.replace(/(<li>[\s\S]*?<\/li>)(?!\s*<li>)/g, "<ul>$1</ul>");
  html = html.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
  html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
  html = html.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  html = html.replace(/^\|(.+)\|$/gm, (line) => {
    const cells = line.slice(1, -1).split("|").map((cell) => cell.trim());
    if (cells.every((cell) => /^:?-{2,}:?$/.test(cell))) return "";
    return `<tr>${cells.map((cell) => `<td>${cell}</td>`).join("")}</tr>`;
  });
  html = html.replace(/(<tr>[\s\S]*?<\/tr>)(?!\s*<tr>)/g, "<table>$1</table>");
  html = html
    .split(/\n{2,}/)
    .map((block) => (/^<(h\d|ul|table|blockquote|tr)/.test(block.trim()) ? block : `<p>${block.replace(/\n/g, " ")}</p>`))
    .join("\n");
  return html;
}
