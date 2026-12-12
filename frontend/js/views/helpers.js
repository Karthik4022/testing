// Re-export UI helpers for views + tiny additions.
export {
  esc,
  fmtDate,
  fmtNumber,
  fmtMs,
  fmtBytes,
  severityBadge,
  statusBadge,
  validationBadge,
  riskPill,
  emptyState,
  pageHead,
  kvList,
  relativeTime,
  chart,
  barChartConfig,
  lineChartConfig,
  severityChartConfig,
  CHART_PALETTE,
  modal,
  closeModal,
  toast,
  confirmDialog,
} from "../ui.js";

export function vt(value, fallback = "—") {
  if (value === null || value === undefined || value === "") return `<span class="faint">${fallback}</span>`;
  return String(value);
}

export function titleize(key) {
  return String(key)
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

export function metricRow(key, value) {
  return `<div class="metric-row"><span class="k">${key}</span><span class="v">${value}</span></div>`;
}

export function pretty(value) {
  if (value === undefined || value === null) return "—";
  if (typeof value === "object") return JSON.stringify(value, null, 2);
  return String(value);
}

export function copyButton(text, label = "Copy") {
  const id = `copy-${Math.random().toString(36).slice(2, 8)}`;
  setTimeout(() => {
    const btn = document.getElementById(id);
    if (btn) {
      btn.onclick = () => {
        navigator.clipboard?.writeText(text).then(
          () => (btn.textContent = "Copied"),
          () => (btn.textContent = "Unavailable"),
        );
      };
    }
  });
  return `<button class="btn btn-sm" id="${id}">${label}</button>`;
}
