// Rendering helpers: escaping, badges, toasts, modals, charts, formatting.
const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

export function esc(value) {
  if (value === null || value === undefined) return "";
  return String(value).replace(/[&<>"']/g, (ch) => ESCAPES[ch]);
}

export function fmtDate(value, withTime = true) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return withTime
    ? date.toLocaleString(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" })
    : date.toLocaleDateString();
}

export function fmtNumber(value, digits = 0) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
  return Number(value).toLocaleString(undefined, { maximumFractionDigits: digits, minimumFractionDigits: 0 });
}

export function fmtMs(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
  const n = Number(value);
  return n >= 1000 ? `${(n / 1000).toFixed(2)} s` : `${n.toFixed(0)} ms`;
}

export function fmtBytes(value) {
  if (!value) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let n = Number(value);
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i += 1;
  }
  return `${n.toFixed(n >= 10 || i === 0 ? 0 : 1)} ${units[i]}`;
}

export function severityBadge(sev) {
  const s = String(sev || "informational").toLowerCase();
  return `<span class="badge ${esc(s)}">${esc(s)}</span>`;
}

export function statusBadge(status) {
  const s = String(status || "").toLowerCase();
  return `<span class="badge ${esc(s.replace(/_/g, "-"))}">${esc(s.replace(/_/g, " "))}</span>`;
}

export function validationBadge(status) {
  const s = String(status || "not_tested").toLowerCase();
  const label = s === "false_positive" ? "false positive" : s.replace(/_/g, " ");
  return `<span class="badge ${esc(s.replace(/_/g, "-"))}">${esc(label)}</span>`;
}

export function riskPill(level, score) {
  const l = String(level || "unknown").toLowerCase();
  return `<span class="badge ${esc(l === "none" ? "informational" : l)}">${esc(l)}${score !== undefined && score !== null ? ` · ${Number(score).toFixed(0)}` : ""}</span>`;
}

export function toast(message, type = "info", timeout = 4200) {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transform = "translateX(20px)";
    el.style.transition = "all .25s";
    setTimeout(() => el.remove(), 260);
  }, timeout);
}

export function confirmDialog({ title, body, confirmText = "Confirm", danger = false }) {
  return new Promise((resolve) => {
    const root = document.getElementById("modal-root");
    root.innerHTML = `<div class="modal" role="dialog" aria-modal="true" aria-label="${esc(title)}">
      <h2>${esc(title)}</h2>
      <div>${body}</div>
      <div class="modal-actions">
        <button class="btn" data-action="cancel">Cancel</button>
        <button class="btn ${danger ? "btn-danger" : "btn-primary"}" data-action="ok">${esc(confirmText)}</button>
      </div></div>`;
    const close = (value) => {
      root.innerHTML = "";
      resolve(value);
    };
    root.querySelector('[data-action="cancel"]').onclick = () => close(false);
    root.querySelector('[data-action="ok"]').onclick = () => close(true);
    root.onclick = (event) => {
      if (event.target === root) close(false);
    };
  });
}

export function modal({ title, body, actions = [] }) {
  const root = document.getElementById("modal-root");
  root.innerHTML = `<div class="modal" role="dialog" aria-modal="true" aria-label="${esc(title)}">
    <h2>${esc(title)}</h2><div>${body}</div>
    <div class="modal-actions">${actions
      .map((a, i) => `<button class="btn ${a.className || ""}" data-modal-action="${i}">${esc(a.label)}</button>`)
      .join("")}</div></div>`;
  actions.forEach((action, index) => {
    const btn = root.querySelector(`[data-modal-action="${index}"]`);
    if (btn) btn.onclick = () => action.onClick && action.onClick(root);
  });
  root.onclick = (event) => {
    if (event.target === root) root.innerHTML = "";
  };
  return root;
}

export function closeModal() {
  document.getElementById("modal-root").innerHTML = "";
}

export function emptyState(icon, title, detail = "") {
  return `<div class="empty-state"><div class="big">${esc(icon)}</div><h3>${esc(title)}</h3>${
    detail ? `<p class="small">${detail}</p>` : ""
  }</div>`;
}

const CHART_PALETTE = ["#8b5cf6", "#3b82f6", "#22d3ee", "#34d399", "#fbbf24", "#fb923c", "#f87171", "#f472b6", "#a78bfa", "#38bdf8"];
const chartRegistry = new Map();

if (window.Chart) {
  Chart.defaults.color = "#a5a5c0";
  Chart.defaults.borderColor = "#23233a";
  Chart.defaults.font.family = "'Inter', system-ui, sans-serif";
  Chart.defaults.font.size = 11.5;
  Chart.defaults.plugins.legend.labels.boxWidth = 10;
  Chart.defaults.plugins.legend.labels.boxHeight = 10;
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
}

export function chart(canvasId, config) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || !window.Chart) return null;
  if (chartRegistry.has(canvasId)) {
    try {
      chartRegistry.get(canvasId).destroy();
    } catch (_) {
      /* noop */
    }
    chartRegistry.delete(canvasId);
  }
  const instance = new Chart(canvas, config);
  chartRegistry.set(canvasId, instance);
  return instance;
}

export function destroyCharts() {
  for (const instance of chartRegistry.values()) {
    try {
      instance.destroy();
    } catch (_) {
      /* noop */
    }
  }
  chartRegistry.clear();
}

export { CHART_PALETTE };

export function severityChartConfig(severity) {
  const labels = ["Critical", "High", "Medium", "Low", "Info"];
  const keys = ["critical", "high", "medium", "low", "informational"];
  const colors = ["#f87171", "#fb923c", "#fbbf24", "#3b82f6", "#818cf8"];
  return {
    type: "doughnut",
    data: {
      labels,
      datasets: [
        {
          data: keys.map((k) => severity[k] || 0),
          backgroundColor: colors,
          borderColor: "#0c0c16",
          borderWidth: 3,
          hoverOffset: 6,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "66%",
      plugins: { legend: { position: "bottom" } },
    },
  };
}

export function lineChartConfig(labels, datasets) {
  return {
    type: "line",
    data: {
      labels,
      datasets: datasets.map((dataset, index) => ({
        label: dataset.label,
        data: dataset.data,
        borderColor: dataset.color || CHART_PALETTE[index % CHART_PALETTE.length],
        backgroundColor: (dataset.color || CHART_PALETTE[index % CHART_PALETTE.length]) + "22",
        fill: true,
        tension: 0.35,
        pointRadius: 2,
        borderWidth: 2,
      })),
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      plugins: { legend: { position: "top" } },
      scales: {
        x: { grid: { color: "#1b1b2c" }, ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 8 } },
        y: { beginAtZero: true, grid: { color: "#1b1b2c" }, ticks: { precision: 0 } },
      },
    },
  };
}

export function barChartConfig(labels, data, color = "#8b5cf6", horizontal = false) {
  return {
    type: "bar",
    data: {
      labels,
      datasets: [{ data, backgroundColor: color + "cc", borderColor: color, borderWidth: 1, borderRadius: 5 }],
    },
    options: {
      indexAxis: horizontal ? "y" : "x",
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { color: "#1b1b2c" }, beginAtZero: true },
        y: { grid: { color: "#1b1b2c" }, beginAtZero: true, ticks: { precision: 0 } },
      },
    },
  };
}

export function pageHead(title, subtitle, actions = "") {
  return `<div class="page-head"><div><h1>${esc(title)}</h1>${
    subtitle ? `<div class="sub">${subtitle}</div>` : ""
  }</div>${actions ? `<div class="page-actions">${actions}</div>` : ""}</div>`;
}

export function kvList(entries) {
  return `<dl class="kv">${entries
    .filter(([, value]) => value !== undefined && value !== null && value !== "")
    .map(([key, value]) => `<dt>${esc(key)}</dt><dd>${value}</dd>`)
    .join("")}</dl>`;
}

export function relativeTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  const diff = (Date.now() - date.getTime()) / 1000;
  if (Number.isNaN(diff)) return fmtDate(value);
  if (diff < 60) return `${Math.max(1, Math.round(diff))}s ago`;
  if (diff < 3600) return `${Math.round(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.round(diff / 3600)}h ago`;
  return `${Math.round(diff / 86400)}d ago`;
}
