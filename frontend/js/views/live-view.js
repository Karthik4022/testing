// Live browser testing: current page, engine progress, logs, screenshots, controls.
import { api } from "../api.js";
import { store } from "../store.js";
import { onScanEvent, watchScan } from "../live.js";
import { esc, fmtBytes, fmtDate, pageHead, statusBadge, toast, confirmDialog } from "../ui.js";

const ENGINE_LABELS = {
  discovery: "Website discovery",
  "security-passive": "Passive security",
  browser: "Browser automation",
  frontend: "Frontend testing",
  api: "Backend / API",
  payment: "Payment testing",
  performance: "Performance",
  accessibility: "Accessibility",
  validation: "Validation",
  ai: "AI intelligence",
  report: "Report generation",
};

export async function loadRoute(view, { query }) {
  let scanUuid = query.get("scan") || store.activeScan;
  if (!scanUuid) {
    view.innerHTML = `${pageHead("Live Browser Testing", "Real-time scan telemetry")}
      <div class="card"><div class="empty-state"><div class="big">◉</div><h3>No scan selected</h3>
      <p>Start a new scan or pick one from the header selector.</p>
      <a class="btn btn-primary" href="#/scan/new">New scan</a></div></div>`;
    return;
  }
  store.setActiveScan(scanUuid);
  watchScan(scanUuid);

  view.innerHTML = `
    ${pageHead("Live Browser Testing", "Streaming engine progress, logs and evidence as the scan runs",
      `<button class="btn btn-sm" id="pause-btn">Pause</button>
       <button class="btn btn-sm" id="resume-btn">Resume</button>
       <button class="btn btn-sm btn-danger" id="cancel-btn">Cancel</button>`)}
    <div class="grid cols-3" style="align-items:start">
      <div class="card span-2">
        <div class="card-head"><h2 id="scan-title">Scan</h2><span id="scan-status"></span></div>
        <div style="display:flex;justify-content:space-between;font-size:.82rem;margin-bottom:6px" class="muted">
          <span id="current-step">Waiting for engine events…</span><span id="progress-label">0%</span></div>
        <div class="progress big"><div id="progress-bar" style="width:0%"></div></div>
        <div class="grid cols-3" style="margin:16px 0">
          <div class="stat"><span class="label">Active engine</span><span class="value" style="font-size:1.05rem" id="active-engine">—</span></div>
          <div class="stat"><span class="label">Elapsed</span><span class="value" style="font-size:1.05rem" id="elapsed">—</span></div>
          <div class="stat"><span class="label">Requests made</span><span class="value" style="font-size:1.05rem" id="requests">—</span></div>
        </div>
        <h3 style="margin-top:20px">Engine pipeline</h3>
        <div class="engine-rail" id="engine-rail"></div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Browser preview</h2><span class="badge" id="browser-status">idle</span></div>
        <div class="browser-frame">
          <div class="browser-chrome"><div class="dots"><i></i><i></i><i></i></div><div class="url" id="current-url">—</div></div>
          <div class="browser-body" id="browser-body"><div class="placeholder">Screenshots appear here when the browser engine captures them.</div></div>
        </div>
        <div class="tiny faint" style="margin-top:8px">Chromium captures desktop + mobile screenshots per page and on failures.</div>
        <h3 style="margin-top:18px">Screenshots</h3>
        <div id="shot-list" class="metric-list"><span class="tiny faint">None yet</span></div>
      </div>
    </div>
    <div class="grid cols-3" style="margin-top:16px;align-items:start">
      <div class="card span-2">
        <div class="card-head"><h2>Live logs</h2><button class="btn btn-sm" id="clear-logs">Clear view</button></div>
        <div class="console" id="console"><div class="line"><span class="ts">--:--:--</span><span class="src">ui</span><span class="msg">Waiting for scan events…</span></div></div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Engine results</h2></div>
        <div id="engine-results" class="metric-list"><span class="tiny faint">Results appear as engines finish</span></div>
      </div>
    </div>`;

  let scanData = null;
  let logCount = 0;

  const consoleEl = document.getElementById("console");
  const railEl = document.getElementById("engine-rail");
  const resultsEl = document.getElementById("engine-results");
  const engineState = {};

  const addLog = (source, message, level = "info") => {
    logCount += 1;
    const line = document.createElement("div");
    line.className = `line ${level}`;
    const ts = new Date().toLocaleTimeString();
    line.innerHTML = `<span class="ts">${esc(ts)}</span><span class="src">${esc(source)}</span><span class="msg">${esc(message)}</span>`;
    consoleEl.appendChild(line);
    if (logCount > 400) consoleEl.removeChild(consoleEl.firstChild);
    consoleEl.scrollTop = consoleEl.scrollHeight;
  };

  const renderRail = (tasks) => {
    railEl.innerHTML = tasks
      .map((task) => {
        const state = engineState[task.engine] || {};
        const status = state.status || task.status;
        const progress = status === "completed" ? 100 : status === "running" ? Math.max(15, Math.round((state.progress || 0.15) * 100)) : 0;
        const cls = status === "running" ? "running" : status === "failed" ? "failed" : "";
        return `<div class="engine-row ${cls}" data-engine="${esc(task.engine)}">
          <div class="name"><span class="dot ${esc(status === "completed" ? "passed" : status === "failed" ? "failed" : "skipped")}"></span>${esc(ENGINE_LABELS[task.engine] || task.engine)}</div>
          <div class="bar"><div style="width:${progress}%"></div></div>
          <div class="status">${statusBadge(status)}</div>
        </div>`;
      })
      .join("");
  };

  const refresh = async () => {
    try {
      const [scan, tasks, shots] = await Promise.all([
        api.get(`/api/scans/${scanUuid}`),
        api.get(`/api/scans/${scanUuid}/tasks`),
        api.get(`/api/scans/${scanUuid}/screenshots`),
      ]);
      scanData = scan;
      document.getElementById("scan-title").textContent = scan.website_url || scan.uuid;
      document.getElementById("scan-status").innerHTML = statusBadge(scan.status);
      document.getElementById("progress-label").textContent = `${Math.round((scan.progress || 0) * 100)}%`;
      document.getElementById("progress-bar").style.width = `${Math.round((scan.progress || 0) * 100)}%`;
      document.getElementById("current-step").textContent = scan.current_step || "Idle";
      document.getElementById("active-engine").textContent = ENGINE_LABELS[scan.current_engine] || scan.current_engine || "—";
      const elapsed = scan.duration_seconds ?? (scan.started_at ? (Date.now() - new Date(scan.started_at).getTime()) / 1000 : null);
      document.getElementById("elapsed").textContent = elapsed ? `${Math.round(elapsed)}s` : "—";
      document.getElementById("requests").textContent = scan.engine_runs?.length ? "tracked" : "—";
      tasks.forEach((task) => {
        engineState[task.engine] = { ...(engineState[task.engine] || {}), status: task.status };
      });
      renderRail(tasks);
      resultsEl.innerHTML = scan.engine_runs?.length
        ? scan.engine_runs
            .map(
              (run) => `<div style="margin-bottom:10px">
                <div style="display:flex;justify-content:space-between;gap:8px"><strong class="small">${esc(ENGINE_LABELS[run.engine] || run.engine)}</strong>${statusBadge(run.status)}</div>
                <div class="tiny faint">${esc((run.summary || run.error || "").slice(0, 220))}</div></div>`,
            )
            .join("")
        : `<span class="tiny faint">Results appear as engines finish</span>`;
      if (shots.length) {
        document.getElementById("shot-list").innerHTML = shots
          .slice(-6)
          .reverse()
          .map(
            (shot) => `<div class="metric-row"><span class="k mono" style="font-size:.72rem">${esc(shot.label || shot.url)}</span>
              <button class="link-btn" data-shot="${esc(shot.file_path)}">view</button></div>`,
          )
          .join("");
        document.querySelectorAll("[data-shot]").forEach((button) => {
          button.onclick = () => showScreenshot(scanUuid, button.dataset.shot, button.closest(".metric-row").querySelector(".k").textContent);
        });
        const last = shots[shots.length - 1];
        showScreenshot(scanUuid, last.file_path, last.label || last.url, false);
        document.getElementById("browser-status").textContent = "captured";
        document.getElementById("browser-status").className = "badge passed";
        document.getElementById("current-url").textContent = last.url || "—";
      }
      document.getElementById("mode-pill").textContent = scan.active_testing_enabled ? "active-authorized" : "passive-safe";
      document.getElementById("mode-pill").classList.toggle("live", Boolean(scan.active_testing_enabled));
      document.getElementById("pause-btn").disabled = scan.status !== "running";
      document.getElementById("resume-btn").disabled = scan.status !== "paused";
      document.getElementById("cancel-btn").disabled = ["completed", "cancelled", "failed", "timeout"].includes(scan.status);
    } catch (err) {
      addLog("ui", `failed to refresh: ${err.message}`, "error");
    }
  };

  const showScreenshot = (uuid, filePath, label, scroll = true) => {
    const body = document.getElementById("browser-body");
    const url = `/api/artifacts/${encodeURIComponent(uuid)}/${filePath.split("/").map(encodeURIComponent).join("/")}`;
    body.innerHTML = `<img src="${url}" alt="Screenshot: ${esc(label || "")}" loading="lazy">`;
    document.getElementById("current-url").textContent = label || "screenshot";
    if (scroll) body.scrollIntoView({ behavior: "smooth", block: "nearest" });
  };

  const unsubscribe = onScanEvent((event) => {
    if (event.scan_id && event.scan_id !== scanUuid) return;
    const payload = event.payload || {};
    switch (event.type) {
      case "scan.snapshot":
      case "scan.progress":
        if (payload.progress !== undefined) {
          document.getElementById("progress-bar").style.width = `${Math.round(payload.progress * 100)}%`;
          document.getElementById("progress-label").textContent = `${Math.round(payload.progress * 100)}%`;
        }
        if (payload.current_engine) document.getElementById("active-engine").textContent = ENGINE_LABELS[payload.current_engine] || payload.current_engine;
        if (payload.current_step) document.getElementById("current-step").textContent = payload.current_step;
        if (payload.status) document.getElementById("scan-status").innerHTML = statusBadge(payload.status);
        break;
      case "engine.started": {
        engineState[payload.engine] = { status: "running", progress: 0.15 };
        const row = railEl.querySelector(`[data-engine="${payload.engine}"]`);
        if (row) {
          row.classList.add("running");
          row.querySelector(".status").innerHTML = statusBadge("running");
        }
        addLog(payload.engine, `▶ ${payload.name || "engine"} started`);
        break;
      }
      case "engine.completed": {
        engineState[payload.engine] = { status: payload.status || "completed" };
        const row = railEl.querySelector(`[data-engine="${payload.engine}"]`);
        if (row) {
          row.classList.remove("running");
          row.querySelector(".status").innerHTML = statusBadge(payload.status || "completed");
          row.querySelector(".bar > div").style.width = "100%";
        }
        addLog(payload.engine, `■ ${payload.summary || "completed"}${payload.findings ? ` · ${payload.findings} finding(s)` : ""}`);
        refresh();
        break;
      }
      case "engine.failed":
        engineState[payload.engine] = { status: "failed" };
        addLog(payload.engine, `✖ ${payload.error || "engine failed"}`, "error");
        refresh();
        break;
      case "scan.log":
        addLog(payload.engine || "scan", payload.message || "", payload.level || "info");
        break;
      case "scan.paused":
        addLog("scan", "Paused by operator", "warning");
        break;
      case "scan.resumed":
        addLog("scan", "Resumed", "info");
        break;
      case "report.ready":
        addLog("report", `Reports ready (${(payload.formats || []).join(", ")}), risk ${payload.risk} ${payload.score}/100`);
        toast("Report generated — open the Reports page", "success");
        break;
      case "scan.finished":
        addLog("scan", `Scan finished: ${payload.status}${payload.error ? ` (${payload.error})` : ""}`, payload.status === "completed" ? "info" : "error");
        toast(
          payload.status === "completed" ? "Scan completed" : `Scan ${payload.status}`,
          payload.status === "completed" ? "success" : "warn",
        );
        refresh();
        break;
      default:
        break;
    }
  });

  document.getElementById("pause-btn").onclick = async () => {
    try {
      await api.post(`/api/scans/${scanUuid}/pause`);
      toast("Pause requested", "info");
    } catch (err) {
      toast(err.message, "error");
    }
  };
  document.getElementById("resume-btn").onclick = async () => {
    try {
      await api.post(`/api/scans/${scanUuid}/resume`);
      toast("Resume requested", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  };
  document.getElementById("cancel-btn").onclick = async () => {
    const ok = await confirmDialog({
      title: "Cancel scan?",
      body: `<p class="small muted">The scan stops at the next checkpoint. Completed engine results are kept and a partial report is generated.</p>`,
      confirmText: "Cancel scan",
      danger: true,
    });
    if (!ok) return;
    try {
      await api.post(`/api/scans/${scanUuid}/cancel`);
      toast("Cancellation requested", "warn");
    } catch (err) {
      toast(err.message, "error");
    }
  };
  document.getElementById("clear-logs").onclick = () => {
    consoleEl.innerHTML = "";
    logCount = 0;
  };

  await refresh();
  addLog("ui", `Connected to scan ${scanUuid.slice(0, 8)} · live updates via WebSocket`);
  // slow reconciliation refresh keeps state honest even if an event is missed
  const timer = setInterval(function tick() {
    refresh();
  }, 8000);
  // stop polling for terminal scans
  const stopper = onScanEvent((event) => {
    if (event.type === "scan.finished") clearInterval(timer);
  });

  return () => {
    unsubscribe();
    stopper();
    clearInterval(timer);
  };
}
