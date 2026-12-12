// Live scan state: a shared WebSocket with reconnect + HTTP fallback polling.
import { api } from "./api.js";

const listeners = new Set();
let socket = null;
let currentScan = null;
let reconnectTimer = null;
let attempts = 0;
let pollTimer = null;
let lastSnapshot = null;

function statusDot(on) {
  const dot = document.getElementById("ws-status");
  if (dot) dot.classList.toggle("on", Boolean(on));
}

function emit(event) {
  for (const listener of listeners) {
    try {
      listener(event);
    } catch (err) {
      console.error("listener failed", err);
    }
  }
}

export function onScanEvent(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function scanSnapshot() {
  return lastSnapshot;
}

function connect(scanUuid) {
  if (!scanUuid) return;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const url = `${proto}://${location.host}/api/scans/${encodeURIComponent(scanUuid)}/ws`;
  try {
    socket = new WebSocket(url);
  } catch (err) {
    scheduleReconnect(scanUuid);
    return;
  }
  socket.onopen = () => {
    attempts = 0;
    statusDot(true);
    stopPolling();
  };
  socket.onmessage = (message) => {
    let event;
    try {
      event = JSON.parse(message.data);
    } catch (_) {
      return;
    }
    if (event.type === "ping") return;
    if (event.type === "scan.snapshot" || event.type === "scan.progress" || event.type === "scan.finished") {
      lastSnapshot = { ...(lastSnapshot || {}), ...(event.payload || {}) };
    }
    emit(event);
  };
  socket.onclose = () => {
    statusDot(false);
    scheduleReconnect(scanUuid);
  };
  socket.onerror = () => {
    statusDot(false);
  };
}

function scheduleReconnect(scanUuid) {
  if (currentScan !== scanUuid) return;
  if (reconnectTimer) clearTimeout(reconnectTimer);
  const delay = Math.min(15000, 1500 * Math.pow(1.6, attempts));
  attempts += 1;
  startPolling(scanUuid, delay);
  reconnectTimer = setTimeout(() => {
    if (currentScan === scanUuid) connect(scanUuid);
  }, delay);
}

// HTTP fallback keeps the UI truthful even when websockets are disabled by a proxy.
function startPolling(scanUuid, initialDelay = 3000) {
  if (pollTimer) return;
  const tick = async () => {
    try {
      const scan = await api.get(`/api/scans/${scanUuid}`);
      lastSnapshot = {
        status: scan.status,
        progress: scan.progress,
        current_engine: scan.current_engine,
        current_step: scan.current_step,
        risk_score: scan.risk_score,
        risk_level: scan.risk_level,
      };
      emit({ type: "scan.snapshot", payload: lastSnapshot, ts: new Date().toISOString() });
      if (["completed", "failed", "cancelled", "timeout"].includes(scan.status)) {
        stopPolling();
        return;
      }
    } catch (_) {
      /* authentication or transient network errors: stop silently */
    }
    pollTimer = setTimeout(tick, 4000);
  };
  pollTimer = setTimeout(tick, initialDelay) && pollTimer;
  if (!pollTimer) {
    pollTimer = setTimeout(tick, initialDelay);
  }
}

function stopPolling() {
  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
}

export function watchScan(scanUuid) {
  if (currentScan === scanUuid && socket && socket.readyState <= 1) return;
  currentScan = scanUuid;
  attempts = 0;
  lastSnapshot = null;
  if (socket) {
    try {
      socket.close();
    } catch (_) {
      /* noop */
    }
    socket = null;
  }
  if (reconnectTimer) clearTimeout(reconnectTimer);
  stopPolling();
  if (scanUuid) {
    connect(scanUuid);
    // also fetch an immediate snapshot so first paint is correct before WS events arrive
    api
      .get(`/api/scans/${scanUuid}`)
      .then((scan) => {
        lastSnapshot = {
          status: scan.status,
          progress: scan.progress,
          current_engine: scan.current_engine,
          current_step: scan.current_step,
          risk_score: scan.risk_score,
          risk_level: scan.risk_level,
        };
        emit({ type: "scan.snapshot", payload: lastSnapshot });
      })
      .catch(() => {});
  } else {
    statusDot(false);
  }
}

export function unwatch() {
  currentScan = null;
  if (socket) {
    try {
      socket.close();
    } catch (_) {
      /* noop */
    }
    socket = null;
  }
  stopPolling();
  statusDot(false);
}
