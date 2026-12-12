// Application shell: auth gate, hash router, scan selector, global events.
import { api, auth, ApiError } from "./api.js";
import { store } from "./store.js";
import { destroyCharts, esc, toast } from "./ui.js";
import { watchScan, unwatch } from "./live.js";

const ROUTES = {
  overview: { title: "Overview", module: "overview.js" },
  "scan-new": { title: "New Website Scan", module: "scan-new.js" },
  live: { title: "Live Browser Testing", module: "live-view.js" },
  discovery: { title: "Website Discovery", module: "discovery.js" },
  frontend: { title: "Frontend Testing", module: "frontend.js" },
  backend: { title: "Backend / API Testing", module: "backend.js" },
  payment: { title: "Payment Testing", module: "payment.js" },
  security: { title: "Security Center", module: "security.js" },
  ai: { title: "AI Intelligence", module: "ai.js" },
  performance: { title: "Performance Analysis", module: "performance.js" },
  accessibility: { title: "Accessibility Analysis", module: "accessibility.js" },
  history: { title: "Scan History", module: "history.js" },
  reports: { title: "Detailed Reports", module: "reports.js" },
  settings: { title: "Settings", module: "settings.js" },
};

let currentCleanup = null;
let booted = false;

function currentRoute() {
  const hash = (location.hash || "#/overview").replace(/^#\/?/, "");
  const [name, ...rest] = hash.split("?");
  return { name: ROUTES[name] ? name : "overview", query: new URLSearchParams(rest.join("?")) };
}

function setActiveNav(route) {
  document.querySelectorAll("#main-nav a").forEach((link) => {
    link.classList.toggle("active", link.dataset.route === route);
  });
}

async function renderRoute() {
  const { name, query } = currentRoute();
  const route = ROUTES[name];
  document.title = `${route.title} · SENTINEL AI`;
  setActiveNav(name);
  const view = document.getElementById("view");
  if (currentCleanup) {
    try {
      currentCleanup();
    } catch (_) {
      /* noop */
    }
    currentCleanup = null;
  }
  destroyCharts();
  view.innerHTML = `<div class="loading-block"><div class="spinner"></div><p>Loading ${esc(route.title)}…</p></div>`;
  try {
    const { loadRoute } = await import(`./views/${route.module}`);
    const cleanup = await loadRoute(view, { query, route: name });
    currentCleanup = typeof cleanup === "function" ? cleanup : null;
  } catch (err) {
    console.error(err);
    if (err instanceof ApiError && err.status === 401) {
      showAuth();
      return;
    }
    view.innerHTML = `<div class="card"><h2>View failed to load</h2><p class="muted">${esc(err.message || err)}</p>
      <button class="btn" onclick="location.reload()">Reload</button></div>`;
  }
  if (name !== "live") watchScan(store.activeScan);
  else unwatch();
  view.focus({ preventScroll: true });
  window.scrollTo({ top: 0 });
}

async function populateScanSelector() {
  const select = document.getElementById("scan-select");
  try {
    const scans = await store.refreshScans(true);
    if (!scans.length) {
      select.innerHTML = `<option value="">No scans yet</option>`;
      return;
    }
    select.innerHTML = scans
      .map((scan) => {
        const state = scan.status === "completed" ? `${scan.risk_level || ""} risk` : scan.status;
        return `<option value="${esc(scan.uuid)}" ${scan.uuid === store.activeScan ? "selected" : ""}>
          ${esc(scan.hostname || scan.website_url || scan.uuid)} — ${esc(state)} — ${new Date(scan.created_at).toLocaleString()}
        </option>`;
      })
      .join("");
    if (!store.activeScan) store.setActiveScan(scans[0].uuid);
  } catch (err) {
    select.innerHTML = `<option value="">Unavailable</option>`;
  }
}

export async function refreshActiveScanLabel() {
  await populateScanSelector();
}

function bindShell() {
  const select = document.getElementById("scan-select");
  select.addEventListener("change", () => {
    store.setActiveScan(select.value || null);
    const route = currentRoute().name;
    if (["live", "discovery", "frontend", "backend", "payment", "security", "ai", "performance", "accessibility", "reports"].includes(route)) {
      renderRoute();
    } else {
      toast("Active scan changed", "info", 1800);
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    try {
      await auth.logout();
    } finally {
      unwatch();
      showAuth();
      toast("Signed out", "success");
    }
  });

  document.getElementById("new-scan-btn").addEventListener("click", () => {
    location.hash = "#/scan/new";
  });

  document.getElementById("menu-toggle").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });
  document.getElementById("main-nav").addEventListener("click", () => {
    if (window.innerWidth <= 860) document.getElementById("sidebar").classList.remove("open");
  });

  window.addEventListener("hashchange", renderRoute);
  window.addEventListener("sentinel:scans-changed", () => {
    populateScanSelector().catch(() => {});
  });
  window.addEventListener("sentinel:unauthenticated", () => {
    if (!document.getElementById("app-shell").classList.contains("hidden")) {
      showAuth();
      toast("Session expired. Please sign in again.", "warn");
    }
  });
}

function showAuth() {
  unwatch();
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("auth-screen").classList.remove("hidden");
  document.getElementById("auth-error").classList.add("hidden");
  document.getElementById("login-username").focus();
}

async function showApp() {
  document.getElementById("auth-screen").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
  store.setUser(store.user);
  await populateScanSelector();
  if (!location.hash) location.hash = "#/overview";
  await renderRoute();
  const modePill = document.getElementById("mode-pill");
  try {
    const health = await api.get("/api/health");
    modePill.textContent = health.status === "ok" ? "ready" : "degraded";
    modePill.title = `Backend ${health.version} · database ${health.database ? "ok" : "error"}`;
  } catch (_) {
    modePill.textContent = "offline";
  }
}

function bindAuthForms() {
  document.querySelectorAll("[data-auth-tab]").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll("[data-auth-tab]").forEach((t) => t.classList.toggle("active", t === tab));
      document.getElementById("login-form").classList.toggle("hidden", tab.dataset.authTab !== "login");
      document.getElementById("register-form").classList.toggle("hidden", tab.dataset.authTab !== "register");
      document.getElementById("auth-error").classList.add("hidden");
    });
  });

  const showError = (message) => {
    const box = document.getElementById("auth-error");
    box.textContent = message;
    box.classList.remove("hidden");
  };

  document.getElementById("login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.target.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      const user = await auth.login(
        document.getElementById("login-username").value.trim(),
        document.getElementById("login-password").value,
      );
      store.setUser(user);
      await showApp();
    } catch (err) {
      showError(err.message || "Sign in failed");
    } finally {
      button.disabled = false;
    }
  });

  document.getElementById("register-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.target.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      const email = document.getElementById("reg-email").value.trim();
      const user = await auth.register({
        username: document.getElementById("reg-username").value.trim(),
        email: email || null,
        password: document.getElementById("reg-password").value,
      });
      store.setUser(user);
      await showApp();
      toast(`Welcome, ${user.username}`, "success");
    } catch (err) {
      showError(err.message || "Registration failed");
    } finally {
      button.disabled = false;
    }
  });
}

async function boot() {
  if (booted) return;
  booted = true;
  bindShell();
  bindAuthForms();
  const user = await auth.me();
  if (user) {
    store.setUser(user);
    await showApp();
  } else {
    showAuth();
  }
  // keep the scan list (and selector) fresh on a slow timer
  setInterval(() => {
    if (!document.getElementById("app-shell").classList.contains("hidden")) {
      populateScanSelector().catch(() => {});
    }
  }, 30000);
}

boot();
