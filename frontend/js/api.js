// Thin API client: cookie session + CSRF double-submit, typed errors, no globals leaking.
let csrfToken = sessionStorage.getItem("sentinel_csrf") || "";

export function setCsrf(token) {
  csrfToken = token || "";
  if (token) sessionStorage.setItem("sentinel_csrf", token);
  else sessionStorage.removeItem("sentinel_csrf");
}

export function getCsrf() {
  if (!csrfToken) {
    const match = document.cookie.match(/(?:^|;\s*)sentinel_csrf=([^;]+)/);
    if (match) csrfToken = decodeURIComponent(match[1]);
  }
  return csrfToken;
}

export class ApiError extends Error {
  constructor(message, status, code, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

async function request(method, path, body, options = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined && body !== null) headers["Content-Type"] = "application/json";
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) headers["X-CSRF-Token"] = getCsrf();
  const response = await fetch(path, {
    method,
    headers,
    body: body !== undefined && body !== null ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
    signal: options.signal,
  });
  const isJson = (response.headers.get("content-type") || "").includes("application/json");
  const payload = isJson ? await response.json().catch(() => null) : await response.text();
  if (!response.ok) {
    const error = payload && payload.error ? payload.error : {};
    const message = error.message || (typeof payload === "string" && payload) || (payload && payload.detail) || `HTTP ${response.status}`;
    if (response.status === 401 && !options.silent) {
      window.dispatchEvent(new CustomEvent("sentinel:unauthenticated"));
    }
    throw new ApiError(typeof message === "string" ? message : JSON.stringify(message), response.status, error.code || "http_error", error.details);
  }
  return payload;
}

export const api = {
  get: (path, options) => request("GET", path, undefined, options),
  post: (path, body, options) => request("POST", path, body ?? {}, options),
  patch: (path, body, options) => request("PATCH", path, body ?? {}, options),
  delete: (path, options) => request("DELETE", path, undefined, options),
  raw: request,
};

export const auth = {
  async me() {
    try {
      return await api.get("/api/auth/me", { silent: true });
    } catch (err) {
      if (err.status === 401) return null;
      throw err;
    }
  },
  async login(username, password) {
    const data = await api.post("/api/auth/login", { username, password });
    setCsrf(data.csrf_token);
    return data.user;
  },
  async register(payload) {
    const data = await api.post("/api/auth/register", payload);
    setCsrf(data.csrf_token);
    return data.user;
  },
  async logout() {
    try {
      await api.post("/api/auth/logout");
    } finally {
      setCsrf("");
    }
  },
};

// Polling helper for screens that need periodic refresh while a scan is running.
export function poll(fn, intervalMs = 4000) {
  let stopped = false;
  let timer = null;
  const tick = async () => {
    if (stopped) return;
    try {
      await fn();
    } catch (err) {
      if (err && err.status === 401) stopped = true;
    }
    if (!stopped) timer = setTimeout(tick, intervalMs);
  };
  tick();
  return {
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
    },
  };
}
