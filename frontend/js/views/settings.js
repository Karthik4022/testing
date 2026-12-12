// Settings: security posture, toolchain availability, users (admin), configurations, audit.
import { api, auth } from "../api.js";
import { store } from "../store.js";
import { esc, fmtDate, pageHead, statusBadge, toast, confirmDialog } from "./helpers.js";

export async function loadRoute(view) {
  const [config, users, configurations, audit] = await Promise.all([
    api.get("/api/settings"),
    api.get("/api/users").catch(() => null),
    api.get("/api/configurations").catch(() => []),
    api.get("/api/dashboard/audit?limit=25").catch(() => []),
  ]);
  const settings = config.settings || {};
  const limits = config.security_limits || {};
  const tools = config.tools || [];
  const isAdmin = store.user?.role === "admin";

  view.innerHTML = `
    ${pageHead("Settings", "Runtime configuration, safety guardrails and account management")}
    <div class="grid cols-3" style="align-items:start">
      <div class="card">
        <div class="card-head"><h2>Account</h2></div>
        <div class="metric-list">
          <div class="metric-row"><span class="k">User</span><span class="v">${esc(store.user?.username || "—")}</span></div>
          <div class="metric-row"><span class="k">Role</span><span class="v"><span class="badge ${store.user?.role === "admin" ? "high" : "informational"}">${esc(store.user?.role || "—")}</span></span></div>
          <div class="metric-row"><span class="k">Email</span><span class="v small">${esc(store.user?.email || "not set")}</span></div>
          <div class="metric-row"><span class="k">Last login</span><span class="v small">${fmtDate(store.user?.last_login_at)}</span></div>
        </div>
        <h3 style="margin-top:18px">Change password</h3>
        <form id="pw-form" class="form-grid">
          <div class="field full"><label for="pw-current">Current password</label><input id="pw-current" type="password" autocomplete="current-password" required></div>
          <div class="field full"><label for="pw-new">New password</label><input id="pw-new" type="password" autocomplete="new-password" minlength="10" required>
            <div class="field-hint">Minimum 10 characters, including upper, lower and a digit or symbol.</div></div>
          <div class="field full"><button class="btn btn-primary btn-block" type="submit">Update password</button></div>
        </form>
      </div>
      <div class="card">
        <div class="card-head"><h2>Safety guardrails</h2><span class="badge passed">enforced</span></div>
        <div class="metric-list">
          <div class="metric-row"><span class="k">Block private networks</span><span class="v">${limits.block_private_networks ? `<span class="badge passed">on</span>` : `<span class="badge medium">off</span>`}</span></div>
          <div class="metric-row"><span class="k">Private target allowlist</span><span class="v small">${limits.allow_private_targets ? esc((limits.private_target_allowlist || []).join(", ") || "none") : "disabled"}</span></div>
          <div class="metric-row"><span class="k">Outbound ports</span><span class="v small">${esc((limits.outbound_ports || []).join(", "))}</span></div>
          <div class="metric-row"><span class="k">Max requests / scan</span><span class="v">${esc(limits.max_total_requests)}</span></div>
          <div class="metric-row"><span class="k">Scan timeout</span><span class="v">${esc(limits.scan_timeout_seconds)} s</span></div>
          <div class="metric-row"><span class="k">Domain allowlist</span><span class="v small">${esc((limits.domain_allowlist || []).join(", ") || "any public host")}</span></div>
          <div class="metric-row"><span class="k">Domain denylist</span><span class="v small">${esc((limits.domain_denylist || []).join(", ") || "none")}</span></div>
          <div class="metric-row"><span class="k">SSRF guard</span><span class="badge passed">DNS + IP re-check on every request</span></div>
        </div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Runtime</h2></div>
        <div class="metric-list">
          ${Object.entries(settings).map(([key, value]) => `<div class="metric-row"><span class="k small">${esc(key)}</span>
            <span class="v small mono-break" style="max-width:180px">${typeof value === "boolean" ? (value ? `<span class="badge passed">true</span>` : `<span class="badge skipped">false</span>`) : esc(String(value))}</span></div>`).join("")}
        </div>
        <p class="tiny faint" style="margin-top:10px">Change these with environment variables (see <code>.env.example</code>) and restart.
          Secrets are never returned by the API.</p>
      </div>
    </div>
    <div class="grid cols-2" style="margin-top:16px;align-items:start">
      <div class="card">
        <div class="card-head"><h2>Engine toolchain</h2><button class="btn btn-sm" id="recheck">Re-check</button></div>
        <div class="metric-list" id="tool-list">
          ${tools.map((tool) => `<div class="metric-row"><span class="k small">${esc(tool.name)}</span>
            <span class="v">${tool.available ? `<span class="badge passed">available</span>` : `<span class="badge skipped">unavailable</span>`}</span></div>
            ${tool.available ? "" : `<div class="tiny faint" style="margin:-4px 0 8px">${esc(tool.detail || "")}</div>`}`).join("")}
        </div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Audit log</h2><span class="small faint">latest 25</span></div>
        <div class="metric-list" style="max-height:360px;overflow:auto">
          ${audit.length
            ? audit.map((row) => `<div class="audit-row"><div style="display:flex;justify-content:space-between;gap:8px">
                <span class="small"><strong>${esc(row.action)}</strong></span><span class="tiny faint">${fmtDate(row.created_at)}</span></div>
                <div class="tiny faint">${esc(row.actor || "system")}${row.scan_uuid ? ` · scan ${esc(String(row.scan_uuid).slice(0, 8))}` : ""}${row.ip_address ? ` · ${esc(row.ip_address)}` : ""}</div>
              </div>`).join("")
            : `<span class="small faint">No audit entries.</span>`}
        </div>
      </div>
    </div>
    ${isAdmin
      ? `<div class="card" style="margin-top:16px">
          <div class="card-head"><h2>Users</h2><span class="small faint">${users ? users.length : 0} account(s)</span></div>
          ${users
            ? `<div class="table-wrap"><table><thead><tr><th>User</th><th>Role</th><th>Status</th><th>Last login</th><th>Created</th><th></th></tr></thead><tbody>
              ${users.map((user) => `<tr>
                <td><strong class="small">${esc(user.username)}</strong><div class="tiny faint">${esc(user.email || "no email")}</div></td>
                <td><select data-role="${user.id}" ${user.id === store.user.id ? "disabled" : ""} style="padding:4px 8px;border-radius:6px;background:#141423;color:var(--text);border:1px solid var(--line)">
                  ${["admin", "analyst", "viewer"].map((role) => `<option value="${role}" ${role === user.role ? "selected" : ""}>${role}</option>`).join("")}</select></td>
                <td>${user.is_active ? `<span class="badge passed">active</span>` : `<span class="badge failed">disabled</span>`}</td>
                <td class="tiny faint">${fmtDate(user.last_login_at)}</td>
                <td class="tiny faint">${fmtDate(user.created_at)}</td>
                <td>${user.id === store.user.id ? `<span class="tiny faint">you</span>` : `<button class="link-btn" data-toggle="${user.id}" data-active="${user.is_active}">${user.is_active ? "Disable" : "Enable"}</button>`}</td>
              </tr>`).join("")}
            </tbody></table></div>`
            : `<p class="small faint">User listing requires administrator privileges.</p>`}
        </div>`
      : ""}
    <div class="card" style="margin-top:16px">
      <div class="card-head"><h2>Saved configurations</h2></div>
      ${configurations.length
        ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Description</th><th>Options</th><th>Created</th></tr></thead><tbody>
          ${configurations.map((configRow) => `<tr><td class="small"><strong>${esc(configRow.name)}</strong></td>
            <td class="small faint">${esc(configRow.description || "—")}</td>
            <td class="tiny mono-break" style="max-width:320px">${esc(JSON.stringify(configRow.options || {}).slice(0, 200))}</td>
            <td class="tiny faint">${fmtDate(configRow.created_at)}</td></tr>`).join("")}
        </tbody></table></div>`
        : `<p class="small faint">No saved scan configurations. Per-scan options are stored on each scan record.</p>`}
    </div>`;

  document.getElementById("pw-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const current = document.getElementById("pw-current").value;
    const next = document.getElementById("pw-new").value;
    if (next.length < 10) {
      toast("Password must be at least 10 characters", "error");
      return;
    }
    try {
      await api.post("/api/auth/password", { current_password: current, new_password: next });
      toast("Password updated. Please sign in again.", "success");
      await auth.logout().catch(() => {});
      location.reload();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("recheck").onclick = async () => {
    try {
      const fresh = await api.get("/api/settings");
      document.getElementById("tool-list").innerHTML = (fresh.tools || [])
        .map((tool) => `<div class="metric-row"><span class="k small">${esc(tool.name)}</span>
          <span class="v">${tool.available ? `<span class="badge passed">available</span>` : `<span class="badge skipped">unavailable</span>`}</span></div>
          ${tool.available ? "" : `<div class="tiny faint" style="margin:-4px 0 8px">${esc(tool.detail || "")}</div>`}`)
        .join("");
      toast("Toolchain re-checked", "success", 1600);
    } catch (err) {
      toast(err.message, "error");
    }
  };

  document.querySelectorAll("[data-role]").forEach((select) => {
    select.onchange = async () => {
      try {
        await api.patch(`/api/users/${select.dataset.role}`, { role: select.value });
        toast("Role updated", "success", 1600);
      } catch (err) {
        toast(err.message, "error");
      }
    };
  });

  document.querySelectorAll("[data-toggle]").forEach((button) => {
    button.onclick = async () => {
      const active = button.dataset.active === "true";
      const ok = await confirmDialog({
        title: active ? "Disable account?" : "Enable account?",
        body: `<p class="small muted">${active ? "The user will be signed out and blocked from signing in." : "The user will be able to sign in again."}</p>`,
        confirmText: active ? "Disable" : "Enable",
        danger: active,
      });
      if (!ok) return;
      try {
        await api.patch(`/api/users/${button.dataset.toggle}`, { is_active: !active });
        button.dataset.active = String(!active);
        button.textContent = active ? "Enable" : "Disable";
        toast("Account updated", "success", 1600);
      } catch (err) {
        toast(err.message, "error");
      }
    };
  });
}
