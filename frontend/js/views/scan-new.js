// New scan wizard: URL + authorization + options, then live tracking.
import { api } from "../api.js";
import { store } from "../store.js";
import { pageHead, toast } from "../ui.js";

export async function loadRoute(view) {
  view.innerHTML = `
    ${pageHead("New Website Scan", "Only scan websites you own or have explicit written authorization to test.")}
    <div class="banner warn"><span>⚠</span><span><strong>Authorization required.</strong> Active security testing sends controlled,
      non-destructive probes. Ensure your permission covers the full hostname. All scans are audit-logged with your identity.</span></div>
    <form id="scan-form" class="grid cols-3" novalidate>
      <div class="card span-2">
        <div class="card-head"><h2>Target &amp; scope</h2></div>
        <div class="form-grid">
          <div class="field full">
            <label for="url">Website URL</label>
            <input id="url" name="url" type="url" placeholder="https://example.com" required autocomplete="off">
            <div class="field-hint">http/https public hostnames only. Private ranges, metadata endpoints and non-web ports are blocked by policy.</div>
          </div>
          <div class="field">
            <label for="auth-name">Authorizing party</label>
            <input id="auth-name" name="auth-name" placeholder="Your name / organization role" required minlength="2" maxlength="255">
          </div>
          <div class="field">
            <label for="auth-statement">Authorization reference <span class="muted">(optional)</span></label>
            <input id="auth-statement" name="auth-statement" placeholder="Bug bounty program / contract / ticket ID" maxlength="2000">
          </div>
          <div class="field full">
            <label class="checkline" style="border:1px solid rgba(251,191,36,.35);background:rgba(251,191,36,.06)">
              <input type="checkbox" id="authorization" required>
              <span><label for="authorization" style="color:var(--text)">I confirm I have explicit authorization to test this website</label>
              <small>Required. The scan will not start without this confirmation and it is recorded in the audit log.</small></span>
            </label>
          </div>
        </div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Testing depth</h2></div>
        <div class="field"><label class="switch"><input type="checkbox" id="active-testing"><span class="switch-text">Active testing<small>Controlled SQLi/XSS/redirect/traversal probes (authorized environments only)</small></span></label></div>
        <div class="field"><label class="switch"><input type="checkbox" id="payment-testing"><span class="switch-text">Payment testing<small>Provider detection always on; sandbox API only with configured test keys</small></span></label></div>
        <div class="field"><label class="switch"><input type="checkbox" id="load-testing"><span class="switch-text">Load testing<small>Bounded concurrency ramp (max 10 users / 30s). Never a DoS test.</small></span></label></div>
        <div class="field"><label class="switch"><input type="checkbox" id="ai-enabled" checked><span class="switch-text">AI analysis<small>ML triage + anomaly models (advisory only)</small></span></label></div>
        <div class="field"><label class="switch"><input type="checkbox" id="respect-robots" checked><span class="switch-text">Respect robots.txt<small>Recommended for production sites</small></span></label></div>
        <div class="field"><label for="crawl-pages">Max pages to crawl</label><input id="crawl-pages" type="number" min="1" max="200" value="15"></div>
        <div class="field"><label for="crawl-depth">Max crawl depth</label><input id="crawl-depth" type="number" min="0" max="5" value="2"></div>
        <div class="field"><label for="perf-samples">Performance samples</label><input id="perf-samples" type="number" min="1" max="5" value="2"></div>
      </div>
      <div class="card span-2">
        <div class="card-head"><h2>Test accounts <span class="muted small">(optional, in-memory only)</span></h2></div>
        <p class="small muted">Credentials are used only for authenticated flows during this scan. They are never written to the database or reports, and are discarded when the scan ends.</p>
        <div class="form-grid">
          <div class="field"><label for="cred-username">Test username</label><input id="cred-username" autocomplete="off"></div>
          <div class="field"><label for="cred-password">Test password</label><input id="cred-password" type="password" autocomplete="new-password"></div>
          <div class="field"><label for="cred-login-url">Login URL <span class="muted">(optional)</span></label><input id="cred-login-url" type="url" placeholder="https://example.com/login"></div>
        </div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Launch</h2></div>
        <p class="small muted">The orchestrator immediately queues: discovery → passive security → browser → frontend → API → payment → performance → accessibility → validation → AI → reports.</p>
        <button class="btn btn-primary btn-block" type="submit" id="launch-btn">Start authorized scan</button>
        <div id="form-error" class="auth-error hidden" style="margin-top:14px"></div>
      </div>
    </form>`;

  const form = document.getElementById("scan-form");
  const error = (message) => {
    const box = document.getElementById("form-error");
    box.textContent = message;
    box.classList.toggle("hidden", !message);
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error("");
    if (!document.getElementById("authorization").checked) {
      error("You must confirm authorization before a scan can start.");
      return;
    }
    const button = document.getElementById("launch-btn");
    button.disabled = true;
    button.textContent = "Queuing scan…";
    const credentials = [];
    const username = document.getElementById("cred-username").value.trim();
    const password = document.getElementById("cred-password").value;
    if (username && password) {
      const credential = { username, password };
      const loginUrl = document.getElementById("cred-login-url").value.trim();
      if (loginUrl) credential.login_url = loginUrl;
      credentials.push(credential);
    }
    const payload = {
      url: document.getElementById("url").value.trim(),
      authorization_confirmed: true,
      authorization_name: document.getElementById("auth-name").value.trim(),
      authorization_statement: document.getElementById("auth-statement").value.trim() || null,
      active_testing: document.getElementById("active-testing").checked,
      payment_testing: document.getElementById("payment-testing").checked,
      load_testing: document.getElementById("load-testing").checked,
      test_credentials: credentials,
      options: {
        crawl_max_pages: Number(document.getElementById("crawl-pages").value) || 15,
        crawl_max_depth: Number(document.getElementById("crawl-depth").value) || 0,
        performance_samples: Number(document.getElementById("perf-samples").value) || 2,
        active_security_testing: document.getElementById("active-testing").checked,
        load_testing: document.getElementById("load-testing").checked,
        payment_testing: document.getElementById("payment-testing").checked,
        enable_ai: document.getElementById("ai-enabled").checked,
        respect_robots: document.getElementById("respect-robots").checked,
      },
    };
    try {
      const scan = await api.post("/api/scans", payload);
      store.setActiveScan(scan.uuid);
      await store.refreshScans(true).catch(() => {});
      window.dispatchEvent(new CustomEvent("sentinel:scans-changed"));
      toast("Scan queued. Opening live view…", "success");
      location.hash = `#/live?scan=${encodeURIComponent(scan.uuid)}`;
    } catch (err) {
      error(err.message || "Failed to start scan");
      button.disabled = false;
      button.textContent = "Start authorized scan";
    }
  });

  document.getElementById("url").focus();
}
