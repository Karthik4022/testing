// AI intelligence: real model inventory + per-scan advisory predictions (never auto-confirms).
import { api } from "../api.js";
import { esc, pageHead, fmtNumber, toast } from "./helpers.js";
import { noScanView, resolveScan, scanHeader } from "./shared.js";

const TASK_LABELS = {
  vulnerability_triage: "Vulnerability triage",
  http_anomaly: "HTTP anomaly detection",
  behavior_sequence: "Behaviour sequence model",
  error_multiclass: "Error-signature classifier",
};

export async function loadRoute(view, { query }) {
  const { uuid } = await resolveScan(query);
  const [inventory, scanAi] = await Promise.all([
    api.get("/api/ai/models"),
    uuid ? api.get(`/api/ai/scan/${encodeURIComponent(uuid)}`).catch(() => null) : Promise.resolve(null),
  ]);
  const { scan } = uuid ? await resolveScan(query) : { scan: null };
  const models = inventory.models || {};
  const metrics = (scanAi && scanAi.metrics) || {};
  const anomaly = metrics.anomaly || {};
  const behaviour = metrics.behaviour || {};
  const prioritisation = metrics.prioritisation || [];
  const errorSignatures = metrics.error_signatures || [];
  const clusters = metrics.similarity_clusters || [];
  const available = Object.values(models).filter((model) => model.available).length;

  view.innerHTML = `
    ${pageHead("AI Intelligence", "Advisory ML/DL predictions — the validation engine alone can confirm a finding",
      `<button class="btn btn-sm" id="run-infer">Try live inference</button>`)}
    <div class="banner info"><span>◈</span><span><strong>Advisory by design.</strong> Model outputs never mark a finding confirmed,
      never fabricate results, and the platform keeps working when models are unavailable.</span></div>
    ${scan ? scanHeader(scan) : `<div class="banner warn"><span>◌</span><span>No scan selected — showing global model inventory and a live inference sandbox.</span></div>`}
    <div class="grid cols-4" style="margin-bottom:16px">
      <div class="card card-accent"><div class="stat"><span class="label">Models active</span>
        <span class="value grad">${available}/${Object.keys(models).length}</span>
        <span class="meta">${inventory.ml_enabled ? "ML runtime enabled" : "ML disabled in config"}</span></div></div>
      <div class="card"><div class="stat"><span class="label">Anomaly verdict</span>
        <span class="value" style="font-size:1.35rem">${anomaly.label ? esc(anomaly.label) : "—"}</span>
        <span class="meta">${anomaly.confidence !== undefined ? `confidence ${(anomaly.confidence * 100).toFixed(1)}%` : "not evaluated"}</span></div></div>
      <div class="card"><div class="stat"><span class="label">Behaviour class</span>
        <span class="value" style="font-size:1.35rem">${behaviour.label ? esc(behaviour.label) : "—"}</span>
        <span class="meta">${Object.entries(behaviour.probabilities || {}).map(([k, v]) => `${k} ${(v * 100).toFixed(0)}%`).join(" · ") || "not evaluated"}</span></div></div>
      <div class="card"><div class="stat"><span class="label">Findings re-ranked</span>
        <span class="value">${fmtNumber(metrics.findings_scored || 0)}</span><span class="meta">risk-priority ordering</span></div></div>
    </div>
    <div class="grid cols-2" style="align-items:start;margin-bottom:16px">
      <div class="card">
        <div class="card-head"><h2>Model inventory</h2><span class="small faint">artifacts loaded from disk</span></div>
        <div class="table-wrap"><table><thead><tr><th>Model</th><th>Task</th><th>Version</th><th>Status</th><th>Key metric</th></tr></thead><tbody>
          ${Object.entries(models).map(([key, model]) => {
            const metricEntries = Object.entries(model.metrics || {}).filter(([, value]) => typeof value === "number");
            const best = metricEntries.sort((a, b) => b[1] - a[1])[0];
            return `<tr>
              <td class="small"><strong>${esc(model.task || TASK_LABELS[key] || key)}</strong><div class="tiny faint mono">${esc(model.model_path || model.path || "")}</div></td>
              <td class="tiny faint">${esc(model.runtime || model.framework || "—")}</td>
              <td class="tiny">${esc(model.version || "—")}</td>
              <td>${model.available ? `<span class="badge passed">available</span>` : `<span class="badge skipped">unavailable</span>`}</td>
              <td class="tiny">${best ? `${esc(best[0])} ${(best[1] <= 1 ? (best[1] * 100).toFixed(2) + "%" : best[1].toFixed(4))}` : "—"}</td></tr>`;
          }).join("") || `<tr><td colspan="5"><div class="table-empty">No models found. Train with the pipeline in ai/training/README.</div></td></tr>`}
        </tbody></table></div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Anomaly &amp; behaviour detail</h2></div>
        <div class="metric-list">
          <div class="metric-row"><span class="k">Anomaly model</span><span class="v small">${esc(anomaly.model || "—")}</span></div>
          <div class="metric-row"><span class="k">Reconstruction score</span><span class="v small">${esc(anomaly.probabilities?.anomaly_score ?? "—")}</span></div>
          <div class="metric-row"><span class="k">Threshold (p95)</span><span class="v small">${esc(anomaly.probabilities?.threshold_p95 ?? "—")}</span></div>
          <div class="metric-row"><span class="k">HTTP samples analysed</span><span class="v small">${fmtNumber(metrics.http_samples || anomaly.samples || 0)}</span></div>
          <div class="metric-row"><span class="k">Sequence model</span><span class="v small">${esc(behaviour.model || "—")}</span></div>
          <div class="metric-row"><span class="k">Error signatures matched</span><span class="v small">${errorSignatures.length}</span></div>
        </div>
        <p class="tiny faint" style="margin-top:10px">An "anomalous" score means requests deviate from the learned baseline — it is a signal for human review,
          not proof of a vulnerability.</p>
      </div>
    </div>
    ${uuid
      ? `<div class="card" style="margin-bottom:16px">
          <div class="card-head"><h2>AI re-prioritised findings</h2><span class="small faint">${prioritisation.length} scored</span></div>
          ${prioritisation.length
            ? `<div class="table-wrap"><table><thead><tr><th>Finding</th><th>Severity</th><th>Validation</th><th class="num">Risk points</th><th>ML advisory</th></tr></thead><tbody>
              ${prioritisation.map((item) => `<tr>
                <td class="small"><strong>${esc(item.name)}</strong></td>
                <td><span class="badge ${esc(item.severity)}">${esc(item.severity)}</span></td>
                <td class="small">${esc(String(item.validation_status || "").replace(/_/g, " "))}</td>
                <td class="num">${Number(item.risk_points || 0).toFixed(2)}</td>
                <td class="small">${esc(item.ml_prediction || "—")}${item.ml_confidence !== undefined ? ` <span class="faint">${(item.ml_confidence * 100).toFixed(1)}%</span>` : ""}</td></tr>`).join("")}
            </tbody></table></div>`
            : `<div class="table-empty">No findings were scored for this scan.</div>`}
        </div>
        <div class="grid cols-2" style="align-items:start">
          <div class="card"><div class="card-head"><h2>Error-signature matches</h2></div>
            ${errorSignatures.length
              ? errorSignatures.map((sig) => `<div class="metric-row"><span class="k small">${esc(sig.signature || sig.name || "signature")}</span><span class="v">${esc(String(sig.label || sig.category || ""))}</span></div>`).join("")
              : `<p class="small faint">No error signatures matched the collected responses.</p>`}
          </div>
          <div class="card"><div class="card-head"><h2>Page similarity clusters</h2></div>
            ${clusters.length
              ? clusters.map((cluster, index) => `<div class="metric-row"><span class="k small">Cluster ${index + 1}</span><span class="v small">${(cluster.pages || cluster.members || []).length} pages</span></div>`).join("")
              : `<p class="small faint">No similarity clusters were formed for this scan.</p>`}
          </div>
        </div>`
      : ""}`;

  document.getElementById("run-infer").onclick = () => openInferenceModal(uuid);
}

function openInferenceModal() {
  const root = document.getElementById("modal-root");
  root.innerHTML = `<div class="modal" role="dialog" aria-modal="true" aria-label="Live inference" style="max-width:640px">
    <h2>Live model inference</h2>
    <p class="small muted">Send a synthetic HTTP exchange to the real models. No target is contacted — this demonstrates
      the feature-extraction → model path on CPU.</p>
    <div class="form-grid">
      <div class="field"><label for="inf-method">Method</label><input id="inf-method" value="GET"></div>
      <div class="field"><label for="inf-status">Status code</label><input id="inf-status" type="number" value="200" min="100" max="599"></div>
      <div class="field full"><label for="inf-url">URL</label><input id="inf-url" value="https://example.com/login?next=/admin"></div>
      <div class="field"><label for="inf-time">Response time (ms)</label><input id="inf-time" type="number" value="180"></div>
      <div class="field full"><label for="inf-body">Response body</label><textarea id="inf-body" rows="4">SQL syntax error near 'admin'--</textarea></div>
    </div>
    <div id="inf-result" class="small" style="margin-top:12px"></div>
    <div class="modal-actions">
      <button class="btn" id="inf-close">Close</button>
      <button class="btn btn-primary" id="inf-run">Run inference</button>
    </div></div>`;
  root.querySelector("#inf-close").onclick = () => {
    root.innerHTML = "";
  };
  root.onclick = (event) => {
    if (event.target === root) root.innerHTML = "";
  };
  root.querySelector("#inf-run").onclick = async () => {
    const result = root.querySelector("#inf-result");
    result.innerHTML = `<span class="faint">Running models…</span>`;
    try {
      const data = await api.post("/api/ai/infer", {
        method: root.querySelector("#inf-method").value,
        url: root.querySelector("#inf-url").value,
        status_code: Number(root.querySelector("#inf-status").value),
        body: root.querySelector("#inf-body").value,
        response_time_ms: Number(root.querySelector("#inf-time").value),
      });
      result.innerHTML = `<pre style="max-height:280px;overflow:auto">${esc(JSON.stringify(data, null, 2))}</pre>`;
    } catch (err) {
      result.innerHTML = `<span class="badge failed">${esc(err.message)}</span>`;
    }
  };
}
