import { useMemo, useRef, useState } from "react";
import { useRecorder } from "../lib/recorder";
import {
  AiFinding,
  AiSettings,
  analyseTraffic,
  buildTrafficSnapshot,
  listOpenAiModels,
  OPENAI_PRESETS,
  Provider,
  PROVIDER_DEFAULTS,
  credentialKind,
  describeError,
  loadReports,
  loadSettings,
  MODELS,
  SavedReport,
  SUBSCRIPTION_HINT,
  saveReports,
  saveSettings,
  testConnection,
  WindowId,
  WINDOWS,
} from "../lib/aiAnalyst";
import InvestigatePanel from "./InvestigatePanel";

const RISK_BADGE: Record<string, string> = { critical: "sev-high", high: "sev-high", medium: "sev-medium", low: "sev-info", none: "pass" };
const SEVERITY_ORDER: AiFinding["severity"][] = ["critical", "high", "medium", "low"];
const CATEGORY_LABEL: Record<AiFinding["category"], string> = {
  intrusion: "Intrusion",
  malware: "Malware",
  command_and_control: "Command & control",
  data_exfiltration: "Data exfiltration",
  anomaly: "Anomaly",
  exposed_service: "Exposed service",
  policy: "Policy",
  privacy: "Privacy",
};

const PROVIDERS: { id: Provider; label: string; detail: string }[] = [
  { id: "claude-code", label: "Claude subscription", detail: "runs Claude Code on this PC with your Pro/Max/Team plan" },
  { id: "codex", label: "ChatGPT subscription", detail: "runs OpenAI Codex on this PC with your ChatGPT plan" },
  { id: "openai", label: "Local or OpenAI-compatible model", detail: "Ollama, LM Studio, llama.cpp, vLLM (GLM, Qwen…) or a cloud endpoint" },
  { id: "api", label: "Anthropic API", detail: "an API key or gateway token, billed per use" },
];
const PROVIDER_LABEL: Record<Provider, string> = { "claude-code": "Claude subscription", codex: "ChatGPT subscription", openai: "OpenAI-compatible", api: "Anthropic API" };
const SECRET_LABEL: Record<Provider, string> = { "claude-code": "Subscription token (optional)", codex: "", openai: "API key (optional)", api: "API key or token" };
const SECRET_PLACEHOLDER: Record<Provider, string> = {
  "claude-code": "sk-ant-oat… from claude setup-token",
  codex: "",
  openai: "only if the server needs one",
  api: "sk-ant-api… or a gateway token",
};
const PROVIDER_NOTE: Record<Provider, string> = {
  "claude-code":
    "Runs the claude command installed on this PC, Anthropic's own client, so your plan's normal limits apply. Leave the token empty to use the account Claude Code is signed in with, or paste one from claude setup-token. Claude Code gets no tools: it only reads the traffic summary and writes the report.",
  codex:
    "Runs the codex command installed on this PC, OpenAI's own client, signed in with your ChatGPT account (codex login). It runs in a read-only sandbox in an empty temporary folder, keeps no session, and is told to answer from the data only.",
  openai:
    "Any server that speaks the OpenAI chat API: local ones keep everything on this PC. The model answers with structured output where the server supports it, otherwise in JSON mode with the schema in the prompt. Small local models may give weaker reports.",
  api: "The key stays on this PC and is sent only to the base URL above. Keep the default for Anthropic's API; change it for an Anthropic-compatible gateway or endpoint (GLM's is https://open.bigmodel.cn/api/anthropic).",
};
const DESTINATION: Record<Provider, (s: AiSettings) => string> = {
  "claude-code": () => "Claude Code (your Claude plan)",
  codex: () => "Codex (your ChatGPT plan)",
  openai: (s) => s.baseURL,
  api: (s) => s.baseURL,
};

export default function AiAnalyst({ active }: { active: boolean }) {
  const recorder = useRecorder(undefined, active);
  const [settings, setSettings] = useState<AiSettings>(loadSettings);
  const [draft, setDraft] = useState<AiSettings>(settings);
  const [showSecret, setShowSecret] = useState(false);
  const [testing, setTesting] = useState<string | null>(null);
  const [windowId, setWindowId] = useState<WindowId>("24h");
  const [showPreview, setShowPreview] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reports, setReports] = useState<SavedReport[]>(loadReports);
  const [openId, setOpenId] = useState<string | null>(reports[0]?.id ?? null);
  const [investigating, setInvestigating] = useState<string | null>(null);
  const abort = useRef<AbortController | null>(null);

  const configured = settings.provider === "api" ? settings.secret.trim() !== "" : settings.provider === "openai" ? settings.model.trim() !== "" : true;
  const [openAiModels, setOpenAiModels] = useState<string[]>([]);
  const [loadingModels, setLoadingModels] = useState(false);
  const [modelsError, setModelsError] = useState<string | null>(null);
  const dirty = JSON.stringify(draft) !== JSON.stringify(settings);
  const snapshot = useMemo(() => buildTrafficSnapshot(recorder, windowId), [recorder, windowId]);
  const payload = useMemo(() => JSON.stringify(snapshot), [snapshot]);
  const open = reports.find((r) => r.id === openId) ?? null;
  const exeByApp = useMemo(() => {
    const m = new Map<string, string>();
    for (const f of recorder.flows.values()) if (f.exePath && !m.has(f.app)) m.set(f.app, f.exePath);
    return m;
  }, [recorder.flows]);

  function save() {
    const clean = { ...draft, baseURL: draft.baseURL.trim() || PROVIDER_DEFAULTS[draft.provider].baseURL, secret: draft.secret.trim(), model: draft.model.trim() };
    saveSettings(clean);
    setSettings(clean);
    setDraft(clean);
    setTesting(null);
  }

  function chooseProvider(provider: Provider) {
    const d = PROVIDER_DEFAULTS[provider];
    // Keep a setup-token only for the subscription option and an API key only for the API options.
    const keepSecret = (provider === "claude-code") === (credentialKind(draft.secret) === "subscription");
    setDraft({ ...draft, provider, model: d.model, baseURL: d.baseURL, secret: keepSecret ? draft.secret : "", oauth: provider === "api" && draft.oauth });
    setTesting(null);
    setModelsError(null);
  }

  async function loadModels() {
    setLoadingModels(true);
    setModelsError(null);
    try {
      const models = await listOpenAiModels(draft);
      setOpenAiModels(models);
      if (!draft.model && models[0]) setDraft({ ...draft, model: models[0] });
      if (!models.length) setModelsError("The server has no models. Pull one first (for example: ollama pull glm4).");
    } catch (e) {
      setModelsError(describeError(e));
    } finally {
      setLoadingModels(false);
    }
  }

  async function test() {
    setTesting("Testing…");
    try {
      setTesting(`✓ ${await testConnection(draft)}`);
    } catch (e) {
      setTesting(`✗ ${describeError(e, draft.secret)}`);
    }
  }

  async function run() {
    setRunning(true);
    setError(null);
    abort.current = new AbortController();
    try {
      const saved = await analyseTraffic(settings, snapshot, windowId, abort.current.signal);
      const next = [saved, ...reports].slice(0, 10);
      setReports(next);
      saveReports(next);
      setOpenId(saved.id);
    } catch (e) {
      setError(describeError(e, settings.secret));
    } finally {
      setRunning(false);
      abort.current = null;
    }
  }

  return (
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>AI Analyst</h1>
          <p className="muted">
            An AI model of your choice reviews the network activity this app has recorded and reports likely intrusions, malware, data leaks and
            other anomalies, with the evidence and what to do.
          </p>
        </div>
      </header>

      <section className="card">
        <div className="card-header wrap">
          <h2>Connection</h2>
          <span className={`badge ${configured ? "pass" : "sev-info"}`}>{configured ? `Ready · ${PROVIDER_LABEL[settings.provider]} · ${settings.model || "default model"}` : "Not set up"}</span>
        </div>
        <div className="provider-choice" role="radiogroup" aria-label="How to run the analysis">
          {PROVIDERS.map((p) => (
            <label key={p.id} className="check">
              <input type="radio" name="ai-provider" checked={draft.provider === p.id} onChange={() => chooseProvider(p.id)} />
              <span>
                <strong>{p.label}</strong> <span className="muted small">— {p.detail}</span>
              </span>
            </label>
          ))}
        </div>
        <div className="form-grid">
          {draft.provider === "openai" && (
            <label>
              Server
              <select value={OPENAI_PRESETS.find((x) => x.baseURL === draft.baseURL)?.baseURL ?? ""} onChange={(e) => e.target.value && setDraft({ ...draft, baseURL: e.target.value })}>
                <option value="">Custom</option>
                {OPENAI_PRESETS.map((x) => (
                  <option key={x.baseURL} value={x.baseURL}>
                    {x.label}
                  </option>
                ))}
              </select>
            </label>
          )}
          {(draft.provider === "api" || draft.provider === "openai") && (
            <label>
              Base URL
              <input type="text" value={draft.baseURL} placeholder={PROVIDER_DEFAULTS[draft.provider].baseURL} spellCheck={false} onChange={(e) => setDraft({ ...draft, baseURL: e.target.value })} />
            </label>
          )}
          {draft.provider !== "codex" && (
            <label>
              {SECRET_LABEL[draft.provider]}
              <span className="secret-row">
                <input
                  type={showSecret ? "text" : "password"}
                  value={draft.secret}
                  placeholder={SECRET_PLACEHOLDER[draft.provider]}
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(e) => setDraft({ ...draft, secret: e.target.value })}
                />
                <button type="button" className="link" onClick={() => setShowSecret((v) => !v)}>
                  {showSecret ? "Hide" : "Show"}
                </button>
              </span>
            </label>
          )}
          {draft.provider === "api" && (
            <label className="check oauth-check">
              <input type="checkbox" checked={draft.oauth} onChange={(e) => setDraft({ ...draft, oauth: e.target.checked })} />
              Anthropic OAuth access token (API account login)
            </label>
          )}
          <label>
            Model
            {draft.provider === "claude-code" || draft.provider === "api" ? (
              <select value={draft.model} onChange={(e) => setDraft({ ...draft, model: e.target.value })}>
                {MODELS.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.label}
                  </option>
                ))}
              </select>
            ) : (
              <span className="secret-row">
                <input
                  type="text"
                  list="ai-model-list"
                  value={draft.model}
                  placeholder={draft.provider === "codex" ? "empty = Codex default" : "e.g. glm4, qwen3"}
                  spellCheck={false}
                  onChange={(e) => setDraft({ ...draft, model: e.target.value })}
                />
                {draft.provider === "openai" && (
                  <button type="button" className="link" onClick={loadModels} disabled={loadingModels}>
                    {loadingModels ? "Loading…" : "Load models"}
                  </button>
                )}
                <datalist id="ai-model-list">
                  {openAiModels.map((m) => (
                    <option key={m} value={m} />
                  ))}
                </datalist>
              </span>
            )}
          </label>
        </div>
        {draft.provider === "api" && credentialKind(draft.secret) === "subscription" && (
          <div className="info">
            {SUBSCRIPTION_HINT} Choose <strong>Claude subscription</strong> above to use it.
          </div>
        )}
        {draft.provider === "claude-code" && draft.secret.trim() !== "" && credentialKind(draft.secret) !== "subscription" && (
          <div className="error">That isn't a subscription token: those come from `claude setup-token` and start with sk-ant-oat.</div>
        )}
        {modelsError && <div className="error">{modelsError}</div>}
        <div className="button-row">
          <button className="primary" onClick={save} disabled={!dirty}>
            Save
          </button>
          <button onClick={test} disabled={(draft.provider === "api" && !draft.secret.trim()) || testing === "Testing…"}>
            Test connection
          </button>
          {testing && <span className={testing.startsWith("✗") ? "text-fail small" : "muted small"}>{testing}</span>}
        </div>
        <p className="muted small">{PROVIDER_NOTE[draft.provider]}</p>
      </section>

      <section className="card">
        <div className="card-header wrap">
          <h2>Analyse traffic</h2>
          <div className="filter-row">
            <select value={windowId} onChange={(e) => setWindowId(e.target.value as WindowId)} aria-label="Time window">
              {WINDOWS.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.label}
                </option>
              ))}
            </select>
            <button className="link" onClick={() => setShowPreview((v) => !v)}>
              {showPreview ? "Hide what is sent" : "See what is sent"}
            </button>
            {running ? (
              <button onClick={() => abort.current?.abort()}>Cancel</button>
            ) : (
              <button className="primary" onClick={run} disabled={!configured || snapshot.apps.length === 0}>
                Analyse with AI
              </button>
            )}
          </div>
        </div>
        <p className="muted small">
          Sends {snapshot.context.connections_included} connection{snapshot.context.connections_included === 1 ? "" : "s"} from {snapshot.apps.length} app
          {snapshot.apps.length === 1 ? "" : "s"}, {snapshot.alerts.length} alert{snapshot.alerts.length === 1 ? "" : "s"} and the open ports (
          {(payload.length / 1024).toFixed(1)} KB, about {Math.round(payload.length / 3.5 / 1000)}k tokens) to {DESTINATION[settings.provider](settings)}. App
          names, folders (your user name removed), destinations, IPs and ports are included; file contents and traffic payloads are not.
        </p>
        {!configured && <div className="info">Finish the connection above (a key for the Anthropic API, a model for a local server) to enable analysis.</div>}
        {configured && snapshot.apps.length === 0 && <div className="info">No connections recorded in this window yet.</div>}
        {running && <div className="info">Claude is reviewing the activity… this can take a minute.</div>}
        {error && <div className="error">{error}</div>}
        {showPreview && <pre className="payload-preview">{JSON.stringify(snapshot, null, 2)}</pre>}
      </section>

      {open && <ReportView saved={open} exeByApp={exeByApp} onInvestigate={setInvestigating} />}

      {reports.length > 0 && (
        <section className="card">
          <h2>Earlier reports</h2>
          <table>
            <tbody>
              {reports.map((r) => (
                <tr key={r.id} className={r.id === openId ? "selected" : ""}>
                  <td className="nowrap">{new Date(r.at).toLocaleString()}</td>
                  <td>
                    <span className={`badge ${RISK_BADGE[r.report.overall_risk]}`}>{r.report.overall_risk}</span>
                  </td>
                  <td className="muted small">
                    {r.report.findings.length} finding{r.report.findings.length === 1 ? "" : "s"} · {WINDOWS.find((w) => w.id === r.window)?.label} · {r.model}
                  </td>
                  <td className="row-actions">
                    <button className="link" onClick={() => setOpenId(r.id)}>
                      View
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
      {investigating && <InvestigatePanel path={investigating} onClose={() => setInvestigating(null)} />}
    </div>
  );
}

function ReportView({ saved, exeByApp, onInvestigate }: { saved: SavedReport; exeByApp: Map<string, string>; onInvestigate: (path: string) => void }) {
  const { report } = saved;
  const findings = [...report.findings].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  return (
    <section className={`card ${report.overall_risk === "critical" || report.overall_risk === "high" ? "stat-alert" : ""}`}>
      <div className="card-header wrap">
        <h2>
          Report <span className={`badge ${RISK_BADGE[report.overall_risk]}`}>Overall risk: {report.overall_risk}</span>
        </h2>
        <span className="muted small">
          {new Date(saved.at).toLocaleString()} · {saved.servedBy ? `${saved.servedBy} (fallback for ${saved.model})` : saved.model} ·{" "}
          {saved.inputTokens.toLocaleString()} in / {saved.outputTokens.toLocaleString()} out tokens
        </span>
      </div>
      <p>{report.summary}</p>
      {findings.length === 0 ? (
        <div className="info">No suspicious activity found in this window.</div>
      ) : (
        <ul className="ai-findings">
          {findings.map((f, i) => (
            <li key={i}>
              <div className="ai-finding-head">
                <span className={`badge ${RISK_BADGE[f.severity]}`}>{f.severity}</span>
                <span className="badge sev-info">{CATEGORY_LABEL[f.category]}</span>
                <strong>{f.title}</strong>
              </div>
              {(f.apps.length > 0 || f.destinations.length > 0) && (
                <div className="muted small">
                  {f.apps.length > 0 && <>Apps: {f.apps.join(", ")}</>}
                  {f.apps.length > 0 && f.destinations.length > 0 && " · "}
                  {f.destinations.length > 0 && <>Destinations: {f.destinations.join(", ")}</>}
                </div>
              )}
              <p>
                <span className="muted">Evidence:</span> {f.evidence}
              </p>
              <p>
                <span className="muted">What to do:</span> {f.recommendation}
              </p>
              <div className="button-row">
                {f.apps
                  .filter((a) => exeByApp.has(a))
                  .map((a) => (
                    <button key={a} className="link" onClick={() => onInvestigate(exeByApp.get(a)!)}>
                      Investigate {a}
                    </button>
                  ))}
              </div>
            </li>
          ))}
        </ul>
      )}
      <p className="muted small">
        <strong>Looked normal:</strong> {report.normal_activity}
      </p>
      <p className="muted small">AI analysis can be wrong. Check a finding with Investigate before removing anything.</p>
    </section>
  );
}
