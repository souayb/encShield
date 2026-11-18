import { useMemo, useRef, useState } from "react";
import { useRecorder } from "../lib/recorder";
import {
  AiFinding,
  AiSettings,
  analyseTraffic,
  buildTrafficSnapshot,
  DEFAULT_BASE_URL,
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

  const configured = settings.provider === "claude-code" || settings.secret.trim() !== "";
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
    const clean = { ...draft, baseURL: draft.baseURL.trim() || DEFAULT_BASE_URL, secret: draft.secret.trim() };
    saveSettings(clean);
    setSettings(clean);
    setDraft(clean);
    setTesting(null);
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
            Claude reviews the network activity this app has recorded and reports likely intrusions, malware, data leaks and other anomalies,
            with the evidence and what to do.
          </p>
        </div>
      </header>

      <section className="card">
        <div className="card-header wrap">
          <h2>Connection</h2>
          <span className={`badge ${configured ? "pass" : "sev-info"}`}>{configured ? `Ready · ${settings.provider === "claude-code" ? "Claude subscription" : "API"} · ${settings.model}` : "Not set up"}</span>
        </div>
        <div className="provider-choice" role="radiogroup" aria-label="How to run the analysis">
          <label className="check">
            <input type="radio" name="ai-provider" checked={draft.provider === "claude-code"} onChange={() => setDraft({ ...draft, provider: "claude-code" })} />
            <span>
              <strong>Claude subscription</strong> <span className="muted small">— runs Claude Code on this PC with your Pro/Max/Team plan</span>
            </span>
          </label>
          <label className="check">
            <input type="radio" name="ai-provider" checked={draft.provider === "api"} onChange={() => setDraft({ ...draft, provider: "api" })} />
            <span>
              <strong>Anthropic API</strong> <span className="muted small">— an API key or gateway token, billed per use</span>
            </span>
          </label>
        </div>
        <div className="form-grid">
          <label>
            {draft.provider === "claude-code" ? "Subscription token (optional)" : "API key or token"}
            <span className="secret-row">
              <input
                type={showSecret ? "text" : "password"}
                value={draft.secret}
                placeholder={draft.provider === "claude-code" ? "sk-ant-oat… from claude setup-token" : "sk-ant-api… or a gateway token"}
                autoComplete="off"
                spellCheck={false}
                onChange={(e) => setDraft({ ...draft, secret: e.target.value })}
              />
              <button type="button" className="link" onClick={() => setShowSecret((v) => !v)}>
                {showSecret ? "Hide" : "Show"}
              </button>
            </span>
          </label>
          {draft.provider === "api" && (
            <>
              <label className="check oauth-check">
                <input type="checkbox" checked={draft.oauth} onChange={(e) => setDraft({ ...draft, oauth: e.target.checked })} />
                Anthropic OAuth access token (API account login)
              </label>
              <label>
                Base URL
                <input type="text" value={draft.baseURL} placeholder={DEFAULT_BASE_URL} spellCheck={false} onChange={(e) => setDraft({ ...draft, baseURL: e.target.value })} />
              </label>
            </>
          )}
          <label>
            Model
            <select value={draft.model} onChange={(e) => setDraft({ ...draft, model: e.target.value })}>
              {MODELS.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.label}
                </option>
              ))}
            </select>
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
        <div className="button-row">
          <button className="primary" onClick={save} disabled={!dirty}>
            Save
          </button>
          <button onClick={test} disabled={(draft.provider === "api" && !draft.secret.trim()) || testing === "Testing…"}>
            Test connection
          </button>
          {testing && <span className={testing.startsWith("✗") ? "text-fail small" : "muted small"}>{testing}</span>}
        </div>
        {draft.provider === "claude-code" ? (
          <p className="muted small">
            Runs the <code>claude</code> command installed on this PC, which is Anthropic's own client, so your plan's normal limits apply. Leave the
            token empty to use the account Claude Code is signed in with, or paste one from <code>claude setup-token</code>. Claude Code gets no tools:
            it only reads the traffic summary below and writes the report.
          </p>
        ) : (
          <p className="muted small">
            The key stays on this PC and is sent only to the base URL above. Keep the default for Anthropic's API; change it to use an
            Anthropic-compatible gateway or proxy.
          </p>
        )}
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
          {(payload.length / 1024).toFixed(1)} KB, about {Math.round(payload.length / 3.5 / 1000)}k tokens) to {settings.provider === "claude-code" ? "Claude Code (your Claude plan)" : settings.baseURL || DEFAULT_BASE_URL}. App
          names, folders (your user name removed), destinations, IPs and ports are included; file contents and traffic payloads are not.
        </p>
        {!configured && <div className="info">Add an API key or token above, or choose Claude subscription, to enable analysis.</div>}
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
