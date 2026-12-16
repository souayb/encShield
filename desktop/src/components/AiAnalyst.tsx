import { translateKnown, type Message } from "../lib/messages";
import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useEffect, useMemo, useRef, useState } from "react";
import { useRecorder } from "../lib/recorder";
import {
  AiFinding,
  AiSettings,
  addReport,
  analyseTraffic,
  buildTrafficSnapshot,
  listOpenAiModels,
  OPENAI_PRESETS,
  Provider,
  PROVIDER_DEFAULTS,
  credentialKind,
  describeError,
  isConfigured,
  loadReports,
  loadSettings,
  MODELS,
  REPORTS_EVENT,
  SavedReport,
  SUBSCRIPTION_HINT,
  saveSettings,
  testConnection,
  WindowId,
  WINDOWS,
} from "../lib/aiAnalyst";
import InvestigatePanel from "./InvestigatePanel";

const RISK_BADGE: Record<string, string> = { critical: "badge-error", high: "badge-error", medium: "badge-warning", low: "badge-info", none: "badge-success" };
const SEVERITY_ORDER: AiFinding["severity"][] = ["critical", "high", "medium", "low"];
const CATEGORY_LABEL: Record<AiFinding["category"], Message> = {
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
  { id: "codex", label: "Codex (ChatGPT subscription)", detail: "uses Codex CLI sign-in or an optional workspace access token" },
  { id: "openai", label: "Local or OpenAI-compatible model", detail: "Ollama, LM Studio, llama.cpp, vLLM (GLM, Qwen…) or a cloud endpoint" },
  { id: "api", label: "Anthropic API", detail: "an API key or gateway token, billed per use" },
];
const PROVIDER_LABEL: Record<Provider, string> = { "claude-code": "Claude subscription", codex: "ChatGPT subscription", openai: "OpenAI-compatible", api: "Anthropic API" };
const SECRET_LABEL: Record<Provider, string> = { "claude-code": "Subscription token (optional)", codex: "Codex access token (optional)", openai: "API key (optional)", api: "API key or token" };
const SECRET_PLACEHOLDER: Record<Provider, string> = {
  "claude-code": "sk-ant-oat… from claude setup-token",
  codex: "Leave empty to use Codex CLI sign-in",
  openai: "only if the server needs one",
  api: "sk-ant-api… or a gateway token",
};
const PROVIDER_NOTE: Record<Provider, string> = {
  "claude-code":
    "Runs the claude command installed on this PC, Anthropic's own client, so your plan's normal limits apply. Leave the token empty to use the account Claude Code is signed in with, or paste one from claude setup-token. Claude Code gets no tools: it only reads the traffic summary and writes the report.",
  codex:
    "Uses the Codex CLI on this PC. Use an eligible ChatGPT Business or Enterprise workspace access token for this session, or leave it empty to use your existing Codex CLI sign-in (codex login).",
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
  const { language, t: ui } = useLanguage();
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

  const configured = isConfigured(settings);
  // Reports run from the Network page show up here too.
  useEffect(() => {
    const reload = () => setReports(loadReports());
    window.addEventListener(REPORTS_EVENT, reload);
    return () => window.removeEventListener(REPORTS_EVENT, reload);
  }, []);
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
    const keepSecret = provider !== "codex" && draft.provider !== "codex"
      && (provider === "claude-code") === (credentialKind(draft.secret) === "subscription");
    setDraft({ ...draft, provider, model: d.model, baseURL: d.baseURL, secret: keepSecret ? draft.secret : "", oauth: provider === "api" && draft.oauth });
    setTesting(null);
    setModelsError(null);
    setShowSecret(false);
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
      const saved = await analyseTraffic(settings, snapshot, { window: windowId, focus: "all", language }, abort.current.signal);
      setReports(addReport(saved));
      setOpenId(saved.id);
    } catch (e) {
      setError(describeError(e, settings.secret));
    } finally {
      setRunning(false);
      abort.current = null;
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1><Text message="AI Analyst" /></h1>
          <p className="text-base-content/60">
            <Text message="An AI model of your choice reviews the network activity this app has recorded and reports likely intrusions, malware, data leaks and other anomalies, with the evidence and what to do." />
          </p>
        </div>
      </header>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="Connection" /></h2>
          <span className={`badge badge-sm badge-soft ${configured ? "badge-success" : "badge-info"}`}>{configured ? `Ready · ${PROVIDER_LABEL[settings.provider]} · ${settings.model || "default model"}` : ui("Not set up")}</span>
        </div>
        <label className="fieldset max-w-md">
          <span className="fieldset-legend"><Text message="Provider" /></span>
          <select className="select select-sm w-full" value={draft.provider} onChange={(e) => chooseProvider(e.target.value as Provider)}>
            {PROVIDERS.map((p) => (
              <option key={p.id} value={p.id}>
                {translateKnown(language, p.label)}
              </option>
            ))}
          </select>
          <span className="label whitespace-normal">{translateKnown(language, PROVIDERS.find((p) => p.id === draft.provider)?.detail ?? "")}</span>
        </label>
        <div className="grid gap-x-4 sm:grid-cols-2 lg:grid-cols-3">
          {draft.provider === "openai" && (
            <label className="fieldset">
              <span className="fieldset-legend"><Text message="Server" /></span>
              <select className="select select-sm w-auto" value={OPENAI_PRESETS.find((x) => x.baseURL === draft.baseURL)?.baseURL ?? ""} onChange={(e) => e.target.value && setDraft({ ...draft, baseURL: e.target.value })}>
                <option value="">{ui("Custom")}</option>
                {OPENAI_PRESETS.map((x) => (
                  <option key={x.baseURL} value={x.baseURL}>
                    {x.label}
                  </option>
                ))}
              </select>
            </label>
          )}
          {(draft.provider === "api" || draft.provider === "openai") && (
            <label className="fieldset">
              <span className="fieldset-legend"><Text message="Base URL" /></span>
              <input className="input input-sm" type="text" value={draft.baseURL} placeholder={PROVIDER_DEFAULTS[draft.provider].baseURL} spellCheck={false} onChange={(e) => setDraft({ ...draft, baseURL: e.target.value })} />
            </label>
          )}
          <label className="fieldset">
            <span className="fieldset-legend">{translateKnown(language, SECRET_LABEL[draft.provider])}</span>
            <span className="join w-full">
              <input className="input input-sm join-item grow"
                type={showSecret ? "text" : "password"}
                value={draft.secret}
                placeholder={SECRET_PLACEHOLDER[draft.provider]}
                autoComplete="off"
                spellCheck={false}
                onChange={(e) => setDraft({ ...draft, secret: e.target.value })}
              />
              <button type="button" className="btn btn-sm join-item" onClick={() => setShowSecret((v) => !v)}>
                {showSecret ? "Hide" : ui("Show")}
              </button>
            </span>
          </label>
          {draft.provider === "api" && (
            <label className="label cursor-pointer gap-2 self-end pb-3 text-sm text-base-content">
              <input className="checkbox checkbox-sm" type="checkbox" checked={draft.oauth} onChange={(e) => setDraft({ ...draft, oauth: e.target.checked })} />
              <Text message="Anthropic OAuth access token (API account login)" />
            </label>
          )}
          <label className="fieldset">
            <span className="fieldset-legend"><Text message="Model" /></span>
            {draft.provider === "claude-code" || draft.provider === "api" ? (
              <select className="select select-sm w-auto" value={draft.model} onChange={(e) => setDraft({ ...draft, model: e.target.value })}>
                {MODELS.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.label}
                  </option>
                ))}
              </select>
            ) : (
              <span className="join w-full">
                <input className="input input-sm join-item grow"
                  type="text"
                  list="ai-model-list"
                  value={draft.model}
                  placeholder={draft.provider === "codex" ? ui("empty = Codex default") : "e.g. glm4, qwen3"}
                  spellCheck={false}
                  onChange={(e) => setDraft({ ...draft, model: e.target.value })}
                />
                {draft.provider === "openai" && (
                  <button type="button" className="btn btn-sm join-item" onClick={loadModels} disabled={loadingModels}>
                    {loadingModels ? ui("Loading…") : ui("Load models")}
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
          <div className="alert alert-info alert-soft">
            {SUBSCRIPTION_HINT} <Text message="Choose" /> <strong><Text message="Claude subscription" /></strong> above to use it.
          </div>
        )}
        {draft.provider === "claude-code" && draft.secret.trim() !== "" && credentialKind(draft.secret) !== "subscription" && (
          <div className="alert alert-error alert-soft"><Text message="That isn't a subscription token: those come from `claude setup-token` and start with sk-ant-oat." /></div>
        )}
        {modelsError && <div className="alert alert-error alert-soft"><ErrorDetails error={modelsError} /></div>}
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn btn-primary btn-sm" onClick={save} disabled={!dirty}>
            <Text message="Save" />
          </button>
          <button className="btn btn-sm" onClick={test} disabled={(draft.provider === "api" && !draft.secret.trim()) || testing === "Testing…"}>
            <Text message="Test connection" />
          </button>
          {testing && <span className={testing.startsWith("✗") ? "text-error text-xs" : "text-base-content/60 text-xs"}>{testing.startsWith("✗") ? <ErrorDetails error={testing.slice(2)} /> : testing === "Testing…" ? ui("Testing…") : testing}</span>}
        </div>
        <p className="text-base-content/60 text-xs">{translateKnown(language, PROVIDER_NOTE[draft.provider])}</p>
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="Analyse traffic" /></h2>
          <div className="flex flex-wrap items-center gap-3">
            <select className="select select-sm w-auto" value={windowId} onChange={(e) => setWindowId(e.target.value as WindowId)} aria-label={ui("Time window")}>
              {WINDOWS.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.label}
                </option>
              ))}
            </select>
            <button className="link link-primary" onClick={() => setShowPreview((v) => !v)}>
              {showPreview ? ui("Hide what is sent") : ui("See what is sent")}
            </button>
            {running ? (
              <button className="btn btn-sm" onClick={() => abort.current?.abort()}><Text message="Cancel" /></button>
            ) : (
              <button className="btn btn-primary btn-sm" onClick={run} disabled={!configured || snapshot.apps.length === 0}>
                <Text message="Analyse with AI" />
              </button>
            )}
          </div>
        </div>
        <p className="text-base-content/60 text-xs">
          {ui("Sends {connections} connections from {apps} apps, {alerts} alerts and open ports to {destination} ({size} KB, about {tokens} thousand tokens).", {
            connections: snapshot.context.connections_included, apps: snapshot.apps.length, alerts: snapshot.alerts.length,
            destination: DESTINATION[settings.provider](settings), size: Number((payload.length / 1024).toFixed(1)),
            tokens: Math.round(payload.length / 3.5 / 1000),
          })}{" "}<Text message="Includes app names, folders with your username removed, destinations, IPs and ports. File contents and traffic payloads are excluded." />
        </p>
        {!configured && <div className="alert alert-info alert-soft"><Text message="Finish the connection above (a key for the Anthropic API, a model for a local server) to enable analysis." /></div>}
        {configured && snapshot.apps.length === 0 && <div className="alert alert-info alert-soft"><Text message="No connections recorded in this window yet." /></div>}
        {running && <div className="alert alert-info alert-soft"><Text message="Claude is reviewing the activity… this can take a minute." /></div>}
        {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}
        {showPreview && <pre className="max-h-96 overflow-auto rounded-box border border-base-300 bg-base-200 p-3 text-xs">{JSON.stringify(snapshot, null, 2)}</pre>}
      </section>

      {open && <ReportView saved={open} exeByApp={exeByApp} onInvestigate={setInvestigating} />}

      {reports.length > 0 && (
        <section className="card card-border bg-base-100 p-4 gap-3">
          <h2><Text message="Earlier reports" /></h2>
          <table className="table table-sm">
            <tbody>
              {reports.map((r) => (
                <tr key={r.id} className={r.id === openId ? "bg-base-200" : ""}>
                  <td className="whitespace-nowrap">{new Date(r.at).toLocaleString(language)}</td>
                  <td>
                    <span className={`badge badge-sm badge-soft ${RISK_BADGE[r.report.overall_risk]}`}>{r.report.overall_risk}</span>
                  </td>
                  <td className="text-base-content/60 text-xs">
                    {r.report.findings.length} finding{r.report.findings.length === 1 ? "" : "s"} · {r.label ?? WINDOWS.find((w) => w.id === r.window)?.label} · {r.model}
                  </td>
                  <td className="flex flex-wrap items-center justify-end gap-1">
                    <button className="link link-primary" onClick={() => setOpenId(r.id)}>
                      <Text message="View" />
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

export function ReportView({ saved, exeByApp, onInvestigate }: { saved: SavedReport; exeByApp: Map<string, string>; onInvestigate: (path: string) => void }) {
  const { language } = useLanguage();
  const { report } = saved;
  const findings = [...report.findings].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  return (
    <section className={`card card-border bg-base-100 p-4 gap-3 ${report.overall_risk === "critical" || report.overall_risk === "high" ? "bg-error/10" : ""}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2>
          <Text message="Report" /> <span className={`badge badge-sm badge-soft ${RISK_BADGE[report.overall_risk]}`}><Text message="Overall risk:" /> {riskLabel(language, report.overall_risk)}</span>
        </h2>
        <span className="text-base-content/60 text-xs">
          {saved.label ? `${saved.label} · ` : ""}
          {new Date(saved.at).toLocaleString(language)} · {saved.servedBy ? `${saved.servedBy} (fallback for ${saved.model})` : saved.model} ·{" "}
          <Text message="Tokens: {input} in, {output} out" values={{ input: saved.inputTokens, output: saved.outputTokens }} />
        </span>
      </div>
      <p>{report.summary}</p>
      {findings.length === 0 ? (
        <div className="alert alert-info alert-soft"><Text message="No suspicious activity found in this window." /></div>
      ) : (
        <ul className="list -mx-4">
          {findings.map((f, i) => (
            <li key={i} className="list-row flex flex-col items-stretch gap-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`badge badge-sm badge-soft ${RISK_BADGE[f.severity]}`}>{riskLabel(language, f.severity)}</span>
                <span className="badge badge-sm badge-soft badge-info"><Text message={CATEGORY_LABEL[f.category]} /></span>
                <strong>{f.title}</strong>
              </div>
              {(f.apps.length > 0 || f.destinations.length > 0) && (
                <div className="text-base-content/60 text-xs">
                  {f.apps.length > 0 && <><Text message="Apps:" /> {f.apps.join(", ")}</>}
                  {f.apps.length > 0 && f.destinations.length > 0 && " · "}
                  {f.destinations.length > 0 && <><Text message="Destinations:" /> {f.destinations.join(", ")}</>}
                </div>
              )}
              <p>
                <span className="text-base-content/60"><Text message="Evidence:" /></span> {f.evidence}
              </p>
              <p>
                <span className="text-base-content/60"><Text message="What to do:" /></span> {f.recommendation}
              </p>
              <div className="flex flex-wrap items-center gap-2">
                {f.apps
                  .filter((a) => exeByApp.has(a))
                  .map((a) => (
                    <button key={a} className="link link-primary" onClick={() => onInvestigate(exeByApp.get(a)!)}>
                      <Text message="Investigate" /> {a}
                    </button>
                  ))}
              </div>
            </li>
          ))}
        </ul>
      )}
      <p className="text-base-content/60 text-xs">
        <strong><Text message="Looked normal:" /></strong> {report.normal_activity}
      </p>
      <p className="text-base-content/60 text-xs"><Text message="AI analysis can be wrong. Check a finding with Investigate before removing anything." /></p>
    </section>
  );
}

function riskLabel(language: import("../lib/messages").Language, severity: string) {
  return translateKnown(language, severity.charAt(0).toUpperCase() + severity.slice(1));
}
