import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  addReport,
  analyseTraffic,
  buildSuspiciousSnapshot,
  describeError,
  isConfigured,
  loadReports,
  loadSettings,
  REPORTS_EVENT,
  SavedReport,
  WindowId,
} from "../lib/aiAnalyst";
import type { TrafficSource } from "../lib/trafficSnapshot";
import { ReportView } from "./AiAnalyst";

/** Label prefix that marks reports run from here, so the card can show the latest one again. */
const PREFIX = "Flagged traffic";

export interface AiRequest {
  /** One app, or every flagged app when absent. */
  app?: string;
  /** Changes on every click so the same app can be asked twice. */
  n: number;
}

/**
 * AI triage of the traffic the local rules flagged: only the flagged apps (with all their connections
 * in the chosen period) are sent, and the model says which flags are real threats and which are false alarms.
 * Uses the connection set up on the AI Analyst page.
 */
export default function NetworkAiReview({
  source,
  since,
  rangeLabel,
  windowId,
  request,
  exeByApp,
  onSetup,
  onInvestigate,
}: {
  source: TrafficSource;
  since: number;
  rangeLabel: string;
  windowId: WindowId | null;
  request: AiRequest | null;
  exeByApp: Map<string, string>;
  onSetup: () => void;
  onInvestigate: (path: string) => void;
}) {
  const { language, t: ui } = useLanguage();
  const [app, setApp] = useState<string | undefined>(undefined);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showPreview, setShowPreview] = useState(false);
  const [report, setReport] = useState<SavedReport | null>(() => latest());
  const [settings, setSettings] = useState(loadSettings);
  const abort = useRef<AbortController | null>(null);

  // Settings are saved on the AI Analyst page; reports may be deleted or added there.
  useEffect(() => {
    const reload = () => {
      setSettings(loadSettings());
      setReport((r) => (r && loadReports().some((x) => x.id === r.id) ? r : latest()));
    };
    window.addEventListener(REPORTS_EVENT, reload);
    window.addEventListener("focus", reload);
    return () => {
      window.removeEventListener(REPORTS_EVENT, reload);
      window.removeEventListener("focus", reload);
    };
  }, []);

  const snapshot = useMemo(() => buildSuspiciousSnapshot(source, since, app), [source, since, app]);
  const payloadKb = useMemo(() => JSON.stringify(snapshot).length / 1024, [snapshot]);
  const configured = isConfigured(settings);

  async function run(target?: string) {
    const current = loadSettings();
    setSettings(current);
    setApp(target);
    if (!isConfigured(current)) return;
    const snap = buildSuspiciousSnapshot(source, since, target);
    if (snap.apps.length === 0) {
      setError(target ? `${target} has no flagged traffic in this period.` : "No flagged traffic in this period.");
      return;
    }
    setRunning(true);
    setError(null);
    abort.current = new AbortController();
    try {
      const label = `${PREFIX} · ${target ?? rangeLabel}`;
      const saved = await analyseTraffic(current, snap, { window: windowId, label, focus: "suspicious", language }, abort.current.signal);
      addReport(saved);
      setReport(saved);
    } catch (e) {
      setError(describeError(e, current.secret));
    } finally {
      setRunning(false);
      abort.current = null;
    }
  }

  // "Ask AI" on a row of Suspicious apps.
  useEffect(() => {
    if (request) void run(request.app);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [request?.n]);

  const flaggedCount = snapshot.apps.length;
  const connections = snapshot.context.connections_included;

  return (
    <>
      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2><Text message="AI review of flagged traffic" /></h2>
            <p className="text-base-content/60 text-xs">
              <Text message="The rules above are quick heuristics and raise false alarms. The AI looks at each flagged app's connections and tells you which ones are real threats." />
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            {app && (
              <button className="link link-primary text-sm" onClick={() => setApp(undefined)} disabled={running}>
                <Text message="All flagged apps" />
              </button>
            )}
            <button className="link link-primary text-sm" onClick={() => setShowPreview((v) => !v)}>
              {showPreview ? ui("Hide what is sent") : ui("See what is sent")}
            </button>
            {running ? (
              <button className="btn btn-sm" onClick={() => abort.current?.abort()}>
                <Text message="Cancel" />
              </button>
            ) : (
              <button className="btn btn-primary btn-sm" onClick={() => run(app)} disabled={!configured || flaggedCount === 0}>
                {app ? `Analyse ${app}` : ui("Analyse flagged traffic")}
              </button>
            )}
          </div>
        </div>

        {!configured ? (
          <div className="alert alert-info alert-soft">
            <span><Text message="Choose an AI model first (your Claude or ChatGPT plan, a local model, or an API key)." /></span>
            <button className="btn btn-sm" onClick={onSetup}>
              <Text message="Set up AI Analyst" />
            </button>
          </div>
        ) : flaggedCount === 0 ? (
          <p className="text-base-content/60 text-sm">{app ? `${app} has no flagged traffic in this period.` : ui("No flagged traffic in this period, nothing to review.")}</p>
        ) : (
          <p className="text-base-content/60 text-xs">
            {ui("Sends {apps} flagged apps, {connections} connections and {alerts} alerts from {period} to {destination} ({size} KB).", {
              apps: flaggedCount, connections, alerts: snapshot.alerts.length, period: app ? ui("this period") : rangeLabel,
              destination: settings.provider === "claude-code" ? "Claude Code" : settings.provider === "codex" ? "Codex" : settings.baseURL,
              size: Number(payloadKb.toFixed(1)),
            })}{" "}<Text message="Unflagged apps are excluded." />{" "}
            <Text message="Includes app names, folders with your username removed, destinations, IPs and ports. File contents and traffic payloads are excluded." />
          </p>
        )}
        {running && (
          <div className="alert alert-info alert-soft">
            <span className="loading loading-spinner loading-sm" /> {app ? ui("Reviewing {app}… this can take a minute.", { app }) : ui("Reviewing traffic… this can take a minute.")}
          </div>
        )}
        {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}
        {showPreview && <pre className="max-h-96 overflow-auto rounded-box border border-base-300 bg-base-200 p-3 text-xs">{JSON.stringify(snapshot, null, 2)}</pre>}
      </section>
      {report && <ReportView saved={report} exeByApp={exeByApp} onInvestigate={onInvestigate} />}
    </>
  );
}

function latest(): SavedReport | null {
  return loadReports().find((r) => r.label?.startsWith(PREFIX)) ?? null;
}
