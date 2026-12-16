import { translateKnown, type Language, type Message } from "../lib/messages";
import ErrorDetails, { TechnicalDetails } from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useEffect, useMemo, useState } from "react";
import { LiveIncident, LiveStep, LiveStepKind } from "../lib/tauri";
import { clearIncidents, dismissIncident, markLiveSeen, selfTest, useLiveWatch, visibleIncidents } from "../lib/liveWatch";
import Icon, { IconName } from "./Icon";
import InvestigatePanel from "./InvestigatePanel";
import { CommandProtection, CommandReview } from "./CommandProtection";

const outcomes = {
  warning: "Warning", stopped: "Stopped", allowed: "Approved retry", failed: "Stop failed", expired: "Already exited",
} as const;

const STEP: Record<LiveStepKind, { label: Message; badge: string; icon: IconName }> = {
  trigger: { label: "Flagged", badge: "badge-error", icon: "alert" },
  exec: { label: "Ran", badge: "badge-ghost", icon: "terminal" },
  download: { label: "Downloaded", badge: "badge-warning", icon: "download" },
  recon: { label: "Looked around", badge: "badge-info", icon: "eye" },
  escalate: { label: "Asked for root", badge: "badge-error", icon: "key" },
  persist: { label: "Set to start again", badge: "badge-error", icon: "power" },
  connect: { label: "Connected out", badge: "badge-error", icon: "globe" },
};

const RULES: [string, string][] = [
  ["A network service starts a shell", "A program that accepts connections from other machines (web server, database, app server) starting a shell, script interpreter or downloader. This is what remote code execution looks like from the inside."],
  ["A browser or document app starts a shell", "Chrome, Safari, Word, Excel, Outlook, a PDF reader… opening a command shell, directly or through another program: how malicious pages and documents take over."],
  ["Reverse shells", "A shell whose input and output are a network connection, whatever its command line says, and commands that open one (/dev/tcp, nc -e, socat exec, Python/Perl sockets)."],
  ["Download and run", "Fetching code and running it in one go (curl … | sh, PowerShell iex DownloadString), or decoding a hidden (base64) script and running it."],
  ["Fresh downloads run", "A program saved to a temporary or downloads folder in the last 15 minutes being started, worse when a service or document app started it."],
  ["What comes next", "Once a chain is flagged, everything it starts is added to its timeline, and it's marked when it looks around (whoami, id…), asks for root, sets itself to start again, or connects to the internet. Those steps make a medium incident high."],
];

function time(ms: number, language: Language) {
  return new Date(ms).toLocaleTimeString(language, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function sevBadge(s: LiveIncident["severity"]) {
  return s === "high" ? "badge-error" : s === "medium" ? "badge-warning" : "badge-ghost";
}

export default function LiveDetection({ active }: { active: boolean }) {
  const { language, t: ui } = useLanguage();
  const report = useLiveWatch((s) => s.report);
  const incidents = useLiveWatch((s) => s.incidents);
  const dismissed = useLiveWatch((s) => s.dismissed);
  const seenUntil = useLiveWatch((s) => s.seenUntil);
  const error = useLiveWatch((s) => s.error);
  const shown = useMemo(() => visibleIncidents(incidents, dismissed), [incidents, dismissed]);
  const [seenAtOpen, setSeenAtOpen] = useState(seenUntil);
  const [testing, setTesting] = useState<{ pid: number; at: number } | null>(null);
  const [testError, setTestError] = useState<string | null>(null);
  const [investigating, setInvestigating] = useState<string | null>(null);

  useEffect(() => {
    if (!active) return;
    setSeenAtOpen(seenUntil);
    markLiveSeen();
    const t = window.setInterval(markLiveSeen, 5000);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);

  const caught = testing ? shown.find((i) => i.suspect.pid === testing.pid && i.startedAtMs >= testing.at) : undefined;
  const command = report?.commandStatus;
  const limited = command && !command.native;

  async function runTest() {
    setTestError(null);
    try {
      const at = Date.now();
      const pid = await selfTest();
      setTesting({ pid, at });
    } catch (e) {
      setTestError(e instanceof Error ? e.message : String(e));
    }
  }

  const stats = report?.stats;
  const open = shown.filter((i) => Date.now() - i.lastAtMs < 10 * 60_000);

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1><Text message="Live Detection" /></h1>
          <p className="text-base-content/60 mt-1 max-w-3xl">
            {command ? ui("Review suspicious command launches and choose how to respond.") :
              <Text message="Watches for signs that someone ran code on this computer remotely: a network service or document app starting a shell, reverse shells, download-and-run commands, and what usually follows. New programs are checked as they start, about ten times a second." />}
          </p>
        </div>
        <button className="btn btn-sm" onClick={runTest} disabled={command ? !command.ready : !report?.running}>
          <Icon name="zap" /> <Text message="Run a harmless test" />
        </button>
      </header>

      {command && <CommandProtection status={command} />}
      {report && !report.supported && <div className="alert alert-soft alert-warning"><Text message="Live Detection works on macOS, Linux and Windows." /></div>}
      {(error || testError) && <div className="alert alert-soft alert-error text-sm"><ErrorDetails error={testError ?? error} /></div>}
      {testing && (
        <div className={`alert alert-soft ${caught ? "alert-success" : "alert-info"} text-sm`}>
          {caught ? (
            <span>
              <Text message="Test detected in {time} s. Dismiss the test incident when done." values={{ time: Number(((caught.startedAtMs - testing.at) / 1000).toFixed(2)) }} />
            </span>
          ) : (
            <span><Text message="Test started (process {pid}). Waiting for detection…" values={{ pid: String(testing.pid) }} /></span>
          )}
        </div>
      )}

      <section className="stats stats-vertical lg:stats-horizontal card-border bg-base-100">
        <div className="stat">
          <div className="stat-title"><Text message="Status" /></div>
          <div className={`stat-value text-2xl ${report?.running ? "text-success" : ""}`}>{report?.running ? ui("Watching") : report ? ui("Stopped") : "…"}</div>
          <div className="stat-desc">{stats && report?.running ? `~${(stats.intervalMs / 1000).toLocaleString(language)} s · ${time(stats.startedAtMs, language)}` : ""}</div>
        </div>
        <div className="stat">
          <div className="stat-title"><Text message="Programs checked" /></div>
          <div className="stat-value text-2xl">{stats?.processesChecked.toLocaleString(language) ?? "–"}</div>
          <div className="stat-desc"><Text message="started since the watch began" /></div>
        </div>
        {!limited && <div className="stat">
          <div className="stat-title"><Text message="Network services" /></div>
          <div className="stat-value text-2xl">{stats?.services ?? "–"}</div>
          <div className="stat-desc"><Text message="accepting connections from other machines" /></div>
        </div>}
        <div className={`stat ${open.some((i) => i.severity === "high") ? "bg-error/10" : ""}`}>
          <div className="stat-title"><Text message="Open incidents" /></div>
          <div className="stat-value text-2xl">{open.length}</div>
          {!limited && <div className="stat-desc">{stats ? `a check costs ${(stats.avgTickUs / 1000).toFixed(1)} ms on average` : ""}</div>}
        </div>
      </section>

      <section className="flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <h2><Text message="Incidents" /></h2>
          {shown.length > 0 && (
            <button className="btn btn-ghost btn-xs" onClick={clearIncidents}>
              <Text message="Clear all" />
            </button>
          )}
        </div>
        {shown.length === 0 ? (
          <div className="card card-border bg-base-100 p-6 text-center">
            <Icon name="shield" className={`mx-auto size-8 ${report?.running ? "text-success" : ""}`} />
            <div className="mt-2 font-medium">{report?.running ? ui("Nothing suspicious") : ui("Stopped")}</div>
            <p className="text-base-content/60 mt-1 text-sm"><Text message={"Incidents appear here the moment a chain starts. \"Run a harmless test\" shows what one looks like."} /></p>
          </div>
        ) : (
          shown.map((i) => <IncidentCard key={i.id} incident={i} reviewable={active && !!command?.reviewable.includes(i.id)} isNew={i.lastAtMs > seenAtOpen} onInvestigate={setInvestigating} />)
        )}
      </section>

      <details className="card card-border bg-base-100 p-4">
        <summary className="cursor-pointer font-medium"><Text message="What it watches for" /></summary>
        <ul className="mt-3 flex flex-col gap-3 text-sm">
          {command && <li>{ui("Checks include encoded PowerShell, download-and-run patterns, remote HTML apps and shells launched by selected browsers, document apps or web services.")}</li>}
          {!limited && RULES.map(([title, text]) => (
            <li key={title}>
              <div className="font-medium">{title}</div>
              <div className="text-base-content/60">{text}</div>
            </li>
          ))}
          {!limited && <li className="text-base-content/60">
            <Text message="Processes started by EncShield are ignored. Programs already running at launch are checked once, and only clear findings are reported. On Windows, socket-connected shells are identified from their command line." />
          </li>}
        </ul>
      </details>

      {investigating && <InvestigatePanel path={investigating} onClose={() => setInvestigating(null)} />}
    </div>
  );
}

function IncidentCard({ incident: i, isNew, reviewable, onInvestigate }: { incident: LiveIncident; isNew: boolean; reviewable: boolean; onInvestigate: (path: string) => void }) {
  const { language, t: ui } = useLanguage();
  const [expanded, setExpanded] = useState(i.steps.length <= 6);
  const steps = expanded ? i.steps : i.steps.slice(0, 6);
  return (
    <article className={`card card-border bg-base-100 ${i.severity === "high" ? "border-error/50" : i.severity === "medium" ? "border-warning/50" : ""}`}>
      <div className="flex flex-col gap-3 p-4">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`badge badge-sm badge-soft ${sevBadge(i.severity)}`}>{ui(i.severity === "high" ? "High" : i.severity === "medium" ? "Medium" : "Info")}</span>
              <h3 className="text-base">{i.commandAction ? translateKnown(language, i.title) : ui("Possible intrusion")}</h3>
              {i.commandAction && <span className="badge badge-sm badge-outline">{ui(outcomes[i.commandAction])}</span>}
              {isNew && <span className="badge badge-sm badge-warning"><Text message="New" /></span>}
              {i.preexisting && <span className="badge badge-sm badge-ghost"><Text message="already running" /></span>}
            </div>
            <p className="text-base-content/70 text-sm"><TechnicalDetails detail={[i.title, i.summary].filter(Boolean).join("\n")} /></p>
            <div className="text-base-content/50 text-xs">
              {new Date(i.startedAtMs).toLocaleString(language)} · <Text message="Last activity: {time}" values={{ time: time(i.lastAtMs, language) }} /> · {i.origin.pid !== i.suspect.pid ? `${i.origin.name} (${i.origin.pid}) → ` : ""}
              {i.suspect.name} ({i.suspect.pid})
            </div>
          </div>
          <div className="flex gap-2">
            {i.suspect.exe && (
              <button className="btn btn-sm" onClick={() => onInvestigate(i.suspect.exe!)}>
                <Text message="Investigate" />
              </button>
            )}
            <button className="btn btn-ghost btn-sm" onClick={() => dismissIncident(i.id)}>
              <Text message="Dismiss" />
            </button>
          </div>
        </div>
        {reviewable && <CommandReview id={i.id} />}
        <ol className="flex flex-col gap-1.5">
          {steps.map((s, n) => (
            <StepRow key={`${s.pid}-${s.atMs}-${n}`} step={s} start={i.startedAtMs} />
          ))}
        </ol>
        {i.steps.length > 6 && (
          <button className="btn btn-ghost btn-xs self-start" onClick={() => setExpanded((e) => !e)}>
            {expanded ? ui("Show fewer") : ui("Show all {count} steps", { count: i.steps.length })}
          </button>
        )}
      </div>
    </article>
  );
}

function StepRow({ step: s, start }: { step: LiveStep; start: number }) {
  const { language } = useLanguage();
  const meta = STEP[s.kind];
  const offset = (s.atMs - start) / 1000;
  return (
    <li className="grid grid-cols-[4.5rem_8.5rem_1fr] items-start gap-2 text-sm">
      <span className="text-base-content/50 tabular-nums text-xs pt-0.5">{offset === 0 ? time(s.atMs, language) : `+${offset.toLocaleString(language, { maximumFractionDigits: offset < 10 ? 1 : 0 })} s`}</span>
      <span className={`badge badge-sm badge-soft ${meta.badge} gap-1 justify-start`}>
        <Icon name={meta.icon} className="size-3" />
        <Text message={meta.label} />
      </span>
      <span className="min-w-0">
        <span className="font-medium">{s.process}</span> <span className="text-base-content/40 text-xs">({s.pid})</span>
        <TechnicalDetails detail={s.detail} />
        {s.flags
          .filter((f) => f.severity !== "info")
          .map((f) => (
            <span key={f.code} className="text-error block text-xs">
              <TechnicalDetails detail={f.message} />
            </span>
          ))}
      </span>
    </li>
  );
}
