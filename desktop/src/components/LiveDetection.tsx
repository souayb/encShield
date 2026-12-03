import { useEffect, useMemo, useState } from "react";
import { LiveIncident, LiveStep, LiveStepKind } from "../lib/tauri";
import { clearIncidents, dismissIncident, markLiveSeen, selfTest, useLiveWatch, visibleIncidents } from "../lib/liveWatch";
import Icon, { IconName } from "./Icon";
import InvestigatePanel from "./InvestigatePanel";

const STEP: Record<LiveStepKind, { label: string; badge: string; icon: IconName }> = {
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

function time(ms: number) {
  return new Date(ms).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function sevBadge(s: LiveIncident["severity"]) {
  return s === "high" ? "badge-error" : s === "medium" ? "badge-warning" : "badge-ghost";
}

export default function LiveDetection({ active }: { active: boolean }) {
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

  const caught = testing ? shown.find((i) => i.suspect.pid === testing.pid) : undefined;

  async function runTest() {
    setTestError(null);
    try {
      const pid = await selfTest();
      setTesting({ pid, at: Date.now() });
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
          <h1>Live Detection</h1>
          <p className="text-base-content/60 mt-1 max-w-3xl">
            Watches for signs that someone ran code on this computer remotely: a network service or document app starting a shell, reverse shells,
            download-and-run commands, and what usually follows. New programs are checked as they start, about ten times a second.
          </p>
        </div>
        <button className="btn btn-sm" onClick={runTest} disabled={!report?.running}>
          <Icon name="zap" /> Run a harmless test
        </button>
      </header>

      {report && !report.supported && <div className="alert alert-soft alert-warning">Live Detection works on macOS, Linux and Windows.</div>}
      {(error || testError) && <div className="alert alert-soft alert-error text-sm">{testError ?? error}</div>}
      {testing && (
        <div className={`alert alert-soft ${caught ? "alert-success" : "alert-info"} text-sm`}>
          {caught ? (
            <span>
              Test caught in <strong>{((caught.startedAtMs - testing.at) / 1000).toFixed(2)} s</strong>: a shell that only waits a few seconds, with a
              reverse-shell-looking command line. Dismiss it below when you're done.
            </span>
          ) : (
            <span>Test started (process {testing.pid}); waiting for it to be flagged…</span>
          )}
        </div>
      )}

      <section className="stats stats-vertical lg:stats-horizontal card-border bg-base-100">
        <div className="stat">
          <div className="stat-title">Status</div>
          <div className={`stat-value text-2xl ${report?.running ? "text-success" : ""}`}>{report?.running ? "Watching" : report ? "Stopped" : "…"}</div>
          <div className="stat-desc">{stats ? `checks every ${(stats.intervalMs / 1000).toFixed(2)} s since ${time(stats.startedAtMs)}` : ""}</div>
        </div>
        <div className="stat">
          <div className="stat-title">Programs checked</div>
          <div className="stat-value text-2xl">{stats?.processesChecked.toLocaleString() ?? "–"}</div>
          <div className="stat-desc">started since the watch began</div>
        </div>
        <div className="stat">
          <div className="stat-title">Network services</div>
          <div className="stat-value text-2xl">{stats?.services ?? "–"}</div>
          <div className="stat-desc">accepting connections from other machines</div>
        </div>
        <div className={`stat ${open.some((i) => i.severity === "high") ? "bg-error/10" : ""}`}>
          <div className="stat-title">Open incidents</div>
          <div className="stat-value text-2xl">{open.length}</div>
          <div className="stat-desc">{stats ? `a check costs ${(stats.avgTickUs / 1000).toFixed(1)} ms on average` : ""}</div>
        </div>
      </section>

      <section className="flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <h2>Incidents</h2>
          {shown.length > 0 && (
            <button className="btn btn-ghost btn-xs" onClick={clearIncidents}>
              Clear all
            </button>
          )}
        </div>
        {shown.length === 0 ? (
          <div className="card card-border bg-base-100 p-6 text-center">
            <Icon name="shield" className="mx-auto size-8 text-success" />
            <div className="mt-2 font-medium">Nothing suspicious{stats ? ` since ${time(stats.startedAtMs)}` : ""}</div>
            <p className="text-base-content/60 mt-1 text-sm">Incidents appear here the moment a chain starts. "Run a harmless test" shows what one looks like.</p>
          </div>
        ) : (
          shown.map((i) => <IncidentCard key={i.id} incident={i} isNew={i.lastAtMs > seenAtOpen} onInvestigate={setInvestigating} />)
        )}
      </section>

      <details className="card card-border bg-base-100 p-4">
        <summary className="cursor-pointer font-medium">What it watches for</summary>
        <ul className="mt-3 flex flex-col gap-3 text-sm">
          {RULES.map(([title, text]) => (
            <li key={title}>
              <div className="font-medium">{title}</div>
              <div className="text-base-content/60">{text}</div>
            </li>
          ))}
          <li className="text-base-content/60">
            Programs this app starts itself (its own checks) are ignored. Programs that started before the app are checked once when it starts; only
            clear-cut ones are raised, marked "already running". Windows: shells wired to a socket are found by their command line only.
          </li>
        </ul>
      </details>

      {investigating && <InvestigatePanel path={investigating} onClose={() => setInvestigating(null)} />}
    </div>
  );
}

function IncidentCard({ incident: i, isNew, onInvestigate }: { incident: LiveIncident; isNew: boolean; onInvestigate: (path: string) => void }) {
  const [expanded, setExpanded] = useState(i.steps.length <= 6);
  const steps = expanded ? i.steps : i.steps.slice(0, 6);
  return (
    <article className={`card card-border bg-base-100 ${i.severity === "high" ? "border-error/50" : i.severity === "medium" ? "border-warning/50" : ""}`}>
      <div className="flex flex-col gap-3 p-4">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`badge badge-sm badge-soft ${sevBadge(i.severity)}`}>{i.severity === "high" ? "High" : i.severity === "medium" ? "Medium" : "Info"}</span>
              <h3 className="text-base">{i.title}</h3>
              {isNew && <span className="badge badge-sm badge-warning">New</span>}
              {i.preexisting && <span className="badge badge-sm badge-ghost">already running</span>}
            </div>
            <p className="text-base-content/70 text-sm">{i.summary}</p>
            <div className="text-base-content/50 text-xs">
              {new Date(i.startedAtMs).toLocaleString()} · last activity {time(i.lastAtMs)} · {i.origin.pid !== i.suspect.pid ? `from ${i.origin.name} (${i.origin.pid}) → ` : ""}
              {i.suspect.name} ({i.suspect.pid})
            </div>
          </div>
          <div className="flex gap-2">
            {i.suspect.exe && (
              <button className="btn btn-sm" onClick={() => onInvestigate(i.suspect.exe!)}>
                Investigate
              </button>
            )}
            <button className="btn btn-ghost btn-sm" onClick={() => dismissIncident(i.id)}>
              Dismiss
            </button>
          </div>
        </div>
        <ol className="flex flex-col gap-1.5">
          {steps.map((s, n) => (
            <StepRow key={`${s.pid}-${s.atMs}-${n}`} step={s} start={i.startedAtMs} />
          ))}
        </ol>
        {i.steps.length > 6 && (
          <button className="btn btn-ghost btn-xs self-start" onClick={() => setExpanded((e) => !e)}>
            {expanded ? "Show fewer" : `Show all ${i.steps.length} steps`}
          </button>
        )}
      </div>
    </article>
  );
}

function StepRow({ step: s, start }: { step: LiveStep; start: number }) {
  const meta = STEP[s.kind];
  const offset = (s.atMs - start) / 1000;
  return (
    <li className="grid grid-cols-[4.5rem_8.5rem_1fr] items-start gap-2 text-sm">
      <span className="text-base-content/50 tabular-nums text-xs pt-0.5">{offset === 0 ? time(s.atMs) : `+${offset < 10 ? offset.toFixed(1) : Math.round(offset)} s`}</span>
      <span className={`badge badge-sm badge-soft ${meta.badge} gap-1 justify-start`}>
        <Icon name={meta.icon} className="size-3" />
        {meta.label}
      </span>
      <span className="min-w-0">
        <span className="font-medium">{s.process}</span> <span className="text-base-content/40 text-xs">({s.pid})</span>
        <code className="text-base-content/70 block truncate text-xs" title={s.detail}>
          {s.detail || "–"}
        </code>
        {s.flags
          .filter((f) => f.severity !== "info")
          .map((f) => (
            <span key={f.code} className="text-error block text-xs">
              {f.message}
            </span>
          ))}
      </span>
    </li>
  );
}
