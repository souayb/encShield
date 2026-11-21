import { useEffect, useMemo, useState } from "react";
import { auditProcesses, confirmAction, killProcess, ProcessAudit as Audit, ProcessFinding, Severity } from "../lib/tauri";
import { sevBadge } from "../lib/ui";
import { matchesSearch, searchExcludesEveryEntry } from "../lib/search";
import InvestigatePanel from "./InvestigatePanel";
import SearchField, { SearchEmptyNotice } from "./SearchField";

const SEV_LABEL: Record<Severity, string> = { high: "High risk", medium: "Worth a look", info: "Note" };

type Show = "risky" | "all";

export default function ProcessAudit({ active }: { active: boolean }) {
  const [audit, setAudit] = useState<Audit | null>(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [show, setShow] = useState<Show>("risky");
  const [search, setSearch] = useState("");
  const [investigating, setInvestigating] = useState<string | null>(null);
  const [stopped, setStopped] = useState<Set<number>>(new Set());

  async function scan() {
    setScanning(true);
    setError(null);
    try {
      setAudit(await auditProcesses());
      setStopped(new Set());
    } catch (e) {
      setError(String(e));
    } finally {
      setScanning(false);
    }
  }

  // First visit runs a scan; after that, only on request (it probes every process id).
  useEffect(() => {
    if (active && !audit && !scanning) void scan();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);

  async function stop(pid: number, name: string) {
    if (!(await confirmAction(`Stop ${name} (PID ${pid})? Unsaved work in it is lost.`, "Stop process"))) return;
    try {
      await killProcess(pid);
      setStopped((s) => new Set(s).add(pid));
    } catch (e) {
      setError(`Couldn't stop ${name}: ${e}`);
    }
  }

  const findings = audit?.findings ?? [];
  const scoped = useMemo(() => findings.filter((f) => show === "all" || f.severity !== "info"), [findings, show]);
  const visible = useMemo(
    () => scoped.filter((f) => matchesSearch(search, f.name, f.pid, f.exePath, f.parentName, f.commandLine, ...f.flags.map((x) => x.message))),
    [scoped, search],
  );
  const high = findings.filter((f) => f.severity === "high").length;
  const medium = findings.filter((f) => f.severity === "medium").length;
  const notes = findings.length - high - medium;
  const hiddenAll = audit?.hidden.filter((h) => h.severity === "high").length ?? 0;

  if (audit && !audit.supported) {
    return (
      <div className="flex flex-col gap-4">
        <h1>Processes</h1>
        <div className="alert alert-info alert-soft">{audit.error ?? "The process audit isn't available on this platform."}</div>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1>Processes</h1>
          <p className="text-base-content/60">
            Looks for processes hidden from the usual lists (how rootkits hide) and for programs behaving abnormally.
            {audit && ` Last scan ${new Date(audit.scannedAtMs).toLocaleTimeString()}, ${(audit.durationMs / 1000).toFixed(1)} s.`}
          </p>
        </div>
        <button className="btn btn-primary btn-sm" onClick={scan} disabled={scanning}>
          {scanning && <span className="loading loading-spinner loading-xs" />}
          {scanning ? "Scanning…" : "Scan again"}
        </button>
      </header>

      {error && <div className="alert alert-error alert-soft">{error}</div>}
      {!audit && scanning && (
        <div className="flex items-center gap-2 text-base-content/60">
          <span className="loading loading-spinner loading-sm" /> Checking every process… this takes a few seconds.
        </div>
      )}

      {audit && (
        <>
          <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
            <div className="stat">
              <span className="stat-title">Processes checked</span>
              <span className="stat-value text-2xl">{audit.processCount}</span>
            </div>
            <div className={`stat ${audit.hidden.length ? "bg-error/10" : ""}`}>
              <span className="stat-title">Hidden</span>
              <span className={`stat-value text-2xl ${audit.hidden.length ? "text-error" : "text-success"}`}>{audit.hidden.length}</span>
              <span className="stat-desc">{audit.hidden.length ? `${hiddenAll} hidden from every list` : "all views agree"}</span>
            </div>
            <div className={`stat ${high ? "bg-error/10" : ""}`}>
              <span className="stat-title">High risk</span>
              <span className={`stat-value text-2xl ${high ? "text-error" : ""}`}>{high}</span>
            </div>
            <div className="stat">
              <span className="stat-title">Worth a look</span>
              <span className={`stat-value text-2xl ${medium ? "text-warning" : ""}`}>{medium}</span>
              {notes > 0 && <span className="stat-desc">+ {notes} note{notes === 1 ? "" : "s"}</span>}
            </div>
          </div>

          {audit.systemFlags.map((f) => (
            <div key={f.code} className="alert alert-error alert-soft">
              <span className={sevBadge(f.severity)}>{SEV_LABEL[f.severity]}</span>
              <span>{f.message}</span>
            </div>
          ))}

          <HiddenCard audit={audit} stopped={stopped} onInvestigate={setInvestigating} onStop={stop} />

          <section className="card card-border bg-base-100 p-4 gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2>Abnormal behaviour</h2>
              <div className="flex flex-wrap items-center gap-3">
                <SearchField placeholder="Filter name, path, reason" value={search} onChange={setSearch} />
                <select className="select select-sm w-auto" value={show} onChange={(e) => setShow(e.target.value as Show)} aria-label="Which findings">
                  <option value="risky">High risk and worth a look</option>
                  <option value="all">Everything, notes included</option>
                </select>
              </div>
            </div>
            {findings.length === 0 ? (
              <div className="alert alert-success alert-soft">Nothing abnormal: none of the {audit.processCount} processes matched a rule.</div>
            ) : scoped.length === 0 ? (
              <div className="alert alert-success alert-soft">
                Nothing risky. {notes} note{notes === 1 ? "" : "s"} (choose "Everything" to see {notes === 1 ? "it" : "them"}).
              </div>
            ) : searchExcludesEveryEntry(search, scoped.length, visible.length) ? (
              <SearchEmptyNotice onClear={() => setSearch("")} />
            ) : (
              <ul className="list -mx-4">
                {visible.map((f) => (
                  <FindingRow key={f.pid} f={f} stopped={stopped.has(f.pid)} onInvestigate={setInvestigating} onStop={stop} />
                ))}
              </ul>
            )}
            <p className="text-base-content/60 text-xs">
              Each finding comes from a simple, explainable rule, so it's a reason to look closer, not proof. Use Investigate to see where a program came
              from, who signed it and how it starts, before stopping or quarantining it.
            </p>
          </section>
        </>
      )}
      {investigating && <InvestigatePanel path={investigating} onClose={() => setInvestigating(null)} />}
    </div>
  );
}

function HiddenCard({
  audit,
  stopped,
  onInvestigate,
  onStop,
}: {
  audit: Audit;
  stopped: Set<number>;
  onInvestigate: (path: string) => void;
  onStop: (pid: number, name: string) => void;
}) {
  return (
    <section className={`card card-border bg-base-100 p-4 gap-3 ${audit.hidden.length ? "bg-error/10" : ""}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2>Hidden processes</h2>
        <div className="flex flex-wrap gap-1">
          {audit.views.map((v) => (
            <span key={v.name} className="badge badge-sm badge-ghost" title={v.detail}>
              {v.name}: {v.count}
            </span>
          ))}
        </div>
      </div>
      {audit.hidden.length === 0 ? (
        <div className="alert alert-success alert-soft">
          None found. Every running process shows up in all the process lists and answers a direct probe of every process id.
        </div>
      ) : (
        <ul className="list -mx-4">
          {audit.hidden.map((h) => (
            <li key={h.pid} className="list-row flex flex-col items-stretch gap-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className={sevBadge(h.severity)}>{h.severity === "high" ? "Hidden" : "Lists disagree"}</span>
                <strong>{h.name ?? "Unknown process"}</strong>
                <span className="text-base-content/60 text-xs">PID {h.pid}</span>
              </div>
              {h.exePath && <code className="text-xs break-all">{h.exePath}</code>}
              <p className="text-sm">{h.message}</p>
              <div className="flex flex-wrap items-center gap-3 text-sm">
                {h.exePath && (
                  <button className="link link-primary" onClick={() => onInvestigate(h.exePath!)}>
                    Investigate
                  </button>
                )}
                {stopped.has(h.pid) ? (
                  <span className="text-base-content/60">Stopped</span>
                ) : (
                  <button className="link link-error" onClick={() => onStop(h.pid, h.name ?? `PID ${h.pid}`)}>
                    Stop
                  </button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
      <p className="text-base-content/60 text-xs">
        Compares {audit.views.length} independent views of what's running. Malware that hides itself filters the usual lists, but still answers
        when asked for by its process id. Each suspect is checked twice, so processes that just started or exited aren't reported.
      </p>
    </section>
  );
}

function FindingRow({
  f,
  stopped,
  onInvestigate,
  onStop,
}: {
  f: ProcessFinding;
  stopped: boolean;
  onInvestigate: (path: string) => void;
  onStop: (pid: number, name: string) => void;
}) {
  const sig = f.signature;
  return (
    <li className={`list-row flex flex-col items-stretch gap-1.5 ${stopped ? "opacity-50" : ""}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className={sevBadge(f.severity)}>{SEV_LABEL[f.severity]}</span>
        <strong>{f.name}</strong>
        <span className="text-base-content/60 text-xs">
          PID {f.pid}
          {f.parentName && ` · started by ${f.parentName}`}
          {f.userId === 0 && " · root"}
          {f.cpuPercent >= 1 && ` · ${f.cpuPercent.toFixed(0)}% CPU`}
          {f.startedMs > 0 && ` · since ${new Date(f.startedMs).toLocaleString()}`}
        </span>
        {sig && (
          <span className={`badge badge-sm badge-soft ${sig.status === "Valid" ? "badge-success" : "badge-error"}`}>
            {sig.status === "Valid" ? `Signed: ${sig.signer ?? "yes"}` : sig.status === "NotSigned" ? "Unsigned" : sig.status === "AdHoc" ? "No publisher" : sig.status}
          </span>
        )}
      </div>
      {f.exePath && <code className="text-xs break-all text-base-content/70">{f.exePath}</code>}
      <ul className="flex flex-col gap-1">
        {f.flags.map((x) => (
          <li key={x.code} className="flex items-start gap-2 text-sm">
            <span className={`${sevBadge(x.severity)} shrink-0`}>{x.severity === "high" ? "!" : x.severity === "medium" ? "?" : "i"}</span>
            <span>{x.message}</span>
          </li>
        ))}
      </ul>
      {f.commandLine && f.commandLine !== f.exePath && (
        <details className="text-xs">
          <summary className="cursor-pointer text-base-content/60">Command line</summary>
          <code className="mt-1 block break-all rounded-box bg-base-200 p-2">{f.commandLine}</code>
        </details>
      )}
      <div className="flex flex-wrap items-center gap-3 text-sm">
        {f.exePath && (
          <button className="link link-primary" onClick={() => onInvestigate(f.exePath!)}>
            Investigate
          </button>
        )}
        {stopped ? (
          <span className="text-base-content/60">Stopped</span>
        ) : (
          <button className="link link-error" onClick={() => onStop(f.pid, f.name)}>
            Stop
          </button>
        )}
      </div>
    </li>
  );
}
