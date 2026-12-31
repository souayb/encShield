import { translateKnown, type Message } from "../lib/messages";
import ErrorDetails, { TechnicalDetails } from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useEffect, useMemo, useState } from "react";
import { auditProcesses, confirmAction, electronDesktop, killProcess, ProcessAudit as Audit, ProcessFinding, Severity } from "../lib/tauri";
import { isPermissionDenied } from "../lib/localizedError";
import { sevBadge } from "../lib/ui";
import { matchesSearch, searchExcludesEveryEntry } from "../lib/search";
import InvestigatePanel from "./InvestigatePanel";
import SearchField, { SearchEmptyNotice } from "./SearchField";

const SEV_LABEL: Record<Severity, Message> = { high: "High risk", medium: "Worth a look", info: "Note" };

type Show = "risky" | "all";

export default function ProcessAudit({ active }: { active: boolean }) {
  const { language, t: ui } = useLanguage();
  const [audit, setAudit] = useState<Audit | null>(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [canElevate, setCanElevate] = useState(false);
  const [elevating, setElevating] = useState(false);
  const [elevationError, setElevationError] = useState<string | null>(null);
  const denied = error ?? audit?.error;
  const limited = audit?.method === "windows-lists";

  useEffect(() => {
    if (!denied || !isPermissionDenied(denied)) {
      setCanElevate(false);
      return;
    }
    let current = true;
    void electronDesktop?.canElevateProcessAudit?.().then(available => {
      if (current) setCanElevate(available);
    }).catch(() => undefined);
    return () => { current = false; };
  }, [denied]);

  async function elevate() {
    if (elevating || !electronDesktop?.elevateProcessAudit) return;
    setElevating(true);
    setElevationError(null);
    try {
      await electronDesktop.elevateProcessAudit();
    } catch (failure) {
      setElevationError(String(failure));
      setElevating(false);
    }
  }

  const elevationAction = canElevate && denied && isPermissionDenied(denied) && (
    <button type="button" className="btn btn-sm" disabled={elevating} onClick={elevate}>
      {ui(elevating ? "Waiting for Windows approval…" : "Run as administrator")}
    </button>
  );

  const elevationFeedback = elevationError && (
    <div role="alert" className="alert alert-error alert-soft">
      <ErrorDetails error={elevationError} fallback="Could not reopen EncShield as administrator." />
    </div>
  );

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

  // First visit runs a scan. Further scans are user-initiated.
  useEffect(() => {
    if (active && !audit && !scanning) void scan();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);

  async function stop(pid: number, name: string) {
    if (!(await confirmAction(ui("Stop {name} (PID {pid})? Unsaved work in it is lost.", { name, pid: String(pid) }), ui("Stop process")))) return;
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
        <h1><Text message="Processes" /></h1>
        <div className="alert alert-info alert-soft">{audit.error ? <ErrorDetails error={audit.error} fallback="The process audit isn't available on this platform." /> : ui("The process audit isn't available on this platform.")}{elevationAction}</div>
        {elevationFeedback}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4" data-process-audit={audit?.method ?? (audit && "native")} data-scanned-at={audit?.scannedAtMs}>
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <h1><Text message="Processes" /></h1>
          <p className="text-base-content/60">
            {limited ? ui("Compares Windows process lists and checks program locations and shell commands.")
              : ui("Looks for processes hidden from the usual lists (how rootkits hide) and for programs behaving abnormally.")}
            {audit && " " + ui("Last scan {time} · {seconds} s", { time: new Date(audit.scannedAtMs).toLocaleTimeString(language), seconds: (audit.durationMs / 1000).toLocaleString(language, { minimumFractionDigits: 1, maximumFractionDigits: 1 }) })}
          </p>
        </div>
        <button className="btn btn-primary btn-sm" data-scan-processes onClick={scan} disabled={scanning}>
          {scanning && <span className="loading loading-spinner loading-xs" />}
          {scanning ? ui("Scanning…") : ui("Scan again")}
        </button>
      </header>

      {denied && <div role="alert" className="alert alert-error alert-soft"><ErrorDetails error={denied} />{elevationAction}</div>}
      {elevationFeedback}
      {!audit && scanning && (
        <div className="flex items-center gap-2 text-base-content/60">
          <span className="loading loading-spinner loading-sm" /> <Text message="Checking every process… this takes a few seconds." />
        </div>
      )}

      {audit && (
        <>
          {limited && (
            <div className="alert alert-info alert-soft text-sm" role="status">
              <span><strong>{ui("Read-only Windows scan")}</strong> · {ui("The native helper is unavailable. Direct PID checks and process controls are disabled here.")}</span>
            </div>
          )}
          <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
            <div className="stat">
              <span className="stat-title"><Text message="Processes checked" /></span>
              <span className="stat-value text-2xl" data-process-count={audit.processCount}>{audit.processCount}</span>
            </div>
            <div className={`stat ${audit.hidden.length ? "bg-error/10" : ""}`}>
              <span className="stat-title">{ui(limited ? "List differences" : "Hidden")}</span>
              <span className={`stat-value text-2xl ${audit.hidden.length ? (limited ? "text-warning" : "text-error") : "text-success"}`}>{audit.hidden.length}</span>
              {!limited && <span className="stat-desc">{audit.hidden.length ? ui("Hidden from all lists ({count})", { count: hiddenAll }) : ui("All lists agree")}</span>}
            </div>
            <div className={`stat ${high ? "bg-error/10" : ""}`}>
              <span className="stat-title"><Text message="High risk" /></span>
              <span className={`stat-value text-2xl ${high ? "text-error" : ""}`}>{high}</span>
            </div>
            <div className="stat">
              <span className="stat-title"><Text message="Worth a look" /></span>
              <span className={`stat-value text-2xl ${medium ? "text-warning" : ""}`}>{medium}</span>
              {notes > 0 && <span className="stat-desc">+ {ui("Notes ({count})", { count: notes })}</span>}
            </div>
          </div>

          {audit.systemFlags.map((f) => (
            <div key={f.code} className="alert alert-error alert-soft">
              <span className={sevBadge(f.severity)}><Text message={SEV_LABEL[f.severity]} /></span>
              <span><TechnicalDetails detail={f.message} /></span>
            </div>
          ))}

          <HiddenCard audit={audit} stopped={stopped} onInvestigate={setInvestigating} onStop={limited ? undefined : stop} />

          <section className="card card-border bg-base-100 p-4 gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2><Text message="Abnormal behaviour" /></h2>
              <div className="flex flex-wrap items-center gap-3">
                <SearchField placeholder={ui("Filter name, path, reason")} value={search} onChange={setSearch} />
                <select className="select select-sm w-auto" value={show} onChange={(e) => setShow(e.target.value as Show)} aria-label={ui("Which findings")}>
                  <option value="risky">{ui("High risk and worth a look")}</option>
                  <option value="all">{ui("Everything, notes included")}</option>
                </select>
              </div>
            </div>
            {findings.length === 0 ? (
              <div className="alert alert-success alert-soft">{limited ? ui("No rules matched the available process details.") : ui("Nothing abnormal: no rule matched any of the {count} processes.", { count: audit.processCount })}</div>
            ) : scoped.length === 0 ? (
              <div className="alert alert-success alert-soft">
                <Text message="Nothing risky." /> <Text message="Select “Everything, notes included” to see the notes." />
              </div>
            ) : searchExcludesEveryEntry(search, scoped.length, visible.length) ? (
              <SearchEmptyNotice onClear={() => setSearch("")} />
            ) : (
              <ul className="list -mx-4">
                {visible.map((f) => (
                  <FindingRow key={f.pid} f={f} stopped={stopped.has(f.pid)} onInvestigate={setInvestigating} onStop={limited ? undefined : stop} />
                ))}
              </ul>
            )}
            <p className="text-base-content/60 text-xs">
              {limited ? ui("Windows may withhold paths and commands for protected processes.")
                : ui("Each finding comes from a simple, explainable rule, so it's a reason to look closer, not proof. Use Investigate to see where a program came from, who signed it and how it starts, before stopping or quarantining it.")}
            </p>
          </section>
        </>
      )}
      {investigating && <InvestigatePanel path={investigating} readOnly={limited} onClose={() => setInvestigating(null)} />}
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
  onStop?: (pid: number, name: string) => void;
}) {
  const { language, t: ui } = useLanguage();
  const limited = audit.method === "windows-lists";
  return (
    <section className={`card card-border bg-base-100 p-4 gap-3 ${audit.hidden.length ? "bg-error/10" : ""}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2>{ui(limited ? "Windows process lists" : "Hidden processes")}</h2>
        <div className="flex flex-wrap gap-1">
          {audit.views.map((v) => (
            <span key={v.name} data-process-view={v.count} className="badge badge-sm badge-ghost">
              {translateKnown(language, v.name)} · {v.count.toLocaleString(language)}
            </span>
          ))}
        </div>
      </div>
      {audit.hidden.length === 0 ? (
        <div className="alert alert-success alert-soft">
          {limited ? ui("No persistent differences between the two lists.")
            : ui("None found. Every running process shows up in all the process lists and answers a direct probe of every process id.")}
        </div>
      ) : (
        <ul className="list -mx-4">
          {audit.hidden.map((h) => (
            <li key={h.pid} className="list-row flex flex-col items-stretch gap-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className={sevBadge(h.severity)}>{h.severity === "high" ? ui("Hidden") : ui("Lists disagree")}</span>
                <strong>{h.name ?? ui("Unknown process")}</strong>
                <span className="text-base-content/60 text-xs">PID {h.pid}</span>
              </div>
              {h.exePath && <code className="text-xs break-all">{h.exePath}</code>}
              <p className="text-sm">{limited ? ui("Only {source} reported this PID in both checks.", { source: h.seenBy[0] }) : ui("Hidden process detected")}<TechnicalDetails detail={h.message} /></p>
              <div className="flex flex-wrap items-center gap-3 text-sm">
                {h.exePath && (
                  <button className="link link-primary" onClick={() => onInvestigate(h.exePath!)}>
                    <Text message="Investigate" />
                  </button>
                )}
                {stopped.has(h.pid) ? (
                  <span className="text-base-content/60"><Text message="Stopped" /></span>
                ) : onStop && (
                  <button className="link link-error" onClick={() => onStop(h.pid, h.name ?? `PID ${h.pid}`)}>
                    <Text message="Stop" />
                  </button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
      <p className="text-base-content/60 text-xs">
        {limited ? ui("Counts can change as programs start or exit. Only differences seen twice are flagged.")
          : ui("Compares {count} independent views of running processes. Hidden processes can still respond to a direct check by process ID. Each suspect is checked twice to avoid reporting processes that just started or exited.", { count: audit.views.length })}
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
  onStop?: (pid: number, name: string) => void;
}) {
  const { language, t: ui } = useLanguage();
  const sig = f.signature;
  return (
    <li className={`list-row flex flex-col items-stretch gap-1.5 ${stopped ? "opacity-50" : ""}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className={sevBadge(f.severity)}><Text message={SEV_LABEL[f.severity]} /></span>
        <strong>{f.name}</strong>
        <span className="text-base-content/60 text-xs">
          PID {f.pid}
          {f.parentName && " · " + ui("started by {name}", { name: f.parentName })}
          {f.userId === 0 && " · root"}
          {f.cpuPercent >= 1 && ` · ${f.cpuPercent.toFixed(0)}% CPU`}
          {f.startedMs > 0 && " · " + ui("since {time}", { time: new Date(f.startedMs).toLocaleString(language) })}
        </span>
        {sig && (
          <span className={`badge badge-sm badge-soft ${sig.status === "Valid" ? "badge-success" : "badge-error"}`}>
            {sig.status === "Valid" ? [ui("Signed"), sig.signer].filter(Boolean).join(" · ") : sig.status === "NotSigned" ? ui("Unsigned") : sig.status === "AdHoc" ? ui("No publisher") : sig.status}
          </span>
        )}
      </div>
      {f.exePath && <code className="text-xs break-all text-base-content/70">{f.exePath}</code>}
      <ul className="flex flex-col gap-1">
        {f.flags.map((x) => (
          <li key={x.code} className="flex items-start gap-2 text-sm">
            <span className={`${sevBadge(x.severity)} shrink-0`}>{x.severity === "high" ? "!" : x.severity === "medium" ? "?" : "i"}</span>
            <span>{onStop ? <TechnicalDetails detail={x.message} /> : translateKnown(language, x.message)}</span>
          </li>
        ))}
      </ul>
      {f.commandLine && f.commandLine !== f.exePath && (
        <details className="text-xs">
          <summary className="cursor-pointer text-base-content/60"><Text message="Command line" /></summary>
          <code className="mt-1 block break-all rounded-box bg-base-200 p-2">{f.commandLine}</code>
        </details>
      )}
      <div className="flex flex-wrap items-center gap-3 text-sm">
        {f.exePath && (
          <button className="link link-primary" onClick={() => onInvestigate(f.exePath!)}>
            <Text message="Investigate" />
          </button>
        )}
        {stopped ? (
          <span className="text-base-content/60"><Text message="Stopped" /></span>
        ) : onStop && (
          <button className="link link-error" onClick={() => onStop(f.pid, f.name)}>
            <Text message="Stop" />
          </button>
        )}
      </div>
    </li>
  );
}
