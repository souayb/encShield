import { useEffect, useMemo, useState } from "react";
import { confirmAction, getSensorReport, isDesktop, openPrivacyPane, PrivacyPane, resetSensorAccess, SensorApp, SensorGrant, SensorKind, SensorReport } from "../lib/tauri";
import { errorMessage, hostOs } from "../lib/format";

const POLL_MS = 5000;
const WINDOWS = [
  { hours: 24, label: "Last 24 hours" },
  { hours: 72, label: "Last 3 days" },
];

const KIND_LABEL: Record<SensorKind, string> = { camera: "Camera", microphone: "Microphone", screen: "Screen recording", location: "Location" };
const KIND_BADGE: Record<SensorKind, string> = {
  camera: "badge-primary",
  microphone: "badge-secondary",
  screen: "badge-accent",
  location: "badge-ghost",
};
const ACCESS_BADGE: Record<SensorGrant["access"], string> = { allowed: "badge-success", denied: "badge-ghost", limited: "badge-warning" };
const GRANT_KINDS: SensorGrant["kind"][] = ["camera", "microphone", "screen"];
const ALL_KINDS: SensorKind[] = [...GRANT_KINDS, "location"];
const WINDOWS_HOST = hostOs === "windows";

/** Which apps use, or may use, the camera, microphone, screen recording and location. */
export default function CameraMic({ active }: { active: boolean }) {
  const [report, setReport] = useState<SensorReport | null>(null);
  const [hours, setHours] = useState(24);
  const [kind, setKind] = useState<SensorKind | "all">("all");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    let timer: number;
    async function poll() {
      try {
        const next = await getSensorReport(hours);
        if (!cancelled) {
          setReport(next);
          setError(null);
        }
      } catch (e) {
        if (!cancelled) setError(errorMessage(e));
      } finally {
        if (!cancelled) timer = window.setTimeout(poll, POLL_MS);
      }
    }
    void poll();
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [active, hours]);

  const sessions = useMemo(() => (report?.sessions ?? []).filter((s) => kind === "all" || s.kind === kind), [report, kind]);

  /** One row per app, with its access for each device. */
  const grantRows = useMemo(() => {
    const rows = new Map<string, { app: SensorApp; access: Partial<Record<SensorGrant["kind"], SensorGrant>> }>();
    for (const g of report?.grants ?? []) {
      const row = rows.get(g.app.bundleId) ?? { app: g.app, access: {} };
      row.access[g.kind] = g;
      rows.set(g.app.bundleId, row);
    }
    return [...rows.values()].sort((a, b) => a.app.name.localeCompare(b.app.name));
  }, [report]);

  async function reset(g: SensorGrant) {
    const question = `Reset ${g.app.name}'s ${KIND_LABEL[g.kind].toLowerCase()} access?\n\nIt will have to ask again before it can use it. Nothing else changes.`;
    if (!(await confirmAction(question, "Camera & Mic"))) return;
    setBusy(`${g.kind}|${g.app.bundleId}`);
    setError(null);
    try {
      await resetSensorAccess(g.kind, g.app.bundleId);
      setNotice(`${g.app.name} must ask again before using the ${KIND_LABEL[g.kind].toLowerCase()}.`);
      setReport(await getSensorReport(hours));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  }

  const open = (pane: PrivacyPane) => openPrivacyPane(pane).catch((e) => setError(errorMessage(e)));
  const activeOf = (k: SensorKind) => report?.active.filter((s) => s.kind === k) ?? [];
  const availableKinds = report?.availableKinds ?? ALL_KINDS;
  const grantKinds = WINDOWS_HOST ? availableKinds : GRANT_KINDS;
  const allowedCount = report?.grants && new Set(report.grants.filter((g) => g.access === "allowed").map((g) => g.app.bundleId)).size;

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1>Camera &amp; Mic</h1>
          <p className="text-base-content/60">
            {WINDOWS_HOST
              ? "See the latest app activity and permission decisions recorded by Windows."
              : "Which apps use, or are allowed to use, your camera, microphone, screen and location."}
            {" "}Refreshes every {POLL_MS / 1000}s.
          </p>
        </div>
        <select className="select select-sm w-auto" value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="History window">
          {WINDOWS.map((w) => (
            <option key={w.hours} value={w.hours}>
              {w.label}
            </option>
          ))}
        </select>
      </header>

      {error && (
        <div role="alert" className="alert alert-error alert-soft">
          {error}
        </div>
      )}
      {report?.error && (
        <div role="alert" className="alert alert-error alert-soft">
          {report.error}
        </div>
      )}
      {notice && (
        <div role="status" className="alert alert-success alert-soft">
          {notice}
        </div>
      )}

      {!report && !error && (
        <div className="card card-border bg-base-100 flex-row items-center gap-3 p-4">
          <span className="loading loading-spinner loading-sm" />
          {WINDOWS_HOST ? "Reading Windows privacy activity…" : "Reading camera and microphone activity… the first look takes about 10 seconds."}
        </div>
      )}

      {report?.supported && (
        <>
          <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
            {grantKinds.map((k) => {
              const users = activeOf(k);
              return (
                <div key={k} className={`stat ${users.length ? "bg-error/10" : ""}`}>
                  <span className="stat-title">{KIND_LABEL[k]}</span>
                  <span className="stat-value flex items-center gap-2 text-2xl">
                    <span className={`status ${users.length ? "status-error animate-pulse" : "status-neutral"}`} aria-hidden />
                    {users.length ? "In use" : WINDOWS_HOST ? "Idle" : "Off"}
                  </span>
                  <span className="stat-desc truncate">{users.length ? users.map((u) => u.app.name).join(", ") : WINDOWS_HOST ? "No active use recorded" : "No app is using it"}</span>
                </div>
              );
            })}
            <div className="stat">
              <span className="stat-title">{WINDOWS_HOST ? "Recorded app grants" : "Apps allowed"}</span>
              <span className="stat-value text-2xl">{allowedCount ?? "?"}</span>
              <span className="stat-desc">{WINDOWS_HOST ? "Apps with an allow entry" : report.grants ? "Camera, microphone or screen" : "Needs Full Disk Access"}</span>
            </div>
          </div>

          <section className="card card-border bg-base-100 p-4 gap-3">
            <h2>In use now</h2>
            {report.active.length === 0 ? (
              <p className="text-base-content/60">{WINDOWS_HOST
                ? "Windows has no active use recorded for these capabilities."
                : "Nothing is using the camera, microphone, screen recording or location right now."}</p>
            ) : (
              <ul className="list -mx-4 -mb-4">
                {report.active.map((s) => (
                  <li key={`${s.kind}|${s.app.bundleId}`} className="list-row items-center">
                    <span className="status status-error animate-pulse" aria-hidden />
                    <AppCell app={s.app} />
                    <span className={`badge badge-sm badge-soft ${KIND_BADGE[s.kind]}`}>{KIND_LABEL[s.kind]}</span>
                    <span className="text-xs whitespace-nowrap text-base-content/60">for {duration(Date.now() - s.startMs)}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="card card-border bg-base-100 p-4 gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2>{WINDOWS_HOST ? "Recorded app permissions" : "Allowed to use your camera, microphone and screen"}</h2>
              {(!WINDOWS_HOST || isDesktop) && <div className="flex flex-wrap gap-2">
                {grantKinds.map((k) => <button key={k} className="btn btn-sm" onClick={() => open(k)}>
                  {KIND_LABEL[k]} settings
                </button>)}
              </div>}
            </div>
            {report.grantsError === "full-disk-access" ? (
              <div role="note" className="alert alert-info alert-soft alert-vertical items-start gap-2 sm:alert-horizontal">
                <div className="flex flex-col gap-1">
                  <strong>macOS keeps this list private.</strong>
                  <span className="text-sm">
                    Reading which apps you've allowed needs Full Disk Access for EncShield. Turn it on under Privacy &amp; Security › Full Disk Access, then
                    reopen the app. The activity below works without it.
                  </span>
                </div>
                <button className="btn btn-sm btn-info" onClick={() => open("full-disk-access")}>
                  Open Full Disk Access
                </button>
              </div>
            ) : report.grantsError ? (
              <div role="alert" className="alert alert-warning alert-soft">
                {report.grantsError}
              </div>
            ) : grantRows.length === 0 ? (
              <p className="text-base-content/60">{WINDOWS_HOST
                ? "Windows has no per-app permission decisions recorded here."
                : "No app has asked for camera, microphone or screen recording access."}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="table table-sm">
                  <thead>
                    <tr>
                      <th>App</th>
                      {grantKinds.map((k) => (
                        <th key={k}>{KIND_LABEL[k]}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {grantRows.map((row) => (
                      <tr key={row.app.bundleId}>
                        <td>
                          <AppCell app={row.app} />
                        </td>
                        {grantKinds.map((k) => {
                          const g = row.access[k];
                          return (
                            <td key={k} className="whitespace-nowrap">
                              {g ? (
                                <span className="flex items-center gap-2">
                                  <span className={`badge badge-sm badge-soft ${ACCESS_BADGE[g.access]}`}>{g.access}</span>
                                  {!WINDOWS_HOST && g.access !== "denied" && (
                                    <button
                                      className="btn btn-ghost btn-xs"
                                      disabled={busy !== null}
                                      onClick={() => reset(g)}
                                      title="The app will have to ask again"
                                    >
                                      {busy === `${k}|${row.app.bundleId}` ? <span className="loading loading-spinner loading-xs" /> : "Reset"}
                                    </button>
                                  )}
                                </span>
                              ) : (
                                <span className="text-base-content/40">—</span>
                              )}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {WINDOWS_HOST && <p className="text-xs text-base-content/60">Desktop apps can use shared Windows privacy controls. Open Windows Settings to review the effective permissions.</p>}
          </section>

          <section className="card card-border bg-base-100 p-4 gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2>Recent use</h2>
              <div className="flex flex-wrap gap-2">
                {(["all", ...availableKinds] as const).map((k) => (
                  <button key={k} className={`btn btn-sm rounded-full ${kind === k ? "btn-active" : ""}`} onClick={() => setKind(k)}>
                    {k === "all" ? "All" : KIND_LABEL[k]}{" "}
                    <span className="text-base-content/60">{k === "all" ? report.sessions.length : report.sessions.filter((s) => s.kind === k).length}</span>
                  </button>
                ))}
              </div>
            </div>
            {sessions.length === 0 ? (
              <p className="text-base-content/60">No use recorded since {new Date(report.historySinceMs).toLocaleString()}.</p>
            ) : (
              <div className="max-h-[32rem] overflow-auto">
                <table className="table table-sm table-pin-rows">
                  <thead>
                    <tr>
                      <th>App</th>
                      <th>Used</th>
                      <th>Started</th>
                      <th>For</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sessions.map((s) => (
                      <tr key={`${s.kind}|${s.app.bundleId}|${s.startMs}`}>
                        <td>
                          <AppCell app={s.app} />
                        </td>
                        <td>
                          <span className={`badge badge-sm badge-soft ${KIND_BADGE[s.kind]}`}>{KIND_LABEL[s.kind]}</span>
                        </td>
                        <td className="whitespace-nowrap text-xs">{new Date(s.startMs).toLocaleString()}</td>
                        <td className="whitespace-nowrap text-xs">
                          {s.endMs === null ? <span className="badge badge-sm badge-soft badge-error">in use</span> : duration(s.endMs - s.startMs)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <p className="text-xs text-base-content/60">
              {WINDOWS_HOST
                ? "Windows keeps the latest recorded use per app and capability. Coverage varies with how the app accesses the device."
                : "From the macOS log for menu-bar privacy indicators, including system services and command-line tools."}
              {" "}Showing activity since {new Date(report.historySinceMs).toLocaleString()}.
            </p>
          </section>
        </>
      )}
    </div>
  );
}

function AppCell({ app }: { app: SensorApp }) {
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-2 font-medium">
        {app.name}
        {app.system && <span className="badge badge-xs badge-ghost">System</span>}
      </div>
      <div className="truncate font-mono text-xs text-base-content/50" title={app.path ?? app.bundleId}>
        {app.bundleId}
      </div>
    </div>
  );
}

function duration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  return `${h} h ${m % 60} min`;
}
