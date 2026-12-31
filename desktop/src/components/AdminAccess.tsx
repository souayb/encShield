import { translateKnown, type Message } from "../lib/messages";
import ErrorDetails, { TechnicalDetails } from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { Fragment, useEffect, useMemo, useState } from "react";
import { AdminAccessReport, AdminEvent, getAdminAccess } from "../lib/tauri";
import { errorMessage } from "../lib/format";
import { eventKey, markAdminSeen, refreshAdminWatch, useAdminWatch } from "../lib/adminWatch";
import { sevBadge } from "../lib/ui";
import Icon, { IconName } from "./Icon";
import SearchField from "./SearchField";

const POLL_MS = 15_000;
const WINDOWS = [
  { hours: 24, label: "Last 24 hours" },
  { hours: 72, label: "Last 3 days" },
];

type Filter = "all" | "approvals" | "commands" | "remote" | "failed" | "attention";
const FILTERS: { id: Filter; label: string; match: (e: AdminEvent) => boolean }[] = [
  { id: "all", label: "All", match: () => true },
  { id: "approvals", label: "Password prompts", match: (e) => e.success && ["prompt", "sign-in", "explicit-credentials"].includes(e.kind) },
  { id: "commands", label: "Commands as root", match: (e) => e.success && ["sudo", "su", "pkexec"].includes(e.kind) },
  { id: "remote", label: "Remote sign-ins", match: (e) => e.kind === "remote-login" },
  { id: "failed", label: "Failed or refused", match: (e) => !e.success },
  { id: "attention", label: "Worth a look", match: (e) => e.severity !== "info" },
];

const KIND: Record<AdminEvent["kind"], { label: string; icon: IconName }> = {
  prompt: { label: "Password prompt", icon: "key" },
  "no-prompt": { label: "No prompt", icon: "alert" },
  sudo: { label: "sudo", icon: "terminal" },
  su: { label: "su", icon: "terminal" },
  pkexec: { label: "pkexec", icon: "terminal" },
  "remote-login": { label: "Remote", icon: "globe" },
  "sign-in": { label: "Sign-in", icon: "user" },
  "explicit-credentials": { label: "Run as", icon: "user" },
  "group-change": { label: "Admin group", icon: "shield" },
};

/** When administrator rights were used on this computer, by whom, and for what. */
export default function AdminAccess({ active }: { active: boolean }) {
  const { language, t: ui } = useLanguage();
  const [hours, setHours] = useState(24);
  const [report, setReport] = useState<AdminAccessReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState<Filter>("all");
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const seenUntil = useAdminWatch((s) => s.seenUntil);
  // What was unseen when the page opened stays highlighted until the next visit.
  const [newSince, setNewSince] = useState(seenUntil);

  useEffect(() => {
    if (!active) return;
    setNewSince(seenUntil);
    markAdminSeen();
    // Only on opening the page, not every time it marks itself seen.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);

  async function load() {
    setLoading(true);
    try {
      const next = await getAdminAccess(hours);
      setReport(next);
      setError(null);
      markAdminSeen();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (!active) return;
    load();
    const timer = window.setInterval(load, POLL_MS);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, hours]);

  const events = report?.events ?? [];
  const counts = useMemo(() => Object.fromEntries(FILTERS.map((f) => [f.id, events.filter(f.match).length])) as Record<Filter, number>, [events]);
  const shown = useMemo(() => {
    const match = FILTERS.find((f) => f.id === filter)!.match;
    const q = search.trim().toLowerCase();
    return events.filter(match).filter((e) => !q || [e.title, e.detail, e.user, e.targetUser, e.app, e.appPath, e.command, e.remoteAddress, e.raw].some((v) => v?.toLowerCase().includes(q)));
  }, [events, filter, search]);
  const attention = events.filter((e) => e.severity !== "info").slice(0, 4);
  // A script's sudo that couldn't ask for a password is a refusal, but not an alarming one.
  const seriousFailures = events.some((e) => !e.success && e.severity !== "info");
  const last = events.find((e) => e.success && e.kind !== "no-prompt");

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-3xl">
          <h1><Text message="Admin Access" /></h1>
          <p className="text-base-content/60">
            <Text message="Every time administrator rights were used on this computer: password prompts, commands run as root, remote sign-ins, and attempts that failed. Read from the system's own logs; nothing is changed." />
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select className="select select-sm w-auto" value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label={ui("History window")}>
            {WINDOWS.map((w) => (
              <option key={w.hours} value={w.hours}>
                {translateKnown(language, w.label)}
              </option>
            ))}
          </select>
          <button
            className="btn btn-sm btn-square"
            onClick={() => {
              load();
              refreshAdminWatch();
            }}
            disabled={loading}
            aria-label={ui("Refresh")}
            title={ui("Refresh")}
          >
            {loading ? <span className="loading loading-spinner loading-xs" /> : <Icon name="refresh" />}
          </button>
        </div>
      </header>

      {error && (
        <div role="alert" className="alert alert-error alert-soft">
          <ErrorDetails error={error} />
        </div>
      )}
      {report?.error && <ReportError error={report.error} />}

      {!report && !error && (
        <div className="card card-border flex-row items-center gap-3 bg-base-100 p-4">
          <span className="loading loading-spinner loading-sm" /> <Text message="Reading the last three days of the system log… the first look takes about 10 seconds." />
        </div>
      )}

      {report?.supported && (
        <>
          <div className="stats stats-vertical w-full border border-base-300 bg-base-100 lg:stats-horizontal">
            <div className="stat">
              <span className="stat-title"><Text message="Last admin access" /></span>
              <span className="stat-value text-2xl">{last ? ago(last.atMs) : "None"}</span>
              <span className="stat-desc truncate" >
                {last ? (last.app ?? ui(last.success ? "Access succeeded" : "Access failed or was refused")) : ui("Nothing since {time}", { time: new Date(report.historySinceMs).toLocaleString(language) })}
              </span>
            </div>
            <Stat title={ui("Password prompts")} value={counts.approvals} desc="admin password accepted" />
            <Stat title={ui("Commands as root")} value={counts.commands} desc="sudo, su, pkexec" />
            <Stat title={ui("Remote sign-ins")} value={counts.remote} desc="SSH or Remote Desktop" tone={counts.remote ? "warning" : undefined} />
            <Stat title={ui("Failed or refused")} value={counts.failed} desc="wrong password, denied" tone={seriousFailures ? "error" : undefined} />
          </div>

          <ActivityStrip events={events} hours={hours} />

          {attention.length > 0 && (
            <section className="card card-border gap-3 bg-base-100 p-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="flex items-center gap-2">
                  <Icon name="alert" className="size-4 text-warning" /> <Text message="Worth a look" />
                </h2>
                {counts.attention > attention.length && (
                  <button className="btn btn-ghost btn-xs" onClick={() => setFilter("attention")}>
                    <Text message="Show all" /> {counts.attention}
                  </button>
                )}
              </div>
              <ul className="list -mx-4 -mb-4">
                {attention.map((e) => (
                  <li key={eventKey(e)} className="list-row items-center">
                    <KindIcon e={e} />
                    <div className="min-w-0">
                      <div className="font-medium">{translateKnown(language, KIND[e.kind]?.label ?? e.kind)}</div>
                      <div className="truncate text-xs text-base-content/60">{ui(e.success ? "Access succeeded" : "Access failed or was refused")}</div>
                    </div>
                    <span className="text-xs whitespace-nowrap text-base-content/60" title={new Date(e.atMs).toLocaleString(language)}>
                      {ago(e.atMs)}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section className="card card-border gap-3 bg-base-100 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2><Text message="Timeline" /></h2>
              <div className="flex flex-wrap items-center gap-2">
                <SearchField value={search} onChange={setSearch} placeholder={ui("Filter: user, app, command, address")} />
                <button className="btn btn-sm" onClick={() => download(`admin-access-${new Date().toISOString().slice(0, 10)}.csv`, toCsv(shown))} disabled={shown.length === 0}>
                  <Icon name="download" /> <Text message="Export CSV" />
                </button>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              {FILTERS.filter((f) => f.id !== "attention" || counts.attention > 0).map((f) => (
                <button key={f.id} className={`btn btn-sm rounded-full ${filter === f.id ? "btn-active" : ""}`} onClick={() => setFilter(f.id)} aria-pressed={filter === f.id}>
                  {translateKnown(language, f.label)} <span className="text-base-content/60 tabular-nums">{counts[f.id]}</span>
                </button>
              ))}
            </div>
            {shown.length === 0 ? (
              <p className="py-6 text-center text-base-content/60">
                {events.length === 0 ? ui("No administrator access recorded since {time}.", { time: new Date(report.historySinceMs).toLocaleString(language) }) : ui("Nothing matches this filter.")}
              </p>
            ) : (
              <div className="max-h-[36rem] overflow-auto">
                <table className="table table-sm table-pin-rows">
                  <thead>
                    <tr>
                      <th><Text message="When" /></th>
                      <th><Text message="Event" /></th>
                      <th><Text message="What for" /></th>
                      <th><Text message="Who" /></th>
                      <th><Text message="From" /></th>
                      <th className="w-0" />
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((e) => {
                      const key = eventKey(e);
                      const expanded = open === key;
                      return (
                        <Fragment key={key}>
                          <tr className={`cursor-pointer hover:bg-base-200/60 ${e.atMs > newSince ? "bg-primary/5" : ""}`} onClick={() => setOpen(expanded ? null : key)}>
                            <td className="whitespace-nowrap">
                              <div className="text-xs tabular-nums">{new Date(e.atMs).toLocaleString(language)}</div>
                              <div className="text-xs text-base-content/50">
                                {ago(e.atMs)}
                                {e.atMs > newSince && <span className="badge badge-primary badge-xs ml-1.5"><Text message="new" /></span>}
                              </div>
                            </td>
                            <td>
                              <div className="flex items-center gap-2">
                                <KindIcon e={e} />
                                <div className="min-w-0">
                                  <div className="font-medium">{e.title}</div>
                                  <div className="flex gap-1">
                                    <span className="badge badge-xs badge-ghost">{ui(e.success ? "Access succeeded" : "Access failed or was refused")}</span>
                                    {e.severity !== "info" && <span className={`${sevBadge(e.severity)} badge-xs`}>{e.severity === "high" ? "high" : "check"}</span>}
                                  </div>
                                </div>
                              </div>
                            </td>
                            <td className="max-w-xs">
                              {e.command ? (
                                <code className="line-clamp-2 font-mono text-xs break-all" title={e.command}>
                                  {e.command}
                                </code>
                              ) : (
                                <span className="text-sm"><Text message={e.success ? "Access succeeded" : "Access failed or was refused"} /></span>
                              )}
                            </td>
                            <td className="whitespace-nowrap text-sm">
                              {e.user ?? <span className="text-base-content/40">—</span>}
                              {e.targetUser && e.targetUser !== e.user && <span className="text-base-content/50"> → {e.targetUser}</span>}
                            </td>
                            <td className="max-w-[12rem] truncate text-sm" title={e.appPath ?? e.remoteAddress ?? undefined}>
                              {e.remoteAddress ? <span className="font-mono text-xs">{e.remoteAddress}</span> : (e.app ?? <span className="text-base-content/40">—</span>)}
                            </td>
                            <td>
                              <Icon name="chevron" className={`size-4 text-base-content/40 transition-transform ${expanded ? "rotate-90" : ""}`} />
                            </td>
                          </tr>
                          {expanded && (
                            <tr className="bg-base-200/40">
                              <td colSpan={6}>
                                <Details e={e} />
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            <p className="text-xs text-base-content/60">{sourceNote(report.platform)} {ui("History goes back to {time}.", { time: new Date(report.historySinceMs).toLocaleString(language) })}</p>
          </section>
        </>
      )}
    </div>
  );
}

function Stat({ title, value, desc, tone }: { title: string; value: number; desc: string; tone?: "warning" | "error" }) {
  return (
    <div className={`stat ${tone === "error" ? "bg-error/10" : tone === "warning" ? "bg-warning/10" : ""}`}>
      <span className="stat-title">{title}</span>
      <span className={`stat-value text-2xl tabular-nums ${tone === "error" ? "text-error" : tone === "warning" ? "text-warning" : ""}`}>{value}</span>
      <span className="stat-desc">{desc}</span>
    </div>
  );
}

function KindIcon({ e }: { e: AdminEvent }) {
  const tone = !e.success || e.severity === "high" ? "bg-error/15 text-error" : e.severity === "medium" ? "bg-warning/15 text-warning" : "bg-primary/10 text-primary";
  return (
    <span className={`grid size-8 shrink-0 place-items-center rounded-lg ${tone}`}>
      <Icon name={KIND[e.kind]?.icon ?? "shield"} />
    </span>
  );
}

/** Hour-by-hour bars for the window: shows at a glance when access happened (and at odd hours). */
function ActivityStrip({ events, hours }: { events: AdminEvent[]; hours: number }) {
  const { language, t: ui } = useLanguage();
  const bucketHours = hours > 24 ? 2 : 1;
  const buckets = hours / bucketHours;
  const now = Date.now();
  const end = Math.ceil(now / 3_600_000) * 3_600_000;
  const start = end - hours * 3_600_000;
  const data = Array.from({ length: buckets }, (_, i) => {
    const from = start + i * bucketHours * 3_600_000;
    const inside = events.filter((e) => e.atMs >= from && e.atMs < from + bucketHours * 3_600_000);
    return { from, ok: inside.filter((e) => e.success && e.severity === "info").length, flagged: inside.filter((e) => !e.success || e.severity !== "info").length };
  });
  const max = Math.max(1, ...data.map((d) => d.ok + d.flagged));
  if (events.length === 0) return null;
  return (
    <section className="card card-border gap-2 bg-base-100 p-4" aria-label={ui("When administrator access happened")}>
      <div className="flex items-center justify-between">
        <h2><Text message="When" /></h2>
        <div className="flex items-center gap-3 text-xs text-base-content/60">
          <span className="flex items-center gap-1.5">
            <span className="size-2 rounded-sm bg-primary" /> <Text message="routine" />
          </span>
          <span className="flex items-center gap-1.5">
            <span className="size-2 rounded-sm bg-warning" /> <Text message="worth a look" />
          </span>
        </div>
      </div>
      <div className="flex h-16 items-end gap-px">
        {data.map((d) => {
          const night = new Date(d.from).getHours() < 6;
          const label = `${new Date(d.from).toLocaleString(language, { weekday: "short", hour: "2-digit", minute: "2-digit" })}: ${d.ok + d.flagged} event${d.ok + d.flagged === 1 ? "" : "s"}`;
          return (
            <div key={d.from} className={`flex h-full flex-1 flex-col justify-end rounded-sm ${night ? "bg-base-content/[0.04]" : ""}`} title={label}>
              {d.flagged > 0 && <div className="rounded-t-sm bg-warning" style={{ height: `${(d.flagged / max) * 100}%` }} />}
              {d.ok > 0 && <div className={`bg-primary ${d.flagged ? "" : "rounded-t-sm"}`} style={{ height: `${(d.ok / max) * 100}%` }} />}
            </div>
          );
        })}
      </div>
      <div className="flex justify-between text-[11px] text-base-content/50 tabular-nums">
        <span>{new Date(start).toLocaleString(language, { weekday: "short", hour: "2-digit", minute: "2-digit" })}</span>
        <span><Text message="shaded: midnight to 6 am" /></span>
        <span><Text message="now" /></span>
      </div>
    </section>
  );
}

function Details({ e }: { e: AdminEvent }) {
  const { language, t: ui } = useLanguage();
  const rows: [Message, string | null][] = [
    ["Status", ui(e.success ? "Access succeeded" : "Access failed or was refused")],
    ["Time", new Date(e.atMs).toLocaleString(language)],
    ["Account used", e.user],
    ["Ran as", e.targetUser],
    ["Program", e.appPath ?? e.app],
    ["Command", e.command],
    ["Remote address", e.remoteAddress],
  ];
  return (
    <>
    <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1 py-1 text-xs">
      {rows
        .filter(([, v]) => v)
        .map(([k, v]) => (
          <Fragment key={k}>
            <dt className="text-base-content/60">{ui(k)}</dt>
            <dd className="font-mono break-all">{v}</dd>
          </Fragment>
        ))}
    </dl>
    <TechnicalDetails detail={[e.title, e.detail, explain(e), e.raw].filter(Boolean).join("\n")} />
    </>
  );
}

/** One plain sentence about the event. */
function explain(e: AdminEvent): string {
  const who = e.user ? ` ${e.user}` : "";
  switch (e.kind) {
    case "prompt":
      if (!e.success) return e.title.startsWith("Wrong") ? `Someone typed a wrong password${e.app ? ` when ${e.app} asked` : ""}. Repeated failures can mean someone is guessing.` : `${e.app ?? "An app"} asked for an administrator password and the dialog was cancelled.`;
      return `${e.app ?? "An app"} asked for administrator rights to “${e.detail.toLowerCase()}” and${who || " someone"} approved with an admin password.`;
    case "no-prompt":
      return `${e.app ?? "A program"} received administrator rights (“${e.detail.toLowerCase()}”) without a password dialog. Expected for privileged helpers you installed; investigate if you don't recognise it.`;
    case "sudo":
    case "su":
    case "pkexec":
      return e.success ? `${e.user ?? "Someone"} ran this as ${e.targetUser ?? "root"}${e.app ? ` from ${e.app}` : ""}.` : `${e.title}${e.raw ? ` (${e.raw})` : ""}.`;
    case "remote-login":
      return e.success ? `${e.user ?? "Someone"} signed in to this computer from ${e.remoteAddress ?? "another machine"}. Make sure you recognise the address.` : `A sign-in from ${e.remoteAddress ?? "another machine"} failed${e.user ? ` for “${e.user}”` : ""}. Many of these mean someone is guessing passwords.`;
    case "sign-in":
      return e.success ? `${e.user ?? "An account"} signed in with administrator rights.` : `A sign-in failed${e.user ? ` for “${e.user}”` : ""}.`;
    case "explicit-credentials":
      return `${e.user ?? "Someone"} started a program using ${e.targetUser ?? "another account"}'s password (for example Run as administrator with a different account).`;
    case "group-change":
      return `${e.detail}. That account now has full control of this computer; make sure this was intended.`;
    default:
      return e.detail;
  }
}

function sourceNote(platform: string): string {
  if (platform === "macos") return "From the macOS unified log: the authorization service (password dialogs and the app that asked), sudo, su and SSH.";
  if (platform === "linux") return "From the systemd journal: sudo, su, pkexec (polkit) and SSH.";
  if (platform === "windows") return "From the Windows Security log: elevated and failed sign-ins, Run as with another account, and changes to administrator groups.";
  return "";
}

function ReportError({ error }: { error: string }) {
  if (error === "needs-admin")
    return (
      <div role="note" className="alert alert-info alert-soft alert-vertical items-start gap-1 sm:alert-horizontal">
        <div className="flex flex-col gap-1">
          <strong><Text message="Windows only lets administrators read its Security log." /></strong>
          <span className="text-sm"><Text message="Close EncShield and open it with right-click › Run as administrator to see when administrator access was used." /></span>
        </div>
      </div>
    );
  if (error === "needs-journal-group")
    return (
      <div role="note" className="alert alert-info alert-soft alert-vertical items-start gap-1">
        <strong><Text message="The system journal isn't readable by your account." /></strong>
        <span className="text-sm">
          <Text message="Add yourself to the journal readers, then sign out and back in:" /> <code className="font-mono">sudo usermod -aG systemd-journal $USER</code>
        </span>
      </div>
    );
  return (
    <div role="alert" className="alert alert-warning alert-soft">
      <ErrorDetails error={error} />
    </div>
  );
}

function ago(ms: number): string {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  const d = Math.round(h / 24);
  return `${d} day${d === 1 ? "" : "s"} ago`;
}

function toCsv(events: AdminEvent[]): string {
  const cell = (v: string | null | boolean) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = [["time", "event", "kind", "success", "severity", "what", "user", "ran_as", "program", "command", "remote_address", "detail"].join(",")];
  for (const e of events) {
    lines.push([new Date(e.atMs).toISOString(), e.title, e.kind, e.success, e.severity, e.detail, e.user, e.targetUser, e.appPath ?? e.app, e.command, e.remoteAddress, e.raw].map(cell).join(","));
  }
  return lines.join("\r\n");
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}
