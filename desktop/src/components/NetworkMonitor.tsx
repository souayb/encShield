import { translateKnown, type Message } from "../lib/messages";
import ErrorDetails, { TechnicalDetails } from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { sevBadge } from "../lib/ui";
import { lazy, Suspense, useMemo, useState } from "react";
import { confirmAction, HistorySource, ListenerView, openPrivacyPane, Severity, SiteNames, startSiteWatch, stopSiteWatch, VmTraffic } from "../lib/tauri";
import { buildGraph, FlowEntry, FlowGraph, maxSeverity, socketStateLabel } from "../lib/network";
import { NetAlert, recorder, SiteHit, useRecorder } from "../lib/recorder";
import { Watchlist, WATCH_CATEGORIES, WatchCategory } from "../lib/domains";
import { errorMessage, formatBytes, hostOs } from "../lib/format";
import InvestigatePanel from "./InvestigatePanel";
import SearchField, { SearchEmptyNotice } from "./SearchField";
import { matchesSearch, searchExcludesEveryEntry } from "../lib/search";
import type { AiRequest } from "./NetworkAiReview";

// Lazy: the AI client libraries load only when the Network page is opened.
const NetworkAiReview = lazy(() => import("./NetworkAiReview"));

type Selection = { kind: "app" | "host"; id: string } | null;

const RANGES = [
  { id: "session", label: "This session" },
  { id: "day", label: "Last 24 h", ms: 24 * 3600_000 },
  { id: "week", label: "Last 7 days", ms: 7 * 24 * 3600_000 },
  { id: "all", label: "All history" },
] as const;
type Range = (typeof RANGES)[number]["id"];

export default function NetworkMonitor({ active, onOpenAi }: { active: boolean; onOpenAi: () => void }) {
  const { language, t: ui } = useLanguage();
  // Hidden: keep the last picture instead of re-rendering the map on every poll.
  const { flows, latest, error, paused, alerts, sessionStart, historyStart, watchlist, siteHits, historySources } = useRecorder(undefined, active);
  const [aiRequest, setAiRequest] = useState<AiRequest | null>(null);
  const aiSource = useMemo(() => ({ flows, latest, alerts, historyStart }), [flows, latest, alerts, historyStart]);
  const exeByApp = useMemo(() => {
    const m = new Map<string, string>();
    for (const f of flows.values()) if (f.exePath && !m.has(f.app)) m.set(f.app, f.exePath);
    return m;
  }, [flows]);
  const [range, setRange] = useState<Range>("session");
  const [includeLocal, setIncludeLocal] = useState(false);
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [liveOnly, setLiveOnly] = useState(false);
  const [search, setSearch] = useState("");
  const [selection, setSelection] = useState<Selection>(null);
  const [investigating, setInvestigating] = useState<string | null>(null);

  // Checkbox filters first, then the search, so the page can tell "the search hid everything" apart from "nothing recorded".
  const scoped = useMemo(
    () =>
      [...flows.values()].filter((f) => {
        if (f.lastSeen < rangeStart(range, sessionStart)) return false;
        if (!includeLocal && f.scope !== "public") return false;
        if (flaggedOnly && maxSeverity(f.flags.values()) === null) return false;
        if (liveOnly && f.liveCount === 0) return false;
        return true;
      }),
    [flows, range, sessionStart, includeLocal, flaggedOnly, liveOnly],
  );

  const visible = useMemo(
    () =>
      scoped.filter((f) =>
        matchesSearch(
          search, f.app, f.hostLabel, ...f.hostNames, ...f.addresses, f.remotePort, f.signature?.signer,
          ...(f.socketStatuses ?? []).flatMap(({ protocol, state }) => [protocol, state]),
        ),
      ),
    [scoped, search],
  );

  const graph = useMemo(() => buildGraph(visible), [visible]);

  const tableRows = useMemo(() => {
    const rank = (s: Severity | null) => (s === "high" ? 3 : s === "medium" ? 2 : s === "info" ? 1 : 0);
    return visible
      .filter((f) => !selection || (selection.kind === "app" ? f.app === selection.id : f.hostKey === selection.id))
      .sort((a, b) => rank(maxSeverity(b.flags.values())) - rank(maxSeverity(a.flags.values())) || b.lastSeen - a.lastSeen);
  }, [visible, selection]);

  const stats = useMemo(() => {
    const apps = new Set(visible.map((f) => f.app));
    const hosts = new Set(visible.map((f) => f.hostKey));
    const flagged = visible.filter((f) => {
      const sev = maxSeverity(f.flags.values());
      return sev === "high" || sev === "medium";
    });
    return { apps: apps.size, hosts: hosts.size, flagged: flagged.length, flaggedApps: new Set(flagged.map((f) => f.app)).size };
  }, [visible]);

  const selectedExe =
    selection?.kind === "app" ? ([...flows.values()].find((f) => f.app === selection.id && f.exePath)?.exePath ?? null) : null;

  function toggleSelection(next: Selection) {
    setSelection((prev) => (prev && next && prev.kind === next.kind && prev.id === next.id ? null : next));
  }

  async function clearHistory() {
    if (!(await confirmAction(ui("Delete all recorded network history on this PC? Alerts are kept."), ui("Clear history")))) return;
    recorder.clearHistory();
    setSelection(null);
  }

  function showApp(app: string) {
    setSearch(app);
    setSelection({ kind: "app", id: app });
    setRange("all");
  }

  const showAlert = (a: NetAlert) => showApp(a.app);

  if (latest && !latest.supported) {
    return (
      <div className="flex flex-col gap-4">
        <h1><Text message="Network" /></h1>
        <div className="card card-border bg-base-100 p-4 gap-3">{latest.error ?? "Network monitoring is not available on this platform."}</div>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1><Text message="Network" /></h1>
          <p className="text-base-content/60">
            {ui("See which apps contact which servers. Connections are sampled every 3 s across all tabs and retained for 30 days. History starts at {time}.", { time: new Date(historyStart).toLocaleString(language) })}
            {latest && hostOs === "windows" && " · " + ui("DNS names learned: {count}", { count: latest.dnsNamesKnown })}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select className="select select-sm w-auto" value={range} onChange={(e) => setRange(e.target.value as Range)} aria-label={ui("Time range")}>
            {RANGES.map((r) => (
              <option key={r.id} value={r.id}>
                {r.label}
              </option>
            ))}
          </select>
          <button className="btn btn-sm" onClick={() => recorder.setPaused(!paused)}>{paused ? "Resume" : "Pause"}</button>
          <button className="btn btn-sm" onClick={clearHistory}><Text message="Clear history" /></button>
        </div>
      </header>

      <AlertsCard alerts={alerts} onShow={showAlert} onInvestigate={setInvestigating} />
      <SuspiciousApps
        flows={flows}
        since={rangeStart(range, sessionStart)}
        onShow={showApp}
        onInvestigate={setInvestigating}
        onAskAi={(app) => setAiRequest((r) => ({ app, n: (r?.n ?? 0) + 1 }))}
      />
      <Suspense fallback={null}>
        <NetworkAiReview
          source={aiSource}
          since={rangeStart(range, sessionStart)}
          rangeLabel={RANGES.find((r) => r.id === range)!.label}
          windowId={range === "day" ? "24h" : range === "week" ? "7d" : null}
          request={aiRequest}
          exeByApp={exeByApp}
          onSetup={onOpenAi}
          onInvestigate={setInvestigating}
        />
      </Suspense>
      <WatchlistCard watchlist={watchlist} dnsNamesKnown={latest?.dnsNamesKnown ?? null} siteNames={latest?.siteNames ?? null} siteHits={siteHits} historySources={historySources} />

      {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}

      {latest?.virtualMachines && latest.virtualMachines.length > 0 && <VirtualMachines vms={latest.virtualMachines} />}

      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <div className="stat">
          <span className="stat-title"><Text message="Apps online" /></span>
          <span className="stat-value text-2xl">{stats.apps}</span>
        </div>
        <div className="stat">
          <span className="stat-title"><Text message="Remote hosts" /></span>
          <span className="stat-value text-2xl">{stats.hosts}</span>
        </div>
        <div className={`stat ${stats.flagged ? "bg-error/10" : ""}`}>
          <span className="stat-title"><Text message="Flagged connections" /></span>
          <span className="stat-value text-2xl">{stats.flagged}</span>
          <span className="stat-desc">{stats.flagged ? `from ${stats.flaggedApps} app(s)` : "nothing suspicious so far"}</span>
        </div>
        <div className="stat">
          <span className="stat-title"><Text message="Open ports" /></span>
          <span className="stat-value text-2xl">{latest?.listeners.filter((l) => l.allInterfaces).length ?? "–"}</span>
          <span className="stat-desc"><Text message="bound to all interfaces" /></span>
        </div>
      </div>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="App → server map" /></h2>
          <div className="flex flex-wrap items-center gap-3">
            <SearchField placeholder={ui("Filter app, host, IP, port, protocol or state")} value={search} onChange={setSearch} />
            <label className="label cursor-pointer gap-2 text-sm text-base-content">
              <input className="checkbox checkbox-sm" type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} /> <Text message="Flagged only" />
            </label>
            <label className="label cursor-pointer gap-2 text-sm text-base-content">
              <input className="checkbox checkbox-sm" type="checkbox" checked={liveOnly} onChange={(e) => setLiveOnly(e.target.checked)} /> <Text message="Open now" />
            </label>
            <label className="label cursor-pointer gap-2 text-sm text-base-content">
              <input className="checkbox checkbox-sm" type="checkbox" checked={includeLocal} onChange={(e) => setIncludeLocal(e.target.checked)} /> <Text message="Include local network" />
            </label>
          </div>
        </div>
        {searchExcludesEveryEntry(search, scoped.length, visible.length) ? (
          <SearchEmptyNotice onClear={() => setSearch("")} />
        ) : graph.edges.length === 0 ? (
          <p className="text-base-content/60">{latest ? ui("No connections match these filters yet.") : ui("Collecting connections…")}</p>
        ) : (
          <FlowGraphView graph={graph} selection={selection} onSelect={toggleSelection} />
        )}
        <div className="flex flex-wrap items-center gap-4 text-xs text-base-content/60">
          <span className="flex items-center gap-1.5">
            <i className="inline-block h-0.5 w-5 rounded bg-error" /> <Text message="high risk" />
          </span>
          <span className="flex items-center gap-1.5">
            <i className="inline-block h-0.5 w-5 rounded bg-warning" /> <Text message="worth a look" />
          </span>
          <span className="flex items-center gap-1.5">
            <i className="inline-block h-0.5 w-5 rounded bg-primary" /> <Text message="normal" />
          </span>
          <span><Text message="solid = open now, dashed = seen earlier" /></span>
          <span><Text message="Click an app or server to filter the list." /></span>
        </div>
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>
            <Text message="Connections" />{selection ? ` — ${selection.kind === "app" ? selection.id : graph.hosts.find((h) => h.id === selection.id)?.label ?? ""}` : ""}
          </h2>
          {selection && (
            <div className="flex flex-wrap items-center gap-2">
              {selectedExe && <button className="btn btn-sm" onClick={() => setInvestigating(selectedExe)}><Text message="Investigate" /> {selection.id}…</button>}
              <button className="link link-primary" onClick={() => setSelection(null)}>
                <Text message="Show all" />
              </button>
            </div>
          )}
        </div>
        <div className="overflow-x-auto">
        <table className="table table-sm">
          <thead>
            <tr>
              <th><Text message="App" /></th>
              <th><Text message="Server" /></th>
              <th><Text message="Port" /></th>
              <th><Text message="Protocol" /></th>
              <th><Text message="State" /></th>
              <th><Text message="Publisher" /></th>
              <th><Text message="Seen" /></th>
              <th><Text message="Findings" /></th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {tableRows.slice(0, 300).map((f) => (
              <tr key={f.key}>
                <td className="whitespace-nowrap" title={f.exePath ?? undefined}>
                  <span className={`status mr-2 ${f.liveCount > 0 ? "status-success" : "status-neutral"}`} title={f.liveCount > 0 ? `${f.liveCount} open now` : ui("Not in the latest sample")} />
                  {f.app}
                </td>
                <td className="truncate max-w-xs" title={[...f.hostNames, ...f.addresses].join("\n")}>
                  {[...f.hostNames][0] ?? f.hostLabel}
                  {f.hostNames.size > 0 && <span className="text-base-content/60 text-xs"> {[...f.addresses][0]}</span>}
                </td>
                <td className="whitespace-nowrap">
                  {f.remotePort}
                  {f.service && <span className="text-base-content/60 text-xs"> {f.service}</span>}
                </td>
                <ConnectionSocketCells flow={f} />
                <td className="whitespace-nowrap">
                  {f.signature ? (
                    f.signature.status === "Valid" ? (
                      f.signature.signer ?? "Signed"
                    ) : (
                      <span className="text-error">{f.signature.status === "NotSigned" ? ui("Unsigned") : f.signature.status}</span>
                    )
                  ) : (
                    <span className="text-base-content/60">—</span>
                  )}
                </td>
                <td className="text-base-content/60 text-xs whitespace-nowrap">{translateKnown(language, formatSeen(f))}</td>
                <td className="space-x-1">
                  {[...f.flags.values()].map((flag) => (
                    <span key={flag.code} className={sevBadge(flag.severity)}>
                      {translateKnown(language, flagLabel(flag.code))}
                    </span>
                  ))}
                </td>
                <td className="flex flex-wrap items-center justify-end gap-1">
                  {f.exePath && (
                    <button className="link link-primary" onClick={() => setInvestigating(f.exePath)}>
                      <Text message="Investigate" />
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
        {tableRows.length === 0 && <p className="text-base-content/60"><Text message="Nothing to show." /></p>}
        <p className="text-base-content/60 text-xs">
          <Text message="Connections are sampled, so calls shorter than a few seconds may be missed." />{" "}
          {hostOs === "windows"
            ? ui("Host names come from the Windows DNS cache: an IP with no name means the app connected without a normal DNS lookup.")
            : ui("macOS doesn't expose its DNS cache, so servers are shown by IP address. Use the Privacy tab to see the names your traffic reveals.")}
        </p>
      </section>

      {latest && latest.listeners.length > 0 && <Listeners listeners={latest.listeners} />}
      {investigating && <InvestigatePanel path={investigating} onClose={() => setInvestigating(null)} />}
    </div>
  );
}

function ConnectionSocketCells({ flow }: { flow: FlowEntry }) {
  const { language } = useLanguage();
  const statuses = flow.socketStatuses ?? [];
  const protocols = [...new Set(statuses.map(({ protocol }) => protocol))];
  const states = [...new Set(statuses.flatMap(({ state }) => state ? [state] : []))];
  const detail = statuses.map(({ protocol, state }) => `${protocol}: ${state ?? "Unknown"}`).join("\n");
  return (
    <>
      <td className="whitespace-nowrap">{protocols.join(", ") || "—"}</td>
      <td className="whitespace-nowrap" title={detail || "No socket state recorded"}>
        {states.map(state => translateKnown(language, state)).join(", ") || "—"}
        {flow.liveCount === 0 && states.length > 0 && <span className="ml-1 text-xs text-base-content/60"><Text message="last observed" /></span>}
      </td>
    </>
  );
}

const FLAG_LABEL: Record<string, string> = {
  unsigned: "Unsigned",
  "suspicious-location": "Odd location",
  "raw-ip": "Raw IP",
  "unusual-port": "Unusual port",
  "mining-pool": "Mining pool",
  "dynamic-dns": "Dynamic DNS",
  tunnel: "Tunnel",
  "paste-site": "Paste/file drop",
  "generated-domain": "Random domain",
  "abused-tld": "Risky TLD",
};

const flagLabel = (code: string) => (code.startsWith("watch:") ? "Watchlist" : (FLAG_LABEL[code] ?? code));

const SEV_RANK: Record<Severity, number> = { info: 0, medium: 1, high: 2 };

/** One row per app with a medium/high finding in the chosen period, worst first. Watchlist hits are alerts, not suspicion. */
function SuspiciousApps({
  flows,
  since,
  onShow,
  onInvestigate,
  onAskAi,
}: {
  flows: Map<string, FlowEntry>;
  since: number;
  onShow: (app: string) => void;
  onInvestigate: (path: string) => void;
  onAskAi: (app: string) => void;
}) {
  const { language, t: ui } = useLanguage();
  const apps = useMemo(() => {
    const byApp = new Map<string, { app: string; exePath: string | null; worst: Severity; findings: Map<string, string>; hosts: Set<string>; lastSeen: number }>();
    for (const f of flows.values()) {
      if (f.lastSeen < since) continue;
      const serious = [...f.flags.values()].filter((x) => x.severity !== "info" && !x.code.startsWith("watch:"));
      if (serious.length === 0) continue;
      const row = byApp.get(f.app) ?? { app: f.app, exePath: f.exePath, worst: "medium" as Severity, findings: new Map<string, string>(), hosts: new Set<string>(), lastSeen: 0 };
      for (const x of serious) {
        row.findings.set(x.code, x.message);
        if (SEV_RANK[x.severity] > SEV_RANK[row.worst]) row.worst = x.severity;
      }
      row.hosts.add(f.hostLabel);
      row.exePath ??= f.exePath;
      row.lastSeen = Math.max(row.lastSeen, f.lastSeen);
      byApp.set(f.app, row);
    }
    return [...byApp.values()].sort((a, b) => SEV_RANK[b.worst] - SEV_RANK[a.worst] || b.findings.size - a.findings.size || b.lastSeen - a.lastSeen);
  }, [flows, since]);

  if (apps.length === 0) return null;
  return (
    <section className="card card-border bg-base-100 p-4 gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2><Text message="Suspicious apps" /></h2>
        <span className="text-base-content/60 text-xs">
          {ui("Apps with risky findings: {count}", { count: apps.length })}
        </span>
      </div>
      <table className="table table-sm">
        <thead>
          <tr>
            <th><Text message="App" /></th>
            <th><Text message="Risk" /></th>
            <th><Text message="Why" /></th>
            <th><Text message="Servers" /></th>
            <th><Text message="Last seen" /></th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {apps.map((a) => (
            <tr key={a.app}>
              <td className="whitespace-nowrap" title={a.exePath ?? undefined}>
                {a.app}
              </td>
              <td>
                <span className={sevBadge(a.worst)}>{a.worst === "high" ? ui("High risk") : ui("Worth a look")}</span>
              </td>
              <td className="space-x-1">
                {[...a.findings].map(([code, message]) => (
                  <span key={code} className="badge badge-sm badge-soft badge-info" title={message}>
                    {translateKnown(language, flagLabel(code))}
                  </span>
                ))}
              </td>
              <td className="text-xs truncate" title={[...a.hosts].join(", ")}>
                {[...a.hosts].slice(0, 2).join(", ")}
                {a.hosts.size > 2 && ` +${a.hosts.size - 2}`}
              </td>
              <td className="text-base-content/60 text-xs whitespace-nowrap">{new Date(a.lastSeen).toLocaleString(language)}</td>
              <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                <button className="link link-primary" onClick={() => onShow(a.app)}>
                  <Text message="Show" />
                </button>
                <button className="link link-primary" onClick={() => onAskAi(a.app)} title={ui("Ask the AI whether this app's flags are a real threat")}>
                  <Text message="Ask AI" />
                </button>
                {a.exePath && (
                  <button className="link link-primary" onClick={() => onInvestigate(a.exePath!)}>
                    <Text message="Investigate" />
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

/** Alert when any app reaches a site in a chosen category or matching your own words. */
function WatchlistCard({
  watchlist,
  dnsNamesKnown,
  siteNames,
  siteHits,
  historySources,
}: {
  watchlist: Watchlist;
  dnsNamesKnown: number | null;
  siteNames: SiteNames | null;
  siteHits: SiteHit[];
  historySources: HistorySource[];
}) {
  const { t: ui } = useLanguage();
  const [word, setWord] = useState("");
  const categories = Object.keys(WATCH_CATEGORIES) as WatchCategory[];
  const rules = categories.filter((c) => watchlist.categories[c]).length + watchlist.words.length;

  function addWord() {
    const w = word.trim().toLowerCase();
    if (w.length < 3 || watchlist.words.includes(w)) return;
    recorder.setWatchlist({ ...watchlist, words: [...watchlist.words, w] });
    setWord("");
  }

  return (
    <section className="card card-border bg-base-100 p-4 gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2><Text message="Watchlist" /></h2>
        <span className="text-base-content/60 text-xs">{rules ? `${rules} rule${rules > 1 ? "s" : ""} on` : "off"}</span>
      </div>
      <p className="text-base-content/60 text-xs">
        <Text message="The watchlist raises an alert when an app reaches a site in a selected category or whose name contains a watched word. Adult sites are matched against about 54,000 domains. Matching runs on this computer." />
      </p>
      <div className="flex flex-wrap items-center gap-3">
        {categories.map((c) => (
          <label key={c} className="label cursor-pointer gap-2 text-sm text-base-content">
            <input className="checkbox checkbox-sm"
              type="checkbox"
              checked={watchlist.categories[c]}
              onChange={(e) => recorder.setWatchlist({ ...watchlist, categories: { ...watchlist.categories, [c]: e.target.checked } })}
            />{" "}
            <Text message={c === "adult" ? "Adult sites" : "Gambling"} />
          </label>
        ))}
        <form
          className="join min-w-64 flex-1"
          onSubmit={(e) => {
            e.preventDefault();
            addWord();
          }}
        >
          <input className="input input-sm join-item grow" type="text" placeholder={ui("Add a word or domain, e.g. tiktok")} value={word} onChange={(e) => setWord(e.target.value)} aria-label={ui("Word or domain to watch")} />
          <button className="btn btn-sm join-item" type="submit" disabled={word.trim().length < 3}>
            <Text message="Add" />
          </button>
        </form>
      </div>
      {watchlist.words.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {watchlist.words.map((w) => (
            <span key={w} className="btn btn-sm rounded-full btn-active">
              {w}{" "}
              <button className="link link-primary" aria-label={`Remove ${w}`} onClick={() => recorder.setWatchlist({ ...watchlist, words: watchlist.words.filter((x) => x !== w) })}>
                ×
              </button>
            </span>
          ))}
        </div>
      )}
      {rules > 0 && <SiteSources siteNames={siteNames} dnsNamesKnown={dnsNamesKnown} historySources={historySources} />}
      {rules > 0 && <SiteHitList hits={siteHits} />}
    </section>
  );
}

/** Where the watchlist's site names come from, and how to get more of them. */
function SiteSources({ siteNames, dnsNamesKnown, historySources }: { siteNames: SiteNames | null; dnsNamesKnown: number | null; historySources: HistorySource[] }) {
  const { t: ui } = useLanguage();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const watcher = siteNames?.watcher ?? null;
  const running = siteNames?.source === "watcher";

  async function toggle() {
    setBusy(true);
    setError(null);
    try {
      await (running ? stopSiteWatch() : startSiteWatch());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-3 md:grid-cols-2">
      <div className="rounded-box border border-base-300 p-3 flex flex-col gap-2">
        <div className="text-sm font-medium"><Text message="Connections" /></div>
        {siteNames?.source === "dnsCache" && (
          <p className="text-base-content/60 text-xs">
            {dnsNamesKnown ? `${dnsNamesKnown} site names learned from Windows' DNS cache.` : ui("Windows' DNS cache is empty right now (a security client like Netskope may resolve names itself), so connections can't be matched.")}
          </p>
        )}
        {siteNames?.watcherAvailable && (
          <>
            <p className="text-base-content/60 text-xs">
              {running
                ? `Learning site names on ${watcher?.interface ?? "the network"}: ${watcher?.namesLearned ?? 0} so far. Covers every app, private windows included, except lookups made over encrypted DNS (iCloud Private Relay, secure DNS in browsers).`
                : ui("macOS doesn't let apps read which sites others look up. Turn this on to learn site names from DNS answers and connection handshakes (never page content). It asks for your password and stops when you quit.")}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <button className={`btn btn-sm ${running ? "" : "btn-primary"}`} onClick={toggle} disabled={busy}>
                {busy && <span className="loading loading-spinner loading-xs" />}
                {running ? ui("Stop") : ui("Learn site names")}
              </button>
              {running && <span className="badge badge-sm badge-soft badge-success"><Text message="On" /></span>}
            </div>
            {(error || (!running && watcher?.error)) && <div className="text-error text-xs"><ErrorDetails error={error ?? watcher?.error} /></div>}
          </>
        )}
        {siteNames && siteNames.source === "none" && !siteNames.watcherAvailable && (
          <p className="text-base-content/60 text-xs"><Text message="Site names for connections aren't available on this system." /></p>
        )}
      </div>
      <div className="rounded-box border border-base-300 p-3 flex flex-col gap-2">
        <div className="text-sm font-medium"><Text message="Browser history" /></div>
        <p className="text-base-content/60 text-xs"><Text message="Checked every minute for sites matching the watchlist (site name and time only). Private and incognito windows aren't recorded by browsers." /></p>
        {historySources.length === 0 ? (
          <p className="text-base-content/60 text-xs"><Text message="Looking for browsers…" /></p>
        ) : (
          <ul className="flex flex-col gap-1 text-xs">
            {historySources.map((s) => (
              <li key={s.browser} className="flex flex-wrap items-center gap-2">
                <span className={`badge badge-sm badge-soft ${s.status === "ok" ? "badge-success" : s.status === "needsAccess" ? "badge-warning" : "badge-error"}`}>{s.browser}</span>
                {s.status === "ok" ? (
                  <span className="text-base-content/60">read</span>
                ) : (
                  <span className="text-base-content/60">{s.detail}</span>
                )}
                {s.status === "needsAccess" && (
                  <button className="btn btn-xs" onClick={() => openPrivacyPane("full-disk-access").catch(() => {})}>
                    <Text message="Open Full Disk Access" />
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function SiteHitList({ hits }: { hits: SiteHit[] }) {
  const { language } = useLanguage();
  if (!hits.length) return <p className="text-base-content/60 text-xs"><Text message="No matches yet." /></p>;
  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center justify-between">
        <div className="text-sm font-medium"><Text message="Recent matches" /></div>
        <button className="btn btn-ghost btn-xs" onClick={recorder.clearSiteHits}>
          <Text message="Clear" />
        </button>
      </div>
      <div className="overflow-x-auto max-h-72">
        <table className="table table-sm">
          <thead>
            <tr>
              <th><Text message="When" /></th>
              <th><Text message="Site" /></th>
              <th><Text message="Rule" /></th>
              <th><Text message="Where" /></th>
            </tr>
          </thead>
          <tbody>
            {hits.slice(0, 100).map((h) => (
              <tr key={h.id}>
                <td className="whitespace-nowrap text-base-content/60">{new Date(h.at).toLocaleString(language)}</td>
                <td className="font-medium">{h.host}</td>
                <td>
                  <span className="badge badge-sm badge-soft badge-error">{h.label}</span>
                </td>
                <td className="text-base-content/60">
                  {h.where} <span className="text-xs">({h.via === "history" ? "history" : "connection"})</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function formatSeen(f: FlowEntry): string {
  if (f.liveCount > 0) return "open now";
  const seconds = Math.round((Date.now() - f.lastSeen) / 1000);
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 24 * 3600) return new Date(f.lastSeen).toLocaleTimeString();
  return new Date(f.lastSeen).toLocaleString();
}

function rangeStart(range: Range, sessionStart: number): number {
  if (range === "session") return sessionStart;
  const r = RANGES.find((x) => x.id === range);
  return r && "ms" in r ? Date.now() - r.ms : 0;
}

const ALERT_LABEL: Record<Severity, Message> = { high: "High risk", medium: "Worth a look", info: "New" };

function AlertsCard({ alerts, onShow, onInvestigate }: { alerts: NetAlert[]; onShow: (a: NetAlert) => void; onInvestigate: (path: string) => void }) {
  const { language, t: ui } = useLanguage();
  const [expanded, setExpanded] = useState(false);
  const [permission, setPermission] = useState(() => ("Notification" in window ? Notification.permission : "unsupported"));
  if (alerts.length === 0) return null;
  const unread = alerts.filter((a) => !a.read).length;
  const shown = expanded ? alerts : alerts.slice(0, 5);

  return (
    <section className={`card card-border bg-base-100 p-4 gap-3 ${unread ? "bg-error/10" : ""}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2>
          <Text message="Alerts" /> {unread > 0 && <span className="badge badge-sm badge-soft badge-error">{unread} new</span>}
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          {permission === "default" && (
            <button className="link link-primary" onClick={() => Notification.requestPermission().then(setPermission)}>
              <Text message="Enable desktop notifications" />
            </button>
          )}
          {unread > 0 && (
            <button className="link link-primary" onClick={recorder.markAllRead}>
              <Text message="Mark all read" />
            </button>
          )}
          <button className="link link-primary" onClick={recorder.clearAlerts}>
            <Text message="Clear alerts" />
          </button>
        </div>
      </div>
      <ul className="list -mx-4 -mb-4">
        {shown.map((a) => (
          <li key={a.id} className={`list-row items-center ${a.read ? "opacity-50" : ""}`}>
            <span className={sevBadge(a.severity)}>{ui(ALERT_LABEL[a.severity])}</span>
            <span className="text-base-content/60 text-xs whitespace-nowrap">{new Date(a.at).toLocaleString(language)}</span>
            <span className="min-w-0 text-sm">
              <strong>{a.app}</strong> → {a.host}{a.code === "new-app" ? <>{" · "}<Text message="Went online for the first time since recording began" /></> : <TechnicalDetails detail={a.message} />}
            </span>
            <span className="flex gap-2 text-xs">
              <button className="link link-primary" onClick={() => onShow(a)}>
                <Text message="Show" />
              </button>
              {a.exePath && (
                <button className="link link-primary" onClick={() => onInvestigate(a.exePath!)}>
                  <Text message="Investigate" />
                </button>
              )}
            </span>
          </li>
        ))}
      </ul>
      {alerts.length > 5 && (
        <button className="link link-primary" onClick={() => setExpanded((v) => !v)}>
          {expanded ? ui("Show fewer") : `Show all ${alerts.length}`}
        </button>
      )}
    </section>
  );
}

const ROW = 30;
const NODE_WIDTH = 230;
const WIDTH = 960;
const MAX_LABEL = 30;

function truncate(text: string, max = MAX_LABEL) {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function FlowGraphView({ graph, selection, onSelect }: { graph: FlowGraph; selection: Selection; onSelect: (s: Selection) => void }) {
  const { t: ui } = useLanguage();
  const [hover, setHover] = useState<Selection>(null);
  const focus = hover ?? selection;

  const rows = Math.max(graph.apps.length, graph.hosts.length);
  const height = rows * ROW + 16;
  const yOf = (index: number, count: number) => 8 + (height - 16 - count * ROW) / 2 + index * ROW + ROW / 2;
  const appY = new Map(graph.apps.map((a, i) => [a.id, yOf(i, graph.apps.length)]));
  const hostY = new Map(graph.hosts.map((h, i) => [h.id, yOf(i, graph.hosts.length)]));

  const touches = (from: string, to: string) => !focus || (focus.kind === "app" ? from === focus.id : to === focus.id);
  const nodeActive = (kind: "app" | "host", id: string) =>
    !focus ||
    (focus.kind === kind
      ? focus.id === id
      : graph.edges.some((e) => (kind === "app" ? e.from === id && e.to === focus.id : e.to === id && e.from === focus.id)));

  const x1 = NODE_WIDTH;
  const x2 = WIDTH - NODE_WIDTH;
  const mid = (x1 + x2) / 2;

  return (
    <div className="flow-graph">
      <svg viewBox={`0 0 ${WIDTH} ${height}`} role="img" aria-label={ui("Map of apps and the servers they connect to")}>
        <g>
          {graph.edges
            // Draw the highlighted and risky edges last so they sit on top.
            .slice()
            .sort((a, b) => Number(touches(a.from, a.to)) - Number(touches(b.from, b.to)) || sevRank(a.severity) - sevRank(b.severity))
            .map((e) => {
              const ya = appY.get(e.from)!;
              const yb = hostY.get(e.to)!;
              const on = touches(e.from, e.to);
              return (
                <path
                  key={`${e.from}→${e.to}`}
                  d={`M${x1},${ya} C${mid},${ya} ${mid},${yb} ${x2},${yb}`}
                  className={`edge ${toneOf(e.severity)} ${e.live ? "" : "past"} ${on ? "" : "faded"}`}
                  strokeWidth={Math.min(7, 1.3 + Math.log2(e.weight) * 1.3)}
                >
                  <title>{`${e.from} → ${graph.hosts.find((h) => h.id === e.to)?.label} (${e.weight} connection${e.weight === 1 ? "" : "s"})`}</title>
                </path>
              );
            })}
        </g>
        {graph.apps.map((a) => (
          <g
            key={a.id}
            className={`node app ${toneOf(a.severity)} ${nodeActive("app", a.id) ? "" : "faded"} ${selection?.kind === "app" && selection.id === a.id ? "selected" : ""}`}
            transform={`translate(0, ${appY.get(a.id)! - 11})`}
            onClick={() => onSelect({ kind: "app", id: a.id })}
            onMouseEnter={() => setHover({ kind: "app", id: a.id })}
            onMouseLeave={() => setHover(null)}
          >
            <title>{a.detail || a.label}</title>
            <rect width={NODE_WIDTH - 8} height={22} rx={6} />
            <circle cx={12} cy={11} r={4} className={a.live ? "live" : "idle"} />
            <text x={24} y={15}>
              {truncate(a.label, 26)}
            </text>
            <text x={NODE_WIDTH - 16} y={15} textAnchor="end" className="count">
              {a.weight}
            </text>
          </g>
        ))}
        {graph.hosts.map((h) => (
          <g
            key={h.id}
            className={`node host ${toneOf(h.severity)} ${nodeActive("host", h.id) ? "" : "faded"} ${selection?.kind === "host" && selection.id === h.id ? "selected" : ""}`}
            transform={`translate(${x2 + 8}, ${hostY.get(h.id)! - 11})`}
            onClick={() => onSelect({ kind: "host", id: h.id })}
            onMouseEnter={() => setHover({ kind: "host", id: h.id })}
            onMouseLeave={() => setHover(null)}
          >
            <title>{h.detail || h.label}</title>
            <rect width={NODE_WIDTH - 8} height={22} rx={6} />
            <text x={10} y={15}>
              {truncate(h.label, 28)}
            </text>
          </g>
        ))}
      </svg>
      {(graph.hiddenApps > 0 || graph.hiddenHosts > 0) && (
        <p className="text-base-content/60 text-xs">
          <Text message="Showing the busiest and most suspicious nodes. Use the filter to narrow down." />
          {graph.hiddenApps > 0 && " · " + ui("Other apps: {count}", { count: graph.hiddenApps })}
          {graph.hiddenHosts > 0 && " · " + ui("Other servers: {count}", { count: graph.hiddenHosts })}
        </p>
      )}
    </div>
  );
}

function sevRank(s: Severity | null) {
  return s === "high" ? 3 : s === "medium" ? 2 : s === "info" ? 1 : 0;
}

function toneOf(s: Severity | null) {
  return s === "high" ? "high" : s === "medium" ? "medium" : "normal";
}

function Listeners({ listeners }: { listeners: ListenerView[] }) {
  const exposed = listeners.filter((l) => l.allInterfaces);
  return (
    <details className="collapse collapse-arrow card-border bg-base-100">
      <summary className="collapse-title flex flex-wrap items-baseline gap-2">
        <h2><Text message="Local ports" /></h2>
        <span className="text-base-content/60 text-xs">
          {exposed.length} bound to all interfaces, {listeners.length - exposed.length} <Text message="bound to specific addresses" />
        </span>
      </summary>
      <div className="collapse-content overflow-x-auto">
      <table className="table table-sm">
        <thead>
          <tr>
            <th><Text message="Port" /></th>
            <th><Text message="Protocol" /></th>
            <th><Text message="State" /></th>
            <th><Text message="Address" /></th>
            <th><Text message="App" /></th>
          </tr>
        </thead>
        <tbody>
          {listeners.map((l) => (
            <tr key={`${l.protocol}|${l.address}|${l.port}|${l.pid}`}>
              <td className="whitespace-nowrap">
                {l.port}
                {l.service && <span className="text-base-content/60 text-xs"> {l.service}</span>}
              </td>
              <td>{l.protocol}</td>
              <td className="whitespace-nowrap">{socketStateLabel(l.protocol, l.state) ?? "—"}</td>
              <td className="whitespace-nowrap">
                {l.address}
                {l.allInterfaces && <span className="badge badge-sm badge-soft badge-warning"><Text message="all interfaces" /></span>}
              </td>
              <td title={l.exePath ?? undefined}>
                {l.processName} <span className="text-base-content/60 text-xs">PID {l.pid}</span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </details>
  );
}

const rate = (bytesPerSec: number | null) => (bytesPerSec === null ? "–" : `${formatBytes(bytesPerSec)}/s`);

/** VMs on a shared network: the Mac's kernel forwards their traffic, so it has no app and isn't in the map. */
function VirtualMachines({ vms }: { vms: VmTraffic[] }) {
  return (
    <section className="card card-border bg-base-100 p-4 gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2><Text message="Virtual machines" /></h2>
        <span className="text-base-content/60 text-xs"><Text message="shared network · live volume only" /></span>
      </div>
      <div className="overflow-x-auto">
        <table className="table table-sm">
          <thead>
            <tr>
              <th><Text message="Machine" /></th>
              <th><Text message="Address" /></th>
              <th><Text message="Download" /></th>
              <th><Text message="Upload" /></th>
              <th><Text message="Since it started" /></th>
            </tr>
          </thead>
          <tbody>
            {vms.map((vm) => (
              <tr key={`${vm.interface}|${vm.mac}`}>
                <td>
                  <div className="font-medium">{vm.name}</div>
                  <div className="text-base-content/60 text-xs">
                    {[vm.app, vm.hostname !== vm.name ? vm.hostname : null, vm.interface].filter(Boolean).join(" · ")}
                  </div>
                </td>
                <td className="font-mono whitespace-nowrap">{vm.ip ?? "–"}</td>
                <td className="whitespace-nowrap">{rate(vm.rxPerSec)}</td>
                <td className="whitespace-nowrap">{rate(vm.txPerSec)}</td>
                <td className="whitespace-nowrap text-base-content/60">
                  ↓ {formatBytes(vm.rxBytes)} · ↑ {formatBytes(vm.txBytes)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="text-base-content/60 text-xs">
        <Text message="This Mac forwards virtual machine traffic itself. To see which sites a virtual machine visits, run a recording on the Privacy tab." />
      </p>
    </section>
  );
}
