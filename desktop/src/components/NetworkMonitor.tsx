import { useMemo, useState } from "react";
import { confirmAction, ListenerView, Severity } from "../lib/tauri";
import { buildGraph, FlowEntry, FlowGraph, maxSeverity } from "../lib/network";
import { NetAlert, recorder, useRecorder } from "../lib/recorder";
import InvestigatePanel from "./InvestigatePanel";
import SearchField, { SearchEmptyNotice } from "./SearchField";
import { matchesSearch, searchExcludesEveryEntry } from "../lib/search";

type Selection = { kind: "app" | "host"; id: string } | null;

const RANGES = [
  { id: "session", label: "This session" },
  { id: "day", label: "Last 24 h", ms: 24 * 3600_000 },
  { id: "week", label: "Last 7 days", ms: 7 * 24 * 3600_000 },
  { id: "all", label: "All history" },
] as const;
type Range = (typeof RANGES)[number]["id"];

export default function NetworkMonitor() {
  const { flows, latest, error, paused, alerts, sessionStart, historyStart } = useRecorder();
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
        matchesSearch(search, f.app, f.hostLabel, ...f.hostNames, ...f.addresses, f.remotePort, f.signature?.signer),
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
    if (!(await confirmAction("Delete all recorded network history on this PC? Alerts are kept.", "Clear history"))) return;
    recorder.clearHistory();
    setSelection(null);
  }

  function showAlert(a: NetAlert) {
    setSearch(a.app);
    setSelection({ kind: "app", id: a.app });
    setRange("all");
  }

  if (latest && !latest.supported) {
    return (
      <div className="panel">
        <h1>Network</h1>
        <div className="card">{latest.error ?? "Network monitoring is not available on this platform."}</div>
      </div>
    );
  }

  return (
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>Network</h1>
          <p className="muted">
            Which app is talking to which server. Recording in the background on every tab, sampled every 3s; history kept 30 days
            (since {new Date(historyStart).toLocaleString()}){latest ? ` · ${latest.dnsNamesKnown} DNS names learned` : ""}.
          </p>
        </div>
        <div className="button-row">
          <select value={range} onChange={(e) => setRange(e.target.value as Range)} aria-label="Time range">
            {RANGES.map((r) => (
              <option key={r.id} value={r.id}>
                {r.label}
              </option>
            ))}
          </select>
          <button onClick={() => recorder.setPaused(!paused)}>{paused ? "Resume" : "Pause"}</button>
          <button onClick={clearHistory}>Clear history</button>
        </div>
      </header>

      <AlertsCard alerts={alerts} onShow={showAlert} onInvestigate={setInvestigating} />

      {error && <div className="error">{error}</div>}

      <div className="stat-grid four">
        <div className="stat card">
          <span className="stat-label">Apps online</span>
          <span className="stat-value">{stats.apps}</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Remote hosts</span>
          <span className="stat-value">{stats.hosts}</span>
        </div>
        <div className={`stat card ${stats.flagged ? "stat-alert" : ""}`}>
          <span className="stat-label">Flagged connections</span>
          <span className="stat-value">{stats.flagged}</span>
          <span className="muted small">{stats.flagged ? `from ${stats.flaggedApps} app(s)` : "nothing suspicious so far"}</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Open ports</span>
          <span className="stat-value">{latest?.listeners.filter((l) => l.allInterfaces).length ?? "–"}</span>
          <span className="muted small">listening on all interfaces</span>
        </div>
      </div>

      <section className="card">
        <div className="card-header wrap">
          <h2>App → server map</h2>
          <div className="filter-row">
            <SearchField placeholder="Filter app, host, IP, port" value={search} onChange={setSearch} />
            <label className="check">
              <input type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} /> Flagged only
            </label>
            <label className="check">
              <input type="checkbox" checked={liveOnly} onChange={(e) => setLiveOnly(e.target.checked)} /> Open now
            </label>
            <label className="check">
              <input type="checkbox" checked={includeLocal} onChange={(e) => setIncludeLocal(e.target.checked)} /> Include local network
            </label>
          </div>
        </div>
        {searchExcludesEveryEntry(search, scoped.length, visible.length) ? (
          <SearchEmptyNotice onClear={() => setSearch("")} />
        ) : graph.edges.length === 0 ? (
          <p className="muted">{latest ? "No connections match these filters yet." : "Collecting connections…"}</p>
        ) : (
          <FlowGraphView graph={graph} selection={selection} onSelect={toggleSelection} />
        )}
        <div className="legend muted small">
          <span>
            <i className="swatch high" /> high risk
          </span>
          <span>
            <i className="swatch medium" /> worth a look
          </span>
          <span>
            <i className="swatch normal" /> normal
          </span>
          <span>solid = open now, dashed = seen earlier</span>
          <span>Click an app or server to filter the list.</span>
        </div>
      </section>

      <section className="card">
        <div className="card-header">
          <h2>
            Connections{selection ? ` — ${selection.kind === "app" ? selection.id : graph.hosts.find((h) => h.id === selection.id)?.label ?? ""}` : ""}
          </h2>
          {selection && (
            <div className="button-row">
              {selectedExe && <button onClick={() => setInvestigating(selectedExe)}>Investigate {selection.id}…</button>}
              <button className="link" onClick={() => setSelection(null)}>
                Show all
              </button>
            </div>
          )}
        </div>
        <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>App</th>
              <th>Server</th>
              <th>Port</th>
              <th>Publisher</th>
              <th>Seen</th>
              <th>Findings</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {tableRows.slice(0, 300).map((f) => (
              <tr key={f.key}>
                <td className="nowrap" title={f.exePath ?? undefined}>
                  <span className={`live-dot ${f.liveCount > 0 ? "on" : ""}`} title={f.liveCount > 0 ? `${f.liveCount} open now` : "closed"} />
                  {f.app}
                </td>
                <td className="ellipsis server-cell" title={[...f.hostNames, ...f.addresses].join("\n")}>
                  {[...f.hostNames][0] ?? f.hostLabel}
                  {f.hostNames.size > 0 && <span className="muted small"> {[...f.addresses][0]}</span>}
                </td>
                <td className="nowrap">
                  {f.remotePort}
                  {f.service && <span className="muted small"> {f.service}</span>}
                </td>
                <td className="nowrap">
                  {f.signature ? (
                    f.signature.status === "Valid" ? (
                      f.signature.signer ?? "Signed"
                    ) : (
                      <span className="text-fail">{f.signature.status === "NotSigned" ? "Unsigned" : f.signature.status}</span>
                    )
                  ) : (
                    <span className="muted">—</span>
                  )}
                </td>
                <td className="muted small nowrap">{formatSeen(f)}</td>
                <td className="findings">
                  {[...f.flags.values()].map((flag) => (
                    <span key={flag.code} className={`badge sev-${flag.severity}`} title={flag.message}>
                      {FLAG_LABEL[flag.code] ?? flag.code}
                    </span>
                  ))}
                </td>
                <td className="row-actions">
                  {f.exePath && (
                    <button className="link" onClick={() => setInvestigating(f.exePath)}>
                      Investigate
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
        {tableRows.length === 0 && <p className="muted">Nothing to show.</p>}
        <p className="muted small">
          Connections are sampled, so calls shorter than a few seconds may be missed. Host names come from the Windows DNS cache: an IP with no
          name means the app connected without a normal DNS lookup.
        </p>
      </section>

      {latest && latest.listeners.length > 0 && <Listeners listeners={latest.listeners} />}
      {investigating && <InvestigatePanel path={investigating} onClose={() => setInvestigating(null)} />}
    </div>
  );
}

const FLAG_LABEL: Record<string, string> = {
  unsigned: "Unsigned",
  "suspicious-location": "Odd location",
  "raw-ip": "Raw IP",
  "unusual-port": "Unusual port",
};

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

const ALERT_LABEL: Record<Severity, string> = { high: "High risk", medium: "Worth a look", info: "New" };

function AlertsCard({ alerts, onShow, onInvestigate }: { alerts: NetAlert[]; onShow: (a: NetAlert) => void; onInvestigate: (path: string) => void }) {
  const [expanded, setExpanded] = useState(false);
  const [permission, setPermission] = useState(() => ("Notification" in window ? Notification.permission : "unsupported"));
  if (alerts.length === 0) return null;
  const unread = alerts.filter((a) => !a.read).length;
  const shown = expanded ? alerts : alerts.slice(0, 5);

  return (
    <section className={`card ${unread ? "stat-alert" : ""}`}>
      <div className="card-header wrap">
        <h2>
          Alerts {unread > 0 && <span className="badge sev-high">{unread} new</span>}
        </h2>
        <div className="button-row">
          {permission === "default" && (
            <button className="link" onClick={() => Notification.requestPermission().then(setPermission)}>
              Enable desktop notifications
            </button>
          )}
          {unread > 0 && (
            <button className="link" onClick={recorder.markAllRead}>
              Mark all read
            </button>
          )}
          <button className="link" onClick={recorder.clearAlerts}>
            Clear alerts
          </button>
        </div>
      </div>
      <ul className="alert-list">
        {shown.map((a) => (
          <li key={a.id} className={a.read ? "dimmed" : ""}>
            <span className={`badge sev-${a.severity}`}>{ALERT_LABEL[a.severity]}</span>
            <span className="muted small nowrap">{new Date(a.at).toLocaleString()}</span>
            <span className="alert-text">
              <strong>{a.app}</strong> → {a.host}: {a.message}
            </span>
            <span className="alert-actions">
              <button className="link" onClick={() => onShow(a)}>
                Show
              </button>
              {a.exePath && (
                <button className="link" onClick={() => onInvestigate(a.exePath!)}>
                  Investigate
                </button>
              )}
            </span>
          </li>
        ))}
      </ul>
      {alerts.length > 5 && (
        <button className="link" onClick={() => setExpanded((v) => !v)}>
          {expanded ? "Show fewer" : `Show all ${alerts.length}`}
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
      <svg viewBox={`0 0 ${WIDTH} ${height}`} role="img" aria-label="Map of apps and the servers they connect to">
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
        <p className="muted small">
          Showing the busiest and most suspicious nodes
          {graph.hiddenApps > 0 && ` · ${graph.hiddenApps} more app(s)`}
          {graph.hiddenHosts > 0 && ` · ${graph.hiddenHosts} more server(s)`}. Use the filter to narrow down.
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
    <details className="card">
      <summary>
        <h2 className="inline">Listening ports</h2>{" "}
        <span className="muted small">
          {exposed.length} reachable from the network, {listeners.length - exposed.length} local only
        </span>
      </summary>
      <table>
        <thead>
          <tr>
            <th>Port</th>
            <th>Protocol</th>
            <th>Address</th>
            <th>App</th>
          </tr>
        </thead>
        <tbody>
          {listeners.map((l) => (
            <tr key={`${l.protocol}|${l.address}|${l.port}|${l.pid}`}>
              <td className="nowrap">
                {l.port}
                {l.service && <span className="muted small"> {l.service}</span>}
              </td>
              <td>{l.protocol}</td>
              <td className="nowrap">
                {l.address}
                {l.allInterfaces && <span className="badge sev-medium">all interfaces</span>}
              </td>
              <td title={l.exePath ?? undefined}>
                {l.processName} <span className="muted small">PID {l.pid}</span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}
