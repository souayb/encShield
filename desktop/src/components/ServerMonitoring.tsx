import { FormEvent, useCallback, useMemo, useState } from "react";
import { fleetPortKey, FleetHubSetupResult, FleetServer, FleetSource, queryFleet, savedFleetPort, setupFleetHub } from "../lib/fleet";
import { formatBytes, formatDuration, hostOs } from "../lib/format";
import { isDesktop } from "../lib/tauri";
import { useFleetReading } from "../lib/useFleetReading";
import FleetExplain from "./FleetExplain";
import FleetFeedback from "./FleetFeedback";
import FleetMetrics from "./FleetMetrics";
import FleetSecurity from "./FleetSecurity";
import FleetSetup from "./FleetSetup";
import { Logs, Traces } from "./FleetViews";
import "./ServerMonitoring.css";

const ranges = [[15, "15 min"], [60, "1 hour"], [360, "6 hours"], [1440, "24 hours"]] as const;
const views = ["Charts", "Logs", "Alerts", "Security", "Traces"] as const;
type View = (typeof views)[number];

function validPort(port: number) {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

export default function ServerMonitoring({ active, onAiSettings, onAlertConfiguration }: {
  active: boolean; onAiSettings: () => void; onAlertConfiguration: () => void;
}) {
  const [demo, setDemo] = useState(false);
  const [port, setPort] = useState(savedFleetPort);
  const [portDraft, setPortDraft] = useState(() => String(port));
  const source = useMemo(() => ({ demo, port }), [demo, port]);

  function changePort(event: FormEvent) {
    event.preventDefault();
    const next = Number(portDraft);
    if (!validPort(next)) return;
    setPort(next);
    setPortDraft(String(next));
    try { localStorage.setItem(fleetPortKey, String(next)); } catch { /* Session-only setting. */ }
  }

  return <div className="fleet-page">
    <header className="fleet-top">
      <h1>Server Monitoring</h1>
      <details className="fleet-settings">
        <summary>{demo ? "Demo data" : "Connection"}</summary>
        <div className="fleet-settings-content">
          <label>Data source <select value={demo ? "demo" : "live"} onChange={(event) => setDemo(event.target.value === "demo")}>
            <option value="live">Live</option>
            <option value="demo">Demo</option>
          </select></label>
          {isDesktop && !demo && <form className="fleet-toolbar" onSubmit={changePort}>
            <label>API port <input type="number" min={1} max={65535} step={1} required value={portDraft} onChange={(event) => setPortDraft(event.target.value)} /></label>
            <button type="submit">Apply</button>
          </form>}
        </div>
      </details>
    </header>
    {demo && <p className="fleet-demo-note">Demo data · Readings are simulated.</p>}
    <Dashboard key={`${demo}:${port}`} {...{source, active, onAiSettings, onAlertConfiguration}} />
  </div>;
}

function Dashboard({ source, active, onAiSettings, onAlertConfiguration }: {
  source: FleetSource; active: boolean; onAiSettings: () => void; onAlertConfiguration: () => void;
}) {
  const [selected, setSelected] = useState("");
  const [view, setView] = useState<View>(() => {
    const panel = new URLSearchParams(window.location.search).get("panel");
    if (panel === "security" || panel === "wazuh") return "Security";
    return "Charts";
  });
  const [minutes, setMinutes] = useState(15);
  const [end, setEnd] = useState<number>();
  const [dateDraft, setDateDraft] = useState("");
  const [interval, setInterval] = useState(15_000);
  const [refresh, setRefresh] = useState(0);
  const [setup, setSetup] = useState<{ existing?: FleetServer }>();
  const [hubSetupBusy, setHubSetupBusy] = useState(false);
  const [hubSetupResult, setHubSetupResult] = useState<FleetHubSetupResult>();
  const inventory = useFleetReading(useCallback(() => queryFleet(source, { kind: "servers" }), [source]), active, refresh, interval);
  const alerts = useFleetReading(useCallback(() => queryFleet(source, { kind: "alerts" }), [source]), active, refresh, interval);
  const config = useFleetReading(useCallback(() => queryFleet(source, { kind: "config" }), [source]), active, refresh, 15_000);
  const hubNeedsSetup = hostOs === "windows" && (!!config.error || (!!config.data && config.data.enrollmentEnabled !== true));
  const servers = inventory.data ?? [];
  const server = servers.find((item) => item.id === selected) ?? servers[0];
  const serverAlerts = alerts.data?.alerts.filter((alert) => alert.labels.instance === server?.id);
  const firing = serverAlerts?.filter((alert) => alert.state === "firing").length;
  const online = servers.filter((item) => item.online).length;
  const historyInterval = end === undefined ? interval : 0;

  function setHistoricalEnd(event: FormEvent) {
    event.preventDefault();
    const at = new Date(dateDraft).getTime();
    if (Number.isFinite(at)) setEnd(Math.floor(Math.min(at, Date.now()) / 1000));
  }

  async function startHub() {
    if (hubSetupBusy) return;
    setHubSetupBusy(true);
    setHubSetupResult(undefined);
    try {
      const result = await setupFleetHub(source);
      setHubSetupResult(result);
      if (result.ready) setRefresh((current) => current + 1);
    } catch (failure) {
      setHubSetupResult({ ready: false, message: failure instanceof Error ? failure.message : String(failure) });
    } finally {
      setHubSetupBusy(false);
    }
  }

  return <>
    {!source.demo && <div className="fleet-toolbar" aria-label="Server setup actions">
      <button onClick={() => setSetup({})} disabled={!!setup}>Add server</button>
      {server && <button onClick={() => setSetup({ existing: server })} disabled={!!setup}>
        {hostOs === "windows" ? "Edit selected server" : "Set up selected server"}
      </button>}
      {(hubNeedsSetup || hubSetupBusy) && <button className="fleet-primary" onClick={() => void startHub()} disabled={hubSetupBusy}>
        {hubSetupBusy ? "Setting up local hub…" : "Set up local hub"}
      </button>}
      {hubNeedsSetup && !hubSetupBusy && !hubSetupResult && <span className="muted small">Fleet Monitor needs a local hub to save servers and receive agent data.</span>}
    </div>}
    {hubSetupBusy && <div role="status" className="muted small">Starting the Fleet API, metrics, and logs in Docker Desktop. First-time setup can take several minutes.</div>}
    {hubSetupResult && <div className="fleet-server-report">
      <p role={hubSetupResult.ready ? "status" : "alert"} className={hubSetupResult.ready ? "fleet-good" : "fleet-warn"}>{hubSetupResult.message}</p>
      {hubSetupResult.detail && <details><summary>Technical details</summary><pre>{hubSetupResult.detail}</pre></details>}
    </div>}
    {setup && <FleetSetup source={source} existing={setup.existing} wazuhEnabled={!!config.data?.wazuhEnabled}
      onClose={() => setSetup(undefined)} onRegistered={(id) => { setSelected(id); setRefresh((current) => current + 1); }} />}
      <div className="fleet-controls">
        <label>Server <select value={server?.id ?? ""} onChange={(event) => setSelected(event.target.value)} disabled={!servers.length}>
          {!servers.length && <option value="">No servers</option>}
          {servers.map((item) => <option value={item.id} key={item.id}>{item.name}{item.telemetry_available === false ? " · Metrics unavailable" : item.online ? "" : " · Not reporting"}</option>)}
        </select></label>
        <div className="fleet-toolbar">
          <label>Window <select value={minutes} onChange={(event) => setMinutes(Number(event.target.value))}>
            {ranges.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select></label>
          <label>Refresh <select value={interval} onChange={(event) => setInterval(Number(event.target.value))}>
            <option value={15000}>15 sec</option>
            <option value={30000}>30 sec</option>
            <option value={60000}>1 min</option>
            <option value={0}>Paused</option>
          </select></label>
          <button onClick={() => setRefresh((value) => value + 1)}>Refresh now</button>
          <details className="fleet-settings">
            <summary>{end === undefined ? "Time…" : "Historical window"}</summary>
            <form className="fleet-settings-content fleet-toolbar" onSubmit={setHistoricalEnd}>
              <label>Window ends <input required type="datetime-local" value={dateDraft} onChange={(event) => setDateDraft(event.target.value)} /></label>
              <button type="submit">Apply</button>
              {end !== undefined && <button type="button" onClick={() => setEnd(undefined)}>Follow live</button>}
            </form>
          </details>
        </div>
      </div>
      <FleetFeedback reading={inventory} />
      {inventory.data?.length === 0 && <p className="muted">No servers are registered in the hub inventory.</p>}
      {server && view !== "Security" && <StatusStrip server={server} firing={firing} stale={!!inventory.error} />}
    <div className="fleet-controls fleet-section-tabs">
      <div className="fleet-segments" role="group" aria-label="Monitoring views">
        {views.map((name) => <button key={name} aria-pressed={view === name} onClick={() => setView(name)}>
          {name}{name === "Alerts" && serverAlerts?.length ? ` (${serverAlerts.length})` : ""}
        </button>)}
      </div>
      <span className="muted small">{end === undefined ? interval ? "Rolling window" : "Refresh paused" : `Window ends ${new Date(end * 1000).toLocaleString()}`}
        {servers.length > 0 && (servers[0].telemetry_available === false ? " · Metrics unavailable" : ` · ${online}/${servers.length} reporting`)}</span>
    </div>
    {server && view === "Charts" && <FleetMetrics
      key={server.id}
      {...{ source, active, refresh, interval: historyInterval, minutes, end, server, onAiSettings }}
      onLogs={() => setView("Logs")}
    />}
    {server && view === "Logs" && <Logs key={server.id}
      {...{ source, active, refresh, interval: historyInterval, minutes, end, server, onAiSettings }}
    />}
    {view === "Alerts" && <section className="panel fleet-detail">
      <div className="fleet-heading-row">
        <h2>{server ? `Current alerts · ${server.name}` : "Current alerts"}</h2>
        {!source.demo && <button onClick={onAlertConfiguration}>Configure alerts</button>}
      </div>
      <FleetFeedback reading={alerts} />
      {serverAlerts?.length === 0 && <p className="muted">No active or pending alerts for this server.</p>}
      {serverAlerts?.map((alert) => <div className="fleet-alert" key={JSON.stringify(alert.labels)}>
        <strong>{alert.labels.alertname}</strong> <span>{alert.state} · {alert.labels.severity ?? "unclassified"}</span>
        {alert.activeAt && <time dateTime={alert.activeAt}>{new Date(alert.activeAt).toLocaleString()}</time>}
        {alert.annotations?.summary && <p>{alert.annotations.summary}</p>}
      </div>)}
      <FleetExplain key={server?.id ?? ""} onAiSettings={onAiSettings} explanation={{
        title: "Alerts",
        description: "Alerts watch for conditions such as a disk getting full. Pending means the rule is still checking. Firing means the condition lasted long enough to trigger.",
        readings: { firing, total: serverAlerts?.length, sourceAvailable: !!alerts.data && !alerts.error, simulated: source.demo },
      }} />
    </section>}
    {server && view === "Security" && <FleetSecurity key={server.id} serverId={server.id}
      {...{ source, active, refresh, interval: historyInterval, minutes, end, onAiSettings }}
    />}
    {view === "Traces" && <><FleetFeedback reading={config} /><Traces source={source} active={active} enabled={config.data?.tracingEnabled} onAiSettings={onAiSettings} /></>}
  </>;
}

function StatusStrip({ server, firing, stale }: { server: FleetServer; firing?: number; stale: boolean }) {
  const percent = (value: number | null) => value === null ? "—" : `${value.toFixed(1)}%`;
  const rate = (value: number | null) => value === null ? "—" : `${formatBytes(Math.max(0, Math.round(value)))}/s`;
  const timestamp = server.last_sample;
  const sample = timestamp == null ? null : new Date(timestamp * 1000);
  return <dl className="fleet-status">
    <div><dt>Agent</dt><dd className={server.online && !stale ? "fleet-good" : "fleet-warn"}>
      {server.telemetry_available === false ? "Metrics unavailable" : stale ? "Last known" : server.online ? "Reporting" : "Not reporting"}
    </dd></div>
    <div><dt>Last sample</dt><dd>{sample ? <time dateTime={sample.toISOString()} title={sample.toLocaleString()}>{sample.toLocaleTimeString()}</time> : "—"}</dd></div>
    <div><dt>Uptime</dt><dd>{server.uptime_seconds == null ? "—" : formatDuration(server.uptime_seconds)}</dd></div>
    <div><dt>CPU</dt><dd>{percent(server.cpu)}</dd></div>
    <div><dt>Memory</dt><dd>{percent(server.memory)}</dd></div>
    <div><dt>Root disk</dt><dd>{percent(server.disk)}</dd></div>
    <div><dt>Received</dt><dd>{rate(server.network_rx)}</dd></div>
    <div><dt>Sent</dt><dd>{rate(server.network_tx)}</dd></div>
    <div><dt>Firing alerts</dt><dd className={firing ? "fleet-warn" : undefined}>{firing ?? "—"}</dd></div>
  </dl>;
}
