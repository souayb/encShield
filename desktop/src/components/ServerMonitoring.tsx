import ErrorDetails, { TechnicalDetails } from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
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

export default function ServerMonitoring({ active, onAiSettings, onAlertConfiguration, onFirewall }: {
  active: boolean; onAiSettings: () => void; onAlertConfiguration: () => void; onFirewall: (id: string) => void;
}) {
  const { t: ui } = useLanguage();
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
      <h1><Text message="Server Monitoring" /></h1>
      <details className="fleet-settings">
        <summary>{demo ? ui("Demo data") : ui("Connection")}</summary>
        <div className="fleet-settings-content">
          <label><Text message="Data source" /> <select value={demo ? "demo" : "live"} onChange={(event) => setDemo(event.target.value === "demo")}>
            <option value="live">{ui("Live")}</option>
            <option value="demo">{ui("Demo")}</option>
          </select></label>
          {isDesktop && !demo && <form className="fleet-toolbar" onSubmit={changePort}>
            <label><Text message="API port" /> <input type="number" min={1} max={65535} step={1} required value={portDraft} onChange={(event) => setPortDraft(event.target.value)} /></label>
            <button type="submit"><Text message="Apply" /></button>
          </form>}
        </div>
      </details>
    </header>
    {demo && <p className="fleet-demo-note"><Text message="Demo data · Readings are simulated." /></p>}
    <Dashboard key={`${demo}:${port}`} {...{source, active, onAiSettings, onAlertConfiguration, onFirewall}} />
  </div>;
}

function Dashboard({ source, active, onAiSettings, onAlertConfiguration, onFirewall }: {
  source: FleetSource; active: boolean; onAiSettings: () => void; onAlertConfiguration: () => void; onFirewall: (id: string) => void;
}) {
  const { language, t: ui } = useLanguage();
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
  const server = servers.find((item) => item.id === selected) ?? servers.find((item) => item.online) ?? servers[0];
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
    {!source.demo && <div className="fleet-toolbar" aria-label={ui("Server setup actions")}>
      <button onClick={() => setSetup({})} disabled={!!setup}><Text message="Add server" /></button>
      {server && <button onClick={() => setSetup({ existing: server })} disabled={!!setup}>
        {hostOs === "windows" ? ui("Edit selected server") : ui("Set up selected server")}
      </button>}
      {(hubNeedsSetup || hubSetupBusy) && <button className="fleet-primary" onClick={() => void startHub()} disabled={hubSetupBusy}>
        {hubSetupBusy ? ui("Setting up local hub…") : ui("Set up local hub")}
      </button>}
      {hubNeedsSetup && !hubSetupBusy && !hubSetupResult && <span className="muted small"><Text message="Fleet Monitor needs a local hub to save servers and receive agent data." /></span>}
    </div>}
    {hubSetupBusy && <div role="status" className="muted small"><Text message="Starting the Fleet API, metrics, and logs in Docker Desktop. First-time setup can take several minutes." /></div>}
    {hubSetupResult && <div className="fleet-server-report">
      <p role={hubSetupResult.ready ? "status" : "alert"} className={hubSetupResult.ready ? "fleet-good" : "fleet-warn"}>{hubSetupResult.ready ? <Text message="The local hub is ready." /> : <ErrorDetails error={hubSetupResult.message} />}</p>
      <TechnicalDetails detail={[hubSetupResult.ready ? hubSetupResult.message : "", hubSetupResult.detail].filter(Boolean).join("\n")} />
    </div>}
    {setup && <FleetSetup source={source} existing={setup.existing} wazuhEnabled={!!config.data?.wazuhEnabled}
      onClose={() => setSetup(undefined)} onRegistered={(id) => { setSelected(id); setRefresh((current) => current + 1); }} />}
      <div className="fleet-controls">
        <label><Text message="Server" /> <select value={server?.id ?? ""} onChange={(event) => setSelected(event.target.value)} disabled={!servers.length}>
          {!servers.length && <option value="">{ui("No servers")}</option>}
          {servers.map((item) => <option value={item.id} key={item.id}>
            {item.name}{item.name.toLowerCase() !== item.id ? ` · ${item.id}` : ""}{item.telemetry_available === false ? " · " + ui("Metrics unavailable") : item.online ? "" : " · " + ui("Not reporting")}
          </option>)}
        </select></label>
        <div className="fleet-toolbar">
          <label><Text message="Window" /> <select value={minutes} onChange={(event) => setMinutes(Number(event.target.value))}>
            {ranges.map(([value, label]) => <option key={value} value={value}>{ui(label)}</option>)}
          </select></label>
          <label><Text message="Refresh" /> <select value={interval} onChange={(event) => setInterval(Number(event.target.value))}>
            <option value={15000}>{ui("15 sec")}</option>
            <option value={30000}>{ui("30 sec")}</option>
            <option value={60000}>{ui("1 min")}</option>
            <option value={0}>{ui("Paused")}</option>
          </select></label>
          <button onClick={() => setRefresh((value) => value + 1)}><Text message="Refresh now" /></button>
          <details className="fleet-settings">
            <summary>{end === undefined ? ui("Time…") : ui("Historical window")}</summary>
            <form className="fleet-settings-content fleet-toolbar" onSubmit={setHistoricalEnd}>
              <label><Text message="Window ends" /> <input required type="datetime-local" value={dateDraft} onChange={(event) => setDateDraft(event.target.value)} /></label>
              <button type="submit"><Text message="Apply" /></button>
              {end !== undefined && <button type="button" onClick={() => setEnd(undefined)}><Text message="Follow live" /></button>}
            </form>
          </details>
        </div>
      </div>
      <FleetFeedback reading={inventory} />
      {inventory.data?.length === 0 && <p className="muted"><Text message="No servers are registered in the hub inventory." /></p>}
      {server && view !== "Security" && <StatusStrip server={server} firing={firing} stale={!!inventory.error} />}
    <div className="fleet-controls fleet-section-tabs">
      <div className="fleet-segments" role="group" aria-label={ui("Monitoring views")}>
        {views.map((name) => <button key={name} aria-pressed={view === name} onClick={() => setView(name)}>
          {ui(name)}{name === "Alerts" && serverAlerts?.length ? ` (${serverAlerts.length})` : ""}
        </button>)}
      </div>
      {!source.demo && server?.ssh_host && <button type="button" onClick={() => onFirewall(server.id)}><Text message="Server Firewall" /></button>}
      <span className="muted small">{end === undefined ? interval ? ui("Rolling window") : ui("Refresh paused") : ui("Window ends {time}", { time: new Date(end * 1000).toLocaleString(language) })}
        {servers.length > 0 && (servers[0].telemetry_available === false ? " · " + ui("Metrics unavailable") : " · " + ui("Reporting servers: {online}/{total}", { online, total: servers.length }))}</span>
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
        <h2>{server ? ui("Current alerts · {server}", { server: server.name }) : ui("Current alerts")}</h2>
        {!source.demo && <button onClick={onAlertConfiguration}><Text message="Configure alerts" /></button>}
      </div>
      <FleetFeedback reading={alerts} />
      {serverAlerts?.length === 0 && <p className="muted"><Text message="No active or pending alerts for this server." /></p>}
      {serverAlerts?.map((alert) => <div className="fleet-alert" key={JSON.stringify(alert.labels)}>
        <strong>{alert.labels.alertname}</strong> <span>{ui(alert.state === "firing" ? "Firing" : "Pending")} · {alert.labels.severity ?? ui("Unclassified")}</span>
        {alert.activeAt && <time dateTime={alert.activeAt}>{new Date(alert.activeAt).toLocaleString(language)}</time>}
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
  const { language, t: ui } = useLanguage();
  const percent = (value: number | null) => value === null ? "—" : `${value.toFixed(1)}%`;
  const rate = (value: number | null) => value === null ? "—" : `${formatBytes(Math.max(0, Math.round(value)))}/s`;
  const timestamp = server.last_sample;
  const sample = timestamp == null ? null : new Date(timestamp * 1000);
  return <dl className="fleet-status">
    <div><dt><Text message="Agent" /></dt><dd className={server.online && !stale ? "fleet-good" : "fleet-warn"}>
      {server.telemetry_available === false ? ui("Metrics unavailable") : stale ? ui("Last known") : server.online ? ui("Reporting") : ui("Not reporting")}
    </dd></div>
    <div><dt><Text message="Last sample" /></dt><dd>{sample ? <time dateTime={sample.toISOString()} title={sample.toLocaleString(language)}>{sample.toLocaleTimeString(language)}</time> : "—"}</dd></div>
    <div><dt><Text message="Uptime" /></dt><dd>{server.uptime_seconds == null ? "—" : formatDuration(server.uptime_seconds)}</dd></div>
    <div><dt>CPU</dt><dd>{percent(server.cpu)}</dd></div>
    <div><dt><Text message="Memory" /></dt><dd>{percent(server.memory)}</dd></div>
    <div><dt><Text message="Root disk" /></dt><dd>{percent(server.disk)}</dd></div>
    <div><dt><Text message="Received" /></dt><dd>{rate(server.network_rx)}</dd></div>
    <div><dt><Text message="Sent" /></dt><dd>{rate(server.network_tx)}</dd></div>
    <div><dt><Text message="Firing alerts" /></dt><dd className={firing ? "fleet-warn" : undefined}>{firing ?? "—"}</dd></div>
  </dl>;
}
