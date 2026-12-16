import { translateKnown } from "../lib/messages";
import { Text, useLanguage } from "../lib/i18n";
import { useCallback, useState } from "react";
import {
  queryFleet, type FleetSource, type SecurityCounts, type SecuritySeverity, type WazuhOverview, type WazuhReport, type WazuhSection,
} from "../lib/fleet";
import { useFleetReading } from "../lib/useFleetReading";
import FleetExplain from "./FleetExplain";
import FleetFeedback from "./FleetFeedback";
import FleetSecurityDetails, { dateLabel, severityNames } from "./FleetSecurityDetails";

type Enrolled = Extract<WazuhReport, { status: "enrolled" }>;
type View = Exclude<WazuhSection, "checks"> | "overview" | "configuration";
interface Selection { view: View; search?: string; severity?: SecuritySeverity }
const views: Array<{ id: View; label: string }> = [
  { id: "overview", label: "Overview" }, { id: "events", label: "Events" },
  { id: "integrity", label: "File integrity" }, { id: "vulnerabilities", label: "Vulnerabilities" },
  { id: "configuration", label: "Configuration" }, { id: "software", label: "Software" },
];

interface Props {
  source: FleetSource;
  serverId: string;
  active: boolean;
  refresh: number;
  interval: number;
  minutes: number;
  end?: number;
  onAiSettings: () => void;
}

export default function FleetSecurity({ source, serverId, active, refresh, interval, minutes, end, onAiSettings }: Props) {
  const { language, t: ui } = useLanguage();
  const [selection, setSelection] = useState<Selection>({ view: "overview" });
  const [policy, setPolicy] = useState<string>();
  const load = useCallback(() => queryFleet(source, { kind: "security", id: serverId, minutes, end }), [source, serverId, minutes, end]);
  const pollInterval = interval > 0 ? Math.max(30_000, interval) : 0;
  const reading = useFleetReading(load, active, refresh, pollInterval);
  const data = reading.data;
  const { view, search, severity } = selection;

  function open(next: Selection) {
    setPolicy(undefined);
    setSelection(next);
  }

  const selectedPolicy = data?.status === "enrolled" ? data.policies?.items.find((item) => item.policy_id === policy) : undefined;
  const detailSection = view === "overview" ? null : view === "configuration" ? selectedPolicy ? "checks" : null : view;
  const detailTitle = selectedPolicy?.name ?? views.find((item) => item.id === view)?.label ?? "Security";

  return <section className="panel fleet-security" aria-label={ui("Wazuh security")}>
    <FleetFeedback reading={reading} />
    {data?.status === "disabled" && <p className="muted">{source.demo
      ? ui("Switch to Live to view security data from a Wazuh agent.")
      : ui("Connect Wazuh to the monitoring hub to view this server’s security data.")}</p>}
    {data?.status === "unregistered" && <p className="fleet-warn">{ui("Enroll a Wazuh agent named {name} to view this server’s security data.", { name: data.agentName })}</p>}
    {data?.status === "enrolled" && <>
      <header className="fleet-heading-row">
        <h2><Text message="Server security" /></h2>
        <span className={data.agent.status === "active" && !reading.error ? "fleet-good" : "fleet-warn"}>
          <Text message="Wazuh agent" /> {data.agent.id} · {reading.error ? ui("Last known") : data.agent.status === "active" ? ui("Active") : data.agent.status}
        </span>
      </header>
      {data.unavailable.length > 0 && <p role="status" className="fleet-warn">{ui("Temporarily unavailable")} · {data.unavailable.join(", ")}</p>}
      <div className="fleet-segments" role="group" aria-label={ui("Security views")}>
        {views.map(({ id, label }) => <button key={id} aria-pressed={view === id} onClick={() => open({ view: id })}>{translateKnown(language, label)}</button>)}
      </div>
      {view === "overview" && <>
        <SecurityOverview data={data} open={open} />
        <FleetExplain onAiSettings={onAiSettings} explanation={{
          title: "Server security",
          description: "Wazuh records security events and checks installed software and security settings. Alerts are events a rule flagged. A vulnerability is a known issue that affects a software version on this server.",
          readings: { agentStatus: data.agent.status, alertsInWindow: data.alerts?.total, vulnerabilityFindings: data.vulnerabilities?.total,
            configurationPolicies: data.policies?.total, unavailable: data.unavailable },
        }} />
      </>}
      {view === "configuration" && <section className="security-card">
        <div className="fleet-heading-row">
          <h3><Text message="Configuration assessments" /></h3>
          {selectedPolicy && <button onClick={() => setPolicy(undefined)}><Text message="All policies" /></button>}
        </div>
        {!selectedPolicy && (data.policies?.items.length ? <div className="overflow-x-auto">
          <table className="table table-sm" aria-label={ui("Configuration policies")}>
            <thead><tr><th><Text message="Policy" /></th><th><Text message="Score" /></th><th><Text message="Passed" /></th><th><Text message="Failed" /></th><th><Text message="Skipped" /></th></tr></thead>
            <tbody>{data.policies.items.map((item) => <tr key={item.policy_id}>
              <td><button onClick={() => setPolicy(item.policy_id)}>{item.name}</button></td>
              <td>{item.score}%</td><td>{item.pass}</td><td>{item.fail}</td><td>{item.invalid}</td>
            </tr>)}</tbody>
          </table>
        </div> : <p className="muted">{data.policies ? ui("No configuration assessments have reported yet.") : ui("Configuration assessments are unavailable.")}</p>)}
      </section>}
      {detailSection && <FleetSecurityDetails
        key={JSON.stringify([detailSection, search, severity, policy, minutes, end])}
        {...{ source, serverId, active, refresh, minutes, end, search, severity, policy }}
        section={detailSection} title={detailTitle} interval={pollInterval} indexerConfigured={data.indexerConfigured}
      />}
    </>}
  </section>;
}

function SecurityOverview({ data, open }: { data: Enrolled; open: (selection: Selection) => void }) {
  const { language, t: ui } = useLanguage();
  const totals: Array<{ view: View; name: string; value?: number }> = [
    { view: "events", name: "Events in window", value: data.alerts?.total },
    { view: "integrity", name: "File integrity events", value: data.fileIntegrity?.total },
    { view: "vulnerabilities", name: "Current vulnerability findings", value: data.vulnerabilities?.total },
    { view: "configuration", name: "Configuration policies", value: data.policies?.total },
    { view: "software", name: "Installed packages", value: data.packages?.total },
  ];
  return <div className="security-overview">
    <div className="security-metrics" aria-label={ui("Security totals")}>
      {totals.map(({ view, name, value }) => <button key={view} className="security-metric" onClick={() => open({ view })}>
        <strong>{value?.toLocaleString(language) ?? "—"}</strong><span>{name}</span>
      </button>)}
    </div>
    <section className="security-card">
      <h3><Text message="Security events over time" /></h3>
      {data.overview ? <SecurityTimeline overview={data.overview} onFilter={(severity) => open({ view: "events", severity })} />
        : <p className="muted">{data.indexerConfigured ? ui("The security timeline is unavailable.") : ui("Connect a Wazuh Indexer to see security events.")}</p>}
    </section>
    <div className="security-grid">
      <section className="security-card">
        <h3><Text message="Most frequent rules" /></h3>
        <RankedEvents items={data.overview?.rules} empty={ui("No rules triggered in this window.")} onSelect={(id) => open({ view: "events", search: id })} />
      </section>
      <section className="security-card">
        <h3><Text message="MITRE ATT&CK techniques" /></h3>
        <RankedEvents items={data.overview?.techniques} empty={ui("No alerts with technique tags in this window.")} onSelect={(id) => open({ view: "events", search: id })} />
      </section>
      <section className="security-card">
        <h3><Text message="Vulnerabilities by severity" /></h3>
        {data.vulnerabilities?.severity ? <SeverityFilters label={ui("Filter vulnerabilities by severity")} counts={data.vulnerabilities.severity}
          onFilter={(severity) => open({ view: "vulnerabilities", severity })} />
          : <p className="muted"><Text message="Vulnerability severity data is unavailable." /></p>}
      </section>
    </div>
    <dl className="fleet-status">
      <div><dt><Text message="Last Wazuh check-in" /></dt><dd>{dateLabel(data.agent.lastKeepAlive)}</dd></div>
      <div><dt><Text message="Operating system" /></dt><dd>{[data.agent.os?.name, data.agent.os?.version].filter(Boolean).join(" ") || "—"}</dd></div>
      <div><dt><Text message="Agent version" /></dt><dd>{data.agent.version ?? "—"}</dd></div>
    </dl>
  </div>;
}

function SecurityTimeline({ overview, onFilter }: { overview: WazuhOverview; onFilter: (severity: SecuritySeverity) => void }) {
  const { language, t: ui } = useLanguage();
  const severities = Object.keys(severityNames) as SecuritySeverity[];
  const total = (counts: WazuhOverview["counts"]) => severities.reduce((sum, name) => sum + counts[name], 0);
  const maximum = Math.max(1, ...overview.timeline.map((bucket) => total(bucket.counts)));
  const time = (at: number) => new Date(at * 1000).toLocaleTimeString(language, { hour: "2-digit", minute: "2-digit" });
  return <>
    <SeverityFilters label={ui("Filter events by severity")} counts={overview.counts} onFilter={onFilter} />
    {total(overview.counts) === 0 ? <p className="muted"><Text message="No security events in this window." /></p> : <>
      <div className="security-timeline" aria-hidden="true">
        {overview.timeline.map(({ at, counts }) => <div className="security-column" key={at}
          title={`${dateLabel(new Date(at * 1000).toISOString())} · ${severities.map((name) => `${severityNames[name]} ${counts[name]}`).join(" · ")}`}>
          {[...severities].reverse().map((name) => <span key={name} data-severity={name} style={{ height: `${100 * counts[name] / maximum}%` }} />)}
        </div>)}
      </div>
      <div className="security-time-axis muted small"><span>{time(overview.start)}</span><span>{time(overview.end)}</span></div>
      <details className="small"><summary><Text message="Event counts by time" /></summary>
        <table className="table table-sm" aria-label={ui("Event counts by time")}>
          <thead><tr><th><Text message="Bucket starts" /></th>{severities.map((name) => <th key={name}>{severityNames[name]}</th>)}</tr></thead>
          <tbody>{overview.timeline.map(({ at, counts }) => <tr key={at}>
            <td>{dateLabel(new Date(at * 1000).toISOString())}</td>{severities.map((name) => <td key={name}>{counts[name]}</td>)}
          </tr>)}</tbody>
        </table>
      </details>
    </>}
  </>;
}

function SeverityFilters({ label, counts, onFilter }: { label: string; counts: SecurityCounts; onFilter: (severity: SecuritySeverity) => void }) {
  const { language } = useLanguage();
  const severities = Object.keys(severityNames) as SecuritySeverity[];
  return <div className="security-severities" role="group" aria-label={label}>
    {severities.map((severity) => <button key={severity} data-severity={severity} onClick={() => onFilter(severity)}>
      <i aria-hidden="true" />{severityNames[severity]} <strong>{counts[severity].toLocaleString(language)}</strong>
    </button>)}
  </div>;
}

function RankedEvents({ items, empty, onSelect }: { items?: Array<{ id: string; name?: string; count: number }>; empty: string; onSelect: (id: string) => void }) {
  const { language } = useLanguage();
  if (!items) return <p className="muted"><Text message="Event data is unavailable." /></p>;
  if (!items.length) return <p className="muted">{empty}</p>;
  return <ul className="security-ranked">{items.map(({ id, name, count }) => <li key={id}>
    <button onClick={() => onSelect(id)}><span>{name ?? id}</span><strong>{count.toLocaleString(language)}</strong></button>
  </li>)}</ul>;
}
