import { translateKnown } from "../lib/messages";
import { Text, useLanguage } from "../lib/i18n";
import { useCallback, useState, type FormEvent, type ReactNode } from "react";
import { queryFleet, type FleetSource, type SecuritySeverity, type WazuhDetail, type WazuhRow, type WazuhSection } from "../lib/fleet";
import { useFleetReading } from "../lib/useFleetReading";
import FleetFeedback from "./FleetFeedback";

export const severityNames = { critical: "Critical", high: "High", medium: "Medium", low: "Low" } as const;
const columns: Record<WazuhSection, string[]> = {
  events: ["Time", "Severity", "Rule", "Event"],
  integrity: ["Time", "Severity", "Rule", "Event"],
  vulnerabilities: ["CVE", "Severity", "CVSS", "Package", "Installed version"],
  software: ["Package", "Version", "Architecture"],
  checks: ["Check", "Result"],
};

export function dateLabel(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

interface Props {
  source: FleetSource;
  serverId: string;
  active: boolean;
  refresh: number;
  interval: number;
  minutes: number;
  end?: number;
  section: WazuhSection;
  title: string;
  search?: string;
  severity?: SecuritySeverity;
  policy?: string;
  indexerConfigured: boolean;
}

export default function FleetSecurityDetails({ source, serverId, active, refresh, interval, minutes, end, section, title,
  search: initialSearch = "", severity: initialSeverity, policy, indexerConfigured }: Props) {
  const { language, t: ui } = useLanguage();
  const indexed = section !== "software" && section !== "checks";
  const enabled = !indexed || indexerConfigured;
  const [draft, setDraft] = useState(initialSearch);
  const [search, setSearch] = useState(initialSearch);
  const [severity, setSeverity] = useState(initialSeverity);
  const [offset, setOffset] = useState(0);
  const [pinnedEnd, setPinnedEnd] = useState<number>();
  const windowEnd = end ?? pinnedEnd;
  const load = useCallback(() => queryFleet(source, {
    kind: "securityDetail", id: serverId, section, minutes, end: windowEnd, offset, search, severity, policy,
  }), [source, serverId, section, minutes, windowEnd, offset, search, severity, policy]);
  const reading = useFleetReading(load, active && enabled, refresh, offset === 0 ? interval : 0);
  const data = reading.data;

  function submit(event: FormEvent) {
    event.preventDefault();
    setOffset(0);
    setPinnedEnd(undefined);
    setSearch(draft.trim());
  }

  function move(page: WazuhDetail, next: number) {
    setPinnedEnd(next > 0 ? page.end : undefined);
    setOffset(next);
  }

  if (!enabled) return <p className="muted">{ui("Connect a Wazuh Indexer to view {section}.", { section: translateKnown(language, title) })}</p>;

  return <section className="security-card">
    <h3>{translateKnown(language, title)}</h3>
    <form className="fleet-toolbar" onSubmit={submit}>
      <label><Text message="Search" /> <input type="search" value={draft} maxLength={120} onChange={(event) => setDraft(event.target.value)} /></label>
      <button type="submit"><Text message="Search" /></button>
      {indexed && <label><Text message="Severity" /> <select value={severity ?? ""} onChange={(event) => {
        const next = event.target.value as SecuritySeverity | "";
        setSeverity(next || undefined);
        setPinnedEnd(undefined);
        setOffset(0);
      }}>
        <option value="">{ui("All levels")}</option>
        {Object.entries(severityNames).map(([name, label]) => <option key={name} value={name}>{ui(label)}</option>)}
      </select></label>}
    </form>
    <FleetFeedback reading={reading} />
    {data && <>
      {data.items.length ? <div className="overflow-x-auto">
        <table className="table table-sm" aria-label={translateKnown(language, title)}>
          <thead><tr>{columns[section].map((name) => <th key={name}>{name}</th>)}</tr></thead>
          <tbody>{data.items.map((item, index) => <tr key={data.offset + index}>
            {cells(item).map((value, cell) => <td key={columns[section][cell]}>{value}</td>)}
          </tr>)}</tbody>
        </table>
      </div> : <p className="muted">{section === "vulnerabilities" && !search && !severity
        ? ui("No vulnerability findings are indexed for this server. The first scan can take time.")
        : ui("No results match these filters.")}</p>}
      {data.total > 0 && <footer className="fleet-heading-row">
        <span className="muted small" role="status">{data.items.length ? ui("{first}–{last} of {total}", { first: data.offset + 1, last: data.offset + data.items.length, total: data.total }) : ui("Results: {count}", { count: data.total })}</span>
        <div className="fleet-toolbar" aria-label={ui("Security result pages")}>
          <button disabled={data.offset === 0} onClick={() => move(data, Math.max(0, data.offset - data.pageSize))}><Text message="Previous" /></button>
          <button disabled={!data.hasNext} onClick={() => move(data, data.offset + data.pageSize)}><Text message="Next" /></button>
        </div>
      </footer>}
    </>}
  </section>;
}

function cells(item: WazuhRow): ReactNode[] {
  if ("rule" in item) {
    const level = item.rule.level;
    const severity = level >= 12 ? "critical" : level >= 10 ? "high" : level >= 7 ? "medium" : "low";
    return [dateLabel(item.timestamp), <span className="security-level" data-severity={severity}>{severityNames[severity]} · {level}</span>, item.rule.id,
      <><strong>{item.rule.description}</strong>{item.syscheck?.path && <div className="muted security-path">{item.syscheck.path}</div>}
        {!!item.rule.mitre?.id?.length && <div className="muted">MITRE ATT&amp;CK · {item.rule.mitre.id.join(", ")}</div>}</>];
  }
  if ("vulnerability" in item) {
    const severity = item.vulnerability.severity;
    return [item.vulnerability.id, <span className="security-level" data-severity={severity?.toLowerCase()}>{severity ?? "—"}</span>,
      item.vulnerability.score?.base ?? "—", item.package?.name ?? "—", item.package?.version ?? "—"];
  }
  if ("title" in item) {
    return [<details><summary>{item.title}</summary>
      {item.description && <p>{item.description}</p>}
      {item.rationale && <p className="muted">{item.rationale}</p>}
      {item.remediation && <p><strong><Text message="Remediation" /></strong> {item.remediation}</p>}
    </details>, item.result ?? item.status ?? "—"];
  }
  return [item.name, item.version, item.architecture ?? "—"];
}
