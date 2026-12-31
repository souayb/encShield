import ErrorDetails from "./ErrorDetails";
import { useLanguage, Text } from "../lib/i18n";
import { FormEvent, useCallback, useState } from "react";
import { FleetServer, FleetSource, queryFleet } from "../lib/fleet";
import { useFleetReading } from "../lib/useFleetReading";
import FleetExplain from "./FleetExplain";
import FleetFeedback from "./FleetFeedback";

interface DetailProps {
  source: FleetSource;
  active: boolean;
  refresh: number;
  interval: number;
  server: FleetServer;
  minutes: number;
  end?: number;
  onAiSettings: () => void;
}

export function Logs({ source, active, refresh, interval, server, minutes, end, onAiSettings }: DetailProps) {
  const [draft, setDraft] = useState("");
  const [search, setSearch] = useState("");
  const [error, setError] = useState("");
  function filter(event: FormEvent) {
    event.preventDefault();
    if (new TextEncoder().encode(draft).length > 200) {
      setError("Log search is limited to 200 UTF-8 bytes.");
      return;
    }
    setError("");
    setSearch(draft);
  }
  return <section className="panel">
    <h2><Text message="{server} journal" values={{ server: server.name }} /></h2>
    <form className="fleet-toolbar" onSubmit={filter}>
      <label><Text message="Filter by text" /> <input type="search" value={draft} maxLength={200} onChange={(event) => setDraft(event.target.value)} /></label>
      <button type="submit"><Text message="Search logs" /></button>
    </form>
    {error && <p className="error" role="alert"><ErrorDetails error={error} /></p>}
    <LogResults key={JSON.stringify([minutes, end, search])} {...{ source, active, refresh, interval, server, minutes, end, search, onAiSettings }} />
  </section>;
}

function LogResults({ source, active, refresh, interval, server, minutes, end, search, onAiSettings }: DetailProps & { search: string }) {
  const { language, t: ui } = useLanguage();
  const id = server.id;
  const logs = useFleetReading(useCallback(() => queryFleet(source, { kind: "logs", id, minutes, end, search }), [source, id, minutes, end, search]), active, refresh, interval);
  return <>
    <FleetFeedback reading={logs} />
    {logs.data?.length === 0 && <p className="muted"><Text message="No matching logs in this range." /></p>}
    {!!logs.data?.length && <div className="fleet-output" tabIndex={0} aria-label={ui("Log results")}>
      {logs.data.map((line, i) => <p key={i}>
        <span className="muted small">{new Date(Number(line.timestamp_ns) / 1e6).toLocaleString(language)} · {line.labels.unit ?? line.labels.job ?? "system"}</span>
        <br />{line.message}
      </p>)}
    </div>}
    <FleetExplain onAiSettings={onAiSettings} explanation={{
      title: "Logs",
      description: "Logs are timestamped messages from the server. They can explain what happened around an alert. Use the text filter to look for a message or error you recognize.",
      observation: logs.data && `This view contains ${logs.data.length} matching messages.`,
      readings: { rangeMinutes: minutes, rangeEnd: end, visibleEntries: logs.data?.length, hasTextFilter: !!search, limit: 120, simulated: source.demo },
    }} />
  </>;
}

export function Traces({ source, active, enabled, onAiSettings }: {
  source: FleetSource; active: boolean; enabled?: boolean; onAiSettings: () => void;
}) {
  const { t: ui } = useLanguage();
  const [draft, setDraft] = useState("");
  const [id, setId] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [error, setError] = useState("");
  function lookup(event: FormEvent) {
    event.preventDefault();
    if (!/^[a-f0-9]{32}$/i.test(draft.trim())) {
      setError("Enter a 32-character hexadecimal trace ID.");
      return;
    }
    setError("");
    setId(draft.trim());
    setAttempt((value) => value + 1);
  }
  return <section className="panel">
    <h2><Text message="Tempo trace lookup" /></h2>
    {enabled === false && <p className="muted"><Text message="Tempo is disabled. Set TEMPO_URL and start the tracing profile on the monitoring hub." /></p>}
    <form className="fleet-toolbar" onSubmit={lookup}>
      <label><Text message="Trace ID" /> <input value={draft} onChange={(event) => setDraft(event.target.value)} placeholder={ui("32 hexadecimal characters")} /></label>
      <button type="submit" disabled={!enabled}><Text message="Find trace" /></button>
    </form>
    {error && <p className="error" role="alert"><ErrorDetails error={error} /></p>}
    {id && enabled && <TraceResult key={attempt} {...{ source, active, id }} />}
    <FleetExplain key={String(enabled)} onAiSettings={onAiSettings} explanation={{
      title: "Traces",
      description: "A trace follows a single request as it moves through different services. It helps show which step took the longest or failed.",
      readings: { tracingEnabled: enabled, simulated: source.demo },
    }} />
  </section>;
}

function TraceResult({ source, active, id }: { source: FleetSource; active: boolean; id: string }) {
  const result = useFleetReading(useCallback(() => queryFleet(source, { kind: "trace", id }), [source, id]), active, 0, 0);
  return <>
    <FleetFeedback reading={result} />
    {result.data !== undefined && <pre className="fleet-output" tabIndex={0} aria-label={`Trace ${id}`}>{JSON.stringify(result.data, null, 2)}</pre>}
  </>;
}
