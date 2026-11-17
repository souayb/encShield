import { useEffect, useRef, useState } from "react";
import { getPrivacyInfo, PrivacyFinding, PrivacyInfo, PrivacyReport, runPrivacyCapture } from "../lib/tauri";
import { errorMessage, formatBytes } from "../lib/format";
import IspHistory from "./IspHistory";

const DURATIONS = [15, 30, 60];

const LEVEL_LABEL: Record<PrivacyFinding["level"], string> = {
  high: "Exposed",
  medium: "Visible",
  info: "Note",
  good: "Protected",
};

const LEVEL_BADGE: Record<PrivacyFinding["level"], string> = {
  high: "sev-high",
  medium: "sev-medium",
  info: "sev-info",
  good: "pass",
};

export default function Privacy({ active }: { active: boolean }) {
  const [info, setInfo] = useState<PrivacyInfo | null>(null);
  const [seconds, setSeconds] = useState(30);
  const [running, setRunning] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [report, setReport] = useState<PrivacyReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const timer = useRef<number | null>(null);

  useEffect(() => {
    getPrivacyInfo().then(setInfo).catch((e) => setError(errorMessage(e)));
    return () => {
      if (timer.current !== null) window.clearInterval(timer.current);
    };
  }, []);

  async function start() {
    setRunning(true);
    setError(null);
    setElapsed(0);
    timer.current = window.setInterval(() => setElapsed((e) => e + 1), 1000);
    try {
      const result = await runPrivacyCapture(seconds);
      if (result.error) setError(result.error);
      else setReport(result);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      if (timer.current !== null) window.clearInterval(timer.current);
      timer.current = null;
      setRunning(false);
    }
  }

  const supported = info?.supported ?? true;

  return (
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>Privacy</h1>
          <p className="muted">What your internet provider can see about you, even when sites use HTTPS.</p>
        </div>
      </header>

      <section className="card">
        <div className="card-header wrap">
          <h2>Record your connection</h2>
          <div className="filter-row">
            <label className="check">
              Length
              <select value={seconds} disabled={running} onChange={(e) => setSeconds(Number(e.target.value))}>
                {DURATIONS.map((d) => (
                  <option key={d} value={d}>
                    {d} seconds
                  </option>
                ))}
              </select>
            </label>
            <button className="primary" disabled={running || !supported} onClick={start}>
              {running ? "Recording…" : report ? "Record again" : "Start recording"}
            </button>
          </div>
        </div>
        <p className="muted">
          Browse normally while it records. It looks only at what travels outside your connection: DNS lookups, the server name at the start of HTTPS
          connections, and how much data goes where. {info?.note}
        </p>
        <p className="muted small">
          The recording is analysed on this PC and deleted straight away. Only a summary is kept in memory, and it is never sent anywhere. It contains
          your browsing history, so treat the screen like one.
        </p>
        {running && (
          <div className="meter-row">
            <span className="meter-label">
              {elapsed < seconds ? `Recording… ${Math.min(elapsed, seconds)}/${seconds}s` : "Analysing…"}
            </span>
            <div className="meter">
              <div className="meter-fill" style={{ width: `${Math.min(100, (elapsed / seconds) * 100)}%` }} />
            </div>
          </div>
        )}
        {!supported && <div className="error">{info?.note}</div>}
        {error && <div className="error">{error}</div>}
      </section>

      {report && <Results report={report} />}
      <IspHistory active={active} />
    </div>
  );
}

function Results({ report }: { report: PrivacyReport }) {
  const maxBytes = Math.max(1, ...report.destinations.map((d) => d.bytes));
  return (
    <>
      <div className="stat-grid four">
        <div className={`stat card ${report.plaintextDnsQueries ? "stat-alert" : ""}`}>
          <span className="stat-label">Unencrypted DNS</span>
          <span className="stat-value">{report.plaintextDnsQueries}</span>
          <span className="muted small">lookups anyone on the path can read</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Domains exposed</span>
          <span className="stat-value">{report.visibleDomains}</span>
          <span className="muted small">from DNS and TLS names</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Data seen</span>
          <span className="stat-value">{formatBytes(report.totalBytes)}</span>
          <span className="muted small">{report.totalPackets.toLocaleString()} packets in {report.durationSecs}s</span>
        </div>
        <div className="stat card">
          <span className="stat-label">QUIC packets</span>
          <span className="stat-value">{report.quicPackets.toLocaleString()}</span>
          <span className="muted small">names not decoded</span>
        </div>
      </div>

      <section className="card">
        <div className="card-header">
          <h2>What this means</h2>
          <span className="muted small">
            {report.tool}
            {report.interface ? ` on ${report.interface}` : ""} · {new Date(report.capturedAtMs).toLocaleTimeString()}
          </span>
        </div>
        <div className="check-list">
          {report.findings.map((f, i) => (
            <div className="check-item" key={i}>
              <span className={`badge ${LEVEL_BADGE[f.level]}`}>{LEVEL_LABEL[f.level]}</span>
              <div className="check-body">
                <div className="check-title">{f.title}</div>
                <div className="muted small">{f.detail}</div>
                {f.remediation && <div className="small">How to fix: {f.remediation}</div>}
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="card">
        <div className="card-header">
          <h2>Who answers your DNS lookups</h2>
        </div>
        {report.resolvers.length === 0 ? (
          <p className="muted">No plaintext DNS lookups were seen.</p>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Resolver</th>
                  <th>Type</th>
                  <th>Lookups</th>
                </tr>
              </thead>
              <tbody>
                {report.resolvers.map((r) => (
                  <tr key={r.address}>
                    <td className="mono">{r.address}</td>
                    <td>{r.kind === "local" ? "Your router" : r.kind === "public" ? `${r.label} (public)` : "Likely your ISP"}</td>
                    <td>{r.queries}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="two-col">
        <section className="card">
          <div className="card-header">
            <h2>DNS lookups an observer can read</h2>
          </div>
          <NameTable rows={report.dnsQueries.map((d) => ({ name: d.name, count: d.count }))} empty="None seen." />
        </section>
        <section className="card">
          <div className="card-header">
            <h2>Site names in HTTPS handshakes</h2>
          </div>
          <NameTable rows={report.tlsNames.map((t) => ({ name: t.name, count: t.count, note: t.ech ? "ECH" : undefined }))} empty="None decoded." />
        </section>
      </div>

      <section className="card">
        <div className="card-header">
          <h2>Where the data went</h2>
          <span className="muted small">Only sizes and addresses are visible, not content.</span>
        </div>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Server</th>
                <th>Address</th>
                <th>Volume</th>
              </tr>
            </thead>
            <tbody>
              {report.destinations.map((d) => (
                <tr key={d.address}>
                  <td className="ellipsis">
                    {d.name ?? <span className="muted">unknown</span>}
                    {d.quic && <span className="badge sev-info">QUIC</span>}
                  </td>
                  <td className="mono nowrap">{d.address}</td>
                  <td className="volume-cell">
                    <div className="volume-bar" style={{ width: `${(d.bytes / maxBytes) * 100}%` }} />
                    <span className="small nowrap">{formatBytes(d.bytes)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="card">
        <h2>What your ISP cannot see</h2>
        <p className="muted">
          The pages you open, URL paths, form contents and passwords: HTTPS encrypts all of it. They see which servers you talk to, when, and how much,
          not what was said.
        </p>
      </section>
    </>
  );
}

function NameTable({ rows, empty }: { rows: { name: string; count: number; note?: string }[]; empty: string }) {
  if (rows.length === 0) return <p className="muted">{empty}</p>;
  return (
    <div className="table-scroll short">
      <table>
        <tbody>
          {rows.map((r) => (
            <tr key={r.name}>
              <td className="ellipsis">
                {r.name}
                {r.note && <span className="badge pass">{r.note}</span>}
              </td>
              <td className="muted nowrap">{r.count}×</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
