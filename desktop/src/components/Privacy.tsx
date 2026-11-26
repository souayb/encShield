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
  high: "badge-error",
  medium: "badge-warning",
  info: "badge-info",
  good: "badge-success",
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
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1>Privacy</h1>
          <p className="text-base-content/60">What your internet provider can see about you, even when sites use HTTPS.</p>
        </div>
      </header>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>Record your connection</h2>
          <div className="flex flex-wrap items-center gap-3">
            <label className="label cursor-pointer gap-2 text-sm text-base-content">
              Length
              <select className="select select-sm w-auto" value={seconds} disabled={running} onChange={(e) => setSeconds(Number(e.target.value))}>
                {DURATIONS.map((d) => (
                  <option key={d} value={d}>
                    {d} seconds
                  </option>
                ))}
              </select>
            </label>
            <button className="btn btn-primary btn-sm" disabled={running || !supported} onClick={start}>
              {running ? "Recording…" : report ? "Record again" : "Start recording"}
            </button>
          </div>
        </div>
        <p className="text-base-content/60">
          Browse normally while it records. It looks only at what travels outside your connection: DNS lookups, the server name at the start of HTTPS
          connections, and how much data goes where. {info?.note}
        </p>
        <p className="text-base-content/60 text-xs">
          The recording is analysed on this computer and deleted straight away. Only a summary is kept in memory, and it is never sent anywhere. It contains
          your browsing history, so treat the screen like one.
        </p>
        {running && (
          <div className="flex items-center gap-3 text-xs">
            <span className="flex items-center gap-2 whitespace-nowrap">
              <span className="loading loading-spinner loading-xs" />
              {elapsed < seconds ? `Recording… ${Math.min(elapsed, seconds)}/${seconds}s` : "Analysing…"}
            </span>
            {elapsed < seconds ? (
              <progress className="progress progress-primary" value={Math.min(100, (elapsed / seconds) * 100)} max={100} />
            ) : (
              <progress className="progress progress-primary" />
            )}
          </div>
        )}
        {!supported && <div className="alert alert-error alert-soft">{info?.note}</div>}
        {error && <div className="alert alert-error alert-soft">{error}</div>}
      </section>

      {report && <Results report={report} />}
      <IspHistory active={active} />
    </div>
  );
}

const AdultBadge = () => <span className="badge badge-sm badge-soft badge-error">Adult</span>;

function Results({ report }: { report: PrivacyReport }) {
  const maxBytes = Math.max(1, ...report.destinations.map((d) => d.bytes));
  const vms = report.virtualMachines ?? [];
  const adult = new Set([...(report.adultDomains ?? []), ...vms.flatMap((v) => v.adultDomains)]);
  return (
    <>
      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <div className={`stat ${report.plaintextDnsQueries ? "bg-error/10" : ""}`}>
          <span className="stat-title">Unencrypted DNS</span>
          <span className="stat-value text-2xl">{report.plaintextDnsQueries}</span>
          <span className="stat-desc">lookups anyone on the path can read</span>
        </div>
        <div className="stat">
          <span className="stat-title">Domains exposed</span>
          <span className="stat-value text-2xl">{report.visibleDomains}</span>
          <span className="stat-desc">from DNS and TLS names</span>
        </div>
        <div className="stat">
          <span className="stat-title">Data seen</span>
          <span className="stat-value text-2xl">{formatBytes(report.totalBytes)}</span>
          <span className="stat-desc">{report.totalPackets.toLocaleString()} packets in {report.durationSecs}s</span>
        </div>
        <div className="stat">
          <span className="stat-title">QUIC packets</span>
          <span className="stat-value text-2xl">{report.quicPackets.toLocaleString()}</span>
          <span className="stat-desc">names not decoded</span>
        </div>
        {adult.size > 0 && (
          <div className="stat bg-error/10">
            <span className="stat-title">Adult sites</span>
            <span className="stat-value text-2xl">{adult.size}</span>
            <span className="stat-desc">{vms.some((v) => v.adultDomains.length) ? "including virtual machines" : "contacted from this computer"}</span>
          </div>
        )}
      </div>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>What this means</h2>
          <span className="text-base-content/60 text-xs">
            {report.tool}
            {report.interface ? ` on ${report.interface}` : ""} · {new Date(report.capturedAtMs).toLocaleTimeString()}
          </span>
        </div>
        <ul className="list -mx-4 -mb-4">
          {report.findings.map((f, i) => (
            <li className="list-row items-start" key={i}>
              <span className={`badge badge-sm badge-soft ${LEVEL_BADGE[f.level]} mt-0.5 shrink-0`}>{LEVEL_LABEL[f.level]}</span>
              <div className="flex flex-col gap-1">
                <div className="font-medium">{f.title}</div>
                <div className="text-xs text-base-content/60">{f.detail}</div>
                {f.remediation && (
                  <div className="alert alert-soft mt-1 px-3 py-2 text-xs">
                    <span>
                      <strong>How to fix:</strong> {f.remediation}
                    </span>
                  </div>
                )}
              </div>
            </li>
          ))}
        </ul>
      </section>

      {vms.length > 0 && (
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2>Virtual machines</h2>
            <span className="text-base-content/60 text-xs">recorded on the VM network before this Mac forwards it, so it is also counted above</span>
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            {vms.map((vm) => (
              <div key={vm.address} className={`rounded-box border p-3 flex flex-col gap-2 ${vm.adultDomains.length ? "border-error/40" : "border-base-300"}`}>
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <strong>{vm.name}</strong>
                  <span className="text-base-content/60 text-xs">
                    <span className="font-mono">{vm.address}</span> · {formatBytes(vm.bytes)} · {vm.domains.length} names
                  </span>
                </div>
                <NameTable rows={vm.domains.map((d) => ({ name: d.name, count: d.count, adult: d.category === "adult" }))} empty="No names seen." />
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>Who answers your DNS lookups</h2>
        </div>
        {report.resolvers.length === 0 ? (
          <p className="text-base-content/60">No plaintext DNS lookups were seen.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="table table-sm">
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
                    <td className="font-mono">{r.address}</td>
                    <td>{r.kind === "local" ? "Your router" : r.kind === "public" ? `${r.label} (public)` : "Likely your ISP"}</td>
                    <td>{r.queries}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2>DNS lookups an observer can read</h2>
          </div>
          <NameTable rows={report.dnsQueries.map((d) => ({ name: d.name, count: d.count, adult: d.category === "adult" }))} empty="None seen." />
        </section>
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2>Site names in HTTPS handshakes</h2>
          </div>
          <NameTable
            rows={report.tlsNames.map((t) => ({ name: t.name, count: t.count, note: t.ech ? "ECH" : undefined, adult: t.category === "adult" }))}
            empty="None decoded."
          />
        </section>
      </div>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>Where the data went</h2>
          <span className="text-base-content/60 text-xs">Only sizes and addresses are visible, not content.</span>
        </div>
        <div className="overflow-x-auto">
          <table className="table table-sm">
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
                  <td className="truncate">
                    {d.name ?? <span className="text-base-content/60">unknown</span>}
                    {d.quic && <span className="badge badge-sm badge-soft badge-info">QUIC</span>}
                    {d.category === "adult" && <AdultBadge />}
                  </td>
                  <td className="font-mono whitespace-nowrap">{d.address}</td>
                  <td>
                    <div className="flex min-w-32 items-center gap-2">
                      <progress className="progress progress-primary h-1.5" value={(d.bytes / maxBytes) * 100} max={100} />
                      <span className="text-xs whitespace-nowrap">{formatBytes(d.bytes)}</span>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <h2>What your ISP cannot see</h2>
        <p className="text-base-content/60">
          The pages you open, URL paths, form contents and passwords: HTTPS encrypts all of it. They see which servers you talk to, when, and how much,
          not what was said.
        </p>
      </section>
    </>
  );
}

function NameTable({ rows, empty }: { rows: { name: string; count: number; note?: string; adult?: boolean }[]; empty: string }) {
  if (rows.length === 0) return <p className="text-base-content/60">{empty}</p>;
  return (
    <div className="overflow-x-auto max-h-72 overflow-y-auto">
      <table className="table table-sm">
        <tbody>
          {rows.map((r) => (
            <tr key={r.name}>
              <td className="truncate">
                {r.name}
                {r.note && <span className="badge badge-sm badge-soft badge-success">{r.note}</span>}
                {r.adult && <AdultBadge />}
              </td>
              <td className="text-base-content/60 whitespace-nowrap">{r.count}×</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
