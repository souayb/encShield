import { useEffect, useMemo, useState } from "react";
import { confirmAction, getSystemSnapshot, killProcess, openExternal, ProcessSnapshot, SystemSnapshot } from "../lib/tauri";
import InvestigatePanel from "./InvestigatePanel";
import SearchField, { SearchEmptyNotice } from "./SearchField";
import LineChart from "./LineChart";
import { matchesSearch, searchExcludesEveryEntry, searchOnlineUrl } from "../lib/search";
import { errorMessage, formatBytes, formatDuration } from "../lib/format";

const REFRESH_INTERVAL_MS = 2000;
/** Three minutes of samples on the graphs. */
const HISTORY = 90;

interface Sample {
  cpu: number;
  memory: number;
  cores: number[];
}

type SortKey = "memory" | "cpu" | "name";

export default function SystemMonitor({ active }: { active: boolean }) {
  const [snapshot, setSnapshot] = useState<SystemSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("memory");
  const [investigating, setInvestigating] = useState<string | null>(null);
  // shortcut: history only grows while this tab is on screen; sample in the background if gaps bother anyone.
  const [history, setHistory] = useState<Sample[]>([]);

  useEffect(() => {
    // No point sampling while the tab is hidden.
    if (!active) return;
    let cancelled = false;

    async function poll() {
      try {
        const next = await getSystemSnapshot();
        if (!cancelled) {
          setSnapshot(next);
          setError(null);
          const sample = { cpu: next.cpuUsagePercent, memory: next.usedMemoryBytes, cores: next.perCoreUsagePercent };
          setHistory((h) => [...h.slice(-(HISTORY - 1)), sample]);
        }
      } catch (e) {
        if (!cancelled) setError(errorMessage(e));
      }
    }

    poll();
    const interval = setInterval(poll, REFRESH_INTERVAL_MS);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [active]);

  const coreCount = snapshot?.perCoreUsagePercent.length || 1;

  const processes = useMemo(() => {
    if (!snapshot) return [];
    const list = snapshot.topProcesses.filter((p) => matchesSearch(filter, p.name, p.pid, p.exePath));
    const compare: Record<SortKey, (a: ProcessSnapshot, b: ProcessSnapshot) => number> = {
      memory: (a, b) => b.memoryBytes - a.memoryBytes,
      cpu: (a, b) => b.cpuUsagePercent - a.cpuUsagePercent,
      name: (a, b) => a.name.localeCompare(b.name),
    };
    return list.sort(compare[sortKey]);
  }, [snapshot, filter, sortKey]);

  async function handleKill(p: ProcessSnapshot) {
    const ok = await confirmAction(
      `End "${p.name}" (PID ${p.pid})?\n\nUnsaved work in that program will be lost.`,
      "End process",
    );
    if (!ok) return;
    try {
      await killProcess(p.pid);
      setNotice(`Ended ${p.name} (PID ${p.pid}).`);
      setError(null);
    } catch (e) {
      setNotice(null);
      setError(errorMessage(e));
    }
  }

  if (!snapshot) {
    return error ? <div className="panel error">Failed to read system stats: {error}</div> : <div className="panel">Loading…</div>;
  }

  const memPercent = (snapshot.usedMemoryBytes / snapshot.totalMemoryBytes) * 100;

  return (
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>System Monitor</h1>
          <p className="muted">
            {[snapshot.hostName, snapshot.osVersion, `up ${formatDuration(snapshot.uptimeSeconds)}`].filter(Boolean).join(" · ")}
          </p>
        </div>
      </header>

      <div className="stat-grid">
        <Stat label="CPU" value={`${snapshot.cpuUsagePercent.toFixed(0)}%`} sub={snapshot.cpuBrand || `${coreCount} cores`} percent={snapshot.cpuUsagePercent} />
        <Stat
          label="Memory"
          value={`${memPercent.toFixed(0)}%`}
          sub={`${formatBytes(snapshot.usedMemoryBytes)} of ${formatBytes(snapshot.totalMemoryBytes)}`}
          percent={memPercent}
        />
        <Stat label="Processes" value={String(snapshot.processCount)} sub={`${coreCount} logical cores`} />
      </div>

      <div className="chart-pair">
        <section className="card">
          <div className="card-header">
            <h2>CPU utilization</h2>
            <span className="muted small">last {(HISTORY * REFRESH_INTERVAL_MS) / 60000} min · 0–100%</span>
          </div>
          <LineChart
            label="CPU utilization"
            values={history.map((h) => h.cpu)}
            max={100}
            capacity={HISTORY}
            intervalMs={REFRESH_INTERVAL_MS}
            format={(v) => `${v.toFixed(1)}%`}
          />
        </section>
        <section className="card">
          <div className="card-header">
            <h2>Memory in use</h2>
            <span className="muted small">of {formatBytes(snapshot.totalMemoryBytes)}</span>
          </div>
          <LineChart
            label="Memory in use"
            values={history.map((h) => h.memory)}
            max={snapshot.totalMemoryBytes}
            capacity={HISTORY}
            intervalMs={REFRESH_INTERVAL_MS}
            format={formatBytes}
            color="#a78bfa"
          />
        </section>
      </div>

      <section className="card">
        <div className="card-header">
          <h2>Utilization by logical processor</h2>
          <span className="muted small">{coreCount} logical processors</span>
        </div>
        <div className="core-grid">
          {snapshot.perCoreUsagePercent.map((usage, i) => (
            <div key={i} className="core-tile">
              <div className="core-tile-head">
                <span>CPU {i}</span>
                <span className="muted">{usage.toFixed(0)}%</span>
              </div>
              <LineChart
                label={`CPU ${i}`}
                values={history.map((h) => h.cores[i] ?? 0)}
                max={100}
                capacity={HISTORY}
                intervalMs={REFRESH_INTERVAL_MS}
                format={(v) => `${v.toFixed(0)}%`}
                height={44}
                compact
              />
            </div>
          ))}
        </div>
        <MeterRow label="Swap" used={snapshot.usedSwapBytes} total={snapshot.totalSwapBytes} />
      </section>

      <section className="card">
        <h2>Drives</h2>
        {snapshot.disks.map((disk) => (
          <MeterRow
            key={disk.mountPoint}
            label={`${disk.mountPoint}${disk.name ? ` ${disk.name}` : ""}`}
            hint={`${disk.fileSystem}${disk.isRemovable ? " · removable" : ""}`}
            used={disk.totalBytes - disk.availableBytes}
            total={disk.totalBytes}
          />
        ))}
      </section>

      <section className="card">
        <div className="card-header">
          <h2>Processes</h2>
          <SearchField placeholder="Filter by name, PID, or path" value={filter} onChange={setFilter} />
        </div>
        {error && <div className="error">{error}</div>}
        {notice && <div className="info">{notice}</div>}
        {searchExcludesEveryEntry(filter, snapshot.topProcesses.length, processes.length) ? (
          <SearchEmptyNotice onClear={() => setFilter("")} />
        ) : (
        <table>
          <thead>
            <tr>
              <SortHeader label="Name" k="name" current={sortKey} onSort={setSortKey} />
              <th>PID</th>
              <SortHeader label="CPU" k="cpu" current={sortKey} onSort={setSortKey} />
              <SortHeader label="Memory" k="memory" current={sortKey} onSort={setSortKey} />
              <th></th>
            </tr>
          </thead>
          <tbody>
            {processes.map((p) => (
              <tr key={p.pid}>
                <td title={p.exePath ?? undefined}>{p.name}</td>
                <td className="muted">{p.pid}</td>
                {/* sysinfo reports per-core share; normalize to whole-machine like Task Manager. */}
                <td>{(p.cpuUsagePercent / coreCount).toFixed(1)}%</td>
                <td>{formatBytes(p.memoryBytes)}</td>
                <td className="row-actions nowrap">
                  <button className="link" title={`Look up "${p.name}" on the web`} onClick={() => openExternal(searchOnlineUrl(p.name))}>
                    Search online
                  </button>
                  {p.exePath && (
                    <button className="link" onClick={() => setInvestigating(p.exePath)}>
                      Investigate
                    </button>
                  )}
                  <button className="link danger" onClick={() => handleKill(p)}>
                    End
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        )}
        {snapshot.processCount > snapshot.topProcesses.length && (
          <p className="muted small">Showing the {snapshot.topProcesses.length} processes using the most memory.</p>
        )}
      </section>
      {investigating && <InvestigatePanel path={investigating} onClose={() => setInvestigating(null)} />}
    </div>
  );
}

function SortHeader({ label, k, current, onSort }: { label: string; k: SortKey; current: SortKey; onSort: (k: SortKey) => void }) {
  return (
    <th className="sortable" onClick={() => onSort(k)}>
      {label}
      {current === k ? " ▾" : ""}
    </th>
  );
}

function Stat({ label, value, sub, percent }: { label: string; value: string; sub: string; percent?: number }) {
  return (
    <div className="stat card">
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      <span className="muted small ellipsis" title={sub}>
        {sub}
      </span>
      {percent !== undefined && (
        <div className="meter">
          <div className={`meter-fill ${levelClass(percent)}`} style={{ width: `${percent}%` }} />
        </div>
      )}
    </div>
  );
}

function MeterRow({ label, hint, used, total }: { label: string; hint?: string; used: number; total: number }) {
  const percent = total > 0 ? (used / total) * 100 : 0;
  return (
    <div className="meter-row">
      <span className="meter-label" title={hint}>
        {label}
      </span>
      <div className="meter">
        <div className={`meter-fill ${levelClass(percent)}`} style={{ width: `${percent}%` }} />
      </div>
      <span className="meter-value">
        {formatBytes(used)} / {formatBytes(total)}
      </span>
    </div>
  );
}

function levelClass(percent: number): string {
  if (percent >= 90) return "critical";
  if (percent >= 75) return "high";
  return "";
}
