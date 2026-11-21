import { usageProgress } from "../lib/ui";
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

type SortKey = "memory" | "cpu" | "name" | "pid";
type SortDir = "asc" | "desc";
/** Rows drawn until "Show all": the list refreshes every 2 s, and a thousand rows each time is slow. */
const ROW_LIMIT = 100;
/** First click on a column: biggest first for numbers, A→Z / lowest PID first otherwise. */
const DEFAULT_DIR: Record<SortKey, SortDir> = { memory: "desc", cpu: "desc", name: "asc", pid: "asc" };

export default function SystemMonitor({ active }: { active: boolean }) {
  const [snapshot, setSnapshot] = useState<SystemSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState<{ key: SortKey; dir: SortDir }>({ key: "memory", dir: "desc" });
  const [showAll, setShowAll] = useState(false);
  const onSort = (key: SortKey) => setSort((s) => (s.key === key ? { key, dir: s.dir === "asc" ? "desc" : "asc" } : { key, dir: DEFAULT_DIR[key] }));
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
    // Ascending comparisons; PID breaks ties so equal rows don't swap places on every refresh.
    const compare: Record<SortKey, (a: ProcessSnapshot, b: ProcessSnapshot) => number> = {
      memory: (a, b) => a.memoryBytes - b.memoryBytes,
      cpu: (a, b) => a.cpuUsagePercent - b.cpuUsagePercent,
      name: (a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base", numeric: true }),
      pid: (a, b) => a.pid - b.pid,
    };
    const sign = sort.dir === "asc" ? 1 : -1;
    return list.sort((a, b) => sign * compare[sort.key](a, b) || a.pid - b.pid);
  }, [snapshot, filter, sort]);
  const shown = showAll ? processes : processes.slice(0, ROW_LIMIT);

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
    return error ? (
      <div role="alert" className="alert alert-error alert-soft">
        Failed to read system stats: {error}
      </div>
    ) : (
      <div className="flex items-center gap-2 text-base-content/60">
        <span className="loading loading-spinner loading-sm" /> Loading…
      </div>
    );
  }

  const memPercent = (snapshot.usedMemoryBytes / snapshot.totalMemoryBytes) * 100;

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1>System Monitor</h1>
          <p className="text-base-content/60">
            {[snapshot.hostName, snapshot.osVersion, `up ${formatDuration(snapshot.uptimeSeconds)}`].filter(Boolean).join(" · ")}
          </p>
        </div>
      </header>

      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <Stat label="CPU" value={`${snapshot.cpuUsagePercent.toFixed(0)}%`} sub={snapshot.cpuBrand || `${coreCount} cores`} percent={snapshot.cpuUsagePercent} />
        <Stat
          label="Memory"
          value={`${memPercent.toFixed(0)}%`}
          sub={`${formatBytes(snapshot.usedMemoryBytes)} of ${formatBytes(snapshot.totalMemoryBytes)}`}
          percent={memPercent}
        />
        <Stat label="Processes" value={String(snapshot.processCount)} sub={`${coreCount} logical cores`} />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2>CPU utilization</h2>
            <span className="text-base-content/60 text-xs">last {(HISTORY * REFRESH_INTERVAL_MS) / 60000} min · 0–100%</span>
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
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2>Memory in use</h2>
            <span className="text-base-content/60 text-xs">of {formatBytes(snapshot.totalMemoryBytes)}</span>
          </div>
          <LineChart
            label="Memory in use"
            values={history.map((h) => h.memory)}
            max={snapshot.totalMemoryBytes}
            capacity={HISTORY}
            intervalMs={REFRESH_INTERVAL_MS}
            format={formatBytes}
            color="var(--color-secondary)"
          />
        </section>
      </div>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>Utilization by logical processor</h2>
          <span className="text-base-content/60 text-xs">{coreCount} logical processors</span>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-6">
          {snapshot.perCoreUsagePercent.map((usage, i) => (
            <div key={i} className="flex flex-col gap-1">
              <div className="flex justify-between text-xs">
                <span>CPU {i}</span>
                <span className="text-base-content/60">{usage.toFixed(0)}%</span>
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

      <section className="card card-border bg-base-100 p-4 gap-3">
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

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>Processes</h2>
          <SearchField placeholder="Filter by name, PID, or path" value={filter} onChange={setFilter} />
        </div>
        {error && <div className="alert alert-error alert-soft">{error}</div>}
        {notice && <div className="alert alert-info alert-soft">{notice}</div>}
        {searchExcludesEveryEntry(filter, snapshot.topProcesses.length, processes.length) ? (
          <SearchEmptyNotice onClear={() => setFilter("")} />
        ) : (
        <table className="table table-sm">
          <thead>
            <tr>
              <SortHeader label="Name" k="name" sort={sort} onSort={onSort} />
              <SortHeader label="PID" k="pid" sort={sort} onSort={onSort} />
              <SortHeader label="CPU" k="cpu" sort={sort} onSort={onSort} />
              <SortHeader label="Memory" k="memory" sort={sort} onSort={onSort} />
              <th></th>
            </tr>
          </thead>
          <tbody>
            {shown.map((p) => (
              <tr key={p.pid}>
                <td title={p.exePath ?? undefined}>{p.name}</td>
                <td className="text-base-content/60">{p.pid}</td>
                {/* sysinfo reports per-core share; normalize to whole-machine like Task Manager. */}
                <td>{(p.cpuUsagePercent / coreCount).toFixed(1)}%</td>
                <td>{formatBytes(p.memoryBytes)}</td>
                <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                  <button className="link link-primary" title={`Look up "${p.name}" on the web`} onClick={() => openExternal(searchOnlineUrl(p.name))}>
                    Search online
                  </button>
                  {p.exePath && (
                    <button className="link link-primary" onClick={() => setInvestigating(p.exePath)}>
                      Investigate
                    </button>
                  )}
                  <button className="link link-primary text-error" onClick={() => handleKill(p)}>
                    End
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        )}
        {processes.length > ROW_LIMIT && (
          <div className="flex flex-wrap items-center gap-3 text-xs text-base-content/60">
            <span>
              {showAll ? `All ${processes.length} processes.` : `First ${ROW_LIMIT} of ${processes.length} processes, in the order chosen above.`}
            </span>
            <button className="link link-primary" onClick={() => setShowAll((v) => !v)}>
              {showAll ? `Show the first ${ROW_LIMIT}` : `Show all ${processes.length}`}
            </button>
          </div>
        )}
        {snapshot.processCount > snapshot.topProcesses.length && (
          <p className="text-base-content/60 text-xs">
            {snapshot.processCount - snapshot.topProcesses.length} more processes aren't listed (only the {snapshot.topProcesses.length} using the most memory are read).
          </p>
        )}
      </section>
      {investigating && <InvestigatePanel path={investigating} onClose={() => setInvestigating(null)} />}
    </div>
  );
}

function SortHeader({ label, k, sort, onSort }: { label: string; k: SortKey; sort: { key: SortKey; dir: SortDir }; onSort: (k: SortKey) => void }) {
  const active = sort.key === k;
  return (
    <th aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}>
      <button
        type="button"
        className={`inline-flex items-center gap-1 cursor-pointer select-none hover:text-base-content ${active ? "text-base-content" : ""}`}
        onClick={() => onSort(k)}
        title={`Sort by ${label.toLowerCase()}${active ? ` (click to reverse)` : ""}`}
      >
        {label}
        <span className={active ? "" : "opacity-30"} aria-hidden>
          {active ? (sort.dir === "asc" ? "▲" : "▼") : "↕"}
        </span>
      </button>
    </th>
  );
}

function Stat({ label, value, sub, percent }: { label: string; value: string; sub: string; percent?: number }) {
  return (
    <div className="stat">
      <span className="stat-title">{label}</span>
      <span className="stat-value text-2xl">{value}</span>
      <span className="stat-desc truncate" title={sub}>
        {sub}
      </span>
      {percent !== undefined && <progress className={`progress ${usageProgress(percent)} mt-2 h-1.5 w-full`} value={percent} max={100} />}
    </div>
  );
}

function MeterRow({ label, hint, used, total }: { label: string; hint?: string; used: number; total: number }) {
  const percent = total > 0 ? (used / total) * 100 : 0;
  return (
    <div className="grid grid-cols-[6rem_1fr_auto] items-center gap-3 text-xs">
      <span className="truncate" title={hint}>
        {label}
      </span>
      <progress className={`progress ${usageProgress(percent)}`} value={percent} max={100} />
      <span className="whitespace-nowrap text-base-content/60">
        {formatBytes(used)} / {formatBytes(total)}
      </span>
    </div>
  );
}

