import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { usageProgress } from "../lib/ui";
import { useEffect, useMemo, useRef, useState } from "react";
import { monitorLoop, refreshMs, type LoadMode } from "../lib/monitorLoad";
import { confirmAction, getSystemSnapshot, killProcess, openExternal, ProcessSnapshot, SystemSnapshot } from "../lib/tauri";
import InvestigatePanel from "./InvestigatePanel";
import SearchField, { SearchEmptyNotice } from "./SearchField";
import LineChart from "./LineChart";
import { matchesSearch, searchExcludesEveryEntry, searchOnlineUrl } from "../lib/search";
import { errorMessage, formatBytes, formatDuration } from "../lib/format";

const modeLabels = {
  normal: "Normal load · 2 s",
  high: "High load · 5 s",
  critical: "Critical load · 10 s",
  emergency: "Emergency · manual refresh",
} as const;
const HISTORY = 90;

interface Sample {
  cpu: number;
  memory: number;
  cores: number[];
}

type SortKey = "memory" | "cpu" | "name" | "pid";
type SortDir = "asc" | "desc";
const rowLimits = { normal: 100, high: 60, critical: 30, emergency: 10 };
/** First click on a column: biggest first for numbers, A→Z / lowest PID first otherwise. */
const DEFAULT_DIR: Record<SortKey, SortDir> = { memory: "desc", cpu: "desc", name: "asc", pid: "asc" };

export default function SystemMonitor({ active }: { active: boolean }) {
  const { language, t } = useLanguage();
  const [snapshot, setSnapshot] = useState<SystemSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState<{ key: SortKey; dir: SortDir }>({ key: "memory", dir: "desc" });
  const [showAll, setShowAll] = useState(false);
  const onSort = (key: SortKey) => setSort((s) => (s.key === key ? { key, dir: s.dir === "asc" ? "desc" : "asc" } : { key, dir: DEFAULT_DIR[key] }));
  const [investigating, setInvestigating] = useState<string | null>(null);
  const [history, setHistory] = useState<Sample[]>([]);
  const [mode, setMode] = useState<LoadMode>("normal");
  const modeRef = useRef<LoadMode>("normal");
  const refresh = useRef<(() => Promise<void>) | null>(null);
  const [readAt, setReadAt] = useState(0);
  const rowLimit = rowLimits[mode];
  const interval = refreshMs[mode];

  useEffect(() => {
    if (!active) return;
    let loop: ReturnType<typeof monitorLoop> | undefined;
    function visibility() {
      loop?.stop();
      refresh.current = null;
      if (document.hidden) return;
      loop = monitorLoop(modeRef.current, getSystemSnapshot, (next, level) => {
        const changed = modeRef.current !== level;
        modeRef.current = level;
        setMode(level);
        if (changed) setShowAll(false);
        setSnapshot(next);
        setReadAt(Date.now());
        setError(null);
        // LineChart assumes a uniform sampling interval.
        const sample = { cpu: next.cpuUsagePercent, memory: next.usedMemoryBytes, cores: next.perCoreUsagePercent };
        setHistory(h => level === "critical" || level === "emergency" ? []
          : changed ? [sample] : [...h.slice(-(HISTORY - 1)), sample]);
      }, e => setError(errorMessage(e)));
      refresh.current = loop.refresh;
    }
    visibility();
    document.addEventListener("visibilitychange", visibility);
    return () => {
      loop?.stop();
      refresh.current = null;
      document.removeEventListener("visibilitychange", visibility);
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
  const shown = showAll ? processes : processes.slice(0, rowLimit);

  async function handleKill(p: ProcessSnapshot) {
    const ok = await confirmAction(
      t("End {name} (PID {pid})?\n\nUnsaved work in that program will be lost.", { name: p.name, pid: String(p.pid) }),
      t("End process"),
    );
    if (!ok) return;
    try {
      // A manual or delayed display may still show a PID that has since been reused.
      const current = (await getSystemSnapshot()).topProcesses.find(item => item.pid === p.pid);
      if (!current || current.name !== p.name || current.exePath !== p.exePath) {
        setError(t("The process changed. Refresh the list and try again."));
        return;
      }
      await killProcess(p.pid);
      void refresh.current?.();
      setNotice(t("Ended {name} (PID {pid}).", { name: p.name, pid: String(p.pid) }));
      setError(null);
    } catch (e) {
      setNotice(null);
      setError(errorMessage(e));
    }
  }

  if (!snapshot) {
    return error ? (
      <div role="alert" className="alert alert-error alert-soft">
        <ErrorDetails error={error} fallback="Failed to read system stats." />
      </div>
    ) : (
      <div className="flex items-center gap-2 text-base-content/60">
        <span className="loading loading-spinner loading-sm" /> <Text message="Loading…" />
      </div>
    );
  }

  const memPercent = (snapshot.usedMemoryBytes / snapshot.totalMemoryBytes) * 100;

  return (
    <div className="flex flex-col gap-4" data-monitor-load={mode}>
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1><Text message="System Monitor" /></h1>
          <p className="text-base-content/60">
            {[snapshot.hostName, snapshot.osVersion, t("Uptime: {time}", { time: formatDuration(snapshot.uptimeSeconds) })].filter(Boolean).join(" · ")}
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span className={mode === "normal" ? "text-base-content/60" : "text-warning"} role="status">{t(modeLabels[mode])}</span>
          <time className="text-base-content/60">{new Date(readAt).toLocaleTimeString(language)}</time>
          <button className="btn btn-sm" onClick={() => void refresh.current?.()}>{t("Refresh")}</button>
        </div>
      </header>

      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <Stat label="CPU" value={`${snapshot.cpuUsagePercent.toLocaleString(language, { maximumFractionDigits: 0 })}%`} sub={snapshot.cpuBrand || t("Logical processors: {count}", { count: coreCount })} percent={snapshot.cpuUsagePercent} />
        <Stat
          label={t("Memory")}
          value={`${memPercent.toLocaleString(language, { maximumFractionDigits: 0 })}%`}
          sub={t("{used} of {total}", { used: formatBytes(snapshot.usedMemoryBytes), total: formatBytes(snapshot.totalMemoryBytes) })}
          percent={memPercent}
        />
        <Stat label={t("Processes")} value={snapshot.processCount.toLocaleString(language)} sub={t("Logical processors: {count}", { count: coreCount })} />
      </div>

      {(mode === "normal" || mode === "high") && <div key={mode} className="grid gap-4 lg:grid-cols-2">
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2><Text message="CPU utilization" /></h2>
            <span className="text-base-content/60 text-xs">{t("Last {count} min · 0–100%", { count: ((HISTORY * interval) / 60000).toLocaleString(language) })}</span>
          </div>
          <LineChart
            label={t("CPU utilization")}
            values={history.map((h) => h.cpu)}
            max={100}
            capacity={HISTORY}
            intervalMs={interval}
            format={(v) => `${v.toLocaleString(language, { minimumFractionDigits: 1, maximumFractionDigits: 1 })}%`}
          />
        </section>
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2><Text message="Memory in use" /></h2>
            <span className="text-base-content/60 text-xs">{t("Of {total}", { total: formatBytes(snapshot.totalMemoryBytes) })}</span>
          </div>
          <LineChart
            label={t("Memory in use")}
            values={history.map((h) => h.memory)}
            max={snapshot.totalMemoryBytes}
            capacity={HISTORY}
            intervalMs={interval}
            format={formatBytes}
            color="var(--color-secondary)"
          />
        </section>
      </div>}

      {mode === "normal" && <>
      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="Utilization by logical processor" /></h2>
          <span className="text-base-content/60 text-xs">{t("Logical processors: {count}", { count: coreCount })}</span>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-6">
          {snapshot.perCoreUsagePercent.map((usage, i) => (
            <div key={i} className="flex flex-col gap-1">
              <div className="flex justify-between text-xs">
                <span>CPU {i}</span>
                <span className="text-base-content/60">{usage.toLocaleString(language, { maximumFractionDigits: 0 })}%</span>
              </div>
              <LineChart
                label={`CPU ${i}`}
                values={history.map((h) => h.cores[i] ?? 0)}
                max={100}
                capacity={HISTORY}
                intervalMs={interval}
                format={(v) => `${v.toLocaleString(language, { maximumFractionDigits: 0 })}%`}
                height={44}
                compact
              />
            </div>
          ))}
        </div>
        <MeterRow label={t("Swap")} used={snapshot.usedSwapBytes} total={snapshot.totalSwapBytes} />
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <h2><Text message="Drives" /></h2>
        {snapshot.disks.map((disk) => (
          <MeterRow
            key={disk.mountPoint}
            label={`${disk.mountPoint}${disk.name ? ` ${disk.name}` : ""}`}
            hint={`${disk.fileSystem}${disk.isRemovable ? ` · ${t("Removable")}` : ""}`}
            used={disk.totalBytes - disk.availableBytes}
            total={disk.totalBytes}
          />
        ))}
      </section>
      </>}

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="Processes" /></h2>
          <SearchField placeholder={t("Filter by name, PID, or path")} value={filter} onChange={setFilter} />
        </div>
        {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}
        {notice && <div className="alert alert-info alert-soft">{notice}</div>}
        {searchExcludesEveryEntry(filter, snapshot.topProcesses.length, processes.length) ? (
          <SearchEmptyNotice onClear={() => setFilter("")} />
        ) : (
        <table className="table table-sm">
          <thead>
            <tr>
              <SortHeader label={t("Name")} k="name" sort={sort} onSort={onSort} />
              <SortHeader label="PID" k="pid" sort={sort} onSort={onSort} />
              <SortHeader label="CPU" k="cpu" sort={sort} onSort={onSort} />
              <SortHeader label={t("Memory")} k="memory" sort={sort} onSort={onSort} />
              <th></th>
            </tr>
          </thead>
          <tbody>
            {shown.map((p) => (
              <tr key={p.pid}>
                <td title={p.exePath ?? undefined}>{p.name}</td>
                <td className="text-base-content/60">{p.pid}</td>
                {/* sysinfo reports per-core share; normalize to whole-machine like Task Manager. */}
                <td>{(p.cpuUsagePercent / coreCount).toLocaleString(language, { minimumFractionDigits: 1, maximumFractionDigits: 1 })}%</td>
                <td>{formatBytes(p.memoryBytes)}</td>
                <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                  <button className="link link-primary" title={t("Look up {name} on the web", { name: p.name })} onClick={() => openExternal(searchOnlineUrl(p.name))}>
                    {t("Search online")}
                  </button>
                  {p.exePath && (
                    <button className="link link-primary" onClick={() => setInvestigating(p.exePath)}>
                      {t("Investigate")}
                    </button>
                  )}
                  <button className="link link-primary text-error" onClick={() => handleKill(p)}>
                    {t("End")}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        )}
        {processes.length > rowLimit && (
          <div className="flex flex-wrap items-center gap-3 text-xs text-base-content/60">
            <span>
              {showAll ? t("All {count} processes.", { count: processes.length }) : t("First {limit} of {count} processes, in the order chosen above.", { limit: rowLimit, count: processes.length })}
            </span>
            <button className="link link-primary" onClick={() => setShowAll((v) => !v)}>
              {showAll ? t("Show the first {count}", { count: rowLimit }) : t("Show all {count}", { count: processes.length })}
            </button>
          </div>
        )}
        {snapshot.processCount > snapshot.topProcesses.length && (
          <p className="text-base-content/60 text-xs">
            {t("Only the {shown} processes using the most memory are listed. Other processes: {hidden}.", {
              shown: snapshot.topProcesses.length, hidden: snapshot.processCount - snapshot.topProcesses.length,
            })}
          </p>
        )}
      </section>
      {investigating && <InvestigatePanel path={investigating} onClose={() => setInvestigating(null)} />}
    </div>
  );
}

function SortHeader({ label, k, sort, onSort }: { label: string; k: SortKey; sort: { key: SortKey; dir: SortDir }; onSort: (k: SortKey) => void }) {
  const { t } = useLanguage();
  const active = sort.key === k;
  return (
    <th aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}>
      <button
        type="button"
        className={`inline-flex items-center gap-1 cursor-pointer select-none hover:text-base-content ${active ? "text-base-content" : ""}`}
        onClick={() => onSort(k)}
        title={t(active ? "Reverse sort by {label}" : "Sort by {label}", { label })}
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

