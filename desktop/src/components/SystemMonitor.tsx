import { useEffect, useState } from "react";
import { getSystemSnapshot, SystemSnapshot } from "../lib/tauri";
import { formatBytes } from "../lib/format";

const REFRESH_INTERVAL_MS = 2000;

export default function SystemMonitor() {
  const [snapshot, setSnapshot] = useState<SystemSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    async function poll() {
      try {
        const next = await getSystemSnapshot();
        if (!cancelled) {
          setSnapshot(next);
          setError(null);
        }
      } catch (e) {
        if (!cancelled) setError(String(e));
      }
    }

    poll();
    const interval = setInterval(poll, REFRESH_INTERVAL_MS);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, []);

  if (error) return <div className="panel error">Failed to read system stats: {error}</div>;
  if (!snapshot) return <div className="panel">Loading…</div>;

  return (
    <div className="panel">
      <section>
        <h2>CPU — {snapshot.cpuUsagePercent.toFixed(1)}%</h2>
        <div className="core-bars">
          {snapshot.perCoreUsagePercent.map((usage, i) => (
            <div key={i} className="core-bar" title={`Core ${i}: ${usage.toFixed(1)}%`}>
              <div className="core-bar-fill" style={{ height: `${usage}%` }} />
            </div>
          ))}
        </div>
      </section>

      <section>
        <h2>Memory</h2>
        <MeterRow label="RAM" used={snapshot.usedMemoryBytes} total={snapshot.totalMemoryBytes} />
        <MeterRow label="Swap" used={snapshot.usedSwapBytes} total={snapshot.totalSwapBytes} />
      </section>

      <section>
        <h2>Disks</h2>
        <table>
          <thead>
            <tr>
              <th>Volume</th>
              <th>Mount</th>
              <th>Used</th>
              <th>Total</th>
            </tr>
          </thead>
          <tbody>
            {snapshot.disks.map((disk) => (
              <tr key={disk.mountPoint}>
                <td>{disk.name || disk.mountPoint}</td>
                <td>{disk.mountPoint}</td>
                <td>{formatBytes(disk.totalBytes - disk.availableBytes)}</td>
                <td>{formatBytes(disk.totalBytes)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section>
        <h2>Top processes (by memory)</h2>
        <table>
          <thead>
            <tr>
              <th>PID</th>
              <th>Name</th>
              <th>CPU</th>
              <th>Memory</th>
            </tr>
          </thead>
          <tbody>
            {snapshot.topProcesses.map((p) => (
              <tr key={p.pid}>
                <td>{p.pid}</td>
                <td>{p.name}</td>
                <td>{p.cpuUsagePercent.toFixed(1)}%</td>
                <td>{formatBytes(p.memoryBytes)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}

function MeterRow({ label, used, total }: { label: string; used: number; total: number }) {
  const percent = total > 0 ? (used / total) * 100 : 0;
  return (
    <div className="meter-row">
      <span className="meter-label">{label}</span>
      <div className="meter">
        <div className="meter-fill" style={{ width: `${percent}%` }} />
      </div>
      <span className="meter-value">
        {formatBytes(used)} / {formatBytes(total)}
      </span>
    </div>
  );
}
