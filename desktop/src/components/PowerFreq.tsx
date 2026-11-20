import { useEffect, useState } from "react";
import { getPowerInfo, PowerInfo } from "../lib/tauri";
import { errorMessage } from "../lib/format";
import LineChart from "./LineChart";

const POLL_MS = 3000;
const HISTORY = 60;

const ghz = (mhz: number) => `${(mhz / 1000).toFixed(2)} GHz`;
const effectiveMhz = (p: PowerInfo, pct = p.performancePct) => (p.baseMhz * pct) / 100;

/** The zone Windows names for the CPU, else the hottest one. */
function cpuZone(p: PowerInfo) {
  return p.thermalZones.find((z) => /cpu/i.test(z.name)) ?? [...p.thermalZones].sort((a, b) => b.celsius - a.celsius)[0];
}

export default function PowerFreq({ active }: { active: boolean }) {
  const [info, setInfo] = useState<PowerInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<{ mhz: number; celsius: number | null }[]>([]);

  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    async function poll() {
      try {
        const next = await getPowerInfo();
        if (cancelled) return;
        setInfo(next);
        setError(null);
        setHistory((h) => [...h.slice(-(HISTORY - 1)), { mhz: effectiveMhz(next), celsius: cpuZone(next)?.celsius ?? null }]);
      } catch (e) {
        if (!cancelled) setError(errorMessage(e));
      }
    }
    poll();
    const timer = window.setInterval(poll, POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [active]);

  if (!info) return <div className="panel">{error ? <div className="error">Failed to read power and frequency: {error}</div> : "Reading CPU sensors…"}</div>;
  // Apple silicon gives no clock speed without admin tools: show what the Mac does report.
  if (info.baseMhz === 0) return <NoClockView info={info} error={error} />;

  const zone = cpuZone(info);
  const temps = history.map((h) => h.celsius).filter((c): c is number => c !== null);
  const maxMhz = Math.max(info.baseMhz * 1.6, ...history.map((h) => h.mhz), ...info.corePerformancePct.map((p) => effectiveMhz(info, p)));

  return (
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>Power &amp; Freq</h1>
          <p className="muted">
            {info.cpuName} · {info.cores} cores, {info.logical} logical processors · updated every {POLL_MS / 1000}s
          </p>
        </div>
      </header>

      {error && <div className="error">{error}</div>}

      <div className="stat-grid four">
        <div className="stat card">
          <span className="stat-label">Effective speed</span>
          <span className="stat-value">{ghz(effectiveMhz(info))}</span>
          <span className="muted small">
            {info.performancePct}% of the {ghz(info.baseMhz)} base clock{info.performancePct > 100 ? " · boosting" : ""}
          </span>
        </div>
        <div className="stat card">
          <span className="stat-label">CPU temperature</span>
          <span className="stat-value">{zone ? `${zone.celsius.toFixed(0)} °C` : "–"}</span>
          <span className="muted small">{zone ? `ACPI thermal zone ${zone.name}` : "no thermal zones reported"}</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Power source</span>
          <span className="stat-value">{info.onAc ? "Plugged in" : "Battery"}</span>
          <span className="muted small">{info.batteryPercent === null ? "no battery" : `battery ${info.batteryPercent}%`}</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Power plan</span>
          <span className="stat-value">{info.powerPlan ?? "–"}</span>
        </div>
      </div>

      <div className="chart-pair">
        <section className="card">
          <div className="card-header">
            <h2>Effective CPU speed</h2>
            <span className="muted small">last {(HISTORY * POLL_MS) / 60000} min · 0–{ghz(maxMhz)}</span>
          </div>
          <LineChart label="Effective CPU speed" values={history.map((h) => h.mhz)} max={maxMhz} capacity={HISTORY} intervalMs={POLL_MS} format={ghz} />
        </section>
        <section className="card">
          <div className="card-header">
            <h2>CPU temperature</h2>
            <span className="muted small">0–100 °C</span>
          </div>
          <LineChart label="CPU temperature" values={temps} max={100} capacity={HISTORY} intervalMs={POLL_MS} format={(c) => `${c.toFixed(1)} °C`} color="var(--warn)" />
        </section>
      </div>

      <section className="card">
        <div className="card-header">
          <h2>Speed by logical processor</h2>
          <span className="muted small">bar = share of the highest speed shown</span>
        </div>
        <div className="core-grid">
          {info.corePerformancePct.map((pct, i) => (
            <div key={i} className="core-tile">
              <div className="core-tile-head">
                <span>CPU {i}</span>
                <span className="muted">{ghz(effectiveMhz(info, pct))}</span>
              </div>
              <div className="meter">
                <div className={`meter-fill ${pct > 100 ? "high" : ""}`} style={{ width: `${Math.min(100, (effectiveMhz(info, pct) / maxMhz) * 100)}%` }} />
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="card">
        <h2>Thermal zones</h2>
        {info.thermalZones.length === 0 ? (
          <p className="muted">This PC's firmware doesn't report any ACPI thermal zones.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Zone</th>
                <th>Temperature</th>
              </tr>
            </thead>
            <tbody>
              {[...info.thermalZones]
                .sort((a, b) => b.celsius - a.celsius)
                .map((z) => (
                  <tr key={z.name}>
                    <td>{z.name}</td>
                    <td>{z.celsius.toFixed(1)} °C</td>
                  </tr>
                ))}
            </tbody>
          </table>
        )}
        <p className="muted small">
          Zone names come from the PC's firmware (CPUZ is usually the processor, BATZ the battery, CHGZ the charger). CPU package power isn't exposed by
          Windows without a hardware-sensor driver, so it isn't shown.
        </p>
      </section>
    </div>
  );
}

function NoClockView({ info, error }: { info: PowerInfo; error: string | null }) {
  const layout =
    info.performanceCores && info.efficiencyCores
      ? `${info.performanceCores} performance + ${info.efficiencyCores} efficiency cores`
      : `${info.cores} cores, ${info.logical} logical processors`;
  const throttled = info.thermalState != null && info.thermalState !== "Nominal";
  return (
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>Power &amp; Freq</h1>
          <p className="muted">
            {info.cpuName} · {layout} · updated every {POLL_MS / 1000}s
          </p>
        </div>
      </header>

      {error && <div className="error">{error}</div>}

      <div className="stat-grid four">
        <div className="stat card">
          <span className="stat-label">Thermal state</span>
          <span className="stat-value">{info.thermalState ?? "–"}</span>
          <span className="muted small">{throttled ? "macOS is slowing the CPU to cool down" : "not throttling"}</span>
        </div>
        <div className="stat card">
          <span className="stat-label">CPU</span>
          <span className="stat-value">{info.cores} cores</span>
          <span className="muted small">{layout}</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Power source</span>
          <span className="stat-value">{info.onAc ? "Plugged in" : "Battery"}</span>
          <span className="muted small">{info.batteryPercent === null ? "no battery" : `battery ${info.batteryPercent}%`}</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Power mode</span>
          <span className="stat-value">{info.powerPlan ?? "–"}</span>
        </div>
      </div>

      {info.note && (
        <section className="card">
          <h2>Clock speed and temperature</h2>
          <p className="muted">{info.note}</p>
        </section>
      )}
    </div>
  );
}
