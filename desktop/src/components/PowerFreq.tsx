import ErrorDetails, { TechnicalDetails } from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useEffect, useState } from "react";
import { getPowerInfo, PowerDraw, PowerInfo } from "../lib/tauri";
import { errorMessage } from "../lib/format";
import LineChart from "./LineChart";

const POLL_MS = 3000;
const HISTORY = 60;

const ghz = (mhz: number) => `${(mhz / 1000).toFixed(2)} GHz`;
const watts = (w: number) => `${w.toFixed(w < 10 ? 2 : 1)} W`;

type Sample = { mhz: number; celsius: number | null; watts: number | null };

/** The whole computer when reported, else the sum of the parts measured separately. */
function drawWatts(power: PowerDraw | null | undefined): number | null {
  if (!power) return null;
  if (power.systemWatts !== null) return power.systemWatts;
  const parts = power.components.filter((c) => !c.partOf);
  return parts.length ? parts.reduce((a, c) => a + c.watts, 0) : null;
}
const effectiveMhz = (p: PowerInfo, pct = p.performancePct) => (p.baseMhz * pct) / 100;

/** The zone Windows names for the CPU, else the hottest one. */
function cpuZone(p: PowerInfo) {
  return p.thermalZones.find((z) => /cpu/i.test(z.name)) ?? [...p.thermalZones].sort((a, b) => b.celsius - a.celsius)[0];
}

export default function PowerFreq({ active }: { active: boolean }) {
  const { t: ui } = useLanguage();
  const [info, setInfo] = useState<PowerInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<Sample[]>([]);

  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    async function poll() {
      try {
        const next = await getPowerInfo();
        if (cancelled) return;
        setInfo(next);
        setError(null);
        const mhz = next.baseMhz === 0 ? (busyMhz(next) ?? 0) : effectiveMhz(next);
        const celsius = next.baseMhz === 0 ? (next.cpuCelsius ?? null) : (cpuZone(next)?.celsius ?? null);
        setHistory((h) => [...h.slice(-(HISTORY - 1)), { mhz, celsius, watts: drawWatts(next.power) }]);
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

  if (!info) return <div className="flex flex-col gap-4">{error ? <div className="alert alert-error alert-soft"><ErrorDetails error={error} fallback="Failed to read power and frequency." /></div> : ui("Reading CPU sensors…")}</div>;
  // Apple silicon: no fixed base clock; live cluster clocks and sensors instead.
  if (info.baseMhz === 0 && info.platform !== "linux") return <AppleSiliconView info={info} error={error} history={history} />;
  const linux = info.platform === "linux";

  const zone = cpuZone(info);
  const temps = history.map((h) => h.celsius).filter((c): c is number => c !== null);
  const maxMhz = Math.max(info.baseMhz * 1.6, ...history.map((h) => h.mhz), ...info.corePerformancePct.map((p) => effectiveMhz(info, p)));

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1><Text message="Power & Freq" /></h1>
          <p className="text-base-content/60">
            {info.cpuName} · {ui("{cores} cores, {logical} logical processors", { cores: info.cores, logical: info.logical })} · {ui("Refreshes every {seconds} s", { seconds: POLL_MS / 1000 })}
          </p>
        </div>
      </header>

      {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}

      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <div className="stat">
          <span className="stat-title"><Text message="Effective speed" /></span>
          <span className="stat-value text-2xl">{ghz(effectiveMhz(info))}</span>
          <span className="stat-desc">
            {ui(info.baseKind === "max" ? "{percent}% of the {speed} maximum clock" : "{percent}% of the {speed} base clock", { percent: info.performancePct, speed: ghz(info.baseMhz) })}
            {info.performancePct > 100 && " · " + ui("Boosting")}
          </span>
        </div>
        <div className="stat">
          <span className="stat-title"><Text message="CPU temperature" /></span>
          <span className="stat-value text-2xl">{zone ? `${zone.celsius.toFixed(0)} °C` : "–"}</span>
          <span className="stat-desc">{zone ? ui(linux ? "Sensor: {name}" : "ACPI thermal zone: {name}", { name: linux ? zone.sensor ?? zone.name : zone.name }) : ui("No thermal zones reported")}</span>
        </div>
        <div className="stat">
          <span className="stat-title"><Text message="Power source" /></span>
          <span className="stat-value text-2xl">{info.onAc ? ui("Plugged in") : ui("Battery")}</span>
          <span className="stat-desc">{info.batteryPercent === null ? ui("No battery") : ui("Battery: {percent}%", { percent: info.batteryPercent })}</span>
        </div>
        {info.power && <PowerStat power={info.power} />}
        <div className="stat">
          <span className="stat-title">{linux ? ui("Power profile") : ui("Power plan")}</span>
          <span className="stat-value text-2xl">{info.powerPlan ?? "–"}</span>
        </div>
      </div>

      {info.note && <div className="alert alert-info alert-soft"><Text message="System reported additional information." /><TechnicalDetails detail={info.note} /></div>}

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2><Text message="Effective CPU speed" /></h2>
            <span className="text-base-content/60 text-xs">{ui("Last {minutes} min · 0–{max}", { minutes: (HISTORY * POLL_MS) / 60000, max: ghz(maxMhz) })}</span>
          </div>
          <LineChart label={ui("Effective CPU speed")} values={history.map((h) => h.mhz)} max={maxMhz} capacity={HISTORY} intervalMs={POLL_MS} format={ghz} />
        </section>
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2><Text message="CPU temperature" /></h2>
            <span className="text-base-content/60 text-xs">0–100 °C</span>
          </div>
          <LineChart label={ui("CPU temperature")} values={temps} max={100} capacity={HISTORY} intervalMs={POLL_MS} format={(c) => `${c.toFixed(1)} °C`} color="var(--color-warning)" />
        </section>
      </div>

      {info.power && <PowerSection power={info.power} history={history} />}

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="Speed by logical processor" /></h2>
          <span className="text-base-content/60 text-xs"><Text message="bar = share of the highest speed shown" /></span>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-6">
          {info.corePerformancePct.map((pct, i) => (
            <div key={i} className="flex flex-col gap-1">
              <div className="flex justify-between text-xs">
                <span>CPU {i}</span>
                <span className="text-base-content/60">{ghz(effectiveMhz(info, pct))}</span>
              </div>
              <progress
                className={`progress h-1.5 ${pct > 100 ? "progress-warning" : "progress-primary"}`}
                value={Math.min(100, (effectiveMhz(info, pct) / maxMhz) * 100)}
                max={100}
              />
            </div>
          ))}
        </div>
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <h2><Text message="Thermal zones" /></h2>
        {info.thermalZones.length === 0 ? (
          <p className="text-base-content/60">{linux ? ui("This system reports no thermal zones or CPU temperature sensors.") : ui("This PC's firmware doesn't report any ACPI thermal zones.")}</p>
        ) : (
          <table className="table table-sm">
            <thead>
              <tr>
                <th><Text message="Zone" /></th>
                <th><Text message="Temperature" /></th>
              </tr>
            </thead>
            <tbody>
              {[...info.thermalZones]
                .sort((a, b) => b.celsius - a.celsius)
                .map((z) => (
                  <tr key={z.sensor ?? z.name}>
                    <td title={z.sensor}>{z.name}</td>
                    <td>{z.celsius.toFixed(1)} °C</td>
                  </tr>
                ))}
            </tbody>
          </table>
        )}
        <p className="text-base-content/60 text-xs">
          {ui(linux
            ? "Linux readings come from /sys: ACPI thermal zones, CPU sensors, cpufreq, RAPL, battery, and hwmon."
            : "Zone names come from the firmware. CPUZ usually means CPU, BATZ battery, and CHGZ charger. Windows needs a hardware sensor driver to report CPU package power.")}
        </p>
      </section>
    </div>
  );
}

/** Average clock of the cores that were running, weighted by how long each ran. */
function busyMhz(info: PowerInfo): number | null {
  const cores = info.coreSpeeds ?? [];
  const weight = cores.reduce((a, c) => a + c.activePct, 0);
  return weight > 0 ? cores.reduce((a, c) => a + c.mhz * c.activePct, 0) / weight : cores.length ? 0 : null;
}

/** Apple silicon: live cluster and core clocks (IOReport) and the chip's own sensors, read without admin rights. */
function AppleSiliconView({ info, error, history }: { info: PowerInfo; error: string | null; history: Sample[] }) {
  const { t: ui } = useLanguage();
  const layout =
    info.performanceCores && info.efficiencyCores
      ? `${info.performanceCores} performance + ${info.efficiencyCores} efficiency cores`
      : `${info.cores} cores, ${info.logical} logical processors`;
  const throttled = info.thermalState != null && info.thermalState !== "Nominal";
  const clusters = info.clusters ?? [];
  const cores = info.coreSpeeds ?? [];
  const peak = Math.max(1, ...clusters.map((c) => c.maxMhz));
  const now = busyMhz(info);
  const temps = history.map((h) => h.celsius).filter((c): c is number => c !== null);
  const pClusters = clusters.filter((c) => c.kind === "performance");
  const eClusters = clusters.filter((c) => c.kind === "efficiency");
  const clusterSummary = (list: typeof clusters) =>
    list.length ? `${ghz(list.reduce((a, c) => Math.max(a, c.mhz), 0))} of ${ghz(list[0].maxMhz)}` : "–";
  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1><Text message="Power & Freq" /></h1>
          <p className="text-base-content/60">
            {info.cpuName} · {layout} · {ui("Refreshes every {seconds} s", { seconds: POLL_MS / 1000 })}
          </p>
        </div>
      </header>

      {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}

      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <div className="stat">
          <span className="stat-title"><Text message="CPU speed" /></span>
          <span className="stat-value text-2xl">{now === null ? "–" : now === 0 ? ui("Idle") : ghz(now)}</span>
          <span className="stat-desc">
            P {clusterSummary(pClusters)} · E {clusterSummary(eClusters)}
          </span>
        </div>
        <div className="stat">
          <span className="stat-title"><Text message="CPU temperature" /></span>
          <span className="stat-value text-2xl">{info.cpuCelsius != null ? `${info.cpuCelsius.toFixed(0)} °C` : "–"}</span>
          <span className="stat-desc">{info.cpuCelsius != null ? ui("Average of the CPU die sensors") : ui("No CPU sensors reported")}</span>
        </div>
        <div className={`stat ${throttled ? "bg-warning/10" : ""}`}>
          <span className="stat-title"><Text message="Thermal state" /></span>
          <span className="stat-value text-2xl">{info.thermalState ?? "–"}</span>
          <span className="stat-desc">{throttled ? ui("macOS is slowing the CPU to cool down") : ui("No throttling")}</span>
        </div>
        <div className="stat">
          <span className="stat-title"><Text message="Power" /></span>
          <span className="stat-value text-2xl">{info.onAc ? ui("Plugged in") : ui("Battery")}</span>
          <span className="stat-desc">
            {info.batteryPercent === null ? ui("No battery") : ui("Battery: {percent}%", { percent: info.batteryPercent })}
            {info.powerPlan ? ` · ${info.powerPlan}` : ""}
          </span>
        </div>
        {info.power && <PowerStat power={info.power} />}
      </div>

      {info.note && <div className="alert alert-info alert-soft"><Text message="System reported additional information." /><TechnicalDetails detail={info.note} /></div>}

      {(clusters.length > 0 || temps.length > 0) && (
        <div className="grid gap-4 lg:grid-cols-2">
          <section className="card card-border bg-base-100 p-4 gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2><Text message="CPU speed" /></h2>
              <span className="text-base-content/60 text-xs">{ui("Busy cores, last {minutes} min · 0–{max}", { minutes: (HISTORY * POLL_MS) / 60000, max: ghz(peak) })}</span>
            </div>
            <LineChart label={ui("CPU speed")} values={history.map((h) => h.mhz)} max={peak} capacity={HISTORY} intervalMs={POLL_MS} format={ghz} />
          </section>
          <section className="card card-border bg-base-100 p-4 gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2><Text message="CPU temperature" /></h2>
              <span className="text-base-content/60 text-xs">0–100 °C</span>
            </div>
            <LineChart label={ui("CPU temperature")} values={temps} max={100} capacity={HISTORY} intervalMs={POLL_MS} format={(c) => `${c.toFixed(1)} °C`} color="var(--color-warning)" />
          </section>
        </div>
      )}

      {info.power && <PowerSection power={info.power} history={history} />}

      {clusters.length > 0 && (
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2><Text message="Clusters and cores" /></h2>
            <span className="text-base-content/60 text-xs"><Text message="clock while running · share of time running" /></span>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {clusters.map((c) => (
              <div key={c.name} className="rounded-box border border-base-300 p-3 flex flex-col gap-1.5">
                <div className="flex justify-between text-sm">
                  <strong>{c.name}</strong>
                  <span>{c.mhz ? ghz(c.mhz) : ui("Idle")}</span>
                </div>
                <progress className={`progress h-1.5 ${c.kind === "performance" ? "progress-primary" : "progress-secondary"}`} value={(c.mhz / c.maxMhz) * 100} max={100} />
                <span className="text-base-content/60 text-xs">
                  {ui("Maximum {speed} · active {percent}% of the time", { speed: ghz(c.maxMhz), percent: Math.round(c.activePct) })}
                </span>
              </div>
            ))}
          </div>
          {cores.length > 0 && (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-6">
              {cores.map((c) => (
                <div key={c.name} className="flex flex-col gap-1" title={`${c.kind === "performance" ? "Performance" : "Efficiency"} core, running ${c.activePct.toFixed(0)}% of the time`}>
                  <div className="flex justify-between text-xs">
                    <span>{c.name}</span>
                    <span className="text-base-content/60">{c.mhz ? ghz(c.mhz) : ui("Idle")}</span>
                  </div>
                  <progress className={`progress h-1.5 ${c.kind === "performance" ? "progress-primary" : "progress-secondary"}`} value={c.activePct} max={100} />
                </div>
              ))}
            </div>
          )}
          <p className="text-base-content/60 text-xs">
            <Text message="Bars show how busy each core was. Apple silicon changes frequency many times a second. Speed is averaged while the core runs during a 250 ms sample." />
          </p>
        </section>
      )}

      {info.thermalZones.length > 0 && (
        <details className="collapse collapse-arrow card-border bg-base-100">
          <summary className="collapse-title flex flex-wrap items-baseline gap-2">
            <h2><Text message="Temperature sensors" /></h2>
            <span className="text-base-content/60 text-xs">
              {ui("{count} sensors · hottest {temperature} °C", { count: info.thermalZones.length, temperature: Math.round(Math.max(...info.thermalZones.map(zone => zone.celsius))) })}
            </span>
          </summary>
          <div className="collapse-content overflow-x-auto">
            <table className="table table-sm">
              <thead>
                <tr>
                  <th><Text message="Sensor" /></th>
                  <th><Text message="Temperature" /></th>
                </tr>
              </thead>
              <tbody>
                {[...info.thermalZones]
                  .sort((a, b) => b.celsius - a.celsius)
                  .map((z) => (
                    <tr key={z.sensor ?? z.name}>
                      <td title={z.sensor}>{z.name}</td>
                      <td>{z.celsius.toFixed(1)} °C</td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
      <p className="text-base-content/60 text-xs">
        <Text message="Read directly from the chip using IOReport, temperature sensors and the battery gauge, the same sources powermetrics uses. Administrator rights are unnecessary." />
      </p>
    </div>
  );
}

function PowerStat({ power }: { power: PowerDraw }) {
  const { t: ui } = useLanguage();
  const total = drawWatts(power);
  return (
    <div className="stat">
      <span className="stat-title"><Text message="Power draw" /></span>
      <span className="stat-value text-2xl">{total === null ? "–" : watts(total)}</span>
      <span className="stat-desc">{ui(power.systemWatts !== null ? "Whole computer" : total !== null ? "Measured parts only" : "Not reported")}</span>
    </div>
  );
}

/** What the computer and its parts are drawing, with the recent history. */
function PowerSection({ power, history }: { power: PowerDraw; history: Sample[] }) {
  const { t: ui } = useLanguage();
  const values = history.map((h) => h.watts).filter((w): w is number => w !== null);
  const scale = Math.max(5, Math.ceil((Math.max(0, ...values) * 1.25) / 5) * 5);
  const total = drawWatts(power);
  const widest = Math.max(1, total ?? 0, ...power.components.map((c) => c.watts));
  const battery = power.batteryWatts;
  return (
    <section className="card card-border bg-base-100 p-4 gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2><Text message="Power consumption" /></h2>
        <span className="text-base-content/60 text-xs">
          {ui(power.systemWatts !== null ? "Whole computer" : "Measured parts only")}{" · "}
          {ui("Last {minutes} min · 0–{max}", { minutes: (HISTORY * POLL_MS) / 60000, max: scale + " W" })}
        </span>
      </div>
      {values.length > 0 && (
        <LineChart label={ui("Power draw")} values={values} max={scale} capacity={HISTORY} intervalMs={POLL_MS} format={watts} color="var(--color-accent)" />
      )}
      <div className="grid gap-4 md:grid-cols-2">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm content-start">
          <dt className="text-base-content/60"><Text message="Whole computer" /></dt>
          <dd>{power.systemWatts !== null ? `${watts(power.systemWatts)} · ${power.systemSource ?? ""}` : ui("Not reported")}</dd>
          {power.adapterWatts !== null && (
            <>
              <dt className="text-base-content/60"><Text message="From the charger" /></dt>
              <dd>{watts(power.adapterWatts)}</dd>
            </>
          )}
          {battery !== null && (
            <>
              <dt className="text-base-content/60"><Text message="Battery" /></dt>
              <dd>{battery > 0 ? `discharging ${watts(battery)}` : `charging ${watts(-battery)}`}</dd>
            </>
          )}
        </dl>
        {power.components.length > 0 && (
          <div className="flex flex-col gap-2">
            {power.components.map((c) => (
              <div key={c.name} className={`flex flex-col gap-1 ${c.partOf ? "pl-4" : ""}`} title={c.partOf ? `Included in ${c.partOf}` : undefined}>
                <div className="flex justify-between text-xs">
                  <span>{c.name}</span>
                  <span className="text-base-content/60">{watts(c.watts)}</span>
                </div>
                <progress className={`progress h-1.5 ${c.partOf ? "progress-secondary" : "progress-accent"}`} value={(c.watts / widest) * 100} max={100} />
              </div>
            ))}
          </div>
        )}
      </div>
      {power.note && <p className="text-base-content/60 text-xs">{power.note}</p>}
    </section>
  );
}
