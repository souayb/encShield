import type { Language, Message } from "../lib/messages";
import { Text, useLanguage } from "../lib/i18n";
import { type KeyboardEvent, type PointerEvent, useCallback, useEffect, useRef, useState } from "react";
import { FleetDashboardData, FleetPanel, FleetPoint, FleetServer, FleetSource, queryFleet } from "../lib/fleet";
import { formatBytes } from "../lib/format";
import { useFleetReading } from "../lib/useFleetReading";
import FleetExplain from "./FleetExplain";
import FleetFeedback from "./FleetFeedback";

type Unit = "percent" | "bytes" | "bytes/sec" | "packets/sec" | "count";
interface Chart {
  id: string;
  name: Message;
  unit: Unit;
  meaning: Message;
}

type PlotSeries = FleetPanel["series"][number] & { color: string; peak: number };

const groups: { name: Message; charts: Chart[] }[] = [
  { name: "Compute", charts: [
    { id: "cpu", name: "CPU utilization", unit: "percent", meaning: "How busy the whole processor has been. Brief peaks are common. Sustained high use can mean work is waiting." },
    { id: "memory", name: "Memory utilization", unit: "percent", meaning: "The share of working memory in use. Linux counts memory it can quickly free as available." },
    { id: "cores", name: "CPU by logical core", unit: "percent", meaning: "Each line is one logical processor. One busy core can slow an application even when average CPU use is low." },
    { id: "load", name: "System load", unit: "count", meaning: "Work running or waiting, averaged over 1, 5, and 15 minutes. A higher one-minute line points to a recent increase." },
  ] },
  { name: "Storage", charts: [
    { id: "disk", name: "Root filesystem usage", unit: "percent", meaning: "How full the filesystem that holds the operating system is. Running out of room can prevent the server from writing files." },
    { id: "mounts", name: "Space available by mount", unit: "bytes", meaning: "Free space at each mounted location. A falling line shows where files are using more space." },
    { id: "diskIo", name: "Disk read and write throughput", unit: "bytes/sec", meaning: "How much data each device reads and writes per second. High activity alone does not tell you whether the device is slow." },
  ] },
  { name: "Network", charts: [
    { id: "traffic", name: "Total network throughput", unit: "bytes/sec", meaning: "How much data the server receives and sends per second across monitored connections." },
    { id: "interfaces", name: "Network traffic by interface", unit: "bytes/sec", meaning: "Data sent and received through individual network connections. Compare the lines to see which connection changed." },
    { id: "packetLoss", name: "Interface errors and drops", unit: "packets/sec", meaning: "Packets the server could not handle or dropped. Sustained changes can help locate problems on a connection." },
  ] },
  { name: "Alerts and journal", charts: [
    { id: "firing", name: "Firing alert history", unit: "count", meaning: "How many alert rules were firing at each point in time. A rise marks when more monitored conditions triggered." },
    { id: "journal", name: "Journal events per minute", unit: "count", meaning: "How many system messages arrived in a minute. Compare spikes with the messages in Logs." },
  ] },
];

const chartColors = ["info", "secondary", "accent", "warning", "error", "primary", "success"]
  .map((color) => `color-mix(in srgb, var(--color-${color}) 84%, var(--color-base-content))`);
const emptyPanel: FleetPanel = { series: [], partial: false };

function display(value: number, unit: Unit, language: Language, axis = false) {
  if (unit === "percent") return `${axis ? Math.round(value) : value.toLocaleString(language, { minimumFractionDigits: 1, maximumFractionDigits: 1 })}%`;
  if (unit === "bytes" || unit === "bytes/sec") return `${formatBytes(Math.max(0, Math.round(value)))}${unit === "bytes/sec" ? "/s" : ""}`;
  const number = new Intl.NumberFormat(language, { maximumSignificantDigits: 3 }).format(value);
  return unit === "packets/sec" && !axis ? `${number} pkt/s` : number;
}

function closest(points: FleetPoint[], timestamp: number, step: number) {
  let low = 0;
  let high = points.length;
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    if (points[middle][0] < timestamp) low = middle + 1;
    else high = middle;
  }
  const after = points[low];
  const before = points[low - 1];
  const candidate = !before || (after && after[0] - timestamp < timestamp - before[0]) ? after : before;
  return candidate && Math.abs(candidate[0] - timestamp) <= step / 2 ? candidate : undefined;
}

interface MetricsProps {
  source: FleetSource;
  active: boolean;
  refresh: number;
  interval: number;
  minutes: number;
  end?: number;
  server: FleetServer;
  onAiSettings: () => void;
  onLogs: () => void;
}

export default function FleetMetrics({ source, active, refresh, interval, minutes, end, server, onAiSettings, onLogs }: MetricsProps) {
  const { t: ui } = useLanguage();
  const [focus, setFocus] = useState<string>();
  const [choices, setChoices] = useState<Record<string, string[]>>({});
  const id = server.id;
  const reading = useFleetReading(useCallback(() => queryFleet(source, { kind: "dashboard", id, minutes, end }),
    [source, id, minutes, end]), active, refresh, interval);
  const detail = useRef<HTMLDivElement>(null);
  useEffect(() => { if (focus) detail.current?.scrollIntoView({ block: "nearest" }); }, [focus]);

  return <div className="fleet-panels">
    <FleetFeedback reading={reading} />
    {reading.data && groups.map((group) => <details className="fleet-chart-group" key={group.name} open>
      <summary>{ui(group.name)}</summary>
      <div className="fleet-chart-grid">
        {group.charts.map((chart) => {
          const panel = reading.data?.panels[chart.id] ?? emptyPanel;
          const all = panel.series.map((series, index) => ({
            ...series, color: chartColors[index % chartColors.length], peak: Math.max(0, ...series.points.map((point) => point[1])),
          }));
          const selected = choices[chart.id];
          const visible = selected
            ? all.filter((series) => selected.includes(series.name))
            : [...all].sort((a, b) => b.peak - a.peak).slice(0, 4);
          const displayed = { ...panel, series: visible };
          return <article className={`fleet-graph${focus === chart.id ? " fleet-graph-selected" : ""}`} key={chart.id}>
            <div className="fleet-heading-row">
              <h3>{ui(chart.name)}</h3>
              <div className="fleet-toolbar">
                {chart.id === "journal" && <button className="fleet-quiet" onClick={onLogs}><Text message="View logs" /></button>}
                <button className="fleet-quiet" aria-label={ui("Explain {metric}", { metric: ui(chart.name) })} aria-expanded={focus === chart.id}
                  onClick={() => setFocus(focus === chart.id ? undefined : chart.id)}><Text message="Explain" /></button>
              </div>
            </div>
            <Plot chart={chart} all={all} visible={visible} partial={panel.partial} window={reading.data!}
              onSeriesChange={(names) => setChoices((previous) => ({ ...previous, [chart.id]: names }))} />
            {focus === chart.id && <div className="fleet-graph-detail" ref={detail}>
              <ChartExplain
                key={JSON.stringify([chart.id, minutes, end, selected])}
                chart={chart}
                panel={displayed}
                window={reading.data!}
                simulated={source.demo}
                onAiSettings={onAiSettings}
              />
              <button className="fleet-quiet" disabled={!visible.length}
                onClick={() => exportSeries(id, chart, displayed, reading.data!)}><Text message="Export graph data" /></button>
            </div>}
          </article>;
        })}
      </div>
    </details>)}
  </div>;
}

function exportSeries(id: string, chart: Chart, panel: FleetPanel, window: FleetDashboardData) {
  const blob = new Blob([JSON.stringify({
    server: id, metric: chart.id, unit: chart.unit, start: window.start, end: window.end, series: panel.series,
  }, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${id}-${chart.id}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function ChartExplain({ chart, panel, window, simulated, onAiSettings }: {
  chart: Chart; panel: FleetPanel; window: FleetDashboardData; simulated: boolean; onAiSettings: () => void;
}) {
  const { language, t: ui } = useLanguage();
  const series = panel.series.map((item) => {
    const values = item.points.map((point) => point[1]);
    return {
      name: item.name.slice(0, 96),
      latest: item.points.at(-1),
      minimum: Math.min(...values),
      maximum: Math.max(...values),
      samples: item.points.length,
      examplePoints: item.points.filter((_, i) => i % Math.ceil(item.points.length / 8) === 0),
    };
  });
  const first = series[0];
  return <FleetExplain onAiSettings={onAiSettings} explanation={{
    title: chart.name,
    description: chart.meaning,
    observation: series.length === 1 && first.latest
      ? ui("Latest {value} · range {min} to {max}.", { value: display(first.latest[1], chart.unit, language), min: display(first.minimum, chart.unit, language), max: display(first.maximum, chart.unit, language) })
      : series.length ? `${series.length} series reported in this window.` : "No samples are available in this window.",
    readings: {
      simulated, start: window.start, end: window.end, unit: chart.unit, partial: panel.partial,
      series: series.slice(0, 24),
      seriesCount: series.length,
    },
  }} />;
}

function Plot({ chart, all, visible, partial, window, onSeriesChange }: {
  chart: Chart;
  all: PlotSeries[];
  visible: PlotSeries[];
  partial: boolean;
  window: FleetDashboardData;
  onSeriesChange: (names: string[]) => void;
}) {
  const { language, t: ui } = useLanguage();
  const timeLabel = new Intl.DateTimeFormat(language, { hour: "2-digit", minute: "2-digit" });
  const exactTime = new Intl.DateTimeFormat(language, { dateStyle: "medium", timeStyle: "medium" });
  const [cursor, setCursor] = useState<number>();
  const peak = Math.max(0, ...visible.map((item) => item.peak));
  const maximum = chart.unit === "percent" ? 100 : peak === 0 ? 1 : 2 ** Math.ceil(Math.log2(peak));
  const width = 480;
  const left = 58;
  const right = 471;
  const top = 11;
  const bottom = 136;
  const span = window.end - window.start;
  const x = (time: number) => left + (time - window.start) / span * (right - left);
  const y = (value: number) => bottom - Math.min(1, Math.max(0, value / maximum)) * (bottom - top);
  const at = cursor === undefined ? undefined : Math.max(window.start, Math.min(window.end, cursor));
  const peek = at === undefined ? [] : visible.map((series) => ({ ...series, point: closest(series.points, at, window.step) }));

  function focusTime(event: KeyboardEvent<SVGSVGElement>) {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    event.preventDefault();
    const change = event.key === "ArrowLeft" ? -window.step : window.step;
    setCursor(Math.max(window.start, Math.min(window.end, (at ?? window.end) + change)));
  }

  function followPointer(event: PointerEvent<SVGSVGElement>) {
    const box = event.currentTarget.getBoundingClientRect();
    const position = ((event.clientX - box.left) / box.width * width - left) / (right - left);
    setCursor(window.start + span * Math.max(0, Math.min(1, position)));
  }

  return <>
    {partial && all.length > 0 && <p className="fleet-warn small"><Text message="Some series could not be loaded." /></p>}
    {!all.length ? <p className="fleet-plot-empty muted">{partial ? ui("This data source is unavailable.") : ui("No samples in this window.")}</p> : <>
      <div className="fleet-plot">
        <svg viewBox="0 0 480 157" role="img" aria-label={`${chart.name}. Use arrow keys to inspect readings.`}
          tabIndex={0} onKeyDown={focusTime} onPointerMove={followPointer} onPointerLeave={() => setCursor(undefined)} onBlur={() => setCursor(undefined)}>
          {[0, 0.25, 0.5, 0.75, 1].map((tick) => <g key={tick}>
            <line x1={left} y1={y(tick * maximum)} x2={right} y2={y(tick * maximum)} className="fleet-grid-line" />
            {tick % 0.5 === 0 && <text x={left - 6} y={y(tick * maximum) + 3} textAnchor="end">{display(tick * maximum, chart.unit, language, true)}</text>}
          </g>)}
          {[0, 0.25, 0.5, 0.75, 1].map((tick) => {
            const time = window.start + tick * span;
            return <g key={tick}>
              <line x1={x(time)} y1={top} x2={x(time)} y2={bottom} className="fleet-grid-line" />
              <text x={x(time)} y={151} textAnchor={tick === 0 ? "start" : tick === 1 ? "end" : "middle"}>{timeLabel.format(time * 1000)}</text>
            </g>;
          })}
          {visible.map((series) => {
            const gap = (i: number) => i === 0 || series.points[i][0] - series.points[i - 1][0] > window.step * 1.5;
            const path = series.points.map(([time, value], i) => `${gap(i) ? "M" : "L"}${x(time)},${y(value)}`).join(" ");
            return <g key={series.name} stroke={series.color}>
              <path d={path} fill="none" strokeWidth={1.6} vectorEffect="non-scaling-stroke" />
              {series.points.map(([time, value], i) => gap(i) && (i + 1 === series.points.length || gap(i + 1))
                ? <circle key={time} cx={x(time)} cy={y(value)} r={2} fill={series.color} /> : null)}
            </g>;
          })}
          {at !== undefined && <line x1={x(at)} y1={top} x2={x(at)} y2={bottom} stroke="var(--fleet-subtle)" strokeDasharray="3 3" />}
        </svg>
        {at !== undefined && <div className="fleet-tooltip" role="status">
          <time>{exactTime.format(at * 1000)}</time>
          {peek.slice(0, 6).map(({ name, point, color }) => <span key={name}>
            <i style={{ background: color }} />{name}<b>{point ? display(point[1], chart.unit, language) : "—"}</b>
          </span>)}
          {peek.length > 6 && <small>{ui("{count} more series", { count: peek.length - 6 })}</small>}
        </div>}
      </div>
      <div className="fleet-legend">
        {visible.map(({ name, points, color }) => <span key={name}><i style={{ background: color }} />{name} <strong>{display(points[points.length - 1][1], chart.unit, language)}</strong></span>)}
        {!visible.length && <span><Text message="No series selected." /></span>}
      </div>
      {all.length > 1 && <details className="fleet-series">
        <summary><Text message="Series" /> · {visible.length}/{all.length}</summary>
        <div className="fleet-series-options">
          {all.map(({ name, color }) => <label key={name}>
            <input type="checkbox" checked={visible.some((series) => series.name === name)} onChange={(event) => {
              const next = new Set(visible.map((series) => series.name));
              if (event.target.checked) next.add(name);
              else next.delete(name);
              onSeriesChange([...next]);
            }} />
            <i style={{ background: color }} />{name}
          </label>)}
        </div>
      </details>}
    </>}
  </>;
}
