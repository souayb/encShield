import { lazy, Suspense, useEffect, useState } from "react";
import SystemMonitor from "./components/SystemMonitor";
import SecurityCenter from "./components/SecurityCenter";
import NetworkMonitor from "./components/NetworkMonitor";
import Privacy from "./components/Privacy";
import DiskAnalyzer from "./components/DiskAnalyzer";
import Cleaner from "./components/Cleaner";
import StartupApps from "./components/StartupApps";
import InstalledApps from "./components/InstalledApps";
import Drivers from "./components/Drivers";
import PowerFreq from "./components/PowerFreq";
import Benchmarks from "./components/Benchmarks";
import FaceLock from "./components/FaceLock";
import FlightRecorder from "./components/FlightRecorder";
// Loaded on first open: the Anthropic SDK and its schema library are most of its weight.
const AiAnalyst = lazy(() => import("./components/AiAnalyst"));
import { useFlightRecorder } from "./lib/flight";
import { formatClock } from "./lib/format";
import { DataSource, dataSource, setBrowserDataSource } from "./lib/tauri";
import { NetAlert, startRecorder, useRecorder } from "./lib/recorder";

type Tab = "monitor" | "security" | "network" | "privacy" | "disk" | "cleaner" | "startup" | "apps" | "drivers" | "power" | "bench" | "flight" | "facelock" | "ai";

const TABS: { id: Tab; label: string; icon: string; advanced?: boolean }[] = [
  { id: "monitor", label: "System Monitor", icon: "◔" },
  { id: "security", label: "Security", icon: "⛨" },
  { id: "network", label: "Network", icon: "⇄" },
  { id: "privacy", label: "Privacy", icon: "◐" },
  { id: "disk", label: "Disk Analyzer", icon: "▤" },
  { id: "cleaner", label: "Cleaner", icon: "✧" },
  { id: "startup", label: "Startup Apps", icon: "⏻" },
  { id: "apps", label: "Installed Apps", icon: "▦", advanced: true },
  { id: "drivers", label: "Drivers", icon: "⚙", advanced: true },
  { id: "power", label: "Power & Freq", icon: "ϟ", advanced: true },
  { id: "bench", label: "Benchmarks", icon: "◷", advanced: true },
  { id: "flight", label: "Flight Recorder", icon: "◉", advanced: true },
  { id: "facelock", label: "FaceLock", icon: "☺", advanced: true },
  { id: "ai", label: "AI Analyst", icon: "✦", advanced: true },
];

export default function App() {
  const [tab, setTab] = useState<Tab>("monitor");
  // Tabs stay mounted once opened so switching back doesn't redo a slow scan
  // (security probe, cleaner scan) or lose a disk tree the user was browsing.
  const [visited, setVisited] = useState<Set<Tab>>(new Set(["monitor"]));
  const alerts = useRecorder((s) => s.alerts);
  const unread = alerts.filter((a) => !a.read).length;
  const { recording } = useFlightRecorder();

  useEffect(startRecorder, []);

  function open(next: Tab) {
    setTab(next);
    setVisited((prev) => (prev.has(next) ? prev : new Set(prev).add(next)));
  }

  return (
    <div className="app">
      <nav className="sidebar">
        <div className="brand">
          <span className="brand-mark">⛨</span>
          <span className="nav-label">Desktop Analyser</span>
        </div>
        {TABS.map((t, i) => [
          t.advanced && !TABS[i - 1]?.advanced && (
            <div key="advanced" className="nav-section">
              Advanced
            </div>
          ),
          <button key={t.id} className={t.id === tab ? "nav-item active" : "nav-item"} onClick={() => open(t.id)} title={t.label}>
            <span className="nav-icon" aria-hidden>
              {t.icon}
            </span>
            <span className="nav-label">{t.label}</span>
            {t.id === "network" && unread > 0 && (
              <span className="nav-count" aria-label={`${unread} new alerts`}>
                {unread}
              </span>
            )}
          </button>,
        ])}
        {recording && (
          <button className="rec-indicator" onClick={() => open("flight")} title="Flight Recorder is recording; click to open it">
            <span className="rec-dot" aria-hidden /> Recording {formatClock(Math.round((recording.end - recording.start) / 1000))}
          </button>
        )}
        <SourceBadge />
      </nav>
      <main>
        {TABS.filter((t) => visited.has(t.id)).map((t) => (
          <section key={t.id} hidden={t.id !== tab} className="view">
            {t.id === "monitor" && <SystemMonitor active={tab === "monitor"} />}
            {t.id === "security" && <SecurityCenter />}
            {t.id === "network" && <NetworkMonitor active={tab === "network"} />}
            {t.id === "privacy" && <Privacy active={tab === "privacy"} />}
            {t.id === "disk" && <DiskAnalyzer />}
            {t.id === "cleaner" && <Cleaner />}
            {t.id === "startup" && <StartupApps />}
            {t.id === "apps" && <InstalledApps />}
            {t.id === "drivers" && <Drivers />}
            {t.id === "power" && <PowerFreq active={tab === "power"} />}
            {t.id === "bench" && <Benchmarks />}
            {t.id === "flight" && <FlightRecorder />}
            {t.id === "facelock" && <FaceLock active={tab === "facelock"} />}
            {t.id === "ai" && (
              <Suspense fallback={<div className="panel">Loading…</div>}>
                <AiAnalyst active={tab === "ai"} />
              </Suspense>
            )}
          </section>
        ))}
      </main>
      <AlertToasts alerts={alerts} onOpen={() => open("network")} />
    </div>
  );
}

const TOAST_MS = 10_000;

/** Pops medium/high alerts that arrive while the app is open, on any tab. */
function AlertToasts({ alerts, onOpen }: { alerts: NetAlert[]; onOpen: () => void }) {
  const [since] = useState(() => Date.now());
  const [now, setNow] = useState(() => Date.now());
  const [dismissed, setDismissed] = useState<Set<string>>(new Set());
  const shown = alerts.filter((a) => a.severity !== "info" && !a.read && a.at > since && now - a.at < TOAST_MS && !dismissed.has(a.id)).slice(0, 3);

  useEffect(() => {
    if (shown.length === 0) return;
    // Wake once, when the oldest toast expires, instead of re-rendering every second.
    const expires = Math.min(...shown.map((a) => a.at + TOAST_MS));
    const t = window.setTimeout(() => setNow(Date.now()), Math.max(0, expires - Date.now()) + 50);
    return () => window.clearTimeout(t);
  });

  if (shown.length === 0) return null;
  return (
    <div className="toast-stack" role="status" aria-live="polite">
      {shown.map((a) => (
        <button
          key={a.id}
          className={`toast sev-${a.severity}`}
          onClick={() => {
            setDismissed((d) => new Set(d).add(a.id));
            onOpen();
          }}
        >
          <strong>{a.app}</strong> → {a.host}
          <div className="muted small">{a.message}</div>
        </button>
      ))}
    </div>
  );
}

/** Tells browser-preview users whether they're looking at their PC or at fake data. */
function SourceBadge() {
  const [source, setSource] = useState<DataSource | null>(null);
  useEffect(() => {
    dataSource().then(setSource);
  }, []);

  if (source === null || source === "app") return null;
  return source === "live" ? (
    <div className="source-badge live">
      <strong>Live data from this PC</strong>
      <span>Browser preview, read-only.</span>
      <button className="link" onClick={() => setBrowserDataSource("mock")}>
        Use mock data
      </button>
    </div>
  ) : (
    <div className="source-badge mock">
      <strong>Mock data</strong>
      <span>Browser preview with fabricated data.</span>
      <button className="link" onClick={() => setBrowserDataSource("live")}>
        Use live data
      </button>
    </div>
  );
}
