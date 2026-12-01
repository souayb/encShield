import { lazy, Suspense, useEffect, useState } from "react";
import SystemMonitor from "./components/SystemMonitor";
import ServerMonitoring from "./components/ServerMonitoring";
import FleetAlertConfiguration from "./components/FleetAlertConfiguration";
import SecurityCenter from "./components/SecurityCenter";
import NetworkMonitor from "./components/NetworkMonitor";
import ProcessAudit from "./components/ProcessAudit";
import Privacy from "./components/Privacy";
import CameraMic from "./components/CameraMic";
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
import { sevAlert } from "./lib/ui";

type Tab = "monitor" | "security" | "processes" | "network" | "privacy" | "sensors" | "disk" | "cleaner" | "startup" | "apps" | "drivers" | "power" | "bench" | "flight" | "facelock" | "ai" | "servers" | "alert-configuration";

const TABS: { id: Tab; label: string; icon: string; group?: string }[] = [
  { id: "monitor", label: "System Monitor", icon: "◔" },
  { id: "security", label: "Security", icon: "⛨" },
  { id: "processes", label: "Processes", icon: "⌬" },
  { id: "network", label: "Network", icon: "⇄" },
  { id: "privacy", label: "Privacy", icon: "◐" },
  { id: "sensors", label: "Camera & Mic", icon: "◎" },
  { id: "disk", label: "Disk Analyzer", icon: "▤" },
  { id: "cleaner", label: "Disk Cleaner", icon: "✧" },
  { id: "startup", label: "Startup Apps", icon: "⏻" },
  { id: "apps", label: "Installed Apps", icon: "▦", group: "Advanced" },
  { id: "drivers", label: "Drivers", icon: "⚙", group: "Advanced" },
  { id: "power", label: "Power & Freq", icon: "ϟ", group: "Advanced" },
  { id: "bench", label: "Benchmarks", icon: "◷", group: "Advanced" },
  { id: "flight", label: "Flight Recorder", icon: "◉", group: "Advanced" },
  { id: "facelock", label: "FaceLock", icon: "☺", group: "Advanced" },
  { id: "ai", label: "AI Analyst", icon: "✦", group: "Advanced" },
  { id: "servers", label: "Server Monitoring", icon: "▥", group: "Infrastructure" },
  { id: "alert-configuration", label: "Alert Configuration", icon: "⚙" },
];

export default function App() {
  // `?view=<tab id>` opens a page directly (e.g. `?view=servers`, `?view=power`).
  const [tab, setTab] = useState<Tab>(() => {
    const view = new URLSearchParams(window.location.search).get("view");
    return TABS.find((t) => t.id === view)?.id ?? "monitor";
  });
  // Tabs stay mounted once opened so switching back doesn't redo a slow scan
  // (security probe, cleaner scan) or lose a disk tree the user was browsing.
  const [visited, setVisited] = useState<Set<Tab>>(() => new Set([tab]));
  const alerts = useRecorder((s) => s.alerts);
  const unread = alerts.filter((a) => !a.read).length;
  const { recording } = useFlightRecorder();

  useEffect(startRecorder, []);

  function open(next: Tab) {
    setTab(next);
    setVisited((prev) => (prev.has(next) ? prev : new Set(prev).add(next)));
  }

  // Narrow windows show the sidebar as an overlay; picking a page closes it.
  const [navOpen, setNavOpen] = useState(false);
  const go = (next: Tab) => {
    open(next);
    setNavOpen(false);
  };

  return (
    <div className="drawer lg:drawer-open h-screen">
      <input id="app-nav" type="checkbox" className="drawer-toggle" checked={navOpen} onChange={(e) => setNavOpen(e.target.checked)} />
      <div className="drawer-content flex h-screen min-w-0 flex-col">
        <header className="navbar min-h-12 border-b border-base-300 bg-base-100 px-2 lg:hidden">
          <label htmlFor="app-nav" className="btn btn-square btn-ghost btn-sm drawer-button" aria-label="Open the menu">
            ☰
          </label>
          <span className="ml-2 font-semibold">{TABS.find((t) => t.id === tab)?.label}</span>
        </header>
        <main className="flex-1 overflow-y-auto p-4 lg:p-6">
          {TABS.filter((t) => visited.has(t.id)).map((t) => (
            <section key={t.id} hidden={t.id !== tab} className={t.id === "servers" ? undefined : "mx-auto max-w-7xl"}>
              {t.id === "monitor" && <SystemMonitor active={tab === "monitor"} />}
              {t.id === "servers" && <ServerMonitoring active={tab === "servers"} onAiSettings={() => go("ai")} onAlertConfiguration={() => go("alert-configuration")} />}
              {t.id === "alert-configuration" && <FleetAlertConfiguration active={tab === "alert-configuration"} />}
              {t.id === "security" && <SecurityCenter />}
              {t.id === "processes" && <ProcessAudit active={tab === "processes"} />}
              {t.id === "network" && <NetworkMonitor active={tab === "network"} onOpenAi={() => open("ai")} />}
              {t.id === "privacy" && <Privacy active={tab === "privacy"} />}
              {t.id === "sensors" && <CameraMic active={tab === "sensors"} />}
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
                <Suspense
                  fallback={
                    <div className="flex items-center gap-2 text-base-content/60">
                      <span className="loading loading-spinner loading-sm" /> Loading…
                    </div>
                  }
                >
                  <AiAnalyst active={tab === "ai"} />
                </Suspense>
              )}
            </section>
          ))}
        </main>
      </div>
      <div className="drawer-side z-40">
        <label htmlFor="app-nav" aria-label="Close the menu" className="drawer-overlay" />
        <aside className="flex min-h-full w-60 flex-col border-r border-base-300 bg-base-100">
          <div className="flex items-center gap-2 px-5 pt-5 pb-3 font-semibold">
            <span className="text-xl text-primary" aria-hidden>
              ⛨
            </span>
            EncShield
          </div>
          <ul className="menu menu-sm w-full grow gap-0.5 px-3">
            {TABS.map((t, i) => [
              t.group && t.group !== TABS[i - 1]?.group && (
                <li key={t.group} className="menu-title mt-3">
                  {t.group}
                </li>
              ),
              <li key={t.id}>
                <button className={t.id === tab ? "menu-active bg-primary/15! font-medium text-primary!" : ""} onClick={() => go(t.id)} aria-current={t.id === tab ? "page" : undefined}>
                  <span className="w-5 text-center" aria-hidden>
                    {t.icon}
                  </span>
                  {t.label}
                  {t.id === "network" && unread > 0 && (
                    <span className="badge badge-error badge-sm ml-auto" aria-label={`${unread} new alerts`}>
                      {unread}
                    </span>
                  )}
                </button>
              </li>,
            ])}
          </ul>
          <div className="flex flex-col gap-2 p-3">
            {recording && tab !== "servers" && (
              <button className="btn btn-error btn-soft btn-sm justify-start" onClick={() => go("flight")} title="Flight Recorder is recording; click to open it">
                <span className="status status-error animate-pulse" aria-hidden /> Recording {formatClock(Math.round((recording.end - recording.start) / 1000))}
              </button>
            )}
            <SourceBadge hidden={tab === "servers"} />
            <ThemeSwitch />
          </div>
        </aside>
      </div>
      <AlertToasts alerts={alerts} visible={tab !== "servers"} onOpen={() => open("network")} />
    </div>
  );
}

const THEME_KEY = "desktop-analyser.theme";
const LIGHT = "analyser-light";
const DARK = "analyser-dark";

/** Light/dark switch. Starts from the saved choice, else the system setting. */
function ThemeSwitch() {
  const [light, setLight] = useState(() => {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved) return saved === LIGHT;
    } catch {
      // Storage can be unavailable (private mode); fall back to the system setting.
    }
    return window.matchMedia?.("(prefers-color-scheme: light)").matches ?? false;
  });

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", light ? LIGHT : DARK);
    try {
      localStorage.setItem(THEME_KEY, light ? LIGHT : DARK);
    } catch {
      // Not saved; the switch still works for this session.
    }
  }, [light]);

  return (
    <label className="flex cursor-pointer items-center justify-between gap-2 px-1 text-xs text-base-content/60">
      <span>{light ? "Light theme" : "Dark theme"}</span>
      <span className="flex items-center gap-1.5">
        <span aria-hidden>☾</span>
        <input type="checkbox" className="toggle toggle-xs" checked={light} onChange={(e) => setLight(e.target.checked)} aria-label="Use the light theme" />
        <span aria-hidden>☀</span>
      </span>
    </label>
  );
}

const TOAST_MS = 10_000;

/** Pops medium/high alerts that arrive while the app is open, on any tab. */
function AlertToasts({ alerts, visible, onOpen }: { alerts: NetAlert[]; visible: boolean; onOpen: () => void }) {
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

  if (!visible || shown.length === 0) return null;
  return (
    <div className="toast toast-end toast-bottom z-50" role="status" aria-live="polite">
      {shown.map((a) => (
        <button
          key={a.id}
          className={`${sevAlert(a.severity)} max-w-sm cursor-pointer flex-col items-start gap-0.5 text-left shadow-lg`}
          onClick={() => {
            setDismissed((d) => new Set(d).add(a.id));
            onOpen();
          }}
        >
          <span>
            <strong>{a.app}</strong> → {a.host}
          </span>
          <span className="text-xs opacity-80">{a.message}</span>
        </button>
      ))}
    </div>
  );
}

/** Tells browser-preview users whether they're looking at their PC or at fake data. */
function SourceBadge({ hidden }: { hidden: boolean }) {
  const [source, setSource] = useState<DataSource | null>(null);
  useEffect(() => {
    dataSource().then(setSource);
  }, []);

  if (hidden || source === null || source === "app") return null;
  if (source === "unavailable") return <div role="status" className="alert alert-soft alert-warning p-3 text-xs">Open the local preview to see live computer data.</div>;
  const live = source === "live";
  return (
    <div role="status" className={`alert alert-soft alert-vertical items-start gap-0.5 p-3 text-xs ${live ? "alert-success" : "alert-warning"}`}>
      <strong>{live ? "Live data from this computer" : "Mock data"}</strong>
      <span>{live ? "Browser preview, read-only." : "Browser preview with fabricated data."}</span>
      <button className="link" onClick={() => setBrowserDataSource(live ? "mock" : "live")}>
        {live ? "Use mock data" : "Use live data"}
      </button>
    </div>
  );
}
