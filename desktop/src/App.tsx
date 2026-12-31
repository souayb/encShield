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
import FileRecovery from "./components/FileRecovery";
import Cleaner from "./components/Cleaner";
import StartupApps from "./components/StartupApps";
import InstalledApps from "./components/InstalledApps";
import Drivers from "./components/Drivers";
import PowerFreq from "./components/PowerFreq";
import Benchmarks from "./components/Benchmarks";
import FaceLock from "./components/FaceLock";
import FlightRecorder from "./components/FlightRecorder";
import AdminAccess from "./components/AdminAccess";
import Icon, { IconName, Logo } from "./components/Icon";
// Loaded on first open: the Anthropic SDK and its schema library are most of its weight.
const AiAnalyst = lazy(() => import("./components/AiAnalyst"));
import { useFlightRecorder } from "./lib/flight";
import { formatClock } from "./lib/format";
import { DataSource, dataSource, setBrowserDataSource } from "./lib/tauri";
import { NetAlert, startRecorder, useRecorder } from "./lib/recorder";
import { sevAlert } from "./lib/ui";
import { dismissFresh, eventKey, startAdminWatch, unseenCount, useAdminWatch } from "./lib/adminWatch";
import { dismissLiveFresh, startLiveWatch, unseenIncidents, useLiveWatch } from "./lib/liveWatch";
import LiveDetection from "./components/LiveDetection";
import Firewall from "./components/Firewall";
import { AdminEvent, LiveIncident } from "./lib/tauri";

type Tab = "monitor" | "security" | "firewall" | "admin" | "live" | "processes" | "network" | "privacy" | "sensors" | "disk" | "recovery" | "cleaner" | "startup" | "apps" | "drivers" | "power" | "bench" | "flight" | "facelock" | "ai" | "servers" | "alert-configuration";

const TABS: { id: Tab; label: string; icon: IconName; group: string }[] = [
  { id: "monitor", label: "System Monitor", icon: "monitor", group: "Overview" },
  { id: "security", label: "Security", icon: "shield", group: "Protection" },
  { id: "firewall", label: "Firewall Rules", icon: "wall", group: "Protection" },
  { id: "admin", label: "Admin Access", icon: "key", group: "Protection" },
  { id: "live", label: "Live Detection", icon: "zap", group: "Protection" },
  { id: "processes", label: "Processes", icon: "cpu", group: "Protection" },
  { id: "network", label: "Network", icon: "network", group: "Protection" },
  { id: "privacy", label: "Privacy", icon: "eye", group: "Protection" },
  { id: "sensors", label: "Camera & Mic", icon: "camera", group: "Protection" },
  { id: "disk", label: "Disk Analyzer", icon: "disk", group: "Maintenance" },
  { id: "recovery", label: "File Recovery", icon: "restore", group: "Maintenance" },
  { id: "cleaner", label: "Disk Cleaner", icon: "broom", group: "Maintenance" },
  { id: "startup", label: "Startup Apps", icon: "power", group: "Maintenance" },
  { id: "apps", label: "Installed Apps", icon: "apps", group: "Advanced" },
  { id: "drivers", label: "Drivers", icon: "chip", group: "Advanced" },
  { id: "power", label: "Power & Freq", icon: "zap", group: "Advanced" },
  { id: "bench", label: "Benchmarks", icon: "gauge", group: "Advanced" },
  { id: "flight", label: "Flight Recorder", icon: "record", group: "Advanced" },
  { id: "facelock", label: "FaceLock", icon: "face", group: "Advanced" },
  { id: "ai", label: "AI Analyst", icon: "sparkle", group: "Advanced" },
  { id: "servers", label: "Server Monitoring", icon: "server", group: "Infrastructure" },
  { id: "alert-configuration", label: "Alert Configuration", icon: "bell", group: "Infrastructure" },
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

  const adminUnseen = useAdminWatch(unseenCount);
  const adminFresh = useAdminWatch((s) => s.fresh);

  useEffect(startRecorder, []);
  useEffect(startAdminWatch, []);
  useEffect(startLiveWatch, []);
  const liveUnseen = useLiveWatch(unseenIncidents);
  const liveFresh = useLiveWatch((s) => s.fresh);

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
            <Icon name="menu" className="size-5" />
          </label>
          <span className="ml-2 text-xs text-base-content/50">{TABS.find((t) => t.id === tab)?.group}</span>
          <span className="mx-1.5 text-base-content/30">/</span>
          <span className="font-semibold">{TABS.find((t) => t.id === tab)?.label}</span>
        </header>
        <main className="flex-1 overflow-y-auto p-4 lg:p-6">
          {TABS.filter((t) => visited.has(t.id)).map((t) => (
            <section key={t.id} hidden={t.id !== tab} className={t.id === "servers" ? undefined : "mx-auto max-w-7xl"}>
              {t.id === "monitor" && <SystemMonitor active={tab === "monitor"} />}
              {t.id === "servers" && <ServerMonitoring active={tab === "servers"} onAiSettings={() => go("ai")} onAlertConfiguration={() => go("alert-configuration")} />}
              {t.id === "alert-configuration" && <FleetAlertConfiguration active={tab === "alert-configuration"} />}
              {t.id === "security" && <SecurityCenter />}
              {t.id === "firewall" && <Firewall />}
              {t.id === "admin" && <AdminAccess active={tab === "admin"} />}
              {t.id === "live" && <LiveDetection active={tab === "live"} />}
              {t.id === "processes" && <ProcessAudit active={tab === "processes"} />}
              {t.id === "network" && <NetworkMonitor active={tab === "network"} onOpenAi={() => open("ai")} />}
              {t.id === "privacy" && <Privacy active={tab === "privacy"} />}
              {t.id === "sensors" && <CameraMic active={tab === "sensors"} />}
              {t.id === "disk" && <DiskAnalyzer />}
              {t.id === "recovery" && <FileRecovery />}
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
        <aside className="flex min-h-full w-64 flex-col border-r border-base-300 bg-base-100">
          <div className="flex items-center gap-3 px-5 pt-5 pb-4">
            <Logo className="size-8" />
            <div className="leading-tight">
              <div className="font-semibold tracking-tight">EncShield</div>
              <div className="text-[11px] text-base-content/50">Security &amp; system toolkit</div>
            </div>
          </div>
          <nav aria-label="Pages" className="grow">
            <ul className="menu menu-sm w-full gap-0.5 px-3 pb-3">
              {TABS.map((t, i) => [
                t.group !== TABS[i - 1]?.group && (
                  <li key={t.group} className={`menu-title text-[11px] font-semibold tracking-wider uppercase text-base-content/40 ${i === 0 ? "mt-0" : "mt-3"}`}>
                    {t.group}
                  </li>
                ),
                <li key={t.id}>
                  <button
                    className={`gap-3 py-2 ${t.id === tab ? "menu-active bg-primary/12! font-medium text-primary!" : "text-base-content/80"}`}
                    onClick={() => go(t.id)}
                    aria-current={t.id === tab ? "page" : undefined}
                  >
                    <Icon name={t.icon} className={`size-[18px] ${t.id === tab ? "" : "text-base-content/50"}`} />
                    {t.label}
                    {t.id === "network" && unread > 0 && (
                      <span className="badge badge-error badge-sm ml-auto tabular-nums" aria-label={`${unread} new alerts`}>
                        {unread}
                      </span>
                    )}
                    {t.id === "live" && liveUnseen > 0 && (
                      <span className="badge badge-error badge-sm ml-auto tabular-nums" aria-label={`${liveUnseen} new possible intrusions`}>
                        {liveUnseen}
                      </span>
                    )}
                    {t.id === "admin" && adminUnseen > 0 && (
                      <span className="badge badge-warning badge-sm ml-auto tabular-nums" aria-label={`${adminUnseen} new administrator access events`}>
                        {adminUnseen}
                      </span>
                    )}
                  </button>
                </li>,
              ])}
            </ul>
          </nav>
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
      <AdminToasts events={adminFresh} visible={tab !== "admin"} onOpen={() => open("admin")} />
      <LiveToasts incidents={liveFresh} visible={tab !== "live"} onOpen={() => open("live")} />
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
        <Icon name="moon" className="size-3.5" />
        <input type="checkbox" className="toggle toggle-xs" checked={light} onChange={(e) => setLight(e.target.checked)} aria-label="Use the light theme" />
        <Icon name="sun" className="size-3.5" />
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
          className={`${sevAlert(a.severity)} max-w-sm cursor-pointer items-start gap-3 text-left shadow-lg`}
          onClick={() => {
            setDismissed((d) => new Set(d).add(a.id));
            onOpen();
          }}
        >
          <Icon name="network" className="mt-0.5 size-4" />
          {/* One child, so daisyUI's alert grid doesn't split the title and message into columns. */}
          <span className="flex min-w-0 flex-col gap-0.5">
            <span className="truncate">
              <strong>{a.app}</strong> → {a.host}
            </span>
            <span className="text-xs opacity-80">{a.message}</span>
          </span>
        </button>
      ))}
    </div>
  );
}

const ADMIN_TOAST_MS = 12_000;

/** Pops administrator access that happens while the app is open, on any tab but its own page. */
function AdminToasts({ events, visible, onOpen }: { events: AdminEvent[]; visible: boolean; onOpen: () => void }) {
  const [now, setNow] = useState(() => Date.now());
  const [arrived] = useState(() => new Map<string, number>());
  for (const e of events) if (!arrived.has(eventKey(e))) arrived.set(eventKey(e), Date.now());
  const shown = events.filter((e) => now - (arrived.get(eventKey(e)) ?? 0) < ADMIN_TOAST_MS).slice(0, 2);

  useEffect(() => {
    if (shown.length === 0) return;
    const expires = Math.min(...shown.map((e) => (arrived.get(eventKey(e)) ?? 0) + ADMIN_TOAST_MS));
    const t = window.setTimeout(() => setNow(Date.now()), Math.max(0, expires - Date.now()) + 50);
    return () => window.clearTimeout(t);
  });

  if (!visible || shown.length === 0) return null;
  return (
    <div className="toast toast-end toast-top z-50" role="status" aria-live="polite">
      {shown.map((e) => (
        <button
          key={eventKey(e)}
          className={`alert ${e.success && e.severity === "info" ? "alert-info" : "alert-warning"} alert-soft max-w-sm cursor-pointer items-start gap-3 text-left shadow-lg`}
          onClick={() => {
            dismissFresh(eventKey(e));
            onOpen();
          }}
        >
          <Icon name="key" className="mt-0.5 size-4" />
          <span className="flex flex-col gap-0.5">
            <strong>Admin access: {e.title}</strong>
            <span className="text-xs opacity-80">{[e.detail, e.user, e.app].filter(Boolean).join(" · ")}</span>
          </span>
        </button>
      ))}
    </div>
  );
}

const LIVE_TOAST_MS = 15_000;

/** A possible intrusion, on whatever tab is open; stays a little longer than the others. */
function LiveToasts({ incidents, visible, onOpen }: { incidents: LiveIncident[]; visible: boolean; onOpen: () => void }) {
  const [now, setNow] = useState(() => Date.now());
  const [arrived] = useState(() => new Map<string, number>());
  for (const i of incidents) if (!arrived.has(i.id + i.severity)) arrived.set(i.id + i.severity, Date.now());
  const shown = incidents.filter((i) => now - (arrived.get(i.id + i.severity) ?? 0) < LIVE_TOAST_MS).slice(0, 2);

  useEffect(() => {
    if (shown.length === 0) return;
    const expires = Math.min(...shown.map((i) => (arrived.get(i.id + i.severity) ?? 0) + LIVE_TOAST_MS));
    const t = window.setTimeout(() => setNow(Date.now()), Math.max(0, expires - Date.now()) + 50);
    return () => window.clearTimeout(t);
  });

  if (!visible || shown.length === 0) return null;
  return (
    <div className="toast toast-end toast-bottom z-50" role="alert" aria-live="assertive">
      {shown.map((i) => (
        <button
          key={i.id}
          className={`alert ${i.severity === "high" ? "alert-error" : "alert-warning"} alert-soft max-w-sm cursor-pointer items-start gap-3 text-left shadow-lg`}
          onClick={() => {
            dismissLiveFresh(i.id);
            onOpen();
          }}
        >
          <Icon name="zap" className="mt-0.5 size-4" />
          <span className="flex flex-col gap-0.5">
            <strong>Possible intrusion: {i.title}</strong>
            <span className="text-xs opacity-80">{i.summary}</span>
          </span>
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
