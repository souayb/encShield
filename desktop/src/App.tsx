import { useState } from "react";
import SystemMonitor from "./components/SystemMonitor";
import SecurityCenter from "./components/SecurityCenter";
import NetworkMonitor from "./components/NetworkMonitor";
import DiskAnalyzer from "./components/DiskAnalyzer";
import Cleaner from "./components/Cleaner";
import StartupApps from "./components/StartupApps";
import { isTauri } from "./lib/tauri";

type Tab = "monitor" | "security" | "network" | "disk" | "cleaner" | "startup";

const TABS: { id: Tab; label: string; icon: string }[] = [
  { id: "monitor", label: "System Monitor", icon: "◔" },
  { id: "security", label: "Security", icon: "⛨" },
  { id: "network", label: "Network", icon: "⇄" },
  { id: "disk", label: "Disk Analyzer", icon: "▤" },
  { id: "cleaner", label: "Cleaner", icon: "✧" },
  { id: "startup", label: "Startup Apps", icon: "⏻" },
];

export default function App() {
  const [tab, setTab] = useState<Tab>("monitor");
  // Tabs stay mounted once opened so switching back doesn't redo a slow scan
  // (security probe, cleaner scan) or lose a disk tree the user was browsing.
  const [visited, setVisited] = useState<Set<Tab>>(new Set(["monitor"]));

  function open(next: Tab) {
    setTab(next);
    setVisited((prev) => (prev.has(next) ? prev : new Set(prev).add(next)));
  }

  return (
    <div className="app">
      <nav className="sidebar">
        <div className="brand">
          <span className="brand-mark">⛨</span>
          <span>Desktop Analyser</span>
        </div>
        {TABS.map((t) => (
          <button key={t.id} className={t.id === tab ? "nav-item active" : "nav-item"} onClick={() => open(t.id)}>
            <span className="nav-icon" aria-hidden>
              {t.icon}
            </span>
            {t.label}
          </button>
        ))}
        {!isTauri && <div className="mock-badge">Browser preview — mock data</div>}
      </nav>
      <main>
        {TABS.filter((t) => visited.has(t.id)).map((t) => (
          <section key={t.id} hidden={t.id !== tab} className="view">
            {t.id === "monitor" && <SystemMonitor active={tab === "monitor"} />}
            {t.id === "security" && <SecurityCenter />}
            {t.id === "network" && <NetworkMonitor active={tab === "network"} />}
            {t.id === "disk" && <DiskAnalyzer />}
            {t.id === "cleaner" && <Cleaner />}
            {t.id === "startup" && <StartupApps />}
          </section>
        ))}
      </main>
    </div>
  );
}
