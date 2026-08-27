import { useState } from "react";
import SystemMonitor from "./components/SystemMonitor";
import DiskAnalyzer from "./components/DiskAnalyzer";
import Cleaner from "./components/Cleaner";

type Tab = "monitor" | "disk" | "cleaner";

const TABS: { id: Tab; label: string }[] = [
  { id: "monitor", label: "System Monitor" },
  { id: "disk", label: "Disk Analyzer" },
  { id: "cleaner", label: "Cleaner" },
];

export default function App() {
  const [tab, setTab] = useState<Tab>("monitor");

  return (
    <div className="app">
      <nav className="tabs">
        {TABS.map((t) => (
          <button key={t.id} className={t.id === tab ? "tab active" : "tab"} onClick={() => setTab(t.id)}>
            {t.label}
          </button>
        ))}
      </nav>
      <main>
        {tab === "monitor" && <SystemMonitor />}
        {tab === "disk" && <DiskAnalyzer />}
        {tab === "cleaner" && <Cleaner />}
      </main>
    </div>
  );
}
