import { useEffect, useMemo, useState } from "react";
import { confirmAction, InstalledApp, listInstalledApps, uninstallApp } from "../lib/tauri";
import { errorMessage, formatBytes, hostOs } from "../lib/format";

const MAC = hostOs === "macos";
import SearchField, { SearchEmptyNotice } from "./SearchField";
import { matchesSearch, searchExcludesEveryEntry } from "../lib/search";

type SortKey = "name" | "publisher" | "installDate" | "sizeBytes";

const RECENT_DAYS = 14;

function isRecent(app: InstalledApp): boolean {
  return app.installDate !== null && Date.now() - Date.parse(app.installDate) < RECENT_DAYS * 24 * 3600_000;
}

export default function InstalledApps() {
  const [apps, setApps] = useState<InstalledApp[]>([]);
  const [isAdmin, setIsAdmin] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("name");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);

  async function refresh() {
    setLoading(true);
    setError(null);
    try {
      const result = await listInstalledApps();
      setApps(result.apps);
      setIsAdmin(result.isAdmin);
      setSelected(new Set());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  const visible = useMemo(() => {
    const list = apps.filter((a) => matchesSearch(search, a.name, a.publisher, a.version, a.location));
    const compare: Record<SortKey, (a: InstalledApp, b: InstalledApp) => number> = {
      name: (a, b) => a.name.localeCompare(b.name),
      publisher: (a, b) => (a.publisher || "~").localeCompare(b.publisher || "~") || a.name.localeCompare(b.name),
      installDate: (a, b) => (b.installDate ?? "").localeCompare(a.installDate ?? ""),
      sizeBytes: (a, b) => (b.sizeBytes ?? -1) - (a.sizeBytes ?? -1),
    };
    return list.sort(compare[sortKey]);
  }, [apps, search, sortKey]);

  const totalBytes = apps.reduce((sum, a) => sum + (a.sizeBytes ?? 0), 0);
  const recent = apps.filter(isRecent).length;
  const selectedApps = apps.filter((a) => selected.has(a.id));

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function uninstall(targets: InstalledApp[]) {
    const names = targets.map((a) => `• ${a.name}`).join("\n");
    const ok = await confirmAction(
      `${targets.length === 1 ? `Uninstall ${targets[0].name}?` : `Uninstall ${targets.length} programs?\n\n${names}`}\n\n${MAC ? "It will be moved to the Trash (you can put it back from there). Finder may ask for your password." : "Each program's own uninstaller will open; it may ask for administrator rights and confirmation."}`,
      "Uninstall",
    );
    if (!ok) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    const failed: string[] = [];
    // One at a time: most uninstallers refuse to run while another installer is busy.
    for (const app of targets) {
      try {
        await uninstallApp(app.id);
      } catch (e) {
        failed.push(`${app.name}: ${errorMessage(e)}`);
      }
    }
    setBusy(false);
    const started = targets.length - failed.length;
    if (started)
      setNotice(
        MAC
          ? `Moved ${started} app${started > 1 ? "s" : ""} to the Trash. Empty the Trash to free the space; settings in ~/Library stay until you remove them.`
          : `Started ${started} uninstaller${started > 1 ? "s" : ""}. Finish ${started > 1 ? "them" : "it"} in ${started > 1 ? "their" : "its"} own window, then Refresh.`,
      );
    if (failed.length) setError(failed.join("\n"));
    setSelected(new Set());
  }

  return (
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>Installed Apps</h1>
          <p className="muted">
            {MAC
              ? "Apps in Applications and ~/Applications, as Finder shows them. Uninstall moves the app to the Trash; apps that are part of macOS can't be removed."
              : "Desktop programs registered with Windows, the same list as Settings › Apps. Uninstall runs each program's own uninstaller."}
          </p>
        </div>
        <button onClick={refresh} disabled={loading}>
          {loading ? "Loading…" : "Refresh"}
        </button>
      </header>

      <div className="stat-grid">
        <div className="stat card">
          <span className="stat-label">Programs</span>
          <span className="stat-value">{apps.length || "–"}</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Reported size</span>
          <span className="stat-value">{apps.length ? formatBytes(totalBytes) : "–"}</span>
          <span className="muted small">as recorded by each installer</span>
        </div>
        <div className={`stat card ${recent ? "stat-alert" : ""}`}>
          <span className="stat-label">Installed or updated, last {RECENT_DAYS} days</span>
          <span className="stat-value">{apps.length ? recent : "–"}</span>
          <span className="muted small">{recent ? "check you recognise them" : "nothing new"}</span>
        </div>
      </div>

      {error && <div className="error pre-line">{error}</div>}
      {notice && <div className="info">{notice}</div>}

      <section className="card">
        <div className="card-header wrap">
          <h2>{selected.size ? `${selected.size} selected` : "Programs"}</h2>
          <div className="filter-row">
            {selected.size > 0 && (
              <button className="primary" disabled={busy} onClick={() => uninstall(selectedApps)}>
                {busy ? "Starting…" : `Uninstall ${selected.size} app${selected.size > 1 ? "s" : ""}`}
              </button>
            )}
            <SearchField placeholder="Filter applications" value={search} onChange={setSearch} />
          </div>
        </div>
        {!isAdmin && !loading && <p className="muted small">Programs installed for all users may ask for administrator rights when you uninstall them.</p>}
        {loading && apps.length === 0 ? (
          <p className="muted">Reading the list of installed programs…</p>
        ) : searchExcludesEveryEntry(search, apps.length, visible.length) ? (
          <SearchEmptyNotice onClear={() => setSearch("")} />
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th></th>
                  <SortHeader label="Name" k="name" current={sortKey} onSort={setSortKey} />
                  <SortHeader label="Publisher" k="publisher" current={sortKey} onSort={setSortKey} />
                  <th>Version</th>
                  <SortHeader label="Installed" k="installDate" current={sortKey} onSort={setSortKey} />
                  <SortHeader label="Size" k="sizeBytes" current={sortKey} onSort={setSortKey} />
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {visible.map((app) => (
                  <tr key={app.id}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`Select ${app.name}`}
                        checked={selected.has(app.id)}
                        disabled={!app.canUninstall}
                        onChange={() => toggle(app.id)}
                      />
                    </td>
                    <td title={app.location || undefined}>
                      {app.name}
                      {isRecent(app) && (
                        <span className="badge sev-medium" title="Installed or updated in the last two weeks">
                          Recent
                        </span>
                      )}
                      {app.scope === "user" && <span className="badge sev-info">Just you</span>}
                    </td>
                    <td className={app.publisher ? "" : "muted"}>{app.publisher || "No publisher"}</td>
                    <td className="muted small">{app.version}</td>
                    <td className="muted small nowrap">{app.installDate ?? "—"}</td>
                    <td className="nowrap">{app.sizeBytes === null ? <span className="muted">—</span> : formatBytes(app.sizeBytes)}</td>
                    <td className="row-actions nowrap">
                      {app.canUninstall ? (
                        <button className="link danger" disabled={busy} onClick={() => uninstall([app])}>
                          Uninstall
                        </button>
                      ) : (
                        <span className="muted small">{MAC ? "part of macOS" : "no uninstaller"}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function SortHeader({ label, k, current, onSort }: { label: string; k: SortKey; current: SortKey; onSort: (k: SortKey) => void }) {
  return (
    <th className="sortable" onClick={() => onSort(k)}>
      {label}
      {current === k ? " ▾" : ""}
    </th>
  );
}
