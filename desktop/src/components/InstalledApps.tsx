import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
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
  const { t: ui } = useLanguage();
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
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1><Text message="Installed Apps" /></h1>
          <p className="text-base-content/60">
            {MAC
              ? ui("Apps in Applications and ~/Applications, as Finder shows them. Uninstall moves the app to the Trash; apps that are part of macOS can't be removed.")
              : ui("Desktop programs registered with Windows, the same list as Settings › Apps. Uninstall runs each program's own uninstaller.")}
          </p>
        </div>
        <button className="btn btn-sm" onClick={refresh} disabled={loading}>
          {loading ? ui("Loading…") : ui("Refresh")}
        </button>
      </header>

      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <div className="stat">
          <span className="stat-title"><Text message="Programs" /></span>
          <span className="stat-value text-2xl">{apps.length || "–"}</span>
        </div>
        <div className="stat">
          <span className="stat-title"><Text message="Reported size" /></span>
          <span className="stat-value text-2xl">{apps.length ? formatBytes(totalBytes) : "–"}</span>
          <span className="stat-desc"><Text message="as recorded by each installer" /></span>
        </div>
        <div className={`stat ${recent ? "bg-error/10" : ""}`}>
          <span className="stat-title"><Text message="Installed or updated, last {count} days" values={{ count: RECENT_DAYS }} /></span>
          <span className="stat-value text-2xl">{apps.length ? recent : "–"}</span>
          <span className="stat-desc">{ui(recent ? "check you recognise them" : "nothing new")}</span>
        </div>
      </div>

      {error && <div className="alert alert-error alert-soft whitespace-pre-line"><ErrorDetails error={error} /></div>}
      {notice && <div className="alert alert-info alert-soft">{notice}</div>}

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>{selected.size ? `${selected.size} selected` : ui("Programs")}</h2>
          <div className="flex flex-wrap items-center gap-3">
            {selected.size > 0 && (
              <button className="btn btn-primary btn-sm" disabled={busy} onClick={() => uninstall(selectedApps)}>
                {busy ? ui("Starting…") : `Uninstall ${selected.size} app${selected.size > 1 ? "s" : ""}`}
              </button>
            )}
            <SearchField placeholder={ui("Filter applications")} value={search} onChange={setSearch} />
          </div>
        </div>
        {!isAdmin && !loading && <p className="text-base-content/60 text-xs"><Text message="Programs installed for all users may ask for administrator rights when you uninstall them." /></p>}
        {loading && apps.length === 0 ? (
          <p className="text-base-content/60"><Text message="Reading the list of installed programs…" /></p>
        ) : searchExcludesEveryEntry(search, apps.length, visible.length) ? (
          <SearchEmptyNotice onClear={() => setSearch("")} />
        ) : (
          <div className="overflow-x-auto">
            <table className="table table-sm">
              <thead>
                <tr>
                  <th></th>
                  <SortHeader label={ui("Name")} k="name" current={sortKey} onSort={setSortKey} />
                  <SortHeader label={ui("Publisher")} k="publisher" current={sortKey} onSort={setSortKey} />
                  <th><Text message="Version" /></th>
                  <SortHeader label={ui("Installed")} k="installDate" current={sortKey} onSort={setSortKey} />
                  <SortHeader label={ui("Size")} k="sizeBytes" current={sortKey} onSort={setSortKey} />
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
                        <span className="badge badge-sm badge-soft badge-warning" title={ui("Installed or updated in the last two weeks")}>
                          <Text message="Recent" />
                        </span>
                      )}
                      {app.scope === "user" && <span className="badge badge-sm badge-soft badge-info"><Text message="Just you" /></span>}
                    </td>
                    <td className={app.publisher ? "" : "text-base-content/60"}>{app.publisher || "No publisher"}</td>
                    <td className="text-base-content/60 text-xs">{app.version}</td>
                    <td className="text-base-content/60 text-xs whitespace-nowrap">{app.installDate ?? "—"}</td>
                    <td className="whitespace-nowrap">{app.sizeBytes === null ? <span className="text-base-content/60">—</span> : formatBytes(app.sizeBytes)}</td>
                    <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                      {app.canUninstall ? (
                        <button className="link link-primary text-error" disabled={busy} onClick={() => uninstall([app])}>
                          <Text message="Uninstall" />
                        </button>
                      ) : (
                        <span className="text-base-content/60 text-xs">{MAC ? "part of macOS" : ui("no uninstaller")}</span>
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
    <th className="cursor-pointer select-none" onClick={() => onSort(k)}>
      {label}
      {current === k ? " ▾" : ""}
    </th>
  );
}
