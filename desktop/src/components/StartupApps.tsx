import { useEffect, useMemo, useState } from "react";
import { listStartupEntries, setStartupEntryEnabled, StartupEntry, StartupReport } from "../lib/tauri";
import { errorMessage, hostOs } from "../lib/format";
import SearchField, { SearchEmptyNotice } from "./SearchField";
import { matchesSearch, searchExcludesEveryEntry } from "../lib/search";

export default function StartupApps() {
  const [report, setReport] = useState<StartupReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");

  async function refresh() {
    setLoading(true);
    setError(null);
    try {
      setReport(await listStartupEntries());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  async function toggle(entry: StartupEntry) {
    setPending(entry.id);
    setError(null);
    try {
      await setStartupEntryEnabled(entry.id, !entry.enabled);
      // Update in place rather than rescanning: the scan is a slow round trip on Windows.
      setReport((prev) =>
        prev && { ...prev, entries: prev.entries.map((e) => (e.id === entry.id ? { ...e, enabled: !entry.enabled } : e)) },
      );
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setPending(null);
    }
  }

  const enabledCount = report?.entries.filter((e) => e.enabled).length ?? 0;
  const entries = useMemo(
    () => (report?.entries ?? []).filter((e) => matchesSearch(search, e.name, e.command, e.location)),
    [report, search],
  );

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1>Startup Apps</h1>
          <p className="text-base-content/60">
            {hostOs === "macos"
              ? "Launch agents (start when you sign in) and launch daemons (start with the Mac). Disabling one keeps it installed; it just won't start automatically from the next sign-in or restart. Apple's own items are not listed."
              : "Programs that launch when you sign in. Disabling one keeps it installed; it just won't start automatically."}
          </p>
        </div>
        <button className="btn btn-sm" onClick={refresh} disabled={loading}>
          {loading ? "Scanning…" : "Rescan"}
        </button>
      </header>

      {error && <div className="alert alert-error alert-soft">{error}</div>}
      {report && !report.supported && <div className="card card-border bg-base-100 p-4 gap-3">Startup app management is currently available on Windows and macOS.</div>}

      {report?.supported && (
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2>
              {enabledCount} of {report.entries.length} enabled
            </h2>
            {!report.isAdmin && <span className="text-base-content/60 text-xs">All-users entries need {hostOs === "macos" ? "an administrator account" : "administrator rights"} to change.</span>}
            <SearchField placeholder="Filter startup apps" value={search} onChange={setSearch} />
          </div>
          {report.entries.length === 0 ? (
            <p className="text-base-content/60">No startup programs found.</p>
          ) : searchExcludesEveryEntry(search, report.entries.length, entries.length) ? (
            <SearchEmptyNotice onClear={() => setSearch("")} />
          ) : (
            <table className="table table-sm">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Command</th>
                  <th>Source</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <tr key={entry.id} className={entry.enabled ? "" : "opacity-50"}>
                    <td>{entry.name}</td>
                    <td className="font-mono truncate max-w-md" title={entry.command}>
                      {entry.command}
                    </td>
                    <td className="text-base-content/60 whitespace-nowrap">{entry.location}</td>
                    <td>
                      <label className="label cursor-pointer gap-2 text-sm" title={entry.canToggle ? undefined : "Requires administrator"}>
                        <input
                          type="checkbox"
                          className="toggle toggle-sm toggle-success"
                          checked={entry.enabled}
                          disabled={!entry.canToggle || pending === entry.id}
                          onChange={() => toggle(entry)}
                        />
                        {pending === entry.id ? <span className="loading loading-spinner loading-xs" /> : entry.enabled ? "Enabled" : "Disabled"}
                      </label>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}
    </div>
  );
}
