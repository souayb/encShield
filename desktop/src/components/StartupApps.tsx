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
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>Startup Apps</h1>
          <p className="muted">
            {hostOs === "macos"
              ? "Launch agents (start when you sign in) and launch daemons (start with the Mac). Disabling one keeps it installed; it just won't start automatically from the next sign-in or restart. Apple's own items are not listed."
              : "Programs that launch when you sign in. Disabling one keeps it installed; it just won't start automatically."}
          </p>
        </div>
        <button onClick={refresh} disabled={loading}>
          {loading ? "Scanning…" : "Rescan"}
        </button>
      </header>

      {error && <div className="error">{error}</div>}
      {report && !report.supported && <div className="card">Startup app management is currently available on Windows and macOS.</div>}

      {report?.supported && (
        <section className="card">
          <div className="card-header">
            <h2>
              {enabledCount} of {report.entries.length} enabled
            </h2>
            {!report.isAdmin && <span className="muted small">All-users entries need {hostOs === "macos" ? "an administrator account" : "administrator rights"} to change.</span>}
            <SearchField placeholder="Filter startup apps" value={search} onChange={setSearch} />
          </div>
          {report.entries.length === 0 ? (
            <p className="muted">No startup programs found.</p>
          ) : searchExcludesEveryEntry(search, report.entries.length, entries.length) ? (
            <SearchEmptyNotice onClear={() => setSearch("")} />
          ) : (
            <table>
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
                  <tr key={entry.id} className={entry.enabled ? "" : "dimmed"}>
                    <td>{entry.name}</td>
                    <td className="mono ellipsis cell-wide" title={entry.command}>
                      {entry.command}
                    </td>
                    <td className="muted nowrap">{entry.location}</td>
                    <td>
                      <label className={`switch ${entry.canToggle ? "" : "locked"}`} title={entry.canToggle ? undefined : "Requires administrator"}>
                        <input
                          type="checkbox"
                          checked={entry.enabled}
                          disabled={!entry.canToggle || pending === entry.id}
                          onChange={() => toggle(entry)}
                        />
                        <span className="switch-track" />
                        <span className="switch-label">{entry.enabled ? "Enabled" : "Disabled"}</span>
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
