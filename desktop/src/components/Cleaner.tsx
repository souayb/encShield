import { translateKnown } from "../lib/messages";
import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useEffect, useMemo, useState } from "react";
import { CleanerCandidate, cleanItems, confirmAction, scanCleanerCandidates } from "../lib/tauri";
import { errorMessage, formatBytes } from "../lib/format";
import ProjectCleaner from "./ProjectCleaner";

const RECYCLE_BIN_ID = "::recycle-bin::"; // mirrors cleaner::RECYCLE_BIN_ID

const CATEGORY_LABEL: Record<string, string> = {
  temp: "Temporary files",
  cache: "App caches",
  browser: "Browser caches",
  logs: "Logs & error reports",
  "crash-dumps": "Crash dumps",
  updates: "Windows Update cache",
  "recycle-bin": "Recycle Bin",
  trash: "Trash",
};

export default function Cleaner() {
  const { t: ui } = useLanguage();
  const [view, setView] = useState<"system" | "projects">("system");
  return (
    <div className="flex flex-col gap-4">
      <h1><Text message="Disk Cleaner" /></h1>
      <div className="join self-start" role="group" aria-label={ui("Disk Cleaner views")}>
        <button className={`btn btn-sm join-item ${view === "system" ? "btn-active" : ""}`} aria-pressed={view === "system"} onClick={() => setView("system")}><Text message="System junk" /></button>
        <button className={`btn btn-sm join-item ${view === "projects" ? "btn-active" : ""}`} aria-pressed={view === "projects"} onClick={() => setView("projects")}><Text message="Project artifacts" /></button>
      </div>
      <div hidden={view !== "system"}><SystemCleaner /></div>
      <div hidden={view !== "projects"}><ProjectCleaner /></div>
    </div>
  );
}

function SystemCleaner() {
  const { language, t: ui } = useLanguage();
  const [candidates, setCandidates] = useState<CleanerCandidate[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [category, setCategory] = useState<string>("all");
  const [loading, setLoading] = useState(true);
  const [cleaning, setCleaning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<{ count: number; skipped: number } | null>(null);

  async function refresh() {
    setLoading(true);
    setError(null);
    try {
      const result = await scanCleanerCandidates();
      setCandidates(result);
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

  const categories = useMemo(() => {
    const totals = new Map<string, number>();
    for (const c of candidates) totals.set(c.category, (totals.get(c.category) ?? 0) + c.sizeBytes);
    return [...totals.entries()].sort((a, b) => b[1] - a[1]);
  }, [candidates]);

  const visible = useMemo(
    () => (category === "all" ? candidates : candidates.filter((c) => c.category === category)),
    [candidates, category],
  );

  const totalBytes = useMemo(() => candidates.reduce((sum, c) => sum + c.sizeBytes, 0), [candidates]);
  const totalSelectedBytes = useMemo(
    () => candidates.filter((c) => selected.has(c.id)).reduce((sum, c) => sum + c.sizeBytes, 0),
    [candidates, selected],
  );
  const unmeasured = useMemo(() => candidates.filter((c) => !c.sizeComplete).length, [candidates]);
  const selectionIncomplete = candidates.some((c) => selected.has(c.id) && !c.sizeComplete);
  const allVisibleSelected =visible.length > 0 && visible.every((c) => selected.has(c.id));

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleAllVisible() {
    setSelected((prev) => {
      const next = new Set(prev);
      for (const c of visible) {
        if (allVisibleSelected) next.delete(c.id);
        else next.add(c.id);
      }
      return next;
    });
  }

  async function handleClean() {
    if (selected.size === 0) return;
    const emptiesBin = selected.has(RECYCLE_BIN_ID);
    const toTrash = selected.size - (emptiesBin ? 1 : 0);
    const lines = [
      toTrash > 0 && ui("Move {count} items to the Recycle Bin.", { count: toTrash }),
      emptiesBin && ui("Permanently empty the Recycle Bin (this can't be undone)."),
    ].filter(Boolean);
    const confirmed = await confirmAction([...lines, ui("Total: {size}. Continue?", { size: formatBytes(totalSelectedBytes) })].join("\n\n"), ui("Clean up"));
    if (!confirmed) return;

    setCleaning(true);
    setLastResult(null);
    try {
      const results = await cleanItems(Array.from(selected));
      const succeeded = results.filter((r) => r.success).length;
      const failed = results.filter((r) => !r.success);
      setLastResult({ count: succeeded, skipped: failed.length });
      await refresh();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setCleaning(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-base-content/60">
            {loading
              ? ui("Scanning temp, cache and log locations (up to about 20 seconds)…")
              : ui(unmeasured ? "Found at least {size} of junk in {count} items." : "Found {size} of junk in {count} items.", { size: formatBytes(totalBytes), count: candidates.length })}
            {!loading && unmeasured > 0 && (
              <span className="text-xs"> · {ui("{count} large folders were only partially measured to keep the scan fast.", { count: unmeasured })}</span>
            )}
          </p>
        </div>
        <button className="btn btn-sm" onClick={refresh} disabled={cleaning || loading}>
          <Text message="Rescan" />
        </button>
      </header>

      {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}
      {lastResult && <div className="alert alert-info alert-soft">{ui(lastResult.skipped ? "Cleaned {count} items. Skipped {skipped}, usually because they are in use." : "Cleaned {count} items.", lastResult)}</div>}

      {!loading && categories.length > 0 && (
        <div className="flex flex-wrap gap-2">
          <button className={`btn btn-sm rounded-full ${category === "all" ? "btn-active" : ""}`} onClick={() => setCategory("all")}>
            <Text message="All" /> <span className="text-base-content/60">{formatBytes(totalBytes)}</span>
          </button>
          {categories.map(([id, bytes]) => (
            <button key={id} className={`btn btn-sm rounded-full ${category === id ? "btn-active" : ""}`} onClick={() => setCategory(id)}>
              {translateKnown(language, CATEGORY_LABEL[id] ?? id)} <span className="text-base-content/60">{formatBytes(bytes)}</span>
            </button>
          ))}
        </div>
      )}

      {!loading && (
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              {ui("{count} selected · {size}", {
                count: selected.size,
                size: selectionIncomplete ? ui("At least {size}", { size: formatBytes(totalSelectedBytes) }) : formatBytes(totalSelectedBytes),
              })}
            </div>
            <button className="btn btn-primary btn-sm" onClick={handleClean} disabled={selected.size === 0 || cleaning}>
              {cleaning ? ui("Cleaning…") : ui("Clean selected")}
            </button>
          </div>

          {visible.length === 0 ? (
            <p className="text-base-content/60"><Text message="No junk found in known cache/temp/log locations." /></p>
          ) : (
            <table className="table table-sm">
              <thead>
                <tr>
                  <th>
                    <input type="checkbox" checked={allVisibleSelected} onChange={toggleAllVisible} aria-label={ui("Select all")} />
                  </th>
                  <th><Text message="Category" /></th>
                  <th><Text message="Description" /></th>
                  <th><Text message="Size" /></th>
                </tr>
              </thead>
              <tbody>
                {visible.map((c) => (
                  <tr key={c.id} onClick={() => toggle(c.id)} className="cursor-pointer hover:bg-base-200">
                    <td>
                      <input type="checkbox" checked={selected.has(c.id)} onChange={() => toggle(c.id)} onClick={(e) => e.stopPropagation()} />
                    </td>
                    <td className="text-base-content/60">{translateKnown(language, CATEGORY_LABEL[c.category] ?? c.category)}</td>
                    <td className="truncate max-w-md" title={c.path}>
                      {translateKnown(language, c.description)}
                    </td>
                    <td className="whitespace-nowrap">
                      {c.sizeComplete ? (
                        formatBytes(c.sizeBytes)
                      ) : c.sizeBytes > 0 ? (
                        `≥ ${formatBytes(c.sizeBytes)}`
                      ) : (
                        <span className="text-base-content/60"><Text message="not measured" /></span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="text-base-content/60 text-xs">
            <Text message="Items are moved to the Recycle Bin, so you can restore them if something breaks. Empty the Recycle Bin to actually free the space." />
          </p>
        </section>
      )}
    </div>
  );
}
