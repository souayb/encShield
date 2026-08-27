import { useEffect, useMemo, useState } from "react";
import { CleanerCandidate, cleanItems, scanCleanerCandidates } from "../lib/tauri";
import { formatBytes } from "../lib/format";

export default function Cleaner() {
  const [candidates, setCandidates] = useState<CleanerCandidate[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [loading, setLoading] = useState(true);
  const [cleaning, setCleaning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastResultMessage, setLastResultMessage] = useState<string | null>(null);

  async function refresh() {
    setLoading(true);
    setError(null);
    try {
      const result = await scanCleanerCandidates();
      setCandidates(result);
      setSelected(new Set());
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  const totalSelectedBytes = useMemo(
    () => candidates.filter((c) => selected.has(c.id)).reduce((sum, c) => sum + c.sizeBytes, 0),
    [candidates, selected],
  );

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function handleClean() {
    if (selected.size === 0) return;
    const confirmed = window.confirm(
      `Move ${selected.size} item(s) totaling ${formatBytes(totalSelectedBytes)} to the trash/recycle bin?`,
    );
    if (!confirmed) return;

    setCleaning(true);
    setLastResultMessage(null);
    try {
      const results = await cleanItems(Array.from(selected));
      const succeeded = results.filter((r) => r.success).length;
      const failed = results.length - succeeded;
      setLastResultMessage(
        failed === 0 ? `Cleaned ${succeeded} item(s).` : `Cleaned ${succeeded} item(s), ${failed} failed.`,
      );
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setCleaning(false);
    }
  }

  if (loading) return <div className="panel">Scanning for junk…</div>;

  return (
    <div className="panel">
      <div className="cleaner-header">
        <div>
          <strong>{selected.size}</strong> selected — {formatBytes(totalSelectedBytes)}
        </div>
        <button onClick={handleClean} disabled={selected.size === 0 || cleaning}>
          {cleaning ? "Cleaning…" : "Move selected to trash"}
        </button>
        <button onClick={refresh} disabled={cleaning}>
          Rescan
        </button>
      </div>

      {error && <div className="error">{error}</div>}
      {lastResultMessage && <div className="info">{lastResultMessage}</div>}

      {candidates.length === 0 ? (
        <p>No junk found in known cache/temp/log locations.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th></th>
              <th>Category</th>
              <th>Description</th>
              <th>Size</th>
            </tr>
          </thead>
          <tbody>
            {candidates.map((c) => (
              <tr key={c.id}>
                <td>
                  <input type="checkbox" checked={selected.has(c.id)} onChange={() => toggle(c.id)} />
                </td>
                <td>{c.category}</td>
                <td title={c.path}>{c.description}</td>
                <td>{formatBytes(c.sizeBytes)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
