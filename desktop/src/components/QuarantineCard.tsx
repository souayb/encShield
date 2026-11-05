import { useEffect, useState } from "react";
import { confirmAction, deleteQuarantined, listQuarantine, QuarantineItem, restoreQuarantined } from "../lib/tauri";
import { errorMessage, formatBytes } from "../lib/format";

/** Programs moved aside by the Investigate panel, with restore/delete. */
export const QUARANTINE_CHANGED = "desktop-analyser:quarantine-changed";

export default function QuarantineCard() {
  const [items, setItems] = useState<QuarantineItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    try {
      setItems(await listQuarantine());
      setError(null);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  useEffect(() => {
    load();
    // Tabs stay mounted, so listen for quarantines made from other tabs.
    window.addEventListener(QUARANTINE_CHANGED, load);
    return () => window.removeEventListener(QUARANTINE_CHANGED, load);
  }, []);

  async function restore(item: QuarantineItem) {
    if (!(await confirmAction(`Put ${item.fileName} back at\n${item.originalPath}?\n\nOnly do this if you're sure it's safe.`, "Restore"))) return;
    try {
      await restoreQuarantined(item.id);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function remove(item: QuarantineItem) {
    if (!(await confirmAction(`Permanently delete ${item.fileName}? This can't be undone.`, "Delete permanently"))) return;
    try {
      await deleteQuarantined(item.id);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  return (
    <section className="card">
      <div className="card-header">
        <h2>Quarantine</h2>
        <span className="muted small">{items.length ? `${items.length} item(s)` : "empty"}</span>
      </div>
      {error && <div className="error">{error}</div>}
      {items.length === 0 ? (
        <p className="muted small">Programs you quarantine from the Network or System Monitor tabs (via Investigate) appear here.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>File</th>
              <th>Originally at</th>
              <th>Size</th>
              <th>Quarantined</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.id}>
                <td>{item.fileName}</td>
                <td className="mono small ellipsis cell-wide" title={item.originalPath}>
                  {item.originalPath}
                </td>
                <td className="nowrap">{formatBytes(item.sizeBytes)}</td>
                <td className="muted small nowrap">{new Date(item.quarantinedAtMs).toLocaleString()}</td>
                <td className="row-actions nowrap">
                  <button className="link" onClick={() => restore(item)}>
                    Restore
                  </button>
                  <button className="link danger" onClick={() => remove(item)}>
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
