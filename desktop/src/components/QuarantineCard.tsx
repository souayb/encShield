import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useEffect, useState } from "react";
import { confirmAction, deleteQuarantined, listQuarantine, QuarantineItem, restoreQuarantined } from "../lib/tauri";
import { errorMessage, formatBytes } from "../lib/format";

/** Programs moved aside by the Investigate panel, with restore/delete. */
export const QUARANTINE_CHANGED = "desktop-analyser:quarantine-changed";

export default function QuarantineCard() {
  const { language, t: ui } = useLanguage();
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
    if (!(await confirmAction(ui("Put {file} back at {path}? Only do this if you're sure it's safe.", { file: item.fileName, path: item.originalPath }), ui("Restore")))) return;
    try {
      await restoreQuarantined(item.id);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function remove(item: QuarantineItem) {
    if (!(await confirmAction(ui("Permanently delete {file}? This can't be undone.", { file: item.fileName }), ui("Delete permanently")))) return;
    try {
      await deleteQuarantined(item.id);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  return (
    <section className="card card-border bg-base-100 p-4 gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2><Text message="Quarantine" /></h2>
        <span className="text-base-content/60 text-xs">{items.length ? `${items.length} item(s)` : "empty"}</span>
      </div>
      {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}
      {items.length === 0 ? (
        <p className="text-base-content/60 text-xs"><Text message="Programs you quarantine from the Network or System Monitor tabs (via Investigate) appear here." /></p>
      ) : (
        <table className="table table-sm">
          <thead>
            <tr>
              <th><Text message="File" /></th>
              <th><Text message="Originally at" /></th>
              <th><Text message="Size" /></th>
              <th><Text message="Quarantined" /></th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.id}>
                <td>{item.fileName}</td>
                <td className="font-mono text-xs truncate max-w-md" title={item.originalPath}>
                  {item.originalPath}
                </td>
                <td className="whitespace-nowrap">{formatBytes(item.sizeBytes)}</td>
                <td className="text-base-content/60 text-xs whitespace-nowrap">{new Date(item.quarantinedAtMs).toLocaleString(language)}</td>
                <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                  <button className="link link-primary" onClick={() => restore(item)}>
                    <Text message="Restore" />
                  </button>
                  <button className="link link-primary text-error" onClick={() => remove(item)}>
                    <Text message="Delete" />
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
