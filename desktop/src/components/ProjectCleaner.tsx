import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useMemo, useRef, useState } from "react";
import { errorMessage, formatBytes } from "../lib/format";
import {
  cleanProjectArtifacts, confirmAction, isDesktop, pickFolder, scanProjectArtifacts,
  type CleanResult, type ProjectArtifact, type ProjectScan,
} from "../lib/tauri";

const daysInMs = 24 * 60 * 60 * 1000;

function artifactSize(item: ProjectArtifact) {
  return item.sizeComplete ? formatBytes(item.sizeBytes) : item.sizeBytes > 0 ? `≥ ${formatBytes(item.sizeBytes)}` : "Unmeasured";
}

export default function ProjectCleaner() {
  const { language, t: ui } = useLanguage();
  const [folder, setFolder] = useState("");
  const [scan, setScan] = useState<ProjectScan>();
  const [requested, setRequested] = useState<Set<number>>(new Set());
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("");
  const [age, setAge] = useState(0);
  const [sort, setSort] = useState<"size" | "age">("size");
  const [pending, setPending] = useState<"scan" | "clean">();
  const [error, setError] = useState("");
  const [results, setResults] = useState<CleanResult[]>();
  const busy = useRef(false);

  const kinds = useMemo(() => [...new Set(scan?.items.map((item) => item.kind))].sort(), [scan]);
  const shown = useMemo(() => {
    const search = query.trim().toLowerCase();
    const cutoff = Date.now() - age * daysInMs;
    const matching = (scan?.items ?? []).filter((item) =>
      (!kind || item.kind === kind) &&
      (!search || `${item.folder} ${item.kind}`.toLowerCase().includes(search)) &&
      (!age || (item.modifiedMs !== null && item.modifiedMs <= cutoff)));
    if (sort === "age") matching.sort((a, b) => (a.modifiedMs ?? Infinity) - (b.modifiedMs ?? Infinity));
    return matching;
  }, [scan, query, kind, age, sort]);
  const selection = (scan?.items ?? []).filter((item) => requested.has(item.id));
  const selectedBytes = selection.reduce((total, item) => total + item.sizeBytes, 0);
  const selectedIncomplete = selection.some((item) => !item.sizeComplete);
  const allShown = shown.length > 0 && shown.every((item) => requested.has(item.id));
  const failures = results?.filter((result) => !result.success) ?? [];
  const successCount = results ? results.length - failures.length : null;

  async function findArtifacts(pick: boolean) {
    if (busy.current) return;
    busy.current = true;
    setPending("scan");
    setError("");
    try {
      const root = pick ? await pickFolder() : folder;
      if (!root) return;
      setFolder(root);
      setScan(undefined);
      setResults(undefined);
      setRequested(new Set());
      setKind("");
      setScan(await scanProjectArtifacts(root));
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      busy.current = false;
      setPending(undefined);
    }
  }

  function toggle(items: ProjectArtifact[], selected: boolean) {
    setRequested((previous) => {
      const next = new Set(previous);
      for (const item of items) {
        if (selected) next.add(item.id);
        else next.delete(item.id);
      }
      return next;
    });
  }

  async function clean() {
    if (busy.current || !scan || !selection.length) return;
    busy.current = true;
    setPending("clean");
    setError("");
    try {
      const confirmed = await confirmAction(
        `Move ${ui("{count} selected · {size}", { count: selection.length, size: selectedIncomplete ? ui("At least {size}", { size: formatBytes(selectedBytes) }) : formatBytes(selectedBytes) })} to the system Trash? You may need to rebuild the projects or reinstall dependencies.`,
        "Clean project artifacts",
      );
      if (!confirmed) return;
      const outcome = await cleanProjectArtifacts(scan.scanId, selection.map((item) => item.id));
      const removed = new Set(outcome.filter((result) => result.success).map((result) => result.path));
      const remaining = scan.items.filter((item) => !removed.has(item.folder));
      const remainingIds = new Set(remaining.map((item) => item.id));
      setScan({ ...scan, items: remaining });
      setRequested((previous) => new Set([...previous].filter((id) => remainingIds.has(id))));
      if (!remaining.some((item) => item.kind === kind)) setKind("");
      setResults(outcome);
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      busy.current = false;
      setPending(undefined);
    }
  }

  return <div className="flex flex-col gap-4">
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h2><Text message="Project artifacts" /></h2>
        <p className="text-base-content/70"><Text message="Find generated build folders and dependencies in the projects under a folder you choose." /></p>
      </div>
      <button className="btn btn-primary btn-sm" disabled={!isDesktop || !!pending} onClick={() => void findArtifacts(true)}><Text message="Choose folder" /></button>
    </header>
    {!isDesktop && <p className="text-base-content/70"><Text message="Project cleanup is available in the desktop app." /></p>}
    {folder && <div className="flex flex-wrap items-center gap-2">
      <span className="font-mono wrap-anywhere" title={scan?.root ?? folder}>{scan?.root ?? folder}</span>
      <button className="btn btn-sm" disabled={!!pending} onClick={() => void findArtifacts(false)}><Text message="Rescan" /></button>
    </div>}
    {pending === "scan" && <p role="status" className="text-base-content/70"><Text message="Finding projects and measuring artifact folders…" /></p>}
    {error && <p role="alert" className="alert alert-error alert-soft"><ErrorDetails error={error} /></p>}
    {results && <section className={`alert alert-soft alert-vertical items-start ${failures.length ? "alert-warning" : "alert-info"}`} role="status">
      <p>{ui("Moved {count} folders to Trash.", { count: successCount ?? 0 })}{failures.length > 0 && " · " + ui("Skipped: {count}", { count: failures.length })}</p>
      {failures.length > 0 && <ul>{failures.map((item, index) => <li key={index}>{item.path ? `${item.path} · ` : ""}<ErrorDetails error={item.error} /></li>)}</ul>}
    </section>}
    {scan && !scan.discoveryComplete && <p className="text-base-content/70"><Text message="Scan stopped early. Choose a smaller folder to look for additional projects." /></p>}
    {scan && scan.items.length === 0 && <p className="text-base-content/70"><Text message="No recognized artifact folders remain in this scan." /></p>}
    {scan && scan.items.length > 0 && <section className="card card-border bg-base-100 gap-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span>{selection.length} selected · {selectedIncomplete ? "at least " : ""}{formatBytes(selectedBytes)}
          {selection.length > 0 && shown.filter((item) => requested.has(item.id)).length !== selection.length ? " · " + ui("Includes items outside this filter") : ""}</span>
        <div className="flex flex-wrap gap-2">
          {selection.length > 0 && <button className="btn btn-sm" disabled={!!pending} onClick={() => setRequested(new Set())}><Text message="Clear selection" /></button>}
          <button className="btn btn-primary btn-sm" disabled={!selection.length || !!pending} onClick={() => void clean()}>
            {pending === "clean" ? ui("Cleaning…") : ui("Move selected to Trash")}
          </button>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <label><Text message="Find" /> <input className="input input-sm" type="search" value={query} onChange={(event) => setQuery(event.target.value)} /></label>
        <label><Text message="Project type" /> <select className="select select-sm w-auto" value={kind} onChange={(event) => setKind(event.target.value)}>
          <option value="">{ui("All")}</option>
          {kinds.map((type) => <option key={type}>{type}</option>)}
        </select></label>
        <label><Text message="Folder age" /> <select className="select select-sm w-auto" value={age} onChange={(event) => setAge(Number(event.target.value))}>
          <option value={0}>{ui("Any")}</option>
          <option value={7}>{ui("7+ days")}</option>
          <option value={30}>{ui("30+ days")}</option>
          <option value={90}>{ui("90+ days")}</option>
        </select></label>
        <label><Text message="Sort" /> <select className="select select-sm w-auto" value={sort} onChange={(event) => setSort(event.target.value as "size" | "age")}>
          <option value="size">{ui("Largest first")}</option>
          <option value="age">{ui("Oldest first")}</option>
        </select></label>
      </div>
      {shown.length === 0 ? <p className="text-base-content/70"><Text message="No artifacts match these filters." /></p> : <div className="overflow-x-auto">
        <table className="table table-sm">
          <thead><tr>
            <th><input className="checkbox checkbox-sm" type="checkbox" aria-label={ui("Select all matching artifact folders")} disabled={!!pending} checked={allShown} onChange={() => toggle(shown, !allShown)} /></th>
            <th><Text message="Project folder" /></th><th><Text message="Type" /></th><th><Text message="Artifact" /></th><th><Text message="Folder modified" /></th><th><Text message="Size" /></th>
          </tr></thead>
          <tbody>{shown.map((item) => <tr key={item.id}>
            <td><input className="checkbox checkbox-sm" type="checkbox" aria-label={`Select ${item.folder}`} disabled={!!pending}
              checked={requested.has(item.id)} onChange={(event) => toggle([item], event.target.checked)} /></td>
            <td className="max-w-72 truncate" title={item.project}>{item.project}</td>
            <td className="whitespace-nowrap">{item.kind}</td>
            <td title={item.folder}>{item.folder.slice(item.project.length).replace(/^[/\\]/, "")}</td>
            <td className="whitespace-nowrap">{item.modifiedMs === null ? "—" : new Date(item.modifiedMs).toLocaleDateString(language)}</td>
            <td className="whitespace-nowrap">{artifactSize(item)}</td>
          </tr>)}</tbody>
        </table>
      </div>}
      <p className="text-xs text-base-content/70"><Text message="Space is reclaimed when these items are emptied from the system Trash. The app checks for Git-tracked files before moving a folder." /></p>
    </section>}
  </div>;
}
