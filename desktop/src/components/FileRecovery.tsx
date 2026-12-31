import { useEffect, useMemo, useRef, useState } from "react";
import {
  FileCondition,
  getRecoveryStatus,
  isDesktop,
  listRecoveryVolumes,
  pickAnyFile,
  pickFolder,
  previewRecovered,
  RecoveredFile,
  RecoveryPhase,
  RecoveryPreview,
  RecoverySaveReport,
  RecoveryStatus,
  RecoveryTarget,
  RecoveryVolume,
  restartAsAdmin,
  revealInFileManager,
  saveRecovered,
  startRecovery,
  stopRecovery,
} from "../lib/tauri";
import { errorMessage, fileManagerName, formatBytes, hostOs } from "../lib/format";
import { matchesSearch, searchExcludesEveryEntry } from "../lib/search";
import SearchField, { SearchEmptyNotice } from "./SearchField";

const POLL_MS = 500;
const ROWS = 200;
const NEEDS_ADMIN = "needs administrator rights";

const RUNNING: RecoveryPhase[] = ["opening", "records", "searching"];

const KINDS = {
  Photos: ["jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "avif", "bmp", "tif", "tiff", "nef", "cr2", "arw", "dng"],
  Videos: ["mp4", "mov", "m4v", "avi", "mkv", "3gp", "webm"],
  Audio: ["mp3", "wav", "ogg", "m4a", "flac", "opus", "aac"],
  Documents: ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "epub", "txt", "md", "rtf", "csv"],
} as const;
type Kind = keyof typeof KINDS | "Other";
const KIND_NAMES: Kind[] = ["Photos", "Videos", "Audio", "Documents", "Other"];

const KIND_OF = new Map<string, Kind>(Object.entries(KINDS).flatMap(([kind, exts]) => exts.map((e) => [e, kind as Kind] as const)));
const kindOf = (name: string): Kind => KIND_OF.get(name.slice(name.lastIndexOf(".") + 1).toLowerCase()) ?? "Other";

const CONDITION: Record<FileCondition, { label: string; badge: string; help: string }> = {
  good: { label: "Good", badge: "badge-success", help: "Its space is unused and what was read matches the file." },
  unknown: { label: "Unverified", badge: "badge-info", help: "Its space is unused, but this type or layout can't be fully checked. Open it after saving." },
  damaged: { label: "Incomplete", badge: "badge-warning", help: "Part of the file is missing or was overwritten." },
  lost: { label: "Lost", badge: "badge-ghost", help: "Its space was erased or reused by another file, so it can't be recovered." },
};

type SortKey = "name" | "sizeBytes" | "modifiedMs";

export default function FileRecovery() {
  const [volumes, setVolumes] = useState<RecoveryVolume[] | null>(null);
  const [target, setTarget] = useState<RecoveryTarget | null>(null);
  const [deep, setDeep] = useState(true);
  const [status, setStatus] = useState<RecoveryStatus | null>(null);
  const [files, setFiles] = useState<RecoveredFile[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [polling, setPolling] = useState(true);
  const [saving, setSaving] = useState(false);
  const [report, setReport] = useState<RecoverySaveReport | null>(null);

  async function refresh() {
    setVolumes(null);
    try {
      setVolumes(await listRecoveryVolumes());
    } catch (e) {
      setVolumes([]);
      setError(errorMessage(e));
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  // Follows the scan. New files arrive a page at a time; once it ends the whole list is
  // read again, because the search can improve files it already reported (names, condition).
  useEffect(() => {
    if (!polling) return;
    let live = true;
    let timer = 0;
    let list: RecoveredFile[] = [];
    let scan = 0;
    let final = false;
    async function tick() {
      try {
        const next = await getRecoveryStatus(scan, list.length);
        if (!live) return;
        if (next.scan !== scan) list = [];
        scan = next.scan;
        list = next.files.length ? [...list, ...next.files] : list;
        const running = RUNNING.includes(next.phase);
        const more = list.length < next.found;
        if (!running && !final) {
          final = true;
          list = [];
          setStatus(next);
          timer = window.setTimeout(tick, 0);
          return;
        }
        setStatus(next);
        if (running || !more) setFiles(list);
        if (running || more) timer = window.setTimeout(tick, more ? 0 : POLL_MS);
        else setPolling(false);
      } catch (e) {
        if (!live) return;
        setError(errorMessage(e));
        setPolling(false);
      }
    }
    tick();
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [polling]);

  // Progress while saving, which happens after the scan's own polling has ended.
  useEffect(() => {
    if (!saving) return;
    const timer = window.setInterval(() => {
      getRecoveryStatus(status?.scan ?? 0, Number.MAX_SAFE_INTEGER)
        .then((s) => setStatus((old) => old && { ...old, savedBytes: s.savedBytes, savingTotal: s.savingTotal }))
        .catch(() => {});
    }, POLL_MS);
    return () => window.clearInterval(timer);
  }, [saving, status?.scan]);

  const running = !!status && RUNNING.includes(status.phase);

  async function start() {
    if (!target) return;
    setError(null);
    setReport(null);
    setPolling(false);
    try {
      await startRecovery(target, deep);
      setFiles([]);
      setStatus(null);
      setPolling(true);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function chooseImage() {
    const path = await pickAnyFile("Full path of the disk image");
    if (path) setTarget({ kind: "image", path });
  }

  async function save(ids: number[], keepFolders: boolean) {
    const dest = await pickFolder("Folder on a different drive to save to");
    if (!dest) return;
    setError(null);
    setReport(null);
    setSaving(true);
    try {
      setReport(await saveRecovered(ids, dest, keepFolders));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSaving(false);
    }
  }

  const act = (action: Promise<unknown>) => action.catch((e) => setError(errorMessage(e)));
  const shownError = error ?? status?.error;
  const scanned = !!status && status.phase !== "idle";

  return (
    <div className="flex flex-col gap-4">
      <header>
        <h1>File Recovery</h1>
        <p className="text-base-content/60">Find deleted files on a drive, memory card or disk image and copy them somewhere safe. The scanned drive is only read, never changed.</p>
      </header>

      <div role="note" className="alert alert-soft alert-warning">
        <span>
          <strong>Stop using the drive now.</strong> Anything new written to it can overwrite the files you want back. Always save recovered files to a different drive.
        </span>
      </div>

      <section className="card card-border bg-base-100 gap-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>Where were the files?</h2>
          <div className="flex gap-2">
            <button className="btn btn-sm" onClick={chooseImage} disabled={running || saving}>
              Disk image…
            </button>
            <button className="btn btn-sm" onClick={refresh} disabled={volumes === null || running || saving}>
              Refresh
            </button>
          </div>
        </div>
        {volumes === null ? (
          <p className="text-base-content/60">Looking for drives…</p>
        ) : (
          <ul className="list">
            {volumes.map((v) => (
              <li key={v.id}>
                <label className={`list-row items-center px-2 py-2 ${v.blocked ? "opacity-60" : "cursor-pointer hover:bg-base-200"}`}>
                  <input
                    type="radio"
                    name="recovery-source"
                    className="radio radio-sm"
                    checked={target?.kind === "volume" && target.id === v.id}
                    disabled={!!v.blocked || running || saving}
                    onChange={() => setTarget({ kind: "volume", id: v.id })}
                  />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate font-medium">{v.name}</span>
                      {v.removable && <span className="badge badge-sm badge-soft">External</span>}
                      {v.ssd && !v.blocked && (
                        <span className="badge badge-sm badge-soft badge-warning" title="SSDs usually erase deleted files within minutes">
                          SSD, low chance
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-base-content/60">{v.blocked ?? [v.fileSystem, v.mountPoint ?? "not mounted"].join(" · ")}</div>
                  </div>
                  <span className="text-sm tabular-nums">{formatBytes(v.sizeBytes)}</span>
                </label>
              </li>
            ))}
            {volumes.length === 0 && <li className="text-base-content/60">No drives found.</li>}
          </ul>
        )}
        {target?.kind === "image" && (
          <p className="truncate text-sm" title={target.path}>
            Disk image: <strong>{target.path}</strong>
          </p>
        )}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="flex cursor-pointer items-center gap-2 text-sm">
            <input type="checkbox" className="checkbox checkbox-sm" checked={deep} onChange={(e) => setDeep(e.target.checked)} disabled={running || saving} />
            <span>
              Deep scan <span className="text-base-content/60">also searches all unused space. Finds much more, but reads the whole drive.</span>
            </span>
          </label>
          {running ? (
            <button className="btn btn-sm" onClick={() => act(stopRecovery())}>
              Stop
            </button>
          ) : (
            <button className="btn btn-primary btn-sm" onClick={start} disabled={!target || saving}>
              Start scan
            </button>
          )}
        </div>
        {status && running && <ScanProgress status={status} />}
      </section>

      {shownError && (
        <div role="alert" className="alert alert-soft alert-error">
          <span>{shownError}</span>
          {hostOs === "windows" && shownError.includes(NEEDS_ADMIN) && (
            <button className="btn btn-sm" onClick={() => act(restartAsAdmin())}>
              Restart as administrator
            </button>
          )}
        </div>
      )}
      {scanned &&
        status.notes.map((n) => (
          <div key={n} role="note" className="alert alert-soft">
            {n}
          </div>
        ))}

      {saving && (
        <div role="status" className="alert">
          <div className="flex w-full flex-col gap-2">
            <span>
              Saving {formatBytes(status?.savedBytes ?? 0)} of {formatBytes(status?.savingTotal ?? 0)}
            </span>
            <progress className="progress progress-primary" value={status?.savedBytes ?? 0} max={status?.savingTotal || 1} />
          </div>
          <button className="btn btn-sm" onClick={() => act(stopRecovery())}>
            Stop
          </button>
        </div>
      )}
      {report && (
        <div role="status" className={`alert alert-soft ${report.failed.length || report.stopped ? "alert-warning" : "alert-success"}`}>
          <div>
            <p>
              {report.stopped ? "Stopped. " : ""}Saved {report.saved.toLocaleString()} files ({formatBytes(report.savedBytes)}) to {report.folder}. Open a few to check them before you use the old drive again.
            </p>
            {report.failed.length > 0 && (
              <p className="text-sm">
                {report.failed.length} couldn't be saved: {report.failed.slice(0, 3).map((f) => `${f.name} (${f.error})`).join(", ")}
                {report.failed.length > 3 && "…"}
              </p>
            )}
          </div>
          <button className="btn btn-sm" onClick={() => act(revealInFileManager(report.folder))}>
            Show in {fileManagerName}
          </button>
        </div>
      )}

      {scanned && (files.length > 0 || !running) && !(status.phase === "failed" && files.length === 0) && (
        <Results key={status.scan} status={status} files={files} busy={saving} onSave={save} />
      )}
    </div>
  );
}

function ScanProgress({ status }: { status: RecoveryStatus }) {
  const searching = status.phase === "searching" && status.totalBytes > 0;
  return (
    <div role="status" className="flex flex-col gap-1">
      <progress className="progress progress-primary" {...(searching ? { value: status.doneBytes, max: status.totalBytes } : {})} />
      <span className="text-xs text-base-content/60">
        {status.phase === "opening"
          ? "Opening the drive. Your computer may ask for your password."
          : searching
            ? `Searched ${formatBytes(status.doneBytes)} of ${formatBytes(status.totalBytes)} · ${status.found.toLocaleString()} files found`
            : "Reading the records of deleted files…"}
      </span>
    </div>
  );
}

function Results({ status, files, busy, onSave }: { status: RecoveryStatus; files: RecoveredFile[]; busy: boolean; onSave: (ids: number[], keepFolders: boolean) => void }) {
  const [search, setSearch] = useState("");
  const [kind, setKind] = useState<Kind | null>(null);
  const [showLost, setShowLost] = useState(false);
  const [sort, setSort] = useState<{ key: SortKey; down: boolean } | null>(null);
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [keepFolders, setKeepFolders] = useState(true);
  const [openId, setOpenId] = useState<number | null>(null);

  const lost = useMemo(() => files.filter((f) => f.condition === "lost").length, [files]);
  const counts = useMemo(() => {
    const out = new Map<Kind, number>();
    for (const f of files) if (showLost || f.condition !== "lost") out.set(kindOf(f.name), (out.get(kindOf(f.name)) ?? 0) + 1);
    return out;
  }, [files, showLost]);
  const visible = useMemo(() => {
    const list = files.filter((f) => (showLost || f.condition !== "lost") && (!kind || kindOf(f.name) === kind) && matchesSearch(search, f.name, f.folder));
    if (!sort) return list;
    const dir = sort.down ? -1 : 1;
    return list.sort((a, b) => dir * (sort.key === "name" ? a.name.localeCompare(b.name) : (a[sort.key] ?? 0) - (b[sort.key] ?? 0)));
  }, [files, showLost, kind, search, sort]);

  useEffect(() => setPage(0), [search, kind, showLost, sort]);

  const selectable = useMemo(() => visible.filter((f) => f.condition !== "lost"), [visible]);
  const allSelected = selectable.length > 0 && selectable.every((f) => selected.has(f.id));
  const chosen = useMemo(() => files.filter((f) => selected.has(f.id) && f.condition !== "lost"), [files, selected]);
  const chosenBytes = chosen.reduce((n, f) => n + f.sizeBytes, 0);
  const pages = Math.max(1, Math.ceil(visible.length / ROWS));
  const open = openId === null ? undefined : files.find((f) => f.id === openId);

  function toggle(ids: number[], on: boolean) {
    setSelected((old) => {
      const next = new Set(old);
      ids.forEach((id) => (on ? next.add(id) : next.delete(id)));
      return next;
    });
  }

  const header = (label: string, key: SortKey) => (
    <th aria-sort={sort?.key === key ? (sort.down ? "descending" : "ascending") : undefined}>
      <button className="cursor-pointer" onClick={() => setSort((s) => ({ key, down: s?.key === key ? !s.down : key !== "name" }))}>
        {label}
        {sort?.key === key ? (sort.down ? " ▾" : " ▴") : ""}
      </button>
    </th>
  );

  return (
    <section className="card card-border bg-base-100 gap-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2>
            {(files.length - lost).toLocaleString()} recoverable files on {status.sourceName}
          </h2>
          <p className="text-xs text-base-content/60">
            {[status.fileSystem, status.phase === "stopped" && "stopped early", "results are kept until the next scan or until you quit"].filter(Boolean).join(" · ")}
          </p>
        </div>
        <SearchField placeholder="Filter by name or folder" value={search} onChange={setSearch} />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {KIND_NAMES.filter((k) => counts.get(k)).map((k) => (
          <button key={k} className={`btn btn-sm ${kind === k ? "btn-active" : ""}`} aria-pressed={kind === k} onClick={() => setKind(kind === k ? null : k)}>
            {k} <span className="text-base-content/60 tabular-nums">{counts.get(k)!.toLocaleString()}</span>
          </button>
        ))}
        {lost > 0 && (
          <label className="ml-auto flex cursor-pointer items-center gap-2 text-sm">
            <input type="checkbox" className="checkbox checkbox-sm" checked={showLost} onChange={(e) => setShowLost(e.target.checked)} />
            Show {lost.toLocaleString()} lost
          </label>
        )}
      </div>

      {files.length === 0 ? (
        <p className="text-base-content/60">
          No deleted files found. {status.totalBytes === 0 && "Try again with Deep scan on, which also searches unused space."}
        </p>
      ) : searchExcludesEveryEntry(search, files.length, visible.length) ? (
        <SearchEmptyNotice onClear={() => setSearch("")} />
      ) : (
        <div className="flex flex-col gap-4 lg:flex-row">
          <div className="min-w-0 grow">
            <div className="max-h-[32rem] overflow-auto">
              <table className="table table-sm table-pin-rows">
                <thead>
                  <tr>
                    <th>
                      <input
                        type="checkbox"
                        className="checkbox checkbox-sm"
                        aria-label="Select all listed files"
                        checked={allSelected}
                        disabled={busy || selectable.length === 0}
                        onChange={() => toggle(selectable.map((f) => f.id), !allSelected)}
                      />
                    </th>
                    {header("Name", "name")}
                    {header("Size", "sizeBytes")}
                    {header("Modified", "modifiedMs")}
                    <th>Condition</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.slice(page * ROWS, (page + 1) * ROWS).map((f) => (
                    <tr key={f.id} className={f.id === openId ? "bg-base-200" : "hover:bg-base-200"}>
                      <td>
                        <input
                          type="checkbox"
                          className="checkbox checkbox-sm"
                          aria-label={`Select ${f.name}`}
                          checked={selected.has(f.id) && f.condition !== "lost"}
                          disabled={busy || f.condition === "lost"}
                          onChange={(e) => toggle([f.id], e.target.checked)}
                        />
                      </td>
                      <td className="max-w-xs">
                        <button className="block w-full cursor-pointer text-left" onClick={() => setOpenId(f.id)}>
                          <span className="block truncate">{f.name}</span>
                          <span className="block truncate text-xs text-base-content/60">{f.carved ? "Found by contents, original name lost" : (f.folder ?? "Original folder unknown") || "Top level"}</span>
                        </button>
                      </td>
                      <td className="whitespace-nowrap tabular-nums">{formatBytes(f.sizeBytes)}</td>
                      <td className="whitespace-nowrap text-xs text-base-content/60">{formatDate(f.modifiedMs)}</td>
                      <td>
                        <ConditionBadge condition={f.condition} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {pages > 1 && (
              <div className="mt-2 flex items-center justify-end gap-2 text-sm">
                <span className="text-base-content/60">
                  Page {page + 1} of {pages}
                </span>
                <button className="btn btn-sm" disabled={page === 0} onClick={() => setPage(page - 1)}>
                  Previous
                </button>
                <button className="btn btn-sm" disabled={page >= pages - 1} onClick={() => setPage(page + 1)}>
                  Next
                </button>
              </div>
            )}
          </div>
          {open && <Details key={open.id} file={open} />}
        </div>
      )}

      {files.length > lost && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-base-300 pt-3">
          <label className="flex cursor-pointer items-center gap-2 text-sm">
            <input type="checkbox" className="checkbox checkbox-sm" checked={keepFolders} onChange={(e) => setKeepFolders(e.target.checked)} />
            Recreate original folders where known
          </label>
          <div className="flex items-center gap-3">
            <span className="text-sm text-base-content/60">{chosen.length ? `${chosen.length.toLocaleString()} selected, ${formatBytes(chosenBytes)}` : "Select files to recover"}</span>
            <button
              className="btn btn-primary btn-sm"
              disabled={busy || chosen.length === 0 || RUNNING.includes(status.phase)}
              title={RUNNING.includes(status.phase) ? "Stop the scan or let it finish first" : undefined}
              onClick={() => onSave(chosen.map((f) => f.id), keepFolders)}
            >
              Recover to…
            </button>
          </div>
        </div>
      )}
      {!isDesktop && files.length > 0 && <p className="text-xs text-base-content/60">Saving files works in the desktop app only.</p>}
    </section>
  );
}

function Details({ file }: { file: RecoveredFile }) {
  const [preview, setPreview] = useState<RecoveryPreview | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    if (file.condition === "lost") setPreview({ kind: "none", reason: "Nothing left to preview" });
    else
      previewRecovered(file.id)
        .then((p) => alive.current && setPreview(p))
        .catch((e) => alive.current && setPreview({ kind: "none", reason: errorMessage(e) }));
    return () => {
      alive.current = false;
    };
  }, [file.id, file.condition]);

  return (
    <aside className="flex w-full shrink-0 flex-col gap-2 rounded-box border border-base-300 p-3 lg:w-72" aria-label="File details">
      {preview === null ? (
        <span className="loading loading-spinner loading-sm" />
      ) : preview.kind === "image" ? (
        <img src={preview.dataUrl} alt={`Preview of ${file.name}`} className="max-h-60 w-full rounded-field object-contain" />
      ) : preview.kind === "text" ? (
        <pre className="max-h-60 overflow-auto rounded-field bg-base-200 p-2 text-xs whitespace-pre-wrap">{preview.text}</pre>
      ) : (
        <p className="text-sm text-base-content/60">{preview.reason}</p>
      )}
      <h3 className="font-medium break-words">{file.name}</h3>
      <p className="text-xs text-base-content/60">{[formatBytes(file.sizeBytes), file.modifiedMs !== null && formatDate(file.modifiedMs), file.folder].filter(Boolean).join(" · ")}</p>
      <div>
        <ConditionBadge condition={file.condition} />
      </div>
      <p className="text-sm">{CONDITION[file.condition].help}</p>
    </aside>
  );
}

function ConditionBadge({ condition }: { condition: FileCondition }) {
  const c = CONDITION[condition];
  return (
    <span className={`badge badge-sm badge-soft ${c.badge}`} title={c.help}>
      {c.label}
    </span>
  );
}

/** Day only: memory cards store local time without a time zone, so the hour can't be trusted. */
function formatDate(ms: number | null): string {
  return ms === null ? "—" : new Date(ms).toLocaleDateString(undefined, { timeZone: "UTC" });
}
