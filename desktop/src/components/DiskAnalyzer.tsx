import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useEffect, useState } from "react";
import { DirEntryNode, DiskSnapshot, getSystemSnapshot, pickFolder, revealInFileManager, scanDirectory } from "../lib/tauri";
import { errorMessage, fileManagerName, formatBytes, hostOs } from "../lib/format";

const DEPTH_OPTIONS = [2, 3, 4, 6];
const DEFAULT_SCAN_DEPTH = 3;

export default function DiskAnalyzer() {
  const { t: ui } = useLanguage();
  const [path, setPath] = useState("");
  const [depth, setDepth] = useState(DEFAULT_SCAN_DEPTH);
  const [drives, setDrives] = useState<DiskSnapshot[]>([]);
  const [tree, setTree] = useState<DirEntryNode | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [elapsedMs, setElapsedMs] = useState<number | null>(null);

  useEffect(() => {
    getSystemSnapshot()
      .then((s) => setDrives(s.disks))
      .catch(() => setDrives([]));
  }, []);

  async function scan(target: string) {
    const trimmed = target.trim();
    if (!trimmed) return;
    setPath(trimmed);
    setLoading(true);
    setError(null);
    const started = performance.now();
    try {
      setTree(await scanDirectory(trimmed, depth));
      setElapsedMs(performance.now() - started);
    } catch (e) {
      setError(errorMessage(e));
      setTree(null);
    } finally {
      setLoading(false);
    }
  }

  async function browse() {
    const folder = await pickFolder();
    if (folder) scan(folder);
  }

  async function reveal(target: string) {
    try {
      await revealInFileManager(target);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1><Text message="Disk Analyzer" /></h1>
          <p className="text-base-content/60">{ui("Find what takes up space. Click a folder to expand it or double-click to open it in {manager}.", { manager: fileManagerName })}</p>
        </div>
      </header>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="join w-full flex-wrap sm:flex-nowrap">
          <input className="input input-sm join-item grow"
            type="text"
            placeholder={ui("Folder to scan, e.g. {path}", { path: hostOs === "windows" ? "C:\\Users\\you" : "/Users/you" })}
            value={path}
            onChange={(e) => setPath(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && scan(path)}
          />
          <button className="btn btn-sm join-item" onClick={browse} disabled={loading}>
            <Text message="Browse…" />
          </button>
          <select className="select select-sm join-item w-auto" value={depth} onChange={(e) => setDepth(Number(e.target.value))} title={ui("How many folder levels to show")}>
            {DEPTH_OPTIONS.map((d) => (
              <option key={d} value={d}>
                {ui("Levels: {count}", { count: d })}
              </option>
            ))}
          </select>
          <button className="btn btn-primary btn-sm join-item" onClick={() => scan(path)} disabled={loading || !path.trim()}>
            {loading && <span className="loading loading-spinner loading-xs" />}
            {loading ? ui("Scanning…") : "Scan"}
          </button>
        </div>
        {drives.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-base-content/60 text-xs"><Text message="Quick scan:" /></span>
            {drives.map((d) => (
              <button key={d.mountPoint} className="btn btn-sm rounded-full" onClick={() => scan(d.mountPoint)} disabled={loading}>
                {d.mountPoint} <span className="text-base-content/60">{ui("Used: {size}", { size: formatBytes(d.totalBytes - d.availableBytes) })}</span>
              </button>
            ))}
          </div>
        )}
        {loading && <p className="text-base-content/60 text-xs"><Text message="Scanning a whole drive can take a minute or two." /></p>}
      </section>

      {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}
      {tree && (
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="truncate" title={tree.path}>
              {tree.path} — {formatBytes(tree.sizeBytes)}
            </h2>
            {elapsedMs !== null && <span className="text-base-content/60 text-xs">{ui("Scan duration: {seconds} s", { seconds: Number((elapsedMs / 1000).toFixed(1)) })}</span>}
          </div>
          <DirTree node={tree} depth={0} parentSize={tree.sizeBytes} onReveal={reveal} />
        </section>
      )}
    </div>
  );
}

function DirTree({
  node,
  depth,
  parentSize,
  onReveal,
}: {
  node: DirEntryNode;
  depth: number;
  parentSize: number;
  onReveal: (path: string) => void;
}) {
  const [expanded, setExpanded] = useState(depth < 1);
  const share = parentSize > 0 ? (node.sizeBytes / parentSize) * 100 : 0;

  return (
    <div>
      <div
        className="grid grid-cols-[1rem_minmax(8rem,1fr)_minmax(4rem,12rem)_3rem_5.5rem] items-center gap-2 rounded-field px-1 py-1 text-sm hover:bg-base-200"
        style={{ paddingLeft: depth * 16, cursor: node.isDir ? "pointer" : "default" }}
        onClick={() => node.isDir && setExpanded((v) => !v)}
        onDoubleClick={() => onReveal(node.path)}
        title={node.path}
      >
        <span className="text-base-content/50">{node.isDir ? (expanded ? "▾" : "▸") : "·"}</span>
        <span className="truncate">{node.name}</span>
        <progress className="progress progress-primary h-1.5" value={share} max={100} />
        <span className="text-right text-xs text-base-content/60">{share.toFixed(0)}%</span>
        <span className="text-right text-xs tabular-nums">{formatBytes(node.sizeBytes)}</span>
      </div>
      {node.isDir && expanded && (
        <>
          {node.children.map((child) => (
            <DirTree key={child.path} node={child} depth={depth + 1} parentSize={node.sizeBytes} onReveal={onReveal} />
          ))}
          {node.omittedChildren > 0 && (
            <div className="py-1 text-xs text-base-content/60" style={{ paddingLeft: (depth + 1) * 16 + 22 }}>
              <Text message="{count} other smaller items" values={{ count: node.omittedChildren }} />
            </div>
          )}
        </>
      )}
    </div>
  );
}
