import { useEffect, useState } from "react";
import { DirEntryNode, DiskSnapshot, getSystemSnapshot, pickFolder, revealInFileManager, scanDirectory } from "../lib/tauri";
import { errorMessage, fileManagerName, formatBytes } from "../lib/format";

const DEPTH_OPTIONS = [2, 3, 4, 6];
const DEFAULT_SCAN_DEPTH = 3;

export default function DiskAnalyzer() {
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
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>Disk Analyzer</h1>
          <p className="muted">Find what's taking up space. Click a folder to expand it; double-click to open it in {fileManagerName}.</p>
        </div>
      </header>

      <section className="card">
        <div className="scan-form">
          <input
            type="text"
            placeholder="Folder to scan, e.g. C:\Users\you"
            value={path}
            onChange={(e) => setPath(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && scan(path)}
          />
          <button onClick={browse} disabled={loading}>
            Browse…
          </button>
          <select value={depth} onChange={(e) => setDepth(Number(e.target.value))} title="How many folder levels to show">
            {DEPTH_OPTIONS.map((d) => (
              <option key={d} value={d}>
                {d} levels
              </option>
            ))}
          </select>
          <button className="primary" onClick={() => scan(path)} disabled={loading || !path.trim()}>
            {loading ? "Scanning…" : "Scan"}
          </button>
        </div>
        {drives.length > 0 && (
          <div className="chip-row">
            <span className="muted small">Quick scan:</span>
            {drives.map((d) => (
              <button key={d.mountPoint} className="chip" onClick={() => scan(d.mountPoint)} disabled={loading}>
                {d.mountPoint} <span className="muted">{formatBytes(d.totalBytes - d.availableBytes)} used</span>
              </button>
            ))}
          </div>
        )}
        {loading && <p className="muted small">Scanning a whole drive can take a minute or two.</p>}
      </section>

      {error && <div className="error">{error}</div>}
      {tree && (
        <section className="card">
          <div className="card-header">
            <h2 className="ellipsis" title={tree.path}>
              {tree.path} — {formatBytes(tree.sizeBytes)}
            </h2>
            {elapsedMs !== null && <span className="muted small">scanned in {(elapsedMs / 1000).toFixed(1)}s</span>}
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
    <div className="dir-tree-node">
      <div
        className="dir-tree-row"
        style={{ paddingLeft: depth * 16, cursor: node.isDir ? "pointer" : "default" }}
        onClick={() => node.isDir && setExpanded((v) => !v)}
        onDoubleClick={() => onReveal(node.path)}
        title={node.path}
      >
        <span className="dir-tree-icon">{node.isDir ? (expanded ? "▾" : "▸") : "·"}</span>
        <span className="dir-tree-name">{node.name}</span>
        <span className="dir-tree-bar">
          <span style={{ width: `${share}%` }} />
        </span>
        <span className="dir-tree-share">{share.toFixed(0)}%</span>
        <span className="dir-tree-size">{formatBytes(node.sizeBytes)}</span>
      </div>
      {node.isDir && expanded && (
        <>
          {node.children.map((child) => (
            <DirTree key={child.path} node={child} depth={depth + 1} parentSize={node.sizeBytes} onReveal={onReveal} />
          ))}
          {node.omittedChildren > 0 && (
            <div className="dir-tree-row muted small" style={{ paddingLeft: (depth + 1) * 16 + 22 }}>
              …and {node.omittedChildren} smaller items
            </div>
          )}
        </>
      )}
    </div>
  );
}
