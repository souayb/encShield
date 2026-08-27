import { useState } from "react";
import { DirEntryNode, scanDirectory } from "../lib/tauri";
import { formatBytes } from "../lib/format";

const DEFAULT_SCAN_DEPTH = 3;

export default function DiskAnalyzer() {
  const [path, setPath] = useState("");
  const [tree, setTree] = useState<DirEntryNode | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleScan() {
    if (!path.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const result = await scanDirectory(path.trim(), DEFAULT_SCAN_DEPTH);
      setTree(result);
    } catch (e) {
      setError(String(e));
      setTree(null);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="panel">
      <div className="scan-form">
        <input
          type="text"
          placeholder="Path to scan, e.g. /Users/you or C:\\Users\\you"
          value={path}
          onChange={(e) => setPath(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && handleScan()}
        />
        <button onClick={handleScan} disabled={loading || !path.trim()}>
          {loading ? "Scanning…" : "Scan"}
        </button>
      </div>

      {error && <div className="error">{error}</div>}
      {tree && <DirTree node={tree} depth={0} />}
    </div>
  );
}

function DirTree({ node, depth }: { node: DirEntryNode; depth: number }) {
  const [expanded, setExpanded] = useState(depth < 1);

  return (
    <div className="dir-tree-node" style={{ paddingLeft: depth * 16 }}>
      <div
        className="dir-tree-row"
        onClick={() => node.isDir && setExpanded((v) => !v)}
        style={{ cursor: node.isDir ? "pointer" : "default" }}
      >
        <span className="dir-tree-icon">{node.isDir ? (expanded ? "▾" : "▸") : "·"}</span>
        <span className="dir-tree-name">{node.name}</span>
        <span className="dir-tree-size">{formatBytes(node.sizeBytes)}</span>
      </div>
      {node.isDir && expanded && node.children.map((child) => <DirTree key={child.path} node={child} depth={depth + 1} />)}
    </div>
  );
}
