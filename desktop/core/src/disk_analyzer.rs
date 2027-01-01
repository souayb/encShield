use serde::Serialize;
use std::fs;
use std::path::Path;

use crate::fs_utils::dir_size;

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DirEntryNode {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub children: Vec<DirEntryNode>,
    /// Children dropped from `children` to bound the payload (their sizes
    /// are still included in `size_bytes`).
    pub omitted_children: usize,
}

/// Largest children kept per directory node; a folder like `node_modules` can
/// otherwise turn one scan into a multi-megabyte IPC payload.
const MAX_CHILDREN_PER_NODE: usize = 200;

/// Scans `path` up to `max_depth` levels deep, building a size-sorted tree.
/// Below `max_depth`, sizes are still summed (via `dir_size`) but no further
/// child nodes are materialized, keeping the payload bounded for huge trees.
pub fn scan_directory(path: &str, max_depth: usize) -> Result<DirEntryNode, String> {
    build_tree(Path::new(path), 0, max_depth).map_err(|e| e.to_string())
}

fn build_tree(path: &Path, depth: usize, max_depth: usize) -> std::io::Result<DirEntryNode> {
    let metadata = fs::symlink_metadata(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string_lossy().to_string());

    if metadata.is_dir() && !metadata.is_symlink() {
        let mut children = Vec::new();
        let mut total_size = 0u64;

        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let child_path = entry.path();
                if depth < max_depth {
                    if let Ok(node) = build_tree(&child_path, depth + 1, max_depth) {
                        total_size += node.size_bytes;
                        children.push(node);
                    }
                } else if let Ok(size) = dir_size(&child_path) {
                    total_size += size;
                }
            }
        }

        children.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
        let omitted_children = children.len().saturating_sub(MAX_CHILDREN_PER_NODE);
        children.truncate(MAX_CHILDREN_PER_NODE);
        Ok(DirEntryNode {
            name,
            path: path.to_string_lossy().to_string(),
            size_bytes: total_size,
            is_dir: true,
            children,
            omitted_children,
        })
    } else {
        Ok(DirEntryNode {
            name,
            path: path.to_string_lossy().to_string(),
            size_bytes: metadata.len(),
            is_dir: false,
            children: vec![],
            omitted_children: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{create_dir, write};
    use tempfile::tempdir;

    #[test]
    fn sums_file_sizes_within_max_depth() {
        let root = tempdir().unwrap();
        write(root.path().join("a.txt"), b"12345").unwrap();
        create_dir(root.path().join("sub")).unwrap();
        write(root.path().join("sub/b.txt"), b"1234567890").unwrap();

        let tree = build_tree(root.path(), 0, 10).unwrap();

        assert_eq!(tree.size_bytes, 15);
        assert!(tree.is_dir);
        assert_eq!(tree.children.len(), 2);
    }

    #[test]
    fn still_counts_size_beyond_max_depth_without_materializing_children() {
        let root = tempdir().unwrap();
        create_dir(root.path().join("sub")).unwrap();
        write(root.path().join("sub/deep.txt"), b"1234567890").unwrap();

        let tree = build_tree(root.path(), 0, 0).unwrap();

        assert_eq!(tree.size_bytes, 10);
        let sub_node_materialized = tree.children.iter().any(|c| c.name == "sub");
        assert!(
            !sub_node_materialized,
            "children beyond max_depth should not be materialized"
        );
    }

    #[test]
    fn sorts_children_largest_first() {
        let root = tempdir().unwrap();
        write(root.path().join("small.txt"), b"12").unwrap();
        write(root.path().join("large.txt"), b"1234567890").unwrap();

        let tree = build_tree(root.path(), 0, 5).unwrap();

        assert_eq!(tree.children[0].name, "large.txt");
        assert_eq!(tree.children[1].name, "small.txt");
    }

    #[test]
    fn scan_directory_returns_error_string_for_missing_path() {
        let result = scan_directory("/this/path/should/not/exist/anywhere", 5);
        assert!(result.is_err());
    }
}
