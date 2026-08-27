use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::fs_utils::entry_size;

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CleanerCandidate {
    pub id: String,
    pub category: String,
    pub path: String,
    pub size_bytes: u64,
    pub description: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRequest {
    pub paths: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanResult {
    pub path: String,
    pub success: bool,
    pub error: Option<String>,
}

/// Lists the immediate children of each known junk directory (one candidate
/// per app cache / log file, not the root itself) so the user can review and
/// select individually rather than nuking an entire root in one action.
pub fn scan_cleaner_candidates() -> Vec<CleanerCandidate> {
    let mut candidates = Vec::new();

    for root in junk_roots_for_current_os() {
        let Ok(entries) = std::fs::read_dir(&root.path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(size) = entry_size(&path) else { continue };
            if size == 0 {
                continue;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();

            candidates.push(CleanerCandidate {
                id: path.to_string_lossy().to_string(),
                category: root.category.to_string(),
                path: path.to_string_lossy().to_string(),
                size_bytes: size,
                description: format!("{}: {name}", root.description),
            });
        }
    }

    candidates.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    candidates
}

/// Deletes the requested paths. Each path must fall under a directory this
/// module itself identified as a junk root in `scan_cleaner_candidates` —
/// arbitrary paths from the frontend are refused, even if the frontend has a
/// bug or is compromised. Everything goes to the OS trash/recycle bin except
/// items already inside the trash itself, which are permanently removed
/// (matching "empty trash" semantics — trashing an already-trashed item is
/// not meaningful).
pub fn clean_items(request: CleanRequest) -> Vec<CleanResult> {
    request
        .paths
        .into_iter()
        .map(|path_str| {
            let path = PathBuf::from(&path_str);
            match junk_root_for_path(&path) {
                None => CleanResult {
                    path: path_str,
                    success: false,
                    error: Some("Refusing to delete a path outside known junk locations".into()),
                },
                Some(root) if root.category == "trash" => match remove_permanently(&path) {
                    Ok(()) => CleanResult { path: path_str, success: true, error: None },
                    Err(e) => CleanResult { path: path_str, success: false, error: Some(e.to_string()) },
                },
                Some(_) => match trash::delete(&path) {
                    Ok(()) => CleanResult { path: path_str, success: true, error: None },
                    Err(e) => CleanResult { path: path_str, success: false, error: Some(e.to_string()) },
                },
            }
        })
        .collect()
}

fn remove_permanently(path: &Path) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.is_dir() && !metadata.is_symlink() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

struct JunkRoot {
    category: &'static str,
    description: &'static str,
    path: PathBuf,
}

fn junk_root_for_path(path: &Path) -> Option<JunkRoot> {
    junk_roots_for_current_os().into_iter().find(|root| path.starts_with(&root.path))
}

fn junk_roots_for_current_os() -> Vec<JunkRoot> {
    let home = dirs::home_dir().unwrap_or_default();
    let mut roots = Vec::new();

    // Runtime OS branching (not #[cfg(target_os)]) so this whole function
    // compiles and type-checks on any host, even though only one branch is
    // ever meaningful at runtime on a given machine.
    match std::env::consts::OS {
        "macos" => {
            roots.push(JunkRoot {
                category: "cache",
                description: "User application cache",
                path: home.join("Library/Caches"),
            });
            roots.push(JunkRoot {
                category: "logs",
                description: "User application log",
                path: home.join("Library/Logs"),
            });
            roots.push(JunkRoot {
                category: "trash",
                description: "Finder trash item",
                path: home.join(".Trash"),
            });
        }
        "windows" => {
            if let Ok(temp) = std::env::var("TEMP") {
                roots.push(JunkRoot {
                    category: "temp",
                    description: "Windows temp file",
                    path: PathBuf::from(temp),
                });
            }
            if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
                roots.push(JunkRoot {
                    category: "cache",
                    description: "Local app data temp",
                    path: PathBuf::from(local_app_data).join("Temp"),
                });
            }
        }
        _ => {
            // Linux fallback, useful for developing/testing this feature itself.
            roots.push(JunkRoot {
                category: "cache",
                description: "User cache directory",
                path: home.join(".cache"),
            });
        }
    }

    roots
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_utils::dir_size;
    use std::fs::{create_dir, write};
    use tempfile::tempdir;

    #[test]
    fn refuses_to_delete_a_path_outside_known_junk_roots() {
        let outside = tempdir().unwrap();
        let target = outside.path().join("not_junk.txt");
        write(&target, b"important").unwrap();

        let results = clean_items(CleanRequest { paths: vec![target.to_string_lossy().to_string()] });

        assert_eq!(results.len(), 1);
        assert!(!results[0].success);
        assert!(target.exists(), "file outside junk roots must not be deleted");
    }

    #[test]
    fn dir_size_matches_sum_of_file_sizes() {
        let root = tempdir().unwrap();
        create_dir(root.path().join("nested")).unwrap();
        write(root.path().join("a.txt"), b"12345").unwrap();
        write(root.path().join("nested/b.txt"), b"1234567890").unwrap();

        assert_eq!(dir_size(root.path()).unwrap(), 15);
    }

    #[test]
    fn scanning_never_panics_even_if_no_junk_roots_exist_on_this_host() {
        // Smoke test: on whatever OS runs the test suite (including this
        // sandbox's Linux, which isn't the shipping target), the scan must
        // degrade gracefully rather than panic when a junk root is missing.
        let _ = scan_cleaner_candidates();
    }
}
