use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use std::time::{Duration, Instant};

use crate::fs_utils::dir_size_until;

/// How long a scan spends measuring sizes before listing the rest unmeasured.
const SIZE_BUDGET: Duration = Duration::from_secs(20);
/// Temp items touched this recently usually belong to running programs.
const RECENTLY_USED: Duration = Duration::from_secs(24 * 60 * 60);

fn modified_within(metadata: &std::fs::Metadata, window: Duration) -> bool {
    metadata
        .modified()
        .ok()
        .and_then(|m| m.elapsed().ok())
        .is_some_and(|age| age < window)
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CleanerCandidate {
    pub id: String,
    pub category: String,
    pub path: String,
    pub size_bytes: u64,
    /// False when the scan's time budget ran out before this item was fully
    /// measured; `size_bytes` is then a lower bound (possibly 0).
    pub size_complete: bool,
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

/// Pseudo-path for the Windows Recycle Bin, which isn't a single directory
/// (it's one hidden `$Recycle.Bin` per drive) and is emptied through the
/// shell API rather than by deleting files.
pub const RECYCLE_BIN_ID: &str = "::recycle-bin::";

/// Lists the immediate children of each known junk directory (one candidate
/// per app cache / log file, not the root itself) so the user can review and
/// select individually rather than nuking an entire root in one action.
pub fn scan_cleaner_candidates() -> Vec<CleanerCandidate> {
    let mut candidates = Vec::new();
    let deadline = Instant::now() + SIZE_BUDGET;

    // Temp folders can hold millions of files; measure the small, well-defined
    // locations first so the time budget isn't all spent on temp.
    let mut roots = junk_roots_for_current_os();
    roots.sort_by_key(|root| root.category == "temp");

    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root.path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.is_symlink()
                || (root.category == "temp" && modified_within(&metadata, RECENTLY_USED))
            {
                continue;
            }
            // Past the budget, items are still listed (so they can be cleaned)
            // but no longer measured.
            let (size, size_complete) = if metadata.is_file() {
                (metadata.len(), true)
            } else if Instant::now() < deadline {
                dir_size_until(&path, deadline)
            } else {
                (0, false)
            };
            if size_complete && size == 0 {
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
                size_complete,
                description: format!("{}: {name}", root.description),
            });
        }
    }

    if let Some(bin) = recycle_bin::query() {
        if bin.size_bytes > 0 || bin.item_count > 0 {
            candidates.push(CleanerCandidate {
                id: RECYCLE_BIN_ID.into(),
                category: "recycle-bin".into(),
                path: RECYCLE_BIN_ID.into(),
                size_bytes: bin.size_bytes,
                size_complete: true,
                description: format!("Recycle Bin: {} item(s) on all drives", bin.item_count),
            });
        }
    }

    candidates.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    candidates
}

/// Deletes the requested paths. Each path must resolve to something strictly
/// inside a directory this module itself identified as a junk root in
/// `scan_cleaner_candidates` — arbitrary paths from the frontend are refused,
/// even if the frontend has a bug or is compromised. Everything goes to the OS
/// trash/recycle bin except items already inside the trash itself, which are
/// permanently removed (matching "empty trash" semantics — trashing an
/// already-trashed item is not meaningful).
pub fn clean_items(request: CleanRequest) -> Vec<CleanResult> {
    let roots = junk_roots_for_current_os();
    request
        .paths
        .into_iter()
        .map(|path_str| {
            if path_str == RECYCLE_BIN_ID {
                return to_result(path_str, recycle_bin::empty());
            }
            let path = PathBuf::from(&path_str);
            match junk_root_for_path(&path, &roots) {
                None => CleanResult {
                    path: path_str,
                    success: false,
                    error: Some("Refusing to delete a path outside known junk locations".into()),
                },
                Some(root) if root.category == "trash" => to_result(
                    path_str,
                    remove_permanently(&path).map_err(|e| e.to_string()),
                ),
                Some(_) => to_result(path_str, trash::delete(&path).map_err(|e| e.to_string())),
            }
        })
        .collect()
}

fn to_result(path: String, outcome: Result<(), String>) -> CleanResult {
    match outcome {
        Ok(()) => CleanResult {
            path,
            success: true,
            error: None,
        },
        Err(e) => CleanResult {
            path,
            success: false,
            error: Some(e),
        },
    }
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
    description: String,
    path: PathBuf,
}

/// Matches on canonicalized paths so `..` segments, junctions/symlinks that
/// point out of a junk root, and Windows case differences can't be used to
/// smuggle an arbitrary path past the check. The root itself is never a
/// valid target — only things inside it.
fn junk_root_for_path<'a>(path: &Path, roots: &'a [JunkRoot]) -> Option<&'a JunkRoot> {
    let target = std::fs::canonicalize(path).ok()?;
    roots.iter().find(|root| {
        std::fs::canonicalize(&root.path)
            .map(|root_path| target != root_path && target.starts_with(&root_path))
            .unwrap_or(false)
    })
}

fn junk_roots_for_current_os() -> Vec<JunkRoot> {
    let home = dirs::home_dir().unwrap_or_default();
    let mut roots = Vec::new();
    let mut add = |category: &'static str, description: &str, path: PathBuf| {
        roots.push(JunkRoot {
            category,
            description: description.to_string(),
            path,
        });
    };

    // Runtime OS branching (not #[cfg(target_os)]) so this whole function
    // compiles and type-checks on any host, even though only one branch is
    // ever meaningful at runtime on a given machine.
    match std::env::consts::OS {
        "macos" => {
            add(
                "cache",
                "User application cache",
                home.join("Library/Caches"),
            );
            add("logs", "User application log", home.join("Library/Logs"));
            add("trash", "Finder trash item", home.join(".Trash"));
        }
        "windows" => {
            let env_path = |name: &str| std::env::var_os(name).map(PathBuf::from);

            if let Some(temp) = env_path("TEMP") {
                add("temp", "Windows temp file", temp);
            }
            if let Some(system_root) = env_path("SystemRoot") {
                // Usually admin-only; unreadable roots are skipped silently.
                add("temp", "System temp file", system_root.join("Temp"));
                add(
                    "updates",
                    "Windows Update download cache",
                    system_root.join("SoftwareDistribution").join("Download"),
                );
            }
            if let Some(local) = env_path("LOCALAPPDATA") {
                add("temp", "Local app data temp", local.join("Temp"));
                add(
                    "crash-dumps",
                    "Application crash dump",
                    local.join("CrashDumps"),
                );
                add(
                    "logs",
                    "Windows error report",
                    local.join(r"Microsoft\Windows\WER\ReportArchive"),
                );
                add(
                    "cache",
                    "Internet cache",
                    local.join(r"Microsoft\Windows\INetCache"),
                );
                add("cache", "DirectX shader cache", local.join("D3DSCache"));

                for (browser, user_data) in [
                    ("Microsoft Edge", local.join(r"Microsoft\Edge\User Data")),
                    ("Google Chrome", local.join(r"Google\Chrome\User Data")),
                    (
                        "Brave",
                        local.join(r"BraveSoftware\Brave-Browser\User Data"),
                    ),
                ] {
                    for profile in chromium_profiles(&user_data) {
                        for cache_dir in ["Cache", "Code Cache", "GPUCache"] {
                            add(
                                "browser",
                                &format!("{browser} {cache_dir}"),
                                profile.join(cache_dir),
                            );
                        }
                    }
                }
                for profile in subdirectories(&local.join(r"Mozilla\Firefox\Profiles")) {
                    add("browser", "Firefox cache", profile.join("cache2"));
                }
            }
        }
        _ => {
            // Linux and other Unixes: the XDG cache holds browser, thumbnail
            // and app caches. The trash is left alone; emptying it here would
            // orphan its `.trashinfo` records.
            add(
                "cache",
                "User cache directory",
                std::env::var_os("XDG_CACHE_HOME")
                    .map(PathBuf::from)
                    .filter(|p| p.is_absolute())
                    .unwrap_or_else(|| home.join(".cache")),
            );
        }
    }

    dedupe_roots(roots)
}

/// `%TEMP%` and `%LOCALAPPDATA%\Temp` are normally the same directory; listing
/// it twice would double-count every file.
fn dedupe_roots(roots: Vec<JunkRoot>) -> Vec<JunkRoot> {
    let mut seen = std::collections::HashSet::new();
    roots
        .into_iter()
        .filter(|root| {
            seen.insert(std::fs::canonicalize(&root.path).unwrap_or_else(|_| root.path.clone()))
        })
        .collect()
}

fn subdirectories(path: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(path)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default()
}

fn chromium_profiles(user_data: &Path) -> Vec<PathBuf> {
    subdirectories(user_data)
        .into_iter()
        .filter(|p| {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            name == "Default" || name.starts_with("Profile ")
        })
        .collect()
}

pub struct RecycleBinInfo {
    pub size_bytes: u64,
    pub item_count: u64,
}

#[cfg(windows)]
mod recycle_bin {
    use super::RecycleBinInfo;
    use windows_sys::Win32::UI::Shell::{SHEmptyRecycleBinW, SHQueryRecycleBinW, SHQUERYRBINFO};

    const SHERB_NOCONFIRMATION: u32 = 0x1;
    const SHERB_NOPROGRESSUI: u32 = 0x2;
    const SHERB_NOSOUND: u32 = 0x4;

    pub fn query() -> Option<RecycleBinInfo> {
        let mut info = SHQUERYRBINFO {
            cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
            i64Size: 0,
            i64NumItems: 0,
        };
        // A null root path queries the bins of all drives at once.
        let hr = unsafe { SHQueryRecycleBinW(std::ptr::null(), &mut info) };
        (hr == 0).then(|| RecycleBinInfo {
            size_bytes: info.i64Size.max(0) as u64,
            item_count: info.i64NumItems.max(0) as u64,
        })
    }

    pub fn empty() -> Result<(), String> {
        if query().is_some_and(|bin| bin.item_count == 0) {
            return Ok(()); // The API reports an error when there's nothing to empty.
        }
        let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
        let hr = unsafe { SHEmptyRecycleBinW(std::ptr::null_mut(), std::ptr::null(), flags) };
        if hr == 0 {
            Ok(())
        } else {
            Err(format!(
                "Could not empty the Recycle Bin (HRESULT 0x{:08X})",
                hr as u32
            ))
        }
    }
}

#[cfg(not(windows))]
mod recycle_bin {
    use super::RecycleBinInfo;

    pub fn query() -> Option<RecycleBinInfo> {
        None
    }

    pub fn empty() -> Result<(), String> {
        Err("The Recycle Bin is only available on Windows".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_utils::dir_size;
    use std::fs::{create_dir, write};
    use tempfile::tempdir;

    fn root_at(path: &Path) -> Vec<JunkRoot> {
        vec![JunkRoot {
            category: "temp",
            description: "test".into(),
            path: path.to_path_buf(),
        }]
    }

    #[test]
    fn refuses_to_delete_a_path_outside_known_junk_roots() {
        // Not the system temp dir: on Windows %TEMP% *is* a junk root, so a
        // file there would rightly be cleaned.
        let outside = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let target = outside.path().join("not_junk.txt");
        write(&target, b"important").unwrap();

        let results = clean_items(CleanRequest {
            paths: vec![target.to_string_lossy().to_string()],
        });

        assert_eq!(results.len(), 1);
        assert!(!results[0].success);
        assert!(
            target.exists(),
            "file outside junk roots must not be deleted"
        );
    }

    #[test]
    fn accepts_paths_strictly_inside_a_junk_root() {
        let junk = tempdir().unwrap();
        let inside = junk.path().join("cache.bin");
        write(&inside, b"x").unwrap();

        let roots = root_at(junk.path());
        assert!(junk_root_for_path(&inside, &roots).is_some());
        assert!(
            junk_root_for_path(junk.path(), &roots).is_none(),
            "the root itself must not be deletable"
        );
    }

    #[test]
    fn dot_dot_segments_cannot_escape_a_junk_root() {
        let parent = tempdir().unwrap();
        let junk = parent.path().join("junk");
        create_dir(&junk).unwrap();
        let precious = parent.path().join("precious.txt");
        write(&precious, b"keep me").unwrap();

        // Lexically this starts with the junk root; canonically it doesn't.
        let sneaky = junk.join("..").join("precious.txt");
        assert!(junk_root_for_path(&sneaky, &root_at(&junk)).is_none());
    }

    #[test]
    fn duplicate_roots_are_collapsed() {
        let dir = tempdir().unwrap();
        let roots = vec![
            JunkRoot {
                category: "temp",
                description: "a".into(),
                path: dir.path().to_path_buf(),
            },
            JunkRoot {
                category: "cache",
                description: "b".into(),
                path: dir.path().join("."),
            },
        ];
        assert_eq!(dedupe_roots(roots).len(), 1);
    }

    #[test]
    fn size_walk_reports_incomplete_when_the_budget_runs_out() {
        let root = tempdir().unwrap();
        create_dir(root.path().join("nested")).unwrap();
        write(root.path().join("a.txt"), b"12345").unwrap();
        write(root.path().join("nested/b.txt"), b"1234567890").unwrap();

        let (_, finished) = dir_size_until(root.path(), Instant::now());
        assert!(!finished, "an already-passed deadline must stop the walk");

        let (size, finished) =
            dir_size_until(root.path(), Instant::now() + Duration::from_secs(30));
        assert!(finished);
        assert_eq!(size, 15);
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
        // Smoke test: on whatever OS runs the test suite, the scan must
        // degrade gracefully rather than panic when a junk root is missing.
        let _ = scan_cleaner_candidates();
    }
}
