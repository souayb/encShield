use std::fs;
use std::path::Path;
use std::time::Instant;

pub(crate) fn is_indirection(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Windows marks junctions and volume mount points as reparse points.
        metadata.is_symlink() || metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    metadata.is_symlink()
}

/// Recursively sums file sizes under `path`. Symlinks are not followed (their
/// own directory-entry size is counted, not the target's) to avoid double
/// counting or infinite loops on symlink cycles.
pub fn dir_size(path: &Path) -> std::io::Result<u64> {
    let metadata = fs::symlink_metadata(path)?;

    if metadata.is_symlink() {
        return Ok(0);
    }
    if metadata.is_file() {
        return Ok(metadata.len());
    }

    let mut total = 0u64;
    for entry in fs::read_dir(path)?.flatten() {
        total += dir_size(&entry.path()).unwrap_or(0);
    }
    Ok(total)
}

/// Like `dir_size`, but gives up at `deadline`: returns the bytes counted so
/// far and whether the walk finished. Iterative, so very deep trees can't
/// overflow the stack. Temp folders full of leftover browser profiles can hold
/// millions of files; an exact size isn't worth a scan that never ends.
pub fn dir_size_until(path: &Path, deadline: Instant) -> (u64, bool) {
    let mut total = 0u64;
    let mut pending = vec![path.to_path_buf()];
    while let Some(current) = pending.pop() {
        if Instant::now() >= deadline {
            return (total, false);
        }
        let Ok(metadata) = fs::symlink_metadata(&current) else {
            continue;
        };
        if is_indirection(&metadata) {
            continue;
        }
        if metadata.is_file() {
            total += metadata.len();
        } else if let Ok(entries) = fs::read_dir(&current) {
            pending.extend(entries.flatten().map(|e| e.path()));
        }
    }
    (total, true)
}

/// Size of a file or directory, or `None` if it doesn't exist / isn't
/// readable / is a symlink (deliberately excluded from size accounting).
pub fn entry_size(path: &Path) -> Option<u64> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.is_symlink() {
        return None;
    }
    if metadata.is_file() {
        return Some(metadata.len());
    }
    if metadata.is_dir() {
        return Some(dir_size(path).unwrap_or(0));
    }
    None
}

/// Opens the platform file manager with `path` selected (or opened, where
/// selecting isn't supported).
pub fn reveal_in_file_manager(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("{} no longer exists", path.display()));
    }
    reveal(path).map_err(|e| format!("Could not open the file manager: {e}"))
}

#[cfg(windows)]
fn reveal(path: &Path) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;
    // Explorer only understands `/select,"C:\a b"` — Rust's default quoting
    // would wrap the whole argument, which Explorer misparses. Windows paths
    // can't contain `"`, so the raw form is safe.
    std::process::Command::new("explorer.exe")
        .raw_arg(format!("/select,\"{}\"", path.display()))
        .spawn()
        .map(|_| ())
}

#[cfg(not(windows))]
fn reveal(path: &Path) -> std::io::Result<()> {
    let mut command = if std::env::consts::OS == "macos" {
        let mut c = std::process::Command::new("open");
        c.arg("-R").arg(path);
        c
    } else {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(path.parent().unwrap_or(path));
        c
    };
    command.spawn().map(|_| ())
}
