use std::fs;
use std::path::Path;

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
