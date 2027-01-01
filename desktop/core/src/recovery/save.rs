//! Copies found files to another drive. Every name is made safe first, because it
//! comes from the scanned drive and could try to point outside the chosen folder.

use super::fs::{Data, Entry};
use super::source::Source;
use super::volumes::Volume;
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

const CHUNK: usize = 4 * 1024 * 1024;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveReport {
    pub folder: String,
    pub saved: usize,
    pub saved_bytes: u64,
    pub stopped: bool,
    pub failed: Vec<SaveFailure>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveFailure {
    pub name: String,
    pub error: String,
}

pub struct Item {
    name: String,
    folder: Vec<String>,
    pub size: u64,
    modified_ms: Option<i64>,
    data: ItemData,
}

enum ItemData {
    Extents(Vec<(u64, u64)>),
    Inline(Vec<u8>),
}

impl Item {
    pub fn new(e: &Entry, keep_folders: bool) -> Self {
        let folder = e.folder.as_deref().filter(|_| keep_folders).unwrap_or("");
        Self {
            name: safe_name(&e.name),
            folder: folder.split('/').filter(|p| !p.is_empty()).map(safe_name).collect(),
            size: e.size,
            modified_ms: e.modified_ms,
            data: match &e.data {
                Data::Extents(x) => ItemData::Extents(x.clone()),
                Data::Inline(b) => ItemData::Inline(b.clone()),
            },
        }
    }
}

/// One path component that is valid on every OS and can't climb out of its folder.
fn safe_name(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| if c.is_control() || r#"/\:*?"<>|"#.contains(c) { '_' } else { c })
        .collect();
    // Keep the extension when shortening; most systems allow 255 bytes.
    if s.len() > 200 {
        let ext = s.rfind('.').map(|i| s[i..].to_string()).filter(|e| e.len() <= 20).unwrap_or_default();
        let mut cut = 200 - ext.len();
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str(&ext);
    }
    let s = s.trim_end_matches(['.', ' ']).to_string();
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let numbered = |p: &str| stem.strip_prefix(p).is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit());
    if s.is_empty() || ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str()) || numbered("COM") || numbered("LPT") {
        return format!("_{s}");
    }
    s
}

/// Refuses the drive being recovered: writing there can destroy the very files being looked for.
pub fn check_destination(dest: &Path, device: Option<&Volume>) -> Result<(), String> {
    const SAME: &str = "Choose a folder on a different drive. Saving to the drive you scanned can overwrite the files you're trying to recover.";
    let real = fs::canonicalize(dest).map_err(|e| format!("Can't use that folder: {e}"))?;
    if !real.is_dir() {
        return Err("Choose a folder to save to".into());
    }
    let Some(device) = device else { return Ok(()) };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let target = fs::metadata(&real).map_err(|e| e.to_string())?.dev();
        let on_device = fs::metadata(&device.id).is_ok_and(|m| m.rdev() == target);
        // The device number alone misses filesystems with virtual ones, such as btrfs.
        let on_mount = device.mount_point.as_deref().is_some_and(|m| fs::metadata(m).is_ok_and(|m| m.dev() == target));
        if on_device || on_mount {
            return Err(SAME.into());
        }
    }
    #[cfg(not(unix))]
    {
        let text = real.to_string_lossy().to_ascii_uppercase();
        let text = text.trim_start_matches(r"\\?\");
        let same = device.mount_point.as_deref().is_some_and(|m| text.starts_with(&m.to_ascii_uppercase()));
        if same {
            return Err(SAME.into());
        }
    }
    Ok(())
}

/// The first `max` bytes of a file.
pub fn read_start(source: &Source, pieces: &[(u64, u64)], max: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for &(at, len) in pieces {
        let n = len.min(max - out.len() as u64) as usize;
        if n == 0 {
            break;
        }
        let from = out.len();
        out.resize(from + n, 0);
        let got = source.read_at(at, &mut out[from..])?;
        out.truncate(from + got);
    }
    Ok(out)
}

pub fn save_all(source: &Source, items: &[Item], dest: &Path, progress: &AtomicU64, cancel: &AtomicBool) -> Result<SaveReport, String> {
    let need: u64 = items.iter().map(|i| i.size).sum();
    if let Some(free) = free_space(dest).filter(|&f| f < need) {
        return Err(format!(
            "Not enough space there: the files need {} MB and {} MB are free.",
            need.div_ceil(1 << 20),
            free >> 20
        ));
    }
    let root = new_folder(dest).map_err(|e| format!("Couldn't create a folder there: {e}"))?;
    let mut report = SaveReport {
        folder: root.to_string_lossy().into_owned(),
        saved: 0,
        saved_bytes: 0,
        stopped: false,
        failed: Vec::new(),
    };
    for item in items {
        if cancel.load(Ordering::Relaxed) {
            report.stopped = true;
            break;
        }
        match save_one(source, item, &root, progress, cancel) {
            Ok(true) => {
                report.saved += 1;
                report.saved_bytes += item.size;
            }
            Ok(false) => {
                report.stopped = true;
                break;
            }
            Err(e) => {
                let full = e.kind() == io::ErrorKind::StorageFull;
                report.failed.push(SaveFailure { name: item.name.clone(), error: e.to_string() });
                if full {
                    break;
                }
            }
        }
    }
    Ok(report)
}

/// Free space on the drive with the longest matching mount point.
fn free_space(dest: &Path) -> Option<u64> {
    let real = fs::canonicalize(dest).ok()?;
    let text = real.to_string_lossy();
    let real = Path::new(text.trim_start_matches(r"\\?\"));
    let disks = sysinfo::Disks::new_with_refreshed_list();
    disks
        .iter()
        .filter(|d| real.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(|d| d.available_space())
}

fn new_folder(dest: &Path) -> io::Result<PathBuf> {
    for i in 1..10_000 {
        let name = if i == 1 { "Recovered files".to_string() } else { format!("Recovered files {i}") };
        let path = dest.join(name);
        match fs::create_dir(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            r => return r.map(|()| path),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

/// Never replaces an existing file: a second "a.jpg" becomes "a (2).jpg".
fn create(dir: &Path, name: &str) -> io::Result<(File, PathBuf)> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    let mut n = 1;
    loop {
        let path = dir.join(if n == 1 { name.to_string() } else { format!("{stem} ({n}){ext}") });
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && n < 100_000 => n += 1,
            r => return r.map(|f| (f, path)),
        }
    }
}

/// False when it was stopped part-way; the unfinished file is removed.
fn save_one(source: &Source, item: &Item, root: &Path, progress: &AtomicU64, cancel: &AtomicBool) -> io::Result<bool> {
    let dir = item.folder.iter().fold(root.to_path_buf(), |d, p| d.join(p));
    fs::create_dir_all(&dir)?;
    let (mut file, path) = create(&dir, &item.name)?;
    let result = write_data(source, item, &mut file, progress, cancel);
    if !matches!(result, Ok(true)) {
        drop(file);
        let _ = fs::remove_file(&path);
        return result;
    }
    if let Some(ms) = item.modified_ms.and_then(|m| u64::try_from(m).ok()) {
        let _ = file.set_modified(UNIX_EPOCH + Duration::from_millis(ms));
    }
    Ok(true)
}

fn write_data(source: &Source, item: &Item, file: &mut File, progress: &AtomicU64, cancel: &AtomicBool) -> io::Result<bool> {
    let pieces = match &item.data {
        ItemData::Inline(b) => {
            file.write_all(b)?;
            progress.fetch_add(b.len() as u64, Ordering::Relaxed);
            return Ok(true);
        }
        ItemData::Extents(p) => p,
    };
    let mut buf = vec![0u8; CHUNK.min(item.size as usize).max(1)];
    for &(mut at, mut left) in pieces {
        while left > 0 {
            if cancel.load(Ordering::Relaxed) {
                return Ok(false);
            }
            let n = left.min(buf.len() as u64) as usize;
            if source.read_at(at, &mut buf[..n])? != n {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the drive ended before the file did"));
            }
            file.write_all(&buf[..n])?;
            at += n as u64;
            left -= n as u64;
            progress.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_from_the_drive_cannot_escape_the_folder() {
        assert_eq!(safe_name("../../etc/passwd"), ".._.._etc_passwd");
        assert_eq!(safe_name(".."), "_");
        assert_eq!(safe_name("a:b\0.txt"), "a_b_.txt");
        assert_eq!(safe_name("con.txt"), "_con.txt");
        assert_eq!(safe_name("COM1"), "_COM1");
        assert_eq!(safe_name("holiday.jpg"), "holiday.jpg");
        let long = safe_name(&format!("{}.jpeg", "é".repeat(300)));
        assert!(long.len() <= 200 && long.ends_with(".jpeg"));
    }
}
