//! File recovery: finds deleted files on a drive or disk image and copies them
//! somewhere else. The source is only ever read.
//!
//! A scan has two steps. First the filesystem's own records of deleted files,
//! which take seconds and give names, folders and dates. Then, in a deep scan,
//! the unused space is searched for known file types (`carve`).
//!
//! The approach (free-space maps, records first, then carving across the gaps)
//! follows Reclaim, https://github.com/sudo-py-dev/reclaim (MIT). The code is our own.

mod blockmaps;
mod carve;
mod fat;
mod fs;
mod ntfs;
mod partitions;
mod save;
mod source;
pub mod volumes;

pub use fs::Condition;
pub use save::SaveReport;
pub use source::NEEDS_ADMIN;
pub use volumes::Volume;

use carve::{Proof, Stream};
use fs::{Data, Entry, FsError, Layout, Part};
use serde::{Deserialize, Serialize};
use source::Source;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

const MAX_FOUND: usize = 500_000;
/// Files sent to the UI per status call.
const PAGE: usize = 5_000;
const MAX_PREVIEW: u64 = 24 * 1024 * 1024;
const TEXT_PREVIEW: usize = 4_000;

/// What to scan.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Target {
    Volume { id: String },
    Image { path: String },
}

/// A found file, as the UI sees it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FoundFile {
    pub id: usize,
    pub name: String,
    pub folder: Option<String>,
    pub size_bytes: u64,
    pub modified_ms: Option<i64>,
    pub condition: Condition,
    /// Found by contents: the original name is gone.
    pub carved: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    Idle,
    /// Waiting for the OS permission prompt or opening the drive.
    Opening,
    Records,
    Searching,
    Done,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// Changes with every scan, so the UI knows when to start its list over.
    pub scan: u64,
    pub phase: Phase,
    pub source_name: Option<String>,
    pub file_system: Option<String>,
    /// Bytes searched so far and in total (deep scan only).
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub notes: Vec<String>,
    pub error: Option<String>,
    pub found: usize,
    /// Files from the requested index on, at most a page.
    pub files: Vec<FoundFile>,
    pub saving: bool,
    pub saved_bytes: u64,
    pub saving_total: u64,
}

struct Session {
    scan: u64,
    phase: Phase,
    source_name: Option<String>,
    file_systems: Vec<&'static str>,
    notes: Vec<String>,
    error: Option<String>,
    files: Vec<Found>,
    source: Option<Arc<Source>>,
    /// The scanned device and where it is mounted: never save there.
    device: Option<Volume>,
}

struct Found {
    entry: Entry,
    carved: bool,
}

struct Shared {
    session: Mutex<Session>,
    cancel: Mutex<Arc<AtomicBool>>,
    done: AtomicU64,
    total: AtomicU64,
    saving: AtomicBool,
    save_cancel: AtomicBool,
    saved: AtomicU64,
    saving_total: AtomicU64,
}

/// One scan at a time, with its results kept until the next one.
#[derive(Clone)]
pub struct Recovery(Arc<Shared>);

impl Default for Recovery {
    fn default() -> Self {
        Self(Arc::new(Shared {
            session: Mutex::new(Session {
                scan: 0,
                phase: Phase::Idle,
                source_name: None,
                file_systems: Vec::new(),
                notes: Vec::new(),
                error: None,
                files: Vec::new(),
                source: None,
                device: None,
            }),
            cancel: Mutex::default(),
            done: AtomicU64::new(0),
            total: AtomicU64::new(0),
            saving: AtomicBool::new(false),
            save_cancel: AtomicBool::new(false),
            saved: AtomicU64::new(0),
            saving_total: AtomicU64::new(0),
        }))
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase", tag = "kind")]
pub enum Preview {
    Image { data_url: String },
    Text { text: String },
    None { reason: String },
}

impl Recovery {
    fn lock(&self) -> MutexGuard<'_, Session> {
        self.0.session.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Starts a scan in the background; follow it with `status`.
    pub fn start(&self, target: Target, deep: bool) -> Result<(), String> {
        if self.0.saving.load(Ordering::Relaxed) {
            return Err("Wait until the files are saved before starting another scan".into());
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let scan = {
            let mut s = self.lock();
            if matches!(s.phase, Phase::Opening | Phase::Records | Phase::Searching) {
                return Err("A scan is already running".into());
            }
            *s = Session {
                scan: s.scan + 1,
                phase: Phase::Opening,
                source_name: None,
                file_systems: Vec::new(),
                notes: Vec::new(),
                error: None,
                files: Vec::new(),
                source: None,
                device: None,
            };
            *self.0.cancel.lock().unwrap_or_else(|p| p.into_inner()) = cancel.clone();
            self.0.done.store(0, Ordering::Relaxed);
            self.0.total.store(0, Ordering::Relaxed);
            s.scan
        };
        let this = self.clone();
        std::thread::spawn(move || {
            // A bug in a parser must end the scan, not leave it running forever.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                this.run(target, deep, &cancel)
            }));
            let mut s = this.lock();
            if s.scan != scan {
                return;
            }
            s.phase = match result {
                Ok(Ok(())) if cancel.load(Ordering::Relaxed) => Phase::Stopped,
                Ok(Ok(())) => Phase::Done,
                Ok(Err(e)) => {
                    s.error = Some(e);
                    Phase::Failed
                }
                Err(_) => {
                    s.error = Some("The scan hit an unexpected problem and stopped. Files found so far can still be recovered.".into());
                    Phase::Failed
                }
            };
        });
        Ok(())
    }

    /// Stops the scan, or the saving if that is what's running.
    pub fn stop(&self) {
        self.0.save_cancel.store(true, Ordering::Relaxed);
        if !self.0.saving.load(Ordering::Relaxed) {
            self.0.cancel.lock().unwrap_or_else(|p| p.into_inner()).store(true, Ordering::Relaxed);
        }
    }

    pub fn status(&self, scan: u64, from: usize) -> Status {
        let s = self.lock();
        // A list from an earlier scan starts over.
        let from = if scan == s.scan { from } else { 0 };
        Status {
            scan: s.scan,
            phase: s.phase,
            source_name: s.source_name.clone(),
            file_system: (!s.file_systems.is_empty()).then(|| s.file_systems.join(", ")),
            done_bytes: self.0.done.load(Ordering::Relaxed),
            total_bytes: self.0.total.load(Ordering::Relaxed),
            notes: s.notes.clone(),
            error: s.error.clone(),
            found: s.files.len(),
            files: s
                .files
                .iter()
                .enumerate()
                .skip(from)
                .take(PAGE)
                .map(|(id, f)| FoundFile {
                    id,
                    name: f.entry.name.clone(),
                    folder: f.entry.folder.clone(),
                    size_bytes: f.entry.size,
                    modified_ms: f.entry.modified_ms,
                    condition: f.entry.condition,
                    carved: f.carved,
                })
                .collect(),
            saving: self.0.saving.load(Ordering::Relaxed),
            saved_bytes: self.0.saved.load(Ordering::Relaxed),
            saving_total: self.0.saving_total.load(Ordering::Relaxed),
        }
    }

    fn note(&self, text: String) {
        self.lock().notes.push(text);
    }

    fn run(&self, target: Target, deep: bool, cancel: &AtomicBool) -> Result<(), String> {
        let (source, name, device) = match target {
            Target::Image { path } => {
                let path = PathBuf::from(path);
                let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                (Source::open_image(&path)?, name, None)
            }
            Target::Volume { id } => {
                // Only devices from our own list are ever opened.
                let v = volumes::list()?
                    .into_iter()
                    .find(|v| v.id == id)
                    .ok_or("That drive isn't connected any more")?;
                if let Some(why) = v.blocked {
                    return Err(why);
                }
                (Source::open_device(&v.id, v.size_bytes)?, v.name.clone(), Some(v))
            }
        };
        let source = Arc::new(source);
        {
            let mut s = self.lock();
            s.phase = Phase::Records;
            s.source_name = Some(name);
            s.source = Some(source.clone());
            if device.as_ref().is_some_and(|d| d.ssd) {
                s.notes.push("This is an SSD. SSDs usually erase deleted files within minutes, so expect to find little.".into());
            }
            s.device = device;
        }

        // Filesystem records first, over every partition, then the slow search.
        let mut spaces: Vec<(Vec<(u64, u64)>, u64, Option<fat::Leftovers>)> = Vec::new();
        for (base, len) in partitions::list(&source) {
            let part = Part { src: &source, base, len, cancel };
            match read_layout(part) {
                Ok(Some(mut layout)) => {
                    let claimed = self.add_records(&source, &mut layout, cancel);
                    self.lock().file_systems.push(layout.name);
                    if ["ext2/3/4", "Mac OS Extended"].contains(&layout.name) {
                        self.note(format!("{} erases the names of deleted files, so files are found by their contents and get new names.", layout.name));
                    }
                    spaces.push((subtract(&layout.free, claimed), layout.cluster.max(512), layout.leftovers));
                }
                Err(FsError::Stopped) => return Ok(()),
                other => {
                    let why = match other {
                        Err(FsError::Bad(why)) => format!("The file system couldn't be read ({why})"),
                        _ => "No supported file system was recognised".into(),
                    };
                    self.note(format!("{why}, so everything is searched by contents. The results can include files that were never deleted."));
                    spaces.push((vec![(base, len / 512 * 512)], 512, None));
                }
            }
        }
        if !deep {
            return Ok(());
        }

        let streams: Vec<_> = spaces
            .iter()
            .map(|(ranges, step, leftovers)| (Stream::new(&source, ranges), *step, leftovers))
            .collect();
        // Files by where they start, to match what the search finds with what is already listed.
        let mut starts: HashMap<u64, usize> = self
            .lock()
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| f.entry.condition != Condition::Lost)
            .filter_map(|(i, f)| Some((start_of(&f.entry)?, i)))
            .collect();
        self.0.total.store(streams.iter().map(|s| s.0.len).sum(), Ordering::Relaxed);
        self.lock().phase = Phase::Searching;
        let (mut before, mut unreadable) = (0, 0);
        for (stream, step, leftovers) in &streams {
            let mut folders = Vec::new();
            let result = carve::scan(
                stream,
                *step,
                |at| {
                    self.0.done.store(before + at, Ordering::Relaxed);
                    !cancel.load(Ordering::Relaxed)
                },
                |hit| {
                    let extents = stream.extents(hit.at, hit.len);
                    let start = extents.first().map_or(0, |e| e.0);
                    let mut s = self.lock();
                    if let Some(&i) = starts.get(&start) {
                        settle(&mut s.files[i].entry, &hit, &extents);
                        return !cancel.load(Ordering::Relaxed);
                    }
                    let n = s.files.len() + 1;
                    starts.insert(start, n - 1);
                    s.files.push(Found {
                        carved: true,
                        entry: Entry {
                            name: format!("{} {n:05}.{}", group(hit.ext), hit.ext),
                            folder: None,
                            size: hit.len,
                            modified_ms: None,
                            data: Data::Extents(extents),
                            condition: match hit.proof {
                                Proof::Checked => Condition::Good,
                                Proof::Ends => Condition::Unknown,
                                Proof::Cut => Condition::Damaged,
                            },
                        },
                    });
                    n < MAX_FOUND && !cancel.load(Ordering::Relaxed)
                },
                |at, block| {
                    if leftovers.as_ref().is_some_and(|l| l.is_folder(block)) {
                        folders.extend(stream.extents(at, 1).first().map(|e| e.0));
                    }
                },
            );
            before += stream.len;
            unreadable += stream.unreadable.get();
            result?;
            if let Some(l) = leftovers {
                match l.files(&folders) {
                    Ok(files) => self.add_leftovers(&source, files, &mut starts),
                    Err(FsError::Stopped) => return Ok(()),
                    Err(FsError::Bad(_)) => {}
                }
            }
        }
        if unreadable > 0 {
            self.note(format!("{} KB couldn't be read because of drive errors and was skipped. If the drive is failing, stop using it.", unreadable.div_ceil(1024)));
        }
        if self.lock().files.len() >= MAX_FOUND {
            self.note(format!("Stopped at {MAX_FOUND} files."));
        }
        Ok(())
    }

    /// Checks and lists the files from filesystem records. Returns the space of those
    /// that are certain, which the search can then leave out.
    fn add_records(&self, source: &Source, layout: &mut Layout, cancel: &AtomicBool) -> Vec<(u64, u64)> {
        let mut claimed = Vec::new();
        // In drive order, so checking thousands of files doesn't mean thousands of long seeks.
        layout.files.sort_by_key(|f| match &f.data {
            Data::Extents(e) => e.first().map_or(0, |e| e.0),
            Data::Inline(_) => 0,
        });
        for batch in std::mem::take(&mut layout.files).chunks_mut(256) {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let mut ready = Vec::with_capacity(batch.len());
            for entry in batch {
                if check_contents(source, entry) {
                    if let Data::Extents(e) = &entry.data {
                        claimed.extend(e.iter().map(|&(at, n)| (at, n.next_multiple_of(layout.cluster))));
                    }
                }
                ready.push(Found {
                    carved: false,
                    entry: Entry {
                        name: std::mem::take(&mut entry.name),
                        folder: entry.folder.take(),
                        data: std::mem::replace(&mut entry.data, Data::Inline(Vec::new())),
                        ..*entry
                    },
                });
            }
            self.lock().files.append(&mut ready);
        }
        claimed.sort_unstable();
        claimed
    }

    /// Files named in pieces of old folders: gives names to files found by contents, and
    /// adds those of types the search doesn't know.
    fn add_leftovers(&self, source: &Source, files: Vec<Entry>, starts: &mut HashMap<u64, usize>) {
        for mut e in files {
            check_contents(source, &mut e);
            let Some(start) = start_of(&e).filter(|_| e.condition != Condition::Lost) else {
                continue;
            };
            let mut s = self.lock();
            match starts.get(&start) {
                Some(&i) => {
                    let known = &mut s.files[i];
                    // A shorter record is about an older file that used to be here.
                    if known.carved && e.size >= known.entry.size {
                        known.carved = false;
                        known.entry.name = e.name;
                        known.entry.folder = e.folder;
                        known.entry.modified_ms = e.modified_ms;
                        if e.size > known.entry.size && known.entry.condition != Condition::Damaged {
                            known.entry.size = e.size;
                            known.entry.data = e.data;
                        }
                    }
                }
                None if s.files.len() < MAX_FOUND => {
                    starts.insert(start, s.files.len());
                    s.files.push(Found { entry: e, carved: false });
                }
                None => {}
            }
        }
    }

    /// The first bytes of a file, for the details panel.
    pub fn preview(&self, id: usize) -> Result<Preview, String> {
        let (source, pieces, inline, size) = {
            let s = self.lock();
            let f = &s.files.get(id).ok_or("That file isn't in the results")?.entry;
            let source = s.source.clone().ok_or("The drive isn't open any more")?;
            let (pieces, inline) = match &f.data {
                Data::Extents(e) => (e.clone(), None),
                Data::Inline(b) => (Vec::new(), Some(b.clone())),
            };
            (source, pieces, inline, f.size)
        };
        let read = |max: u64| -> Result<Vec<u8>, String> {
            match &inline {
                Some(b) => Ok(b.clone()),
                None => save::read_start(&source, &pieces, max).map_err(|e| format!("Couldn't read the file: {e}")),
            }
        };
        let head = read(TEXT_PREVIEW as u64)?;
        let mime = match carve::sniff(&head) {
            Some("jpg") => "image/jpeg",
            Some("png") => "image/png",
            Some("gif") => "image/gif",
            Some("webp") => "image/webp",
            Some("bmp") => "image/bmp",
            Some(_) => return Ok(Preview::None { reason: "No preview for this type of file".into() }),
            None => return Ok(text_preview(&head)),
        };
        if size > MAX_PREVIEW {
            return Ok(Preview::None { reason: "This picture is too large to preview".into() });
        }
        Ok(Preview::Image {
            data_url: format!("data:{mime};base64,{}", base64(&read(MAX_PREVIEW)?)),
        })
    }

    /// Copies files into a new folder inside `dest`. Blocks until done; `status` shows progress.
    pub fn save(&self, ids: &[usize], dest: &str, keep_folders: bool) -> Result<SaveReport, String> {
        if self.0.saving.swap(true, Ordering::SeqCst) {
            return Err("Files are already being saved".into());
        }
        self.0.save_cancel.store(false, Ordering::Relaxed);
        self.0.saved.store(0, Ordering::Relaxed);
        let result = self.save_inner(ids, Path::new(dest), keep_folders);
        self.0.saving.store(false, Ordering::SeqCst);
        result
    }

    fn save_inner(&self, ids: &[usize], dest: &Path, keep_folders: bool) -> Result<SaveReport, String> {
        let (source, items) = {
            let s = self.lock();
            save::check_destination(dest, s.device.as_ref())?;
            let source = s.source.clone().ok_or("The drive isn't open any more")?;
            let items: Vec<save::Item> = ids
                .iter()
                .filter_map(|&id| s.files.get(id))
                .filter(|f| f.entry.condition != Condition::Lost)
                .map(|f| save::Item::new(&f.entry, keep_folders))
                .collect();
            (source, items)
        };
        if items.is_empty() {
            return Err("None of the selected files can be recovered".into());
        }
        self.0.saving_total.store(items.iter().map(|i| i.size).sum(), Ordering::Relaxed);
        save::save_all(&source, &items, dest, &self.0.saved, &self.0.save_cancel)
    }
}

/// Starts a second copy of the app as administrator (one UAC prompt).
pub fn start_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let out = crate::powershell::run_script(
        "try { Start-Process -FilePath $env:ENCSHIELD_EXE -Verb RunAs -ErrorAction Stop; 'started' } catch { 'declined' }",
        &[("ENCSHIELD_EXE", &exe.to_string_lossy())],
        std::time::Duration::from_secs(180),
    )?;
    if out.trim() == "started" {
        Ok(())
    } else {
        Err("Permission was declined, so nothing was changed.".into())
    }
}

fn read_layout(part: Part<'_>) -> Result<Option<Layout<'_>>, FsError> {
    if part.len < 4096 {
        return Ok(None);
    }
    let readers: [fn(Part<'_>) -> Result<Option<Layout<'_>>, FsError>; 5] =
        [ntfs::read, fat::read_exfat, blockmaps::read_ext, blockmaps::read_hfs, fat::read_fat];
    for read in readers {
        if let Some(layout) = read(part)? {
            return Ok(Some(layout));
        }
    }
    Ok(None)
}

fn start_of(e: &Entry) -> Option<u64> {
    match &e.data {
        Data::Extents(x) => x.first().map(|p| p.0),
        Data::Inline(_) => None,
    }
}

/// The search came across a file that is already listed by name: use what it learned.
fn settle(e: &mut Entry, hit: &carve::Hit, extents: &[(u64, u64)]) {
    // It must have looked at the same pieces, not joined them differently.
    let same = match &e.data {
        Data::Extents(own) => {
            let mut left = hit.len;
            own.iter().zip(extents).all(|(a, b)| {
                let ok = a.0 == b.0 && (a.1.min(left) == b.1.min(left));
                left = left.saturating_sub(a.1);
                ok
            })
        }
        Data::Inline(_) => false,
    };
    if !same || e.condition != Condition::Unknown {
        return;
    }
    match hit.proof {
        Proof::Checked if hit.len <= e.size => e.condition = Condition::Good,
        // Longer than its record says, or broken off.
        Proof::Checked | Proof::Cut => e.condition = Condition::Damaged,
        Proof::Ends => {}
    }
}

/// Compares a file's first bytes with its name and settles its condition.
/// True when it is certainly this file, so its space needn't be searched.
fn check_contents(source: &Source, f: &mut Entry) -> bool {
    if f.condition == Condition::Lost {
        return false;
    }
    let mut head = vec![0u8; 512];
    let got = match &f.data {
        Data::Inline(b) => {
            head = b[..b.len().min(512)].to_vec();
            head.len()
        }
        Data::Extents(e) => match e.first() {
            Some(&(at, n)) => {
                head.truncate(n.min(512) as usize);
                source.read_small(at, &mut head).unwrap_or(0)
            }
            None => 0,
        },
    };
    head.truncate(got);
    // All zeros: an SSD erased it, or it was never written.
    if head.iter().all(|&b| b == 0) {
        f.condition = Condition::Lost;
        return false;
    }
    let kind = carve::sniff(&head);
    if !f.name.contains('.') {
        if let Some(k) = kind {
            f.name = format!("{}.{k}", f.name);
        }
    }
    let expected = carve::kinds_for(&f.name);
    let matches = kind.is_some_and(|k| expected.contains(&k));
    if !expected.is_empty() && !matches {
        // Something else was written there since.
        f.condition = Condition::Lost;
        return false;
    }
    if expected.is_empty() && f.condition == Condition::Good && matches!(f.data, Data::Extents(_)) {
        f.condition = Condition::Unknown;
    }
    matches && f.condition == Condition::Good
}

/// `from` minus `cut`; both ascending.
fn subtract(from: &[(u64, u64)], cut: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    let mut out = Vec::with_capacity(from.len());
    let mut i = 0;
    for &(start, len) in from {
        let (mut at, end) = (start, start + len);
        while i < cut.len() && cut[i].0 + cut[i].1 <= at {
            i += 1;
        }
        let mut k = i;
        while k < cut.len() && cut[k].0 < end {
            if cut[k].0 > at {
                out.push((at, cut[k].0 - at));
            }
            at = at.max(cut[k].0 + cut[k].1);
            k += 1;
        }
        if at < end {
            out.push((at, end - at));
        }
    }
    out
}

fn group(ext: &str) -> &'static str {
    match ext {
        "jpg" | "png" | "gif" | "webp" | "heic" | "avif" | "bmp" => "Photo",
        "mp4" | "mov" | "avi" => "Video",
        "mp3" | "wav" | "ogg" | "m4a" => "Audio",
        "zip" | "7z" | "jar" | "apk" => "Archive",
        "sqlite" => "Database",
        _ => "Document",
    }
}

fn text_preview(head: &[u8]) -> Preview {
    let none = || Preview::None { reason: "No preview for this type of file".into() };
    let text = match std::str::from_utf8(head) {
        Ok(t) => t,
        // The cut at the end of the preview can split a character.
        Err(e) if e.valid_up_to() + 4 > head.len() => std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or(""),
        Err(_) => return none(),
    };
    let odd = text.chars().filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')).count();
    if text.is_empty() || odd > 0 {
        return none();
    }
    Preview::Text { text: text.into() }
}

fn base64(data: &[u8]) -> String {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() { SET[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

#[cfg(test)]
mod tests;
