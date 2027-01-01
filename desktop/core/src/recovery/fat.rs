//! FAT12/16/32 and exFAT: memory cards, USB sticks, cameras.
//!
//! Deleting a file only marks its directory entry, so the name, size and first
//! cluster survive. FAT forgets the rest of the cluster chain, so the file is
//! assumed to continue through the next free clusters.

use super::carve;
use super::fs::*;
use std::collections::HashSet;

const MAX_DIR_BYTES: usize = 16 * 1024 * 1024;
const MAX_FOLDERS: usize = 50_000;
const MAX_FILES: usize = 200_000;
const MAX_DEPTH: usize = 40;

struct Fat<'a> {
    part: Part<'a>,
    /// Next-cluster table, indexed by cluster number (the first two entries are reserved).
    next: Vec<u32>,
    /// Offset of cluster 2.
    data: u64,
    cluster: u64,
    used: Usage,
}

impl Fat<'_> {
    fn count(&self) -> u64 {
        self.used.clusters
    }
    fn valid(&self, c: u32) -> bool {
        c >= 2 && u64::from(c) < self.count() + 2
    }
    fn free(&self, c: u32) -> bool {
        self.valid(c) && self.used.is_free(u64::from(c) - 2)
    }
    fn offset(&self, c: u64) -> u64 {
        self.data + (c - 2) * self.cluster
    }

    fn read_clusters(&self, clusters: &[u32]) -> Result<Vec<u8>, FsError> {
        let mut out = Vec::new();
        for &c in clusters {
            // One unreadable cluster shouldn't hide the rest of a folder.
            match self.part.read(self.offset(c.into()), self.cluster as usize) {
                Ok(b) => out.extend(b),
                Err(FsError::Stopped) => return Err(FsError::Stopped),
                Err(_) => out.resize(out.len() + self.cluster as usize, 0xE5),
            }
        }
        Ok(out)
    }

    fn chain(&self, first: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut c = first;
        let limit = (MAX_DIR_BYTES as u64 / self.cluster).max(1) as usize;
        while self.valid(c) && out.len() < limit {
            out.push(c);
            c = self.next[c as usize];
        }
        out
    }

    /// Clusters of a deleted file: from `first`, through free clusters only.
    /// The flag says whether used clusters had to be stepped over.
    fn assumed(&self, first: u32, size: u64) -> (Vec<u64>, bool) {
        let need = size.div_ceil(self.cluster);
        let mut out = Vec::new();
        let mut skipped = false;
        let mut c = u64::from(first);
        while (out.len() as u64) < need && c < self.count() + 2 {
            if self.used.is_free(c - 2) {
                out.push(c);
            } else {
                skipped = true;
            }
            c += 1;
        }
        (out, skipped)
    }

    fn entry(&self, d: &Deleted, folder: &str) -> Entry {
        let lost = |size| Entry {
            name: d.name.clone(),
            folder: Some(folder.to_string()),
            size,
            modified_ms: d.modified_ms,
            data: Data::Extents(Vec::new()),
            condition: Condition::Lost,
        };
        if !self.free(d.first) || d.size > self.count() * self.cluster {
            return lost(d.size);
        }
        // exFAT leaves the chain in place, so use it while it is whole and unused.
        let need = d.size.div_ceil(self.cluster) as usize;
        let mut chained = Vec::new();
        if d.chained {
            let mut c = d.first;
            while self.free(c) && chained.len() < need {
                chained.push(u64::from(c));
                c = self.next[c as usize];
            }
        }
        let (clusters, mut condition) = if chained.len() == need {
            (chained, Condition::Good)
        } else {
            let (clusters, skipped) = self.assumed(d.first, d.size);
            let condition = if clusters.len() < need {
                Condition::Damaged
            } else if !skipped && (d.one_piece || need == 1) {
                Condition::Good
            } else {
                // Only assumed to continue here; a deep scan can confirm it from the contents.
                Condition::Unknown
            };
            (clusters, condition)
        };
        if d.guessed {
            condition = Condition::Unknown;
        }
        let extents = extents(&clusters, d.size, self.cluster, |c| self.part.base + self.offset(c));
        Entry {
            data: Data::Extents(extents),
            condition,
            ..lost(d.size)
        }
    }

    /// FAT32 drivers may clear the upper half of a deleted file's first cluster. When the
    /// recorded one can't be right, look for the single candidate whose contents match the name.
    fn repair_start(&self, d: &mut Deleted) -> Result<(), FsError> {
        let kinds = carve::kinds_for(&d.name);
        if d.first >> 16 != 0 || kinds.is_empty() || self.count() < 0x10000 {
            return Ok(());
        }
        let matches = |c: u32| -> Result<bool, FsError> {
            if !self.free(c) {
                return Ok(false);
            }
            self.part.check()?;
            let mut head = [0u8; 512];
            let at = self.part.base + self.offset(c.into());
            Ok(self.part.src.read_small(at, &mut head).is_ok()
                && carve::sniff(&head).is_some_and(|k| kinds.contains(&k)))
        };
        if matches(d.first)? {
            return Ok(());
        }
        let mut found = None;
        for high in 1..=((self.count() + 1) >> 16) as u32 {
            let c = high << 16 | d.first;
            if matches(c)? {
                if found.is_some() {
                    return Ok(()); // ambiguous: better no answer than the wrong file
                }
                found = Some(c);
            }
        }
        if let Some(c) = found {
            d.first = c;
            d.guessed = true;
        }
        Ok(())
    }
}

/// A deleted directory entry.
struct Deleted {
    name: String,
    first: u32,
    size: u64,
    is_dir: bool,
    modified_ms: Option<i64>,
    /// Whether the allocation table may still hold its chain.
    chained: bool,
    /// Recorded as stored in one piece.
    one_piece: bool,
    guessed: bool,
    /// Not deleted, as far as this folder block knows. Skipped in folders that are in use;
    /// in the leftovers of a reformatted card every file looks like this.
    live: bool,
}

/// A folder that still exists.
struct Folder {
    name: String,
    first: u32,
    /// exFAT folders stored in one piece have no chain, only a length.
    contiguous: Option<u64>,
}

/// Files the OS makes for itself; listing them would bury the user's own.
fn is_noise(name: &str) -> bool {
    name.starts_with("._") || [".DS_Store", "Thumbs.db", "desktop.ini"].contains(&name)
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// DOS date and time. These are local time with no zone, so the clock time can be off by it.
fn dos_time(date: u16, time: u16) -> Option<i64> {
    let (y, m, d) = (i64::from(date >> 9) + 1980, i64::from(date >> 5 & 15), i64::from(date & 31));
    if !(1..=12).contains(&m) || d == 0 {
        return None;
    }
    let s = i64::from(time >> 11) * 3600 + i64::from(time >> 5 & 63) * 60 + i64::from(time & 31) * 2;
    Some((days(y, m, d) * 86_400 + s) * 1000)
}

// ---------- FAT12/16/32 ----------

fn short_sum(name: &[u8]) -> u8 {
    name.iter().fold(0u8, |s, &c| s.rotate_right(1).wrapping_add(c))
}

/// The deleted entry's first letter, worked out from the long name's checksum:
/// exactly one byte value gives the right sum.
fn first_letter(short: &[u8], sum: u8) -> u8 {
    let mut name = [0u8; 11];
    name.copy_from_slice(&short[..11]);
    (0..=255)
        .find(|&c| {
            name[0] = c;
            short_sum(&name) == sum
        })
        .unwrap_or(b'_')
}

fn short_name(e: &[u8], first: u8) -> String {
    let mut stem = e[..8].to_vec();
    stem[0] = first;
    let part = |b: &[u8], lower: bool| {
        let s: String = b
            .iter()
            .map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '_' })
            .collect();
        let s = s.trim_end().to_string();
        if lower { s.to_lowercase() } else { s }
    };
    // Byte 12 records names typed in lower case.
    let (stem, ext) = (part(&stem, e[12] & 8 != 0), part(&e[8..11], e[12] & 16 != 0));
    if ext.is_empty() { stem } else { format!("{stem}.{ext}") }
}

fn long_piece(e: &[u8]) -> Vec<u16> {
    [(1, 5), (14, 6), (28, 2)]
        .iter()
        .flat_map(|&(at, n)| (0..n).map(move |i| u16le(e, at + i * 2)))
        .take_while(|&c| c != 0 && c != 0xffff)
        .collect()
}

fn parse_fat_dir(bytes: &[u8]) -> (Vec<Folder>, Vec<Deleted>) {
    let (mut folders, mut deleted) = (Vec::new(), Vec::new());
    // Long-name pieces come before their entry, last piece first.
    let mut long: Vec<u16> = Vec::new();
    let mut sum = None;
    for e in bytes.chunks_exact(32) {
        if e[0] == 0 {
            break;
        }
        if e[11] & 0x3f == 0x0f {
            if sum != Some(e[13]) || (e[0] != 0xE5 && e[0] & 0x40 != 0) {
                long.clear();
            }
            sum = Some(e[13]);
            let mut piece = long_piece(e);
            piece.append(&mut long);
            long = piece;
            continue;
        }
        let long = std::mem::take(&mut long);
        let sum = sum.take();
        if e[11] & 8 != 0 || e[0] == b'.' {
            continue; // volume label, "." and ".."
        }
        let is_deleted = e[0] == 0xE5;
        let is_dir = e[11] & 0x10 != 0;
        let first_byte = match sum {
            Some(s) if is_deleted => first_letter(e, s),
            _ if is_deleted => b'_',
            _ => e[0],
        };
        let long_ok = !long.is_empty()
            && long.len() <= 255
            && match sum {
                // A wrong pairing gives a first letter no short name could have.
                Some(_) if is_deleted => first_byte > 0x20 && !b"\"*+,./:;<=>?[\\]|".contains(&first_byte),
                Some(s) => short_sum(&e[..11]) == s,
                None => false,
            };
        let name = if long_ok {
            String::from_utf16_lossy(&long)
        } else {
            short_name(e, first_byte)
        };
        let first = u32::from(u16le(e, 20)) << 16 | u32::from(u16le(e, 26));
        if !is_dir || is_deleted {
            deleted.push(Deleted {
                name,
                first,
                size: u32le(e, 28).into(),
                is_dir,
                modified_ms: dos_time(u16le(e, 24), u16le(e, 22)),
                chained: false,
                one_piece: false,
                guessed: false,
                live: !is_deleted,
            });
        } else {
            folders.push(Folder { name, first, contiguous: None });
        }
    }
    (folders, deleted)
}

pub fn read_fat(part: Part<'_>) -> Result<Option<Layout<'_>>, FsError> {
    let b = part.read(0, 512)?;
    let sector = u64::from(u16le(&b, 11));
    let per_cluster = u64::from(b[13]);
    let (reserved, copies) = (u64::from(u16le(&b, 14)), u64::from(b[16]));
    let root_entries = u64::from(u16le(&b, 17));
    let or = |a: u16, b: u32| if a != 0 { u64::from(a) } else { u64::from(b) };
    let total = or(u16le(&b, 19), u32le(&b, 32));
    let fat_len = or(u16le(&b, 22), u32le(&b, 36));
    if ![0xEB, 0xE9].contains(&b[0])
        || b[510..] != [0x55, 0xAA]
        || ![512, 1024, 2048, 4096].contains(&sector)
        || !per_cluster.is_power_of_two()
        || !(1..=2).contains(&copies)
        || reserved == 0
        || fat_len == 0
        || b[21] < 0xF0
    {
        return Ok(None);
    }
    let root_at = reserved + copies * fat_len;
    let data_at = root_at + (root_entries * 32).div_ceil(sector);
    if total <= data_at {
        return Ok(None);
    }
    let count = (total - data_at) / per_cluster;
    let (name, bits) = match count {
        0..=4084 => ("FAT12", 12),
        4085..=65524 => ("FAT16", 16),
        _ => ("FAT32", 32),
    };
    if (count + 2) * bits / 8 > fat_len * sector || count > 0x0fff_ffff {
        return bad("its allocation table is too short");
    }
    // FAT32 can keep one live copy; otherwise all copies are the same.
    let flags = u16le(&b, 40);
    let active = if bits == 32 && flags & 0x80 != 0 { u64::from(flags & 15) } else { 0 };
    if active >= copies {
        return bad("its allocation table is damaged");
    }
    let raw = part.read((reserved + active * fat_len) * sector, ((count + 2) * bits).div_ceil(8) as usize)?;
    let next: Vec<u32> = (0..count as usize + 2)
        .map(|i| match bits {
            12 => {
                let pair = u32::from(raw[i * 3 / 2]) | u32::from(*raw.get(i * 3 / 2 + 1).unwrap_or(&0)) << 8;
                if i % 2 == 0 { pair & 0xfff } else { pair >> 4 }
            }
            16 => u16le(&raw, i * 2).into(),
            _ => u32le(&raw, i * 4) & 0x0fff_ffff,
        })
        .collect();
    let mut used = Usage::new(count)?;
    for (i, &n) in next.iter().enumerate().skip(2) {
        if n != 0 {
            used.mark(i as u64 - 2);
        }
    }
    let fat = Fat {
        part,
        next,
        data: data_at * sector,
        cluster: per_cluster * sector,
        used,
    };
    let root = if bits == 32 {
        fat.read_clusters(&fat.chain(u32le(&b, 44)))?
    } else {
        part.read(root_at * sector, (root_entries * 32) as usize)?
    };
    walk(fat, name, root, parse_fat_dir).map(Some)
}

// ---------- exFAT ----------

fn parse_exfat_dir(bytes: &[u8]) -> (Vec<Folder>, Vec<Deleted>) {
    let (mut folders, mut deleted) = (Vec::new(), Vec::new());
    let entries: Vec<&[u8]> = bytes.chunks_exact(32).collect();
    let mut i = 0;
    while i < entries.len() && entries[i][0] != 0 {
        let e = entries[i];
        i += 1;
        // The top bit says "in use"; deleting a file only clears it.
        if e[0] & 0x7f != 0x05 {
            continue;
        }
        let live = e[0] & 0x80;
        let Some(&stream) = entries.get(i).filter(|s| s[0] == 0x40 | live) else {
            continue;
        };
        let name_len = usize::from(stream[3]);
        let pieces = name_len.div_ceil(15);
        let names = entries.get(i + 1..i + 1 + pieces).unwrap_or(&[]);
        if name_len == 0 || names.len() != pieces || names.iter().any(|n| n[0] != 0x41 | live) {
            continue;
        }
        let units: Vec<u16> = names
            .iter()
            .flat_map(|n| (0..15).map(move |k| u16le(n, 2 + k * 2)))
            .take(name_len)
            .collect();
        i += 1 + pieces;
        let name = String::from_utf16_lossy(&units);
        let is_dir = u16le(e, 4) & 0x10 != 0;
        let one_piece = stream[1] & 2 != 0;
        let (first, size) = (u32le(stream, 20), u64le(stream, 24));
        if live == 0 || !is_dir {
            deleted.push(Deleted {
                name,
                first,
                size,
                is_dir,
                modified_ms: dos_time(u16le(e, 14), u16le(e, 12)),
                chained: !one_piece,
                one_piece,
                guessed: false,
                live: live != 0,
            });
        } else {
            folders.push(Folder {
                name,
                first,
                contiguous: one_piece.then_some(size),
            });
        }
    }
    (folders, deleted)
}

pub fn read_exfat(part: Part<'_>) -> Result<Option<Layout<'_>>, FsError> {
    let b = part.read(0, 512)?;
    if &b[3..11] != b"EXFAT   " {
        return Ok(None);
    }
    let (sector_bits, cluster_bits) = (u32::from(b[108]), u32::from(b[109]));
    let count = u64::from(u32le(&b, 92));
    if !(9..=12).contains(&sector_bits) || sector_bits + cluster_bits > 25 || count == 0 || count > 0xffff_fff5 {
        return bad("its boot sector is damaged");
    }
    let active = u64::from(u16le(&b, 106) & 1 != 0 && b[110] == 2);
    let fat_at = (u64::from(u32le(&b, 80)) + active * u64::from(u32le(&b, 84))) << sector_bits;
    if (count + 2) * 4 > part.len {
        return bad("its boot sector is damaged");
    }
    let raw = part.read(fat_at, ((count + 2) * 4) as usize)?;
    let mut fat = Fat {
        part,
        next: raw.chunks_exact(4).map(|c| u32le(c, 0)).collect(),
        data: u64::from(u32le(&b, 88)) << sector_bits,
        cluster: 1 << (sector_bits + cluster_bits),
        used: Usage::new(count)?,
    };
    let root = fat.read_clusters(&fat.chain(u32le(&b, 96)))?;
    // The root folder says where the free-space bitmap is.
    let map = root
        .chunks_exact(32)
        .take_while(|e| e[0] != 0)
        .find(|e| e[0] == 0x81 && u64::from(e[1] & 1) == active);
    let Some(map) = map else {
        return bad("its free-space map is missing");
    };
    let need = Usage::map_len(count)?;
    let mut bits = Vec::with_capacity(need);
    let mut c = u32le(map, 20);
    while bits.len() < need {
        if !fat.valid(c) {
            return bad("its free-space map is damaged");
        }
        bits.extend(part.read(fat.offset(c.into()), fat.cluster as usize)?);
        // Formatters may leave the bitmap's own chain empty, as it's always in one piece.
        c = match fat.next[c as usize] {
            0 => c + 1,
            n => n,
        };
    }
    fat.used = Usage::from_bits(bits, count)?;
    walk(fat, "exFAT", root, parse_exfat_dir).map(Some)
}

// ---------- shared walk ----------

type DirParser = fn(&[u8]) -> (Vec<Folder>, Vec<Deleted>);

/// Whether bytes look like the start of a FAT subfolder ("." then "..").
fn looks_like_fat_folder(b: &[u8]) -> bool {
    b.len() >= 64 && &b[..11] == b".          " && &b[32..43] == b"..         "
}

fn walk<'a>(fat: Fat<'a>, name: &'static str, root: Vec<u8>, parse: DirParser) -> Result<Layout<'a>, FsError> {
    let exfat = name == "exFAT";
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    let mut todo = vec![(root, String::new(), 0usize)];
    while let Some((bytes, path, depth)) = todo.pop() {
        fat.part.check()?;
        let (folders, deleted) = parse(&bytes);
        let join = |n: &str| if path.is_empty() { n.to_string() } else { format!("{path}/{n}") };
        let deeper = depth < MAX_DEPTH && seen.len() < MAX_FOLDERS;
        for f in folders {
            if !deeper || !fat.valid(f.first) || !seen.insert(f.first) {
                continue;
            }
            let clusters = match f.contiguous {
                Some(len) => (f.first..)
                    .take(len.min(MAX_DIR_BYTES as u64).div_ceil(fat.cluster) as usize)
                    .take_while(|&c| fat.valid(c))
                    .collect(),
                None => fat.chain(f.first),
            };
            todo.push((fat.read_clusters(&clusters)?, join(&f.name), depth + 1));
        }
        for mut d in deleted.into_iter().filter(|d| !d.live) {
            if d.is_dir {
                // A deleted folder's own list of files is usually still there.
                if !deeper || !fat.free(d.first) || !seen.insert(d.first) {
                    continue;
                }
                let want = if exfat { d.size.min(MAX_DIR_BYTES as u64) } else { fat.cluster };
                let clusters: Vec<u32> = (d.first..)
                    .take(want.div_ceil(fat.cluster).max(1) as usize)
                    .take_while(|&c| fat.free(c))
                    .collect();
                let bytes = fat.read_clusters(&clusters)?;
                if exfat || looks_like_fat_folder(&bytes) {
                    todo.push((bytes, join(&d.name), depth + 1));
                }
            } else if d.size > 0 && !is_noise(&d.name) && files.len() < MAX_FILES {
                if name == "FAT32" {
                    fat.repair_start(&mut d)?;
                }
                files.push(fat.entry(&d, &path));
            }
        }
    }
    Ok(Layout {
        name,
        cluster: fat.cluster,
        free: fat.used.free_ranges(fat.part.base + fat.data, fat.cluster),
        files,
        leftovers: Some(Leftovers { fat, exfat, parse }),
    })
}

/// Reads folder blocks found lying in unused space: parts of deleted folders whose
/// beginning is gone, or everything from before a quick format.
pub struct Leftovers<'a> {
    fat: Fat<'a>,
    exfat: bool,
    parse: DirParser,
}

impl Leftovers<'_> {
    /// Whether an unused cluster still holds a piece of a folder.
    pub fn is_folder(&self, b: &[u8]) -> bool {
        let entries = || b.chunks_exact(32).take_while(|e| e[0] != 0);
        if self.exfat {
            let is = |e: &[u8]| matches!(e[0] & 0x7f, 0x05 | 0x40 | 0x41);
            return entries().count() >= 2 && entries().all(is);
        }
        let mut files = 0;
        let valid = entries().all(|e| {
            if e[11] == 0x0f {
                return e[12] == 0 && e[26..28] == [0, 0];
            }
            files += 1;
            e[11] & 0xC0 == 0
                && e[1..11].iter().all(|&c| c >= 0x20 && !b"\"*+,/:;<=>?[\\]|".contains(&c))
                && (u16le(e, 24) == 0 || dos_time(u16le(e, 24), 0).is_some())
        });
        valid && files > 0
    }

    /// The files listed in such blocks (offsets in the source, ascending) that can still be there.
    pub fn files(&self, blocks: &[u64]) -> Result<Vec<Entry>, FsError> {
        let cluster = self.fat.cluster;
        let mut out = Vec::new();
        let mut i = 0;
        while i < blocks.len() && out.len() < MAX_FILES {
            self.fat.part.check()?;
            // Neighbouring full blocks are one folder; a long name can span two of them.
            let mut bytes = Vec::new();
            loop {
                let block = self.fat.part.src.read_vec(blocks[i], cluster as usize);
                bytes.extend(block.unwrap_or_default());
                i += 1;
                let full = bytes.len() >= 32 && bytes[bytes.len() - 32] != 0;
                if !full || i >= blocks.len() || blocks[i] != blocks[i - 1] + cluster || bytes.len() >= MAX_DIR_BYTES {
                    break;
                }
            }
            for d in (self.parse)(&bytes).1 {
                if !d.is_dir && d.size > 0 && !is_noise(&d.name) {
                    let mut e = self.fat.entry(&d, "Lost folders");
                    if e.condition == Condition::Good {
                        e.condition = Condition::Unknown; // an old record is weaker evidence
                    }
                    out.push(e);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deleted_long_name_gives_back_the_first_letter() {
        let mut short = *b"HOLIDA~1JPG";
        let sum = short_sum(&short);
        short[0] = 0xE5;
        assert_eq!(first_letter(&short, sum), b'H');
    }

    #[test]
    fn dates() {
        assert_eq!(days(1970, 1, 1), 0);
        assert_eq!(days(2024, 2, 29), 19_782);
        // 2024-02-29 12:30:10
        let date = (44 << 9) | (2 << 5) | 29;
        assert_eq!(dos_time(date, (12 << 11) | (30 << 5) | 5), Some((19_782 * 86_400 + 45_010) * 1000));
        assert_eq!(dos_time(0, 0), None);
    }
}
