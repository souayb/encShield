//! What the filesystem readers share: a view of one partition, a map of free
//! clusters, and the deleted files found in filesystem records.

use super::source::Source;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

/// Allocation maps bigger than this belong to volumes far past what the app targets.
const MAX_MAP: u64 = 512 * 1024 * 1024;

#[derive(Debug)]
pub enum FsError {
    Stopped,
    /// Recognised, but damaged or using a feature that isn't read.
    Bad(String),
}

impl From<io::Error> for FsError {
    fn from(e: io::Error) -> Self {
        Self::Bad(match e.kind() {
            io::ErrorKind::UnexpectedEof => "its structures point outside the drive".into(),
            _ => e.to_string(),
        })
    }
}

pub fn bad<T>(why: &str) -> Result<T, FsError> {
    Err(FsError::Bad(why.into()))
}

/// One partition of a source; offsets are relative to its start.
#[derive(Clone, Copy)]
pub struct Part<'a> {
    pub src: &'a Source,
    pub base: u64,
    pub len: u64,
    pub cancel: &'a AtomicBool,
}

impl Part<'_> {
    pub fn read(&self, at: u64, len: usize) -> Result<Vec<u8>, FsError> {
        self.check()?;
        if at.checked_add(len as u64).is_none_or(|end| end > self.len) {
            return bad("its structures point outside the drive");
        }
        Ok(self.src.read_vec(self.base + at, len)?)
    }

    pub fn check(&self) -> Result<(), FsError> {
        if self.cancel.load(Ordering::Relaxed) {
            Err(FsError::Stopped)
        } else {
            Ok(())
        }
    }
}

pub fn u16le(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}
pub fn u32le(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_le_bytes(s.try_into().unwrap()))
}
pub fn u64le(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8)
        .map_or(0, |s| u64::from_le_bytes(s.try_into().unwrap()))
}
pub fn u32be(b: &[u8], at: usize) -> u32 {
    u32le(b, at).swap_bytes()
}
pub fn u64be(b: &[u8], at: usize) -> u64 {
    u64le(b, at).swap_bytes()
}

/// Which clusters are in use: one bit each, lowest bit first, 1 = used.
pub struct Usage {
    bits: Vec<u8>,
    pub clusters: u64,
}

impl Usage {
    pub fn new(clusters: u64) -> Result<Self, FsError> {
        if clusters.div_ceil(8) > MAX_MAP {
            return bad("it is too large");
        }
        Ok(Self {
            bits: vec![0; clusters.div_ceil(8) as usize],
            clusters,
        })
    }

    pub fn from_bits(bits: Vec<u8>, clusters: u64) -> Result<Self, FsError> {
        if (bits.len() as u64) < clusters.div_ceil(8) {
            return bad("its free-space map is incomplete");
        }
        Ok(Self { bits, clusters })
    }

    pub fn map_len(clusters: u64) -> Result<usize, FsError> {
        match clusters.div_ceil(8) {
            n if n > MAX_MAP => bad("it is too large"),
            n => Ok(n as usize),
        }
    }

    pub fn mark(&mut self, cluster: u64) {
        if cluster < self.clusters {
            self.bits[(cluster / 8) as usize] |= 1 << (cluster % 8);
        }
    }

    /// Clusters outside the volume count as used.
    pub fn is_free(&self, cluster: u64) -> bool {
        cluster < self.clusters && self.bits[(cluster / 8) as usize] & (1 << (cluster % 8)) == 0
    }

    /// How many of `count` clusters from `start` are still free.
    pub fn free_in(&self, start: u64, count: u64) -> u64 {
        let end = start.saturating_add(count).min(self.clusters);
        (start..end).filter(|&c| self.is_free(c)).count() as u64
    }

    /// Free space as byte ranges, with cluster 0 at `first` and clusters of `size` bytes.
    pub fn free_ranges(&self, first: u64, size: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut run = None;
        let mut c = 0;
        while c < self.clusters {
            // Whole bytes at once: most of a map is all used or all free.
            if c % 8 == 0 && c + 8 <= self.clusters {
                match (self.bits[(c / 8) as usize], run) {
                    (0xff, None) | (0, Some(_)) => {
                        c += 8;
                        continue;
                    }
                    _ => {}
                }
            }
            match (self.is_free(c), run) {
                (true, None) => run = Some(c),
                (false, Some(start)) => {
                    out.push((first + start * size, (c - start) * size));
                    run = None;
                }
                _ => {}
            }
            c += 1;
        }
        if let Some(start) = run {
            out.push((first + start * size, (self.clusters - start) * size));
        }
        out
    }
}

/// How likely a file is to come back intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Condition {
    /// Its space is unused and its contents match its type.
    Good,
    /// Its space is unused, but the contents can't be checked or the layout was assumed.
    Unknown,
    /// Part of it was overwritten or is missing.
    Damaged,
    /// Its space was reused or erased.
    Lost,
}

pub enum Data {
    /// (offset in the source, length) pieces, in file order.
    Extents(Vec<(u64, u64)>),
    /// Small files NTFS keeps inside the record itself.
    Inline(Vec<u8>),
}

/// A deleted file, from a filesystem record or recognised by its contents.
pub struct Entry {
    pub name: String,
    /// Folder it was in, `/`-separated from the root of the volume.
    pub folder: Option<String>,
    pub size: u64,
    pub modified_ms: Option<i64>,
    pub data: Data,
    pub condition: Condition,
}

/// What a filesystem reader hands to the scan.
pub struct Layout<'a> {
    pub name: &'static str,
    /// Files start on multiples of this inside `free`.
    pub cluster: u64,
    /// Unused space as absolute source ranges, ascending.
    pub free: Vec<(u64, u64)>,
    pub files: Vec<Entry>,
    /// Finds more names in pieces of old folders (FAT and exFAT).
    pub leftovers: Option<super::fat::Leftovers<'a>>,
}

/// Joins clusters into byte ranges, merging neighbours. `at` maps a cluster to its offset.
pub fn extents(clusters: &[u64], size: u64, cluster: u64, at: impl Fn(u64) -> u64) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    let mut left = size;
    for &c in clusters {
        let n = cluster.min(left);
        if n == 0 {
            break;
        }
        let start = at(c);
        match out.last_mut() {
            Some((s, l)) if *s + *l == start => *l += n,
            _ => out.push((start, n)),
        }
        left -= n;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_ranges_match_a_bit_by_bit_walk() {
        let mut u = Usage::new(83).unwrap();
        for c in (0..8).chain(20..40).chain([82]) {
            u.mark(c);
        }
        assert_eq!(u.free_ranges(1000, 10), vec![(1080, 120), (1400, 420)]);
        assert!(!u.is_free(83));
        assert_eq!(u.free_in(15, 10), 5);
    }

    #[test]
    fn extents_merge_neighbours_and_end_with_the_file() {
        assert_eq!(extents(&[2, 3, 7], 25, 10, |c| c * 10), vec![(20, 20), (70, 5)]);
    }
}
