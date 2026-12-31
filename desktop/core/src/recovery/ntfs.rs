//! NTFS: Windows drives and many external disks. A deleted file's MFT record
//! keeps its name, size, folder and every piece of its data until it is reused.

use super::fs::*;
use std::collections::HashMap;

const MAX_FILES: usize = 300_000;
const MAX_FOLDERS: usize = 2_000_000;
const ROOT: u64 = 5;
/// 1601-01-01 to 1970-01-01.
const EPOCH_MS: i64 = 11_644_473_600_000;

/// (first cluster, count); `None` marks a hole.
type Runs = Vec<(Option<u64>, u64)>;

struct Attr<'a> {
    kind: u32,
    named: bool,
    /// Compressed or encrypted.
    packed: bool,
    body: Body<'a>,
}

enum Body<'a> {
    Resident(&'a [u8]),
    Runs { first_vcn: u64, size: u64, runs: Runs },
}

/// Puts back the two bytes at the end of each sector that NTFS swaps out to detect torn writes.
fn fix_up(rec: &mut [u8], sector: usize) -> bool {
    let (at, n) = (usize::from(u16le(rec, 4)), usize::from(u16le(rec, 6)));
    if n < 2 || at + n * 2 > rec.len() || (n - 1) * sector > rec.len() {
        return false;
    }
    for i in 1..n {
        let end = i * sector - 2;
        if rec[end..end + 2] != rec[at..at + 2] {
            return false;
        }
        rec.copy_within(at + i * 2..at + i * 2 + 2, end);
    }
    true
}

fn parse_runs(mut b: &[u8]) -> Option<Runs> {
    let mut out = Vec::new();
    let mut lcn = 0i64;
    while let Some((&head, rest)) = b.split_first() {
        if head == 0 {
            return Some(out);
        }
        let (nl, no) = (usize::from(head & 15), usize::from(head >> 4));
        if nl == 0 || nl > 8 || no > 8 || rest.len() < nl + no {
            return None;
        }
        let number = |s: &[u8], signed: bool| {
            let fill = if signed && s.last().is_some_and(|&x| x & 0x80 != 0) { 0xff } else { 0 };
            let mut v = [fill; 8];
            v[..s.len()].copy_from_slice(s);
            i64::from_le_bytes(v)
        };
        let len = u64::try_from(number(&rest[..nl], false)).ok().filter(|&n| n > 0)?;
        if no == 0 {
            out.push((None, len));
        } else {
            lcn = lcn.checked_add(number(&rest[nl..nl + no], true))?;
            out.push((Some(u64::try_from(lcn).ok()?), len));
        }
        b = &rest[nl + no..];
    }
    None
}

fn attrs(rec: &[u8]) -> Vec<Attr<'_>> {
    let mut out = Vec::new();
    let mut at = usize::from(u16le(rec, 20));
    let end = (u32le(rec, 24) as usize).min(rec.len());
    while at + 24 <= end && u32le(rec, at) != 0xffff_ffff {
        let len = u32le(rec, at + 4) as usize;
        if len < 24 || at + len > end {
            break;
        }
        let a = &rec[at..at + len];
        let body = if a[8] == 0 {
            let (n, from) = (u32le(a, 16) as usize, usize::from(u16le(a, 20)));
            from.checked_add(n).and_then(|to| a.get(from..to)).map(Body::Resident)
        } else {
            a.get(usize::from(u16le(a, 32))..)
                .and_then(parse_runs)
                .map(|runs| Body::Runs { first_vcn: u64le(a, 16), size: u64le(a, 48), runs })
        };
        if let Some(body) = body {
            out.push(Attr {
                kind: u32le(a, 0),
                named: a[9] != 0,
                packed: u16le(a, 12) & 0x40ff != 0,
                body,
            });
        }
        at += len;
    }
    out
}

struct Name {
    text: String,
    parent: u64,
    parent_seq: u16,
    modified_ms: Option<i64>,
}

fn best_name(attrs: &[Attr]) -> Option<Name> {
    attrs
        .iter()
        .filter_map(|a| match a.body {
            Body::Resident(b) if a.kind == 0x30 && b.len() >= 66 => Some(b),
            _ => None,
        })
        // Namespace 2 is the short DOS alias of a longer name.
        .min_by_key(|b| b[65] == 2)
        .and_then(|b| {
            let units: Vec<u16> = b
                .get(66..66 + usize::from(b[64]) * 2)?
                .chunks_exact(2)
                .map(|c| u16le(c, 0))
                .collect();
            let time = (u64le(b, 16) / 10_000) as i64 - EPOCH_MS;
            Some(Name {
                text: String::from_utf16_lossy(&units),
                parent: u64le(b, 0) & 0xffff_ffff_ffff,
                parent_seq: u16le(b, 6),
                modified_ms: (time > 0).then_some(time),
            })
        })
}

struct Folder {
    name: String,
    parent: u64,
    parent_seq: u16,
    seq: u16,
    live: bool,
}

/// Full path of a folder, or `None` when a parent's record was reused by something else.
fn path_of(folders: &HashMap<u64, Folder>, mut id: u64, mut seq: u16) -> Option<String> {
    let mut parts = Vec::new();
    while id != ROOT {
        let f = folders.get(&id)?;
        // Deleting a record raises its sequence number by one.
        if f.seq != seq && (f.live || f.seq != seq.wrapping_add(1)) || parts.len() > 64 {
            return None;
        }
        parts.push(f.name.as_str());
        (id, seq) = (f.parent, f.parent_seq);
    }
    parts.reverse();
    Some(parts.join("/"))
}

struct Found {
    id: u64,
    name: Option<Name>,
    size: u64,
    runs: Runs,
    inline: Option<Vec<u8>>,
}

pub fn read(part: Part<'_>) -> Result<Option<Layout<'_>>, FsError> {
    let b = part.read(0, 512)?;
    if &b[3..11] != b"NTFS    " {
        return Ok(None);
    }
    let sector = u64::from(u16le(&b, 11));
    // Values above 128 are a negative power of two (clusters over 64 KB).
    let per_cluster = match b[13] {
        n if n > 128 => 1u64.checked_shl(256 - u32::from(n)).unwrap_or(0),
        n => n.into(),
    };
    let cluster = sector * per_cluster;
    let record = match b[64] as i8 {
        n if n > 0 => n as u64 * cluster,
        n => 1u64.checked_shl(u32::from(n.unsigned_abs())).unwrap_or(0),
    };
    if ![512, 1024, 2048, 4096].contains(&sector)
        || !cluster.is_power_of_two()
        || cluster > 2 * 1024 * 1024
        || !(512..=65536).contains(&record)
        || !record.is_power_of_two()
    {
        return bad("its boot sector is damaged");
    }
    let clusters = u64le(&b, 40) / per_cluster;
    // Sector size for fix-ups is 512 unless records are bigger sectors themselves.
    let stride = |rec: &[u8]| (rec.len() / usize::from(u16le(rec, 6)).saturating_sub(1).max(1)).max(512);
    let mft_at = u64le(&b, 48)
        .checked_mul(cluster)
        .ok_or(FsError::Bad("its boot sector is damaged".into()))?;

    // Record 0 describes the MFT itself.
    let mut rec0 = part.read(mft_at, record as usize)?;
    let step = stride(&rec0);
    if &rec0[..4] != b"FILE" || !fix_up(&mut rec0, step) {
        return bad("its file table is damaged");
    }
    let data_runs = |attrs: Vec<Attr>, kind: u32| {
        attrs.into_iter().find_map(|a| match a.body {
            Body::Runs { first_vcn: 0, size, runs } if a.kind == kind && !a.named => Some((runs, size)),
            _ => None,
        })
    };
    let Some((mft, mft_size)) = data_runs(attrs(&rec0), 0x80) else {
        return bad("its file table is damaged");
    };

    // Record 6 is the free-space map.
    let need = Usage::map_len(clusters)?;
    let mut rec6 = read_runs(&part, &mft, cluster, 6 * record, record as usize)?;
    let step = stride(&rec6);
    if &rec6[..4] != b"FILE" || !fix_up(&mut rec6, step) {
        return bad("its free-space map is damaged");
    }
    let bits = match data_runs(attrs(&rec6), 0x80) {
        Some((runs, _)) => read_runs(&part, &runs, cluster, 0, need)?,
        None => attrs(&rec6)
            .into_iter()
            .find_map(|a| match a.body {
                Body::Resident(b) if a.kind == 0x80 => Some(b.to_vec()),
                _ => None,
            })
            .unwrap_or_default(),
    };
    let used = Usage::from_bits(bits, clusters)?;

    let mut folders: HashMap<u64, Folder> = HashMap::new();
    let mut found = Vec::new();
    let mut id = 0u64;
    let chunk_len = (1024 * 1024).max(cluster).max(record);
    let covered = mft.iter().map(|r| r.1 * cluster).sum::<u64>().min(mft_size);
    let mut at = 0;
    while at + record <= covered {
        let len = chunk_len.min(covered - at) / record * record;
        let mut chunk = match read_runs(&part, &mft, cluster, at, len as usize) {
            Ok(c) => c,
            Err(FsError::Stopped) => return Err(FsError::Stopped),
            // A damaged stretch of the table hides its own files, not all others.
            Err(_) => vec![0; len as usize],
        };
        for rec in chunk.chunks_exact_mut(record as usize) {
            let this = id;
            id += 1;
            let step = stride(rec);
            if &rec[..4] != b"FILE" || !fix_up(rec, step) {
                continue;
            }
            let flags = u16le(rec, 22);
            let (live, is_dir) = (flags & 1 != 0, flags & 2 != 0);
            // Extension records belong to a file described elsewhere.
            if u64le(rec, 32) & 0xffff_ffff_ffff != 0 || (live && !is_dir) {
                continue;
            }
            let list = attrs(rec);
            let name = best_name(&list);
            if is_dir {
                if let Some(n) = name.filter(|_| folders.len() < MAX_FOLDERS) {
                    folders.insert(this, Folder {
                        name: n.text,
                        parent: n.parent,
                        parent_seq: n.parent_seq,
                        seq: u16le(rec, 16),
                        live,
                    });
                }
                continue;
            }
            if found.len() >= MAX_FILES || this < 24 {
                continue;
            }
            for a in list {
                if a.kind != 0x80 || a.named || a.packed {
                    continue;
                }
                let (size, runs, inline) = match a.body {
                    Body::Resident(b) if !b.is_empty() => (b.len() as u64, Vec::new(), Some(b.to_vec())),
                    Body::Runs { first_vcn: 0, size, runs } if size > 0 && !runs.is_empty() => (size, runs, None),
                    _ => continue,
                };
                found.push(Found { id: this, name, size, runs, inline });
                break;
            }
        }
        at += len;
    }

    let files = found
        .into_iter()
        .filter_map(|f| {
            let folder = f.name.as_ref().and_then(|n| path_of(&folders, n.parent, n.parent_seq));
            let modified_ms = f.name.as_ref().and_then(|n| n.modified_ms);
            let (data, condition) = match f.inline {
                Some(b) => (Data::Inline(b), Condition::Good),
                None => place(&f.runs, f.size, cluster, part.base, &used)?,
            };
            Some(Entry {
                // Some Linux drivers erase the name; the scan adds an extension from the contents.
                name: f.name.map_or_else(|| format!("Unnamed file {}", f.id), |n| n.text),
                folder,
                size: f.size,
                modified_ms,
                data,
                condition,
            })
        })
        .collect();
    Ok(Some(Layout {
        name: "NTFS",
        cluster,
        free: used.free_ranges(part.base, cluster),
        files,
        leftovers: None,
    }))
}

/// Where a deleted file's data is and whether its clusters are still unused.
/// `None` for sparse files, whose holes can't be told from missing data.
fn place(runs: &Runs, size: u64, cluster: u64, base: u64, used: &Usage) -> Option<(Data, Condition)> {
    let need = size.div_ceil(cluster);
    let (mut have, mut free) = (0u64, 0u64);
    let mut extents = Vec::new();
    let mut left = size;
    for &(lcn, n) in runs {
        let lcn = lcn?;
        let n = n.min(need - have);
        if n == 0 {
            break;
        }
        if lcn.checked_add(n).is_none_or(|end| end > used.clusters) {
            break;
        }
        free += used.free_in(lcn, n);
        have += n;
        let bytes = (n * cluster).min(left);
        extents.push((base + lcn * cluster, bytes));
        left -= bytes;
    }
    let starts_free = matches!(runs.first(), Some(&(Some(c), _)) if used.is_free(c));
    let condition = if !starts_free || free * 2 < need {
        Condition::Lost
    } else if free < need {
        Condition::Damaged
    } else {
        Condition::Good
    };
    Some((Data::Extents(extents), condition))
}

/// Reads `len` bytes at `from` of a stream stored in `runs`.
fn read_runs(part: &Part, runs: &Runs, cluster: u64, from: u64, len: usize) -> Result<Vec<u8>, FsError> {
    let mut out = Vec::with_capacity(len);
    let mut pos = 0u64;
    for &(lcn, n) in runs {
        let bytes = n.saturating_mul(cluster);
        let want = from + out.len() as u64;
        if out.len() < len && want < pos.saturating_add(bytes) {
            let skip = want - pos;
            let take = (bytes - skip).min((len - out.len()) as u64) as usize;
            match lcn {
                Some(l) => {
                    let at = l
                        .checked_mul(cluster)
                        .and_then(|x| x.checked_add(skip))
                        .ok_or(FsError::Bad("its structures are damaged".into()))?;
                    out.extend(part.read(at, take)?);
                }
                None => out.resize(out.len() + take, 0),
            }
        }
        pos = pos.saturating_add(bytes);
    }
    if out.len() < len {
        return bad("its structures are incomplete");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_decode_with_negative_offsets_and_holes() {
        // 0x18 clusters at 0x5634, 0x10 back by 0x100, a hole of 4.
        let b = [0x21, 0x18, 0x34, 0x56, 0x21, 0x10, 0x00, 0xff, 0x01, 0x04, 0x00];
        assert_eq!(
            parse_runs(&b).unwrap(),
            vec![(Some(0x5634), 0x18), (Some(0x5534), 0x10), (None, 4)]
        );
        assert!(parse_runs(&[0x21, 0x18]).is_none());
        assert!(parse_runs(&[0x11, 0x01, 0xff, 0]).is_none(), "a negative cluster");
    }
}
