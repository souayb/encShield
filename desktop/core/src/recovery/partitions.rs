//! Partitions inside a whole-disk image (MBR and GPT). A volume has none and is used as it is.

use super::fs::{u32le, u64le};
use super::source::Source;

/// (offset, length) of every partition, or the whole source.
pub fn list(src: &Source) -> Vec<(u64, u64)> {
    let whole = vec![(0, src.size())];
    let Ok(first) = src.read_vec(0, 512) else {
        return whole;
    };
    // FAT and NTFS boot sectors end with the same two bytes but begin with a jump.
    if first[510..] != [0x55, 0xAA] || matches!(first[0], 0xEB | 0xE9) && &first[82..85] == b"FAT"
        || matches!(&first[3..11], b"NTFS    " | b"EXFAT   ") || &first[54..57] == b"FAT"
    {
        return whole;
    }
    let mut out = Vec::new();
    let mbr: Vec<(u8, u64, u64)> = (0..4)
        .map(|i| &first[446 + i * 16..462 + i * 16])
        .map(|e| (e[4], u64::from(u32le(e, 8)), u64::from(u32le(e, 12))))
        .collect();
    // Real tables only use 0x00 and 0x80 as the boot flag.
    if (0..4).any(|i| first[446 + i * 16] & 0x7f != 0) {
        return whole;
    }
    if mbr.iter().any(|e| e.0 == 0xEE) {
        for sector in [512u64, 4096] {
            let Ok(h) = src.read_vec(sector, 512) else { continue };
            let (count, size) = (u32le(&h, 80) as usize, u32le(&h, 84) as usize);
            if &h[..8] != b"EFI PART" || count > 1024 || !(128..=1024).contains(&size) {
                continue;
            }
            let Some(at) = u64le(&h, 72).checked_mul(sector) else { continue };
            let Ok(table) = src.read_vec(at, count * size) else { continue };
            for e in table.chunks_exact(size).filter(|e| e[..16] != [0; 16]) {
                let (a, b) = (u64le(e, 32), u64le(e, 40));
                if let (Some(at), true) = (a.checked_mul(sector), b >= a) {
                    out.push((at, (b - a).saturating_add(1).saturating_mul(sector)));
                }
            }
            break;
        }
    } else {
        for &(kind, start, count) in &mbr {
            // Extended partitions are a linked list of further tables.
            if matches!(kind, 0x05 | 0x0F | 0x85) {
                let mut next = 0;
                for _ in 0..64 {
                    let table = (start + next) * 512;
                    let Ok(t) = src.read_vec(table, 512) else { break };
                    if t[510..] != [0x55, 0xAA] {
                        break;
                    }
                    if t[450] != 0 {
                        out.push((table + u64::from(u32le(&t, 454)) * 512, u64::from(u32le(&t, 458)) * 512));
                    }
                    next = u32le(&t, 470).into();
                    if t[466] == 0 || next == 0 {
                        break;
                    }
                }
            } else if kind != 0 {
                out.push((start * 512, count * 512));
            }
        }
    }
    let size = src.size();
    out.retain(|p| p.0 > 0 && p.0 < size && p.1 > 0);
    out.iter_mut().for_each(|p| p.1 = p.1.min(size - p.0));
    if out.is_empty() { whole } else { out }
}
