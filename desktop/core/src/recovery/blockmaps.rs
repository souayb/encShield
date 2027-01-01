//! Filesystems where only the free-space map is read: ext2/3/4 and HFS+. Both
//! erase a deleted file's location, so its name can't be tied to its data any
//! more. Files are found by their contents in the unused space instead.

use super::fs::*;

pub fn read_ext(part: Part<'_>) -> Result<Option<Layout<'_>>, FsError> {
    if part.len < 4096 {
        return Ok(None);
    }
    let sb = part.read(1024, 1024)?;
    if u16le(&sb, 56) != 0xEF53 {
        return Ok(None);
    }
    let (log, first) = (u32le(&sb, 24), u64::from(u32le(&sb, 20)));
    let incompat = u32le(&sb, 96);
    let ro_compat = u32le(&sb, 100);
    let wide = incompat & 0x80 != 0;
    if log > 6 {
        return bad("its superblock is damaged");
    }
    // META_BG moves the group table; BIGALLOC changes what a bitmap bit means.
    if incompat & 0x10 != 0 || ro_compat & 0x200 != 0 {
        return bad("it uses an ext4 option that isn't supported");
    }
    let block = 1024u64 << log;
    let blocks = u64::from(u32le(&sb, 4)) | if wide { u64::from(u32le(&sb, 0x150)) << 32 } else { 0 };
    let per_group = u64::from(u32le(&sb, 32));
    let desc = if wide { usize::from(u16le(&sb, 254)).max(32) } else { 32 };
    if per_group == 0 || per_group > block * 8 || blocks <= first || blocks > part.len / block {
        return bad("its superblock is damaged");
    }
    let groups = (blocks - first).div_ceil(per_group);
    let table_len = usize::try_from(groups * desc as u64).unwrap_or(usize::MAX);
    if table_len > 256 * 1024 * 1024 {
        return bad("it is too large");
    }
    let table = part.read((first + 1) * block, table_len)?;
    let mut used = Usage::new(blocks)?;
    (0..first).for_each(|b| used.mark(b));
    for g in 0..groups {
        let d = &table[g as usize * desc..][..desc];
        let start = first + g * per_group;
        let count = per_group.min(blocks - start);
        // BLOCK_UNINIT: the group was never written, so there is nothing to find in it.
        if ro_compat & 0x410 != 0 && u16le(d, 18) & 2 != 0 {
            (start..start + count).for_each(|b| used.mark(b));
            continue;
        }
        let high = if desc >= 64 { u64::from(u32le(d, 32)) << 32 } else { 0 };
        let map = part.read((u64::from(u32le(d, 0)) | high).saturating_mul(block), block as usize)?;
        for i in 0..count {
            if map[(i / 8) as usize] & (1 << (i % 8)) != 0 {
                used.mark(start + i);
            }
        }
    }
    Ok(Some(Layout {
        name: "ext2/3/4",
        cluster: block,
        free: used.free_ranges(part.base, block),
        files: Vec::new(),
        leftovers: None,
    }))
}

pub fn read_hfs(part: Part<'_>) -> Result<Option<Layout<'_>>, FsError> {
    if part.len < 4096 {
        return Ok(None);
    }
    let h = part.read(1024, 512)?;
    if ![b"H+", b"HX"].iter().any(|m| h.starts_with(*m)) {
        return Ok(None);
    }
    let (block, blocks) = (u64::from(u32be(&h, 40)), u64::from(u32be(&h, 44)));
    if !block.is_power_of_two() || block < 512 || blocks == 0 || blocks > part.len / block {
        return bad("its volume header is damaged");
    }
    let need = Usage::map_len(blocks)?;
    // The allocation file's size, then its first eight pieces.
    if u64be(&h, 112) < need as u64 {
        return bad("its free-space map is damaged");
    }
    let mut bits = Vec::with_capacity(need);
    for i in 0..8 {
        let (start, count) = (u64::from(u32be(&h, 128 + i * 8)), u64::from(u32be(&h, 132 + i * 8)));
        let len = (count * block).min((need - bits.len()) as u64) as usize;
        if len > 0 {
            bits.extend(part.read(start * block, len)?);
        }
    }
    // HFS+ numbers bits from the top of each byte.
    bits.iter_mut().for_each(|b| *b = b.reverse_bits());
    let used = Usage::from_bits(bits, blocks)?;
    Ok(Some(Layout {
        name: "Mac OS Extended",
        cluster: block,
        free: used.free_ranges(part.base, block),
        files: Vec::new(),
        leftovers: None,
    }))
}
