//! Finds files by their contents. A type is only reported when its own structure
//! says where it ends, so results are whole files rather than guesses at a size.

use super::fs::{u16le, u32be, u32le, u64be, u64le};
use super::source::Source;
use std::cell::Cell;

const MB: u64 = 1024 * 1024;
const GB: u64 = 1024 * MB;

/// Unused space as one continuous stream, in drive order. A file that was split
/// around space still in use reads back in one piece this way.
pub struct Stream<'a> {
    src: &'a Source,
    /// (offset in the stream, offset in the source, length)
    map: Vec<(u64, u64, u64)>,
    pub len: u64,
    /// Bytes that couldn't be read and were taken as zeros.
    pub unreadable: Cell<u64>,
    failing: Cell<u64>,
}

impl<'a> Stream<'a> {
    pub fn new(src: &'a Source, ranges: &[(u64, u64)]) -> Self {
        let mut len = 0;
        let map = ranges
            .iter()
            .filter(|r| r.1 > 0)
            .map(|&(at, n)| {
                len += n;
                (len - n, at, n)
            })
            .collect();
        Self {
            src,
            map,
            len,
            unreadable: Cell::new(0),
            failing: Cell::new(0),
        }
    }

    /// Where a stretch of the stream really is.
    pub fn extents(&self, at: u64, len: u64) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        let (mut at, end) = (at, (at + len).min(self.len));
        let mut i = self.map.partition_point(|m| m.0 <= at).saturating_sub(1);
        while at < end && i < self.map.len() {
            let (start, phys, n) = self.map[i];
            let skip = at - start;
            let take = (n - skip).min(end - at);
            match out.last_mut() {
                Some((s, l)) if *s + *l == phys + skip => *l += take,
                _ => out.push((phys + skip, take)),
            }
            at += take;
            i += 1;
        }
        out
    }

    /// Reads up to `buf.len()` bytes. Bad sectors read as zeros.
    pub fn read(&self, at: u64, buf: &mut [u8]) -> usize {
        let mut done = 0;
        for (phys, n) in self.extents(at, buf.len() as u64) {
            let part = &mut buf[done..done + n as usize];
            self.read_or_zero(phys, part);
            done += n as usize;
        }
        done
    }

    fn read_or_zero(&self, phys: u64, buf: &mut [u8]) {
        if matches!(self.src.read_small(phys, buf), Ok(n) if n == buf.len()) {
            self.failing.set(0);
            return;
        }
        // Halve down to one sector to keep everything around the bad spot,
        // unless the drive has stopped answering altogether.
        if buf.len() > 4096 && !self.gone() {
            let half = (buf.len() / 2).next_multiple_of(4096).min(buf.len());
            let (a, b) = buf.split_at_mut(half);
            self.read_or_zero(phys, a);
            if !b.is_empty() {
                self.read_or_zero(phys + half as u64, b);
            }
            return;
        }
        buf.fill(0);
        self.unreadable.set(self.unreadable.get() + buf.len() as u64);
        self.failing.set(self.failing.get() + 1);
    }

    /// Nothing but errors for a long stretch: unplugged, or failing badly.
    pub fn gone(&self) -> bool {
        self.failing.get() > 256
    }
}

/// Small structured reads with a buffer behind them.
struct Cur<'a> {
    s: &'a Stream<'a>,
    buf: Vec<u8>,
    start: u64,
}

const CUR: usize = 256 * 1024;

impl<'a> Cur<'a> {
    fn new(s: &'a Stream<'a>) -> Self {
        Self { s, buf: Vec::new(), start: 0 }
    }

    /// `n` bytes at `at`, or `None` past the end.
    fn get(&mut self, at: u64, n: usize) -> Option<&[u8]> {
        let end = at.checked_add(n as u64)?;
        if end > self.s.len {
            return None;
        }
        if at < self.start || end > self.start + self.buf.len() as u64 {
            self.buf.resize(CUR.max(n), 0);
            let got = self.s.read(at, &mut self.buf);
            self.buf.truncate(got);
            self.start = at;
        }
        let from = (at - self.start) as usize;
        self.buf.get(from..from + n)
    }

    /// First position of `needle` in `[from, to)`.
    fn find(&mut self, needle: &[u8], from: u64, to: u64) -> Option<u64> {
        let to = to.min(self.s.len);
        let mut at = from;
        while at + needle.len() as u64 <= to {
            let n = (to - at).min(CUR as u64) as usize;
            let b = self.get(at, n)?;
            if let Some(i) = b.windows(needle.len()).position(|w| w == needle) {
                return Some(at + i as u64);
            }
            at += (n - needle.len() + 1) as u64;
        }
        None
    }
}

/// The file type that starts with these bytes, as an extension.
pub fn sniff(h: &[u8]) -> Option<&'static str> {
    let is = |at: usize, m: &[u8]| h.get(at..at + m.len()) == Some(m);
    Some(match h {
        _ if is(0, b"\xFF\xD8\xFF") => "jpg",
        _ if is(0, b"\x89PNG\r\n\x1a\n") => "png",
        _ if is(0, b"GIF87a") || is(0, b"GIF89a") => "gif",
        _ if is(0, b"%PDF-") => "pdf",
        _ if is(0, b"PK\x03\x04") => "zip",
        _ if is(0, b"RIFF") && is(8, b"WEBP") => "webp",
        _ if is(0, b"RIFF") && is(8, b"WAVE") => "wav",
        _ if is(0, b"RIFF") && is(8, b"AVI ") => "avi",
        _ if is(4, b"ftyp") => match h.get(8..12)? {
            b"heic" | b"heix" | b"heif" | b"mif1" | b"msf1" => "heic",
            b"avif" => "avif",
            b"qt  " => "mov",
            b"M4A " | b"M4B " => "m4a",
            _ => "mp4",
        },
        _ if is(4, b"moov") || is(4, b"mdat") || is(4, b"wide") => "mov",
        _ if is(0, b"ID3") => "mp3",
        _ if is(0, b"OggS") => "ogg",
        _ if is(0, b"fLaC") => "flac",
        _ if is(0, b"SQLite format 3\0") => "sqlite",
        _ if is(0, b"7z\xBC\xAF\x27\x1C") => "7z",
        _ if is(0, b"Rar!\x1a\x07") => "rar",
        _ if is(0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") => "ole",
        _ if is(0, b"II*\0") || is(0, b"MM\0*") => "tif",
        _ if is(0, b"BM") && h.len() >= 30 && u32le(h, 6) == 0 && [12, 40, 108, 124].contains(&u32le(h, 14)) => "bmp",
        _ => return None,
    })
}

/// What a file with this name should start with; empty when its type has no fixed start.
pub fn kinds_for(name: &str) -> &'static [&'static str] {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match ext.as_deref().unwrap_or_default() {
        "jpg" | "jpeg" => &["jpg"],
        "png" => &["png"],
        "gif" => &["gif"],
        "pdf" => &["pdf"],
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" | "jar" | "apk" => &["zip"],
        "webp" => &["webp"],
        "wav" => &["wav"],
        "avi" => &["avi"],
        "heic" | "heif" => &["heic", "mp4"],
        "mp4" | "m4v" | "mov" | "m4a" | "3gp" => &["mp4", "mov", "m4a"],
        "sqlite" => &["sqlite"],
        "7z" => &["7z"],
        "rar" => &["rar"],
        "doc" | "xls" | "ppt" | "msi" => &["ole"],
        "tif" | "tiff" | "nef" | "cr2" | "arw" | "dng" => &["tif"],
        "ogg" | "opus" => &["ogg"],
        "flac" => &["flac", "mp3"], // FLAC may carry an ID3 tag first
        "bmp" => &["bmp"],
        _ => &[],
    }
}

pub struct Hit {
    pub at: u64,
    pub len: u64,
    pub ext: &'static str,
    pub proof: Proof,
}

/// How much a file's own structure says about it being intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// Its contents were followed from start to end and fit together.
    Checked,
    /// Start and end are right, but data in between was stepped over: pieces
    /// stored out of order wouldn't show.
    Ends,
    /// It breaks off before its proper end.
    Cut,
}
use Proof::{Checked, Cut, Ends};

type Measured = Option<(u64, &'static str, Proof)>;

fn whole(len: u64, ext: &'static str) -> Measured {
    Some((len, ext, Checked))
}

fn jpeg(c: &mut Cur, at: u64) -> Measured {
    let limit = at + 200 * MB;
    let mut p = at + 2;
    let mut pixels = false;
    let cut = |p: u64| (p - at >= 16 * 1024).then_some((p - at, "jpg", Cut));
    // Header segments, each with its own length, then compressed data up to the next marker.
    loop {
        if p > limit {
            return None;
        }
        let Some(m) = c.get(p, 4).map(|b| [b[0], b[1], b[2], b[3]]) else {
            // The end marker may be the very last two bytes.
            let end = c.get(p, 2).is_some_and(|b| b == [0xFF, 0xD9]);
            return if end && pixels { whole(p + 2 - at, "jpg") } else { None };
        };
        if m[0] != 0xFF {
            return if pixels { cut(p) } else { None };
        }
        match m[1] {
            0xFF => p += 1,
            0xD9 => return if pixels { whole(p + 2 - at, "jpg") } else { None },
            0xC0..=0xCF | 0xDA..=0xEF | 0xFE => {
                let len = u64::from(u16::from_be_bytes([m[2], m[3]]));
                if len < 2 {
                    return if pixels { cut(p) } else { None };
                }
                p += 2 + len;
                if m[1] != 0xDA {
                    continue;
                }
                pixels = true;
                // FF 00 is a literal FF and FF D0-D7 are restart points; anything else is a marker.
                loop {
                    if p > limit {
                        return None;
                    }
                    let n = (c.s.len.saturating_sub(p)).min(64 * 1024) as usize;
                    if n < 2 {
                        return None;
                    }
                    let b = c.get(p, n)?;
                    let next = b.windows(2).position(|w| w[0] == 0xFF && !matches!(w[1], 0 | 0xD0..=0xD7 | 0xFF));
                    // Long zero stretches never occur in real image data: erased space.
                    if let Some(z) = b.windows(512).step_by(512).position(|w| w.iter().all(|&x| x == 0)) {
                        if next.is_none_or(|i| i > z * 512) {
                            return cut(p + (z * 512) as u64);
                        }
                    }
                    match next {
                        Some(i) => {
                            p += i as u64;
                            break;
                        }
                        None => p += (n - 1) as u64,
                    }
                }
            }
            _ => return if pixels { cut(p) } else { None },
        }
    }
}

fn png(c: &mut Cur, at: u64) -> Measured {
    let mut p = at + 8;
    let mut data = false;
    for i in 0..1_000_000 {
        let b = c.get(p, 8)?;
        let (len, kind) = (u64::from(u32be(b, 0)), [b[4], b[5], b[6], b[7]]);
        if !kind.iter().all(u8::is_ascii_alphabetic) || len > 512 * MB || (i == 0) != (&kind == b"IHDR") {
            return None;
        }
        // Each chunk carries a checksum of its name and data.
        let (mut crc, mut q, end) = (!0, p + 4, p + 8 + len);
        while q < end {
            let n = (end - q).min(CUR as u64) as usize;
            crc = crc_add(crc, c.get(q, n)?);
            q += n as u64;
        }
        if u32be(c.get(end, 4)?, 0) != !crc {
            return None;
        }
        p += 12 + len;
        data |= &kind == b"IDAT";
        if &kind == b"IEND" {
            return if data && p <= c.s.len { whole(p - at, "png") } else { None };
        }
    }
    None
}

fn gif(c: &mut Cur, at: u64) -> Measured {
    let table = |flags: u8| if flags & 0x80 != 0 { 3u64 << ((flags & 7) + 1) } else { 0 };
    let mut p = at + 13 + table(c.get(at, 13)?[10]);
    let mut frames = false;
    while p < at + 512 * MB {
        match c.get(p, 1)?[0] {
            0x3B => return if frames { whole(p + 1 - at, "gif") } else { None },
            0x21 => p += 2,
            0x2C => {
                p += 11 + table(c.get(p, 10)?[9]);
                frames = true;
            }
            _ => return None,
        }
        loop {
            let n = c.get(p, 1)?[0];
            p += 1 + u64::from(n);
            if n == 0 {
                break;
            }
        }
    }
    None
}

fn pdf(c: &mut Cur, at: u64) -> Measured {
    let limit = at + 2 * GB;
    let head = c.get(at, 1024.min((c.s.len - at) as usize))?;
    // Linearized PDFs state their full length up front.
    if head.windows(11).any(|w| w == b"/Linearized") {
        let len = head.windows(3).position(|w| w == b"/L ").and_then(|i| {
            let digits: String = head[i + 3..]
                .iter()
                .skip_while(|b| **b == b' ')
                .take_while(|b| b.is_ascii_digit())
                .map(|&b| b as char)
                .collect();
            digits.parse::<u64>().ok()
        });
        if let Some(len) = len.filter(|&n| n > 1024 && n < 2 * GB) {
            let tail = len.saturating_sub(1024);
            if c.find(b"%%EOF", at + tail, at + len + 2).is_some() {
                return Some((len, "pdf", Ends));
            }
        }
    }
    let mut end = c.find(b"%%EOF", at, limit)? + 5;
    // A new "%PDF-" before the end means this one was cut off by another.
    if c.find(b"%PDF-", at + 5, end).is_some() {
        return None;
    }
    loop {
        // Edits append more objects and another end marker.
        let n = 64.min(c.s.len.saturating_sub(end)) as usize;
        let tail = c.get(end, n)?;
        let line = tail.iter().take_while(|b| matches!(b, b'\r' | b'\n' | b' ')).count();
        let more = tail[line..].first().is_some_and(u8::is_ascii_digit) && tail[line..].windows(4).any(|w| w == b" obj")
            || tail[line..].starts_with(b"xref");
        let next = if more { c.find(b"%%EOF", end, limit) } else { None };
        match next {
            Some(e) => end = e + 5,
            None => return Some((end + line.min(2) as u64 - at, "pdf", Ends)),
        }
    }
}

fn riff(c: &mut Cur, at: u64, ext: &'static str) -> Measured {
    let len = u64::from(u32le(c.get(at, 12)?, 4)) + 8;
    // The first chunk must have a plausible name too.
    let chunk = c.get(at + 12, 4)?;
    let ok = chunk.iter().all(|b| b.is_ascii_graphic() || *b == b' ');
    (ok && len > 44 && at + len <= c.s.len).then_some((len, ext, Ends))
}

fn mp4(c: &mut Cur, at: u64, ext: &'static str) -> Measured {
    const BOXES: [&[u8; 4]; 17] = [
        b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"meta", b"uuid", b"moof", b"mfra", b"sidx",
        b"styp", b"udta", b"pnot", b"PICT", b"idat", b"pdin",
    ];
    let (mut p, mut index, mut data) = (at, false, false);
    while p < at + 256 * GB {
        let Some(b) = c.get(p, 16) else { break };
        let kind = [b[4], b[5], b[6], b[7]];
        let len = match u32be(b, 0) {
            1 => u64be(b, 8),
            n => n.into(),
        };
        if !BOXES.contains(&&kind) || len < 8 || (p > at && &kind == b"ftyp") {
            break;
        }
        index |= [b"moov", b"meta"].contains(&&kind);
        data |= &kind == b"mdat";
        p = p.checked_add(len)?;
        if p > c.s.len {
            return None;
        }
    }
    (index && data).then_some((p - at, ext, Ends))
}

fn zip(c: &mut Cur, at: u64) -> Measured {
    let mut p = at;
    // Step over entries; search for the next header where an entry's size comes after its data.
    while p < at + 64 * GB {
        let sig = c.get(p, 4)?;
        if sig == b"PK\x01\x02" {
            break;
        }
        if sig != b"PK\x03\x04" {
            return None;
        }
        let h = c.get(p, 30)?;
        let (flags, size) = (u16le(h, 6), u32le(h, 18));
        let extra = u64::from(u16le(h, 26)) + u64::from(u16le(h, 28));
        p += 30 + extra;
        if flags & 8 != 0 && size == 0 || size == u32::MAX {
            loop {
                p = c.find(b"PK", p, p + 4 * GB)?;
                let s = c.get(p, 4)?;
                if s == b"PK\x03\x04" || s == b"PK\x01\x02" {
                    break;
                }
                p += 2;
            }
        } else {
            p += u64::from(size);
        }
    }
    let directory = p;
    let mut ext = "zip";
    for i in 0..1_000_000 {
        let h = c.get(p, 46)?;
        if &h[..4] != b"PK\x01\x02" {
            break;
        }
        let n = usize::from(u16le(h, 28));
        let len = 46 + n as u64 + u64::from(u16le(h, 30)) + u64::from(u16le(h, 32));
        let name = c.get(p + 46, n)?;
        ext = match name {
            _ if name.starts_with(b"word/") => "docx",
            _ if name.starts_with(b"xl/") => "xlsx",
            _ if name.starts_with(b"ppt/") => "pptx",
            b"AndroidManifest.xml" => "apk",
            b"META-INF/MANIFEST.MF" if ext == "zip" => "jar",
            b"META-INF/container.xml" => "epub",
            b"mimetype" if i == 0 => "odt",
            _ => ext,
        };
        p += len;
    }
    if ext == "odt" {
        // The first entry spells out which OpenDocument type it is.
        let b = c.get(at + 38, 46)?;
        if b.windows(11).any(|w| w == b"spreadsheet") {
            ext = "ods";
        } else if b.windows(12).any(|w| w == b"presentation") {
            ext = "odp";
        }
    }
    // Large archives put a 64-bit record before the usual ending.
    if c.get(p, 4)? == b"PK\x06\x06" {
        p = c.find(b"PK\x05\x06", p, p + 4096)?;
    }
    let end = c.get(p, 22)?;
    let (start, comment) = (u32le(end, 16), u64::from(u16le(end, 20)));
    let consistent = &end[..4] == b"PK\x05\x06" && (start == u32::MAX || u64::from(start) == directory - at);
    consistent.then_some((p + 22 + comment - at, ext, Ends))
}

fn sqlite(c: &mut Cur, at: u64) -> Measured {
    let h = c.get(at, 100)?;
    let page = match u16::from_be_bytes([h[16], h[17]]) {
        1 => 65536,
        n => u64::from(n),
    };
    let pages = u64::from(u32be(h, 28));
    // The page count is only trustworthy when these two counters agree.
    let ok = page >= 512 && page.is_power_of_two() && pages > 0 && u32be(h, 24) == u32be(h, 92);
    (ok && at + page * pages <= c.s.len).then_some((page * pages, "sqlite", Ends))
}

fn ogg(c: &mut Cur, at: u64) -> Measured {
    let mut p = at;
    let mut last = false;
    while let Some(h) = c.get(p, 27) {
        if &h[..5] != b"OggS\0" || (last && h[5] & 2 != 0) {
            break;
        }
        last = h[5] & 4 != 0;
        let n = usize::from(h[26]);
        let body: u64 = c.get(p + 27, n)?.iter().map(|&b| u64::from(b)).sum();
        p += 27 + n as u64 + body;
    }
    (p - at > 4096 && p <= c.s.len).then_some((p - at, "ogg", if last { Checked } else { Cut }))
}

fn mp3(c: &mut Cur, at: u64) -> Measured {
    const V1: [u64; 15] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
    const V2: [u64; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    let h = c.get(at, 10)?;
    if h[6..10].iter().any(|b| b & 0x80 != 0) {
        return None;
    }
    let mut p = at + 10 + h[6..10].iter().fold(0, |n, &b| n << 7 | u64::from(b));
    let mut frames = 0;
    while let Some(h) = c.get(p, 4) {
        if h[0] != 0xFF || h[1] & 0xE6 != 0xE2 {
            break; // not a layer III frame
        }
        let (version, rate, freq) = (h[1] >> 3 & 3, usize::from(h[2] >> 4), usize::from(h[2] >> 2 & 3));
        if version == 1 || rate == 0 || rate == 15 || freq == 3 {
            break;
        }
        let hz = [44100, 48000, 32000][freq] >> match version { 3 => 0, 2 => 1, _ => 2 };
        let pad = u64::from(h[2] >> 1 & 1);
        p += if version == 3 { 144_000 * V1[rate] / hz } else { 72_000 * V2[rate] / hz } + pad;
        frames += 1;
    }
    if c.get(p, 128).is_some_and(|b| b.starts_with(b"TAG")) {
        p += 128;
    }
    (frames >= 20 && p <= c.s.len).then_some((p - at, "mp3", Checked))
}

fn seven_zip(c: &mut Cur, at: u64) -> Measured {
    let h = c.get(at, 32)?;
    if crc32(&h[12..32]) != u32le(h, 8) {
        return None;
    }
    let len = 32u64.checked_add(u64le(h, 12))?.checked_add(u64le(h, 20))?;
    (len > 32 && at.checked_add(len)? <= c.s.len).then_some((len, "7z", Ends))
}

fn bmp(c: &mut Cur, at: u64) -> Measured {
    let h = c.get(at, 30)?;
    let (len, pixels) = (u64::from(u32le(h, 2)), u64::from(u32le(h, 10)));
    let ok = u16le(h, 26) == 1 && [1, 4, 8, 16, 24, 32].contains(&u16le(h, 28)) && pixels >= 26 && pixels < len;
    (ok && len < GB && at + len <= c.s.len).then_some((len, "bmp", Ends))
}

const CRC: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 != 0 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

fn crc_add(crc: u32, data: &[u8]) -> u32 {
    data.iter().fold(crc, |c, &b| CRC[usize::from(c as u8 ^ b)] ^ c >> 8)
}

fn crc32(data: &[u8]) -> u32 {
    !crc_add(!0, data)
}

fn measure(c: &mut Cur, at: u64, kind: &'static str) -> Measured {
    match kind {
        "jpg" => jpeg(c, at),
        "png" => png(c, at),
        "gif" => gif(c, at),
        "pdf" => pdf(c, at),
        "zip" => zip(c, at),
        "webp" | "wav" | "avi" => riff(c, at, kind),
        "mp4" | "mov" | "m4a" | "heic" | "avif" => mp4(c, at, kind),
        "sqlite" => sqlite(c, at),
        "ogg" => ogg(c, at),
        "mp3" => mp3(c, at),
        "7z" => seven_zip(c, at),
        "bmp" => bmp(c, at),
        // Recognised in named files only: their length can't be read from the file itself.
        _ => None,
    }
}

/// Goes through the stream looking for files that start on a multiple of `step`.
/// `progress` gets the position and returns false to stop. Errors when the drive is gone.
pub fn scan(
    stream: &Stream,
    step: u64,
    mut progress: impl FnMut(u64) -> bool,
    mut hit: impl FnMut(Hit) -> bool,
    // Called with every block that isn't the start of a file.
    mut other: impl FnMut(u64, &[u8]),
) -> Result<(), String> {
    const HEAD: usize = 64;
    let mut cur = Cur::new(stream);
    let mut buf = vec![0u8; 4 * MB as usize];
    let mut pos = 0;
    // A broken archive has a header per entry; don't measure the rest of it again each time.
    let mut zip_from = 0;
    while pos < stream.len {
        if !progress(pos) {
            return Ok(());
        }
        let got = stream.read(pos, &mut buf);
        if stream.gone() {
            return Err("The drive stopped responding. Files found so far can still be recovered if it comes back.".into());
        }
        if got == 0 {
            break;
        }
        let mut i = 0;
        let mut jump = None;
        while i < got {
            let at = pos + i as u64;
            let block = &buf[i..got.min(i + step as usize)];
            let head = &buf[i..got.min(i + HEAD)];
            i += step as usize;
            let Some(kind) = sniff(head) else {
                other(at, block);
                continue;
            };
            if kind == "zip" && at < zip_from {
                continue;
            }
            match measure(&mut cur, at, kind) {
                Some((len, ext, proof)) => {
                    // A file within one block can't be in pieces.
                    let proof = if proof == Ends && len <= step { Checked } else { proof };
                    if !hit(Hit { at, len, ext, proof }) {
                        return Ok(());
                    }
                    let next = (at + len).next_multiple_of(step);
                    if next >= pos + got as u64 {
                        jump = Some(next);
                        break;
                    }
                    i = (next - pos) as usize;
                }
                None if kind == "zip" => zip_from = at + 64 * MB,
                None => {}
            }
        }
        // `got` is a multiple of `step` except at the very end.
        pos = jump.unwrap_or(pos + got as u64);
    }
    progress(stream.len);
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn jpeg_bytes(body: usize) -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 4, 1, 1, 0xFF, 0xDA, 0, 2];
        v.extend((0..body).map(|i| (i % 250) as u8 + 1));
        v.extend([0xFF, 0x00, 0xFF, 0xD3, 7, 0xFF, 0xD9]);
        v
    }

    pub fn png_bytes(body: usize) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        for (kind, len) in [(b"IHDR", 13), (b"IDAT", body), (b"IEND", 0)] {
            v.extend((len as u32).to_be_bytes());
            let mut chunk = kind.to_vec();
            chunk.resize(4 + len, 7);
            v.extend(&chunk);
            v.extend(crc32(&chunk).to_be_bytes());
        }
        v
    }

    fn found(bytes: Vec<u8>, ranges: &[(u64, u64)], step: u64) -> Vec<(u64, u64, &'static str, Proof)> {
        let src = Source::from_bytes(bytes);
        let s = Stream::new(&src, ranges);
        let mut out = Vec::new();
        scan(&s, step, |_| true, |h| {
            out.push((h.at, h.len, h.ext, h.proof));
            true
        }, |_, _| {})
        .unwrap();
        out
    }

    #[test]
    fn finds_whole_files_with_exact_lengths() {
        let (jpg, png) = (jpeg_bytes(5000), png_bytes(9000));
        let mut disk = vec![0u8; 100 * 512];
        disk[1024..1024 + jpg.len()].copy_from_slice(&jpg);
        disk[20 * 512..20 * 512 + png.len()].copy_from_slice(&png);
        let len = disk.len() as u64;
        assert_eq!(
            found(disk, &[(0, len)], 512),
            vec![(1024, jpg.len() as u64, "jpg", Checked), (20 * 512, png.len() as u64, "png", Checked)]
        );
    }

    #[test]
    fn joins_a_file_split_around_used_space() {
        let png = png_bytes(6000);
        let mut disk = vec![0xAAu8; 40 * 1024];
        disk[4096..8192].copy_from_slice(&png[..4096]);
        disk[20480..20480 + png.len() - 4096].copy_from_slice(&png[4096..]);
        let ranges = [(4096, 4096), (20480, 8192)];
        let hits = found(disk.clone(), &ranges, 4096);
        assert_eq!(hits, vec![(0, png.len() as u64, "png", Checked)]);
        let src = Source::from_bytes(disk);
        let pieces = Stream::new(&src, &ranges).extents(0, png.len() as u64);
        assert_eq!(pieces, vec![(4096, 4096), (20480, png.len() as u64 - 4096)]);
    }

    #[test]
    fn a_photo_that_runs_into_erased_space_is_marked_incomplete() {
        let mut disk = jpeg_bytes(40_000);
        disk[30_000..].fill(0);
        disk.resize(64 * 1024, 0);
        let len = disk.len() as u64;
        let hits = found(disk, &[(0, len)], 512);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].3 == Cut && hits[0].1 >= 29_000 && hits[0].1 <= 30_600);
    }

    #[test]
    fn damaged_headers_never_panic() {
        // Every type's start followed by hostile bytes.
        let heads: [&[u8]; 14] = [
            b"\xFF\xD8\xFF\xE0", b"\x89PNG\r\n\x1a\n", b"GIF89a", b"%PDF-1.4 /Linearized /L 99999999999999999999", b"PK\x03\x04",
            b"RIFF\xff\xff\xff\xffWEBP", b"RIFF\0\0\0\0WAVE", b"\0\0\0\x01ftypisom\xff\xff\xff\xff\xff\xff\xff\xff",
            b"ID3\x04\0\0\x7f\x7f\x7f\x7f", b"OggS\0", b"SQLite format 3\0", b"7z\xBC\xAF\x27\x1C", b"BM\xff\xff\xff\xff\0\0\0\0\x36\0\0\0\x28\0\0\0", b"\0\0\0\x08ftypheic",
        ];
        for fill in [0u8, 0x20, 0xFF] {
            for head in heads {
                for size in [head.len(), 600, 5000] {
                    let mut disk = vec![fill; size];
                    disk[..head.len()].copy_from_slice(head);
                    let len = size as u64;
                    found(disk, &[(0, len)], 512);
                }
            }
        }
    }

    #[test]
    fn crc_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
