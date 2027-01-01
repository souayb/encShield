//! Whole scans over small images built in memory, and over real ones when
//! `RECOVERY_IMAGES` names a folder of them (see `scan_real_images`).

use super::carve::tests::{jpeg_bytes, png_bytes};
use super::*;
use std::io::Write;
use std::time::Duration;

fn scan(image: &[u8], deep: bool) -> (Recovery, Status, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("card.img");
    std::fs::File::create(&path).unwrap().write_all(image).unwrap();
    let r = Recovery::default();
    r.start(Target::Image { path: path.to_string_lossy().into() }, deep).unwrap();
    let s = wait(&r);
    (r, s, dir)
}

fn wait(r: &Recovery) -> Status {
    loop {
        let s = r.status(0, 0);
        if matches!(s.phase, Phase::Done | Phase::Failed | Phase::Stopped) {
            return s;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

const CLUSTER: usize = 512;

/// A 4 MB FAT16 volume with an empty root folder.
struct Card {
    bytes: Vec<u8>,
    root: usize,
    data: usize,
    entries: usize,
}

impl Card {
    fn new() -> Self {
        let mut b = vec![0u8; 8192 * 512];
        b[..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        b[11..13].copy_from_slice(&512u16.to_le_bytes());
        b[13] = 1;
        b[14] = 1;
        b[16] = 2;
        b[17..19].copy_from_slice(&512u16.to_le_bytes());
        b[19..21].copy_from_slice(&8192u16.to_le_bytes());
        b[21] = 0xF8;
        b[22..24].copy_from_slice(&32u16.to_le_bytes());
        b[54..59].copy_from_slice(b"FAT16");
        b[510..512].copy_from_slice(&[0x55, 0xAA]);
        b[512..516].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);
        Self { bytes: b, root: 65 * 512, data: 97 * 512, entries: 0 }
    }
    fn put(&mut self, cluster: usize, data: &[u8]) {
        let at = self.data + (cluster - 2) * CLUSTER;
        self.bytes[at..at + data.len()].copy_from_slice(data);
    }
    fn mark_used(&mut self, cluster: usize) {
        self.bytes[512 + cluster * 2..][..2].copy_from_slice(&[0xFF, 0xFF]);
    }
    fn deleted(&mut self, name: &[u8; 11], cluster: usize, size: usize) {
        let at = self.root + self.entries * 32;
        self.entries += 1;
        let e = &mut self.bytes[at..at + 32];
        e[..11].copy_from_slice(name);
        e[0] = 0xE5;
        e[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
        e[28..32].copy_from_slice(&(size as u32).to_le_bytes());
    }
}

#[test]
fn deleted_files_come_back_with_their_names_and_exact_bytes() {
    let (photo, stray) = (jpeg_bytes(3000), png_bytes(2000));
    let mut card = Card::new();
    card.put(10, &photo);
    card.deleted(b"HOLIDAY JPG", 10, photo.len());
    // No directory entry any more: only the search can find it.
    card.put(100, &stray);
    // Reused since: must not be offered.
    card.put(200, b"something else entirely");
    card.deleted(b"GONE    JPG", 200, 900);

    let (r, quick, _d) = scan(&card.bytes, false);
    assert_eq!(quick.phase, Phase::Done);
    assert_eq!(quick.file_system.as_deref(), Some("FAT16"));
    assert_eq!(quick.files.len(), 2);
    // FAT doesn't say where a file continues, so only the deep scan can vouch for it.
    assert_eq!(quick.files.iter().find(|f| f.name == "_OLIDAY.JPG").unwrap().condition, Condition::Unknown);
    drop(r);

    let (r, s, _d) = scan(&card.bytes, true);
    let by_name = |n: &str| s.files.iter().find(|f| f.name == n).unwrap();
    assert_eq!(by_name("_OLIDAY.JPG").condition, Condition::Good);
    assert_eq!(by_name("_ONE.JPG").condition, Condition::Lost);
    let carved: Vec<_> = s.files.iter().filter(|f| f.carved).collect();
    assert_eq!(carved.len(), 1, "a file already listed by name isn't listed again");
    assert_eq!(carved[0].size_bytes, stray.len() as u64);

    let out = tempfile::tempdir().unwrap();
    let ids: Vec<usize> = s.files.iter().map(|f| f.id).collect();
    let report = r.save(&ids, out.path().to_str().unwrap(), true).unwrap();
    assert_eq!((report.saved, report.failed.len()), (2, 0));
    let folder = Path::new(&report.folder);
    assert_eq!(std::fs::read(folder.join("_OLIDAY.JPG")).unwrap(), photo);
    assert_eq!(std::fs::read(folder.join(&carved[0].name)).unwrap(), stray);
    assert!(matches!(r.preview(by_name("_OLIDAY.JPG").id).unwrap(), Preview::Image { data_url } if data_url.starts_with("data:image/jpeg;base64,/9j/")));
    // A second save goes to its own folder.
    let again = r.save(&ids, out.path().to_str().unwrap(), true).unwrap();
    assert_ne!(again.folder, report.folder);
}

#[test]
fn a_file_split_around_used_space_is_rejoined_but_not_promised() {
    let photo = jpeg_bytes(1500);
    let mut card = Card::new();
    card.put(10, &photo[..1024]);
    card.put(12, b"in use");
    card.mark_used(12);
    card.put(13, &photo[1024..]);
    card.deleted(b"SPLIT   JPG", 10, photo.len());
    let (r, s, _d) = scan(&card.bytes, false);
    assert_eq!(s.files[0].condition, Condition::Unknown);
    let out = tempfile::tempdir().unwrap();
    let report = r.save(&[0], out.path().to_str().unwrap(), false).unwrap();
    assert_eq!(std::fs::read(Path::new(&report.folder).join("_PLIT.JPG")).unwrap(), photo);
}

#[test]
fn names_survive_a_quick_format() {
    let photo = jpeg_bytes(3000);
    let mut card = Card::new();
    card.put(10, &photo);
    // An old folder block in unused space that still lists the file as present.
    let mut entry = [0u8; 32];
    entry[..11].copy_from_slice(b"BEACH   JPG");
    entry[26] = 10;
    entry[28..32].copy_from_slice(&(photo.len() as u32).to_le_bytes());
    card.put(300, &entry);
    let (_r, s, _d) = scan(&card.bytes, true);
    assert_eq!(s.files.len(), 1);
    assert_eq!((s.files[0].name.as_str(), s.files[0].carved), ("BEACH.JPG", false));
    assert_eq!(s.files[0].condition, Condition::Good);
}

#[test]
fn an_unknown_file_system_is_searched_whole_and_says_so() {
    let photo = jpeg_bytes(3000);
    let mut image = vec![0x11u8; 1 << 20];
    image[512 * 9..512 * 9 + photo.len()].copy_from_slice(&photo);
    let (_r, s, _d) = scan(&image, true);
    assert_eq!(s.files.len(), 1);
    assert!(s.notes[0].contains("never deleted"));
}

#[test]
fn corrupted_volumes_never_crash_the_scan() {
    let mut card = Card::new();
    card.put(10, &jpeg_bytes(3000));
    card.deleted(b"HOLIDAY JPG", 10, 3019);
    // A cheap deterministic generator is enough to hit every header field.
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    for _ in 0..150 {
        let mut b = card.bytes.clone();
        for _ in 0..12 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let at = match seed % 3 {
                0 => seed as usize / 7 % 64,
                1 => 512 + seed as usize / 7 % 400,
                _ => card.root + seed as usize / 7 % 64,
            };
            b[at] = (seed >> 40) as u8;
        }
        let (_r, s, _d) = scan(&b, true);
        assert!(!s.error.as_deref().unwrap_or("").contains("unexpected problem"));
    }
}

#[test]
fn claimed_space_is_cut_out() {
    assert_eq!(
        subtract(&[(0, 100), (200, 50)], vec![(10, 10), (90, 120), (240, 10)]),
        vec![(0, 10), (20, 70), (210, 30)]
    );
    assert_eq!(subtract(&[(0, 10)], vec![]), vec![(0, 10)]);
}

#[test]
fn base64_pads() {
    assert_eq!(base64(b"a"), "YQ==");
    assert_eq!(base64(b"ab"), "YWI=");
    assert_eq!(base64(b"abc"), "YWJj");
}

/// For images made by real systems. For each `x.img` in `RECOVERY_IMAGES`, everything is
/// recovered into `x.out`, and the found files are printed for comparison with the originals.
#[test]
#[ignore = "needs disk images; set RECOVERY_IMAGES"]
fn scan_real_images() {
    let dir = PathBuf::from(std::env::var("RECOVERY_IMAGES").expect("RECOVERY_IMAGES"));
    for e in std::fs::read_dir(&dir).unwrap() {
        let path = e.unwrap().path();
        if path.extension().is_none_or(|x| x != "img") {
            continue;
        }
        let r = Recovery::default();
        let started = std::time::Instant::now();
        r.start(Target::Image { path: path.to_string_lossy().into() }, true).unwrap();
        let s = wait(&r);
        println!("== {} {:?} {:?} {:?} {:?}", path.display(), s.phase, s.file_system, s.error, started.elapsed());
        s.notes.iter().for_each(|n| println!("   note: {n}"));
        for f in &s.files {
            println!("   {:?} carved={} {:?}/{} {}", f.condition, f.carved, f.folder, f.name, f.size_bytes);
        }
        let out = path.with_extension("out");
        let _ = std::fs::remove_dir_all(&out);
        std::fs::create_dir(&out).unwrap();
        let ids: Vec<usize> = s.files.iter().map(|f| f.id).collect();
        match r.save(&ids, out.to_str().unwrap(), true) {
            Ok(rep) => println!("   saved {} failed {:?}", rep.saved, rep.failed),
            Err(e) => println!("   save: {e}"),
        }
    }
}

/// Scans an attached drive (`RECOVERY_DEVICE`, as `volumes::list` names it) while it is mounted,
/// and checks that saving onto that same drive is refused.
#[test]
#[ignore = "needs a mounted drive; set RECOVERY_DEVICE"]
fn scan_real_device() {
    let id = std::env::var("RECOVERY_DEVICE").expect("RECOVERY_DEVICE");
    let volume = volumes::list().unwrap().into_iter().find(|v| v.id == id).expect("not listed");
    println!("{volume:?}");
    let r = Recovery::default();
    r.start(Target::Volume { id }, true).unwrap();
    let s = wait(&r);
    println!("{:?} {:?} {:?} found {}", s.phase, s.file_system, s.error, s.found);
    assert_eq!(s.phase, Phase::Done);
    let same = r.save(&[0], volume.mount_point.as_deref().expect("not mounted"), true);
    assert!(same.unwrap_err().contains("different drive"));
    let out = tempfile::tempdir().unwrap();
    let ids: Vec<usize> = (0..s.files.len()).collect();
    println!("{:?}", r.save(&ids, out.path().to_str().unwrap(), true).unwrap());
}
