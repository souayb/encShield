//! Where a program on macOS came from, the counterpart of Windows'
//! Mark-of-the-Web: the `com.apple.quarantine` attribute (set by the app that
//! downloaded it, read by Gatekeeper) and `kMDItemWhereFroms` (the download
//! URL and the page it was started from). A program inside an `.app` usually
//! carries these on the bundle rather than the executable, so both are read.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

use super::{code_signature, enclosing_app, iso_utc, run, PROBE_TIMEOUT};
use crate::threat::{FileFacts, InstalledProgram};

/// Matches the Windows "Internet" zone, so the UI and summary treat a
/// quarantined (downloaded) file the same way on both platforms.
const ZONE_INTERNET: i64 = 3;

pub fn file_facts(path: &Path) -> FileFacts {
    let Ok(meta) = std::fs::metadata(path) else {
        return FileFacts::default();
    };
    let mut facts = FileFacts {
        exists: true,
        size_bytes: meta.len(),
        created_utc: meta.created().ok().and_then(iso_utc),
        modified_utc: meta.modified().ok().and_then(iso_utc),
        sha256: sha256(path),
        ..Default::default()
    };

    let text = path.to_string_lossy().to_string();
    let signature = code_signature(&text);
    facts.signature_status = Some(signature.status);
    facts.signer = signature.signer.clone();

    let app = enclosing_app(path);
    let candidates: Vec<&Path> = std::iter::once(path).chain(app).collect();

    if let Some(q) = candidates
        .iter()
        .find_map(|p| read_xattr(p, "com.apple.quarantine"))
    {
        let q = String::from_utf8_lossy(&q).to_string();
        facts.zone_id = Some(ZONE_INTERNET);
        facts.download_agent = parse_quarantine_agent(&q);
    }
    if let Some(urls) = candidates
        .iter()
        .find_map(|p| read_xattr(p, "com.apple.metadata:kMDItemWhereFroms"))
        .and_then(|b| parse_where_froms(&b))
    {
        let mut urls = urls.into_iter();
        facts.host_url = urls.next();
        facts.referrer_url = urls.next();
    }

    if let Some(app) = app {
        if let Ok(value) = plist::Value::from_file(app.join("Contents/Info.plist")) {
            let field = |k: &str| {
                value
                    .as_dictionary()
                    .and_then(|d| d.get(k))
                    .and_then(|v| v.as_string())
                    .map(str::to_string)
            };
            let name = field("CFBundleDisplayName").or_else(|| field("CFBundleName"));
            facts.product_name = name.clone();
            facts.file_description =
                field("CFBundleShortVersionString").map(|v| format!("Version {v}"));
            facts.company_name = signature.signer.as_deref().map(publisher_name);
            facts.installed_program = Some(InstalledProgram {
                name: name.unwrap_or_else(|| {
                    app.file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default()
                }),
                publisher: facts.company_name.clone().unwrap_or_default(),
                install_location: app.to_string_lossy().to_string(),
            });
        }
    }
    facts
}

fn sha256(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buffer).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect(),
    )
}

/// `xattr -px` prints the value as hex, which works for binary plists too.
fn read_xattr(path: &Path, name: &str) -> Option<Vec<u8>> {
    let path = path.to_str()?;
    let out = run("/usr/bin/xattr", &["-px", name, path], PROBE_TIMEOUT).ok()?;
    if out.code != 0 {
        return None;
    }
    decode_hex(&out.stdout)
}

pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// `0083;6560f1a2;Google Chrome;8C7D…` → `Google Chrome`.
pub fn parse_quarantine_agent(value: &str) -> Option<String> {
    value
        .trim()
        .split(';')
        .nth(2)
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(str::to_string)
}

/// The attribute is a (usually binary) plist array: `[download URL, page URL]`.
pub fn parse_where_froms(bytes: &[u8]) -> Option<Vec<String>> {
    let value = plist::Value::from_reader(std::io::Cursor::new(bytes)).ok()?;
    let urls: Vec<String> = value
        .as_array()?
        .iter()
        .filter_map(|v| v.as_string())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    (!urls.is_empty()).then_some(urls)
}

/// `Google LLC (EQHXZ8M8AV)` → `Google LLC`.
fn publisher_name(signer: &str) -> String {
    match signer.rsplit_once(" (") {
        Some((name, team)) if team.ends_with(')') => name.to_string(),
        _ => signer.to_string(),
    }
}
