//! The drives and partitions that can be scanned, including ones that aren't mounted
//! (a card the computer wants to format is exactly the one somebody needs to scan).

use serde::Serialize;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Volume {
    /// Device path; what `start` takes to scan it.
    pub id: String,
    pub name: String,
    pub file_system: String,
    pub size_bytes: u64,
    pub mount_point: Option<String>,
    pub removable: bool,
    /// Whether it's flash behind a controller that may erase deleted data by itself (TRIM).
    pub ssd: bool,
    /// Why it can't be scanned; `None` when it can.
    pub blocked: Option<String>,
}

fn blocked(file_system: &str) -> Option<String> {
    let fs = file_system.to_ascii_lowercase();
    let reason = if fs.contains("apfs") {
        "APFS isn't supported: macOS encrypts it on built-in drives and erases deleted data. Try Time Machine instead."
    } else if fs.contains("bitlocker") || fs.contains("crypto") || fs.contains("filevault") {
        "This volume is encrypted. Unlock it first, then refresh."
    } else if fs.contains("lvm2_member") || fs.contains("raid") || fs == "swap" {
        "This is part of a larger volume or swap space, not a drive with files on it."
    } else {
        return None;
    };
    Some(reason.into())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn list_macos() -> Result<Vec<Volume>, String> {
    let run = |args: &[&str]| -> Result<plist::Value, String> {
        let out = crate::macos::run("/usr/sbin/diskutil", args, TIMEOUT)?;
        plist::from_bytes(out.stdout.as_bytes()).map_err(|e| format!("diskutil: {e}"))
    };
    let list = run(&["list", "-plist"])?;
    let array = |v: &plist::Value, key: &str| -> Vec<plist::Value> {
        v.as_dictionary()
            .and_then(|d| d.get(key))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    };
    let id = |v: &plist::Value| {
        v.as_dictionary()
            .and_then(|d| d.get("DeviceIdentifier"))
            .and_then(|v| v.as_string())
            .map(str::to_string)
    };
    let mut ids = Vec::new();
    for disk in array(&list, "AllDisksAndPartitions") {
        // Volumes inside an APFS container share one block of space; the container is listed once.
        if disk
            .as_dictionary()
            .is_some_and(|d| d.contains_key("APFSPhysicalStores"))
        {
            continue;
        }
        let parts = array(&disk, "Partitions");
        if parts.is_empty() {
            ids.extend(id(&disk)); // no partition table: the filesystem fills the disk
        } else {
            ids.extend(parts.iter().filter_map(id));
        }
    }
    let mut volumes = Vec::new();
    for id in ids {
        let Ok(info) = run(&["info", "-plist", &id]) else {
            continue;
        };
        let Some(d) = info.as_dictionary() else {
            continue;
        };
        let text = |k: &str| {
            d.get(k)
                .and_then(|v| v.as_string())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let flag = |k: &str| d.get(k).and_then(|v| v.as_boolean()).unwrap_or(false);
        let content = text("Content").unwrap_or_default();
        if ["EFI", "Apple_APFS_ISC", "Apple_APFS_Recovery", "Apple_Boot"].contains(&content.as_str()) {
            continue;
        }
        let file_system = text("FilesystemUserVisibleName")
            .or_else(|| text("FilesystemName"))
            .map(|s| s.replace("Apple_APFS", "APFS"))
            .unwrap_or_else(|| if content == "Apple_APFS" { "APFS".into() } else if content.is_empty() { "Unknown".into() } else { content });
        volumes.push(Volume {
            id: format!("/dev/r{id}"),
            name: text("VolumeName").or_else(|| text("MediaName")).unwrap_or_else(|| {
                if flag("Internal") { "Built-in drive".into() } else { id }
            }),
            size_bytes: d
                .get("Size")
                .or_else(|| d.get("TotalSize"))
                .and_then(|v| v.as_unsigned_integer())
                .unwrap_or(0),
            mount_point: text("MountPoint"),
            removable: flag("RemovableMediaOrExternalDevice") || !flag("Internal"),
            ssd: flag("SolidState"),
            blocked: blocked(&file_system),
            file_system,
        });
    }
    Ok(volumes)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn list_linux() -> Result<Vec<Volume>, String> {
    let out = crate::macos::run(
        "lsblk",
        &["-J", "-b", "-o", "PATH,TYPE,FSTYPE,LABEL,MODEL,SIZE,MOUNTPOINT,RM,HOTPLUG,ROTA"],
        TIMEOUT,
    )?;
    parse_lsblk(&out.stdout)
}

/// `lsblk -J` nests partitions under disks and LUKS/LVM volumes under partitions; the leaves hold files.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_lsblk(json: &str) -> Result<Vec<Volume>, String> {
    fn walk(node: &serde_json::Value, parent: &str, hot: bool, out: &mut Vec<Volume>) {
        let text = |k: &str| node[k].as_str().map(str::trim).filter(|s| !s.is_empty());
        // Older lsblk prints numbers and flags as strings.
        let flag = |k: &str| node[k].as_bool().unwrap_or_else(|| node[k].as_str() == Some("1"));
        let model = text("model").unwrap_or(parent);
        let hot = hot || flag("rm") || flag("hotplug");
        let children = node["children"].as_array().filter(|c| !c.is_empty());
        if let Some(children) = children {
            children.iter().for_each(|c| walk(c, model, hot, out));
            return;
        }
        let kind = text("type").unwrap_or_default();
        let size = node["size"]
            .as_u64()
            .or_else(|| node["size"].as_str()?.parse().ok())
            .unwrap_or(0);
        let Some(path) = text("path") else { return };
        let fs = text("fstype").unwrap_or("Unknown");
        if kind == "rom" || size == 0 || fs == "squashfs" || path.starts_with("/dev/zram") {
            return;
        }
        out.push(Volume {
            id: path.into(),
            name: text("label").unwrap_or(if model.is_empty() { path } else { model }).into(),
            file_system: fs.into(),
            size_bytes: size,
            mount_point: text("mountpoint").map(Into::into),
            removable: hot,
            ssd: !flag("rota") && !hot,
            blocked: blocked(fs),
        });
    }
    let root: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("Couldn't list drives (lsblk): {e}"))?;
    let mut out = Vec::new();
    for node in root["blockdevices"].as_array().into_iter().flatten() {
        walk(node, "", false, &mut out);
    }
    Ok(out)
}

const WINDOWS_SCRIPT: &str = r#"
$rows = foreach ($v in Get-Volume) {
  if (-not $v.DriveLetter) { continue }
  if ($v.DriveType -eq 'CD-ROM' -or $v.DriveType -eq 'Network') { continue }
  $p = Get-Partition -DriveLetter $v.DriveLetter
  $media = ''; $bus = ''
  if ($p) {
    $d = Get-PhysicalDisk | Where-Object { $_.DeviceId -eq [string]$p.DiskNumber } | Select-Object -First 1
    $media = [string]$d.MediaType; $bus = [string]$d.BusType
  }
  $size = if ($p.Size) { $p.Size } else { $v.Size }
  [pscustomobject]@{ letter = [string]$v.DriveLetter; label = [string]$v.FileSystemLabel; fs = [string]$v.FileSystemType; size = [uint64]$size; type = [string]$v.DriveType; media = $media; bus = $bus }
}
ConvertTo-Json -Compress -InputObject @($rows)
"#;

fn list_windows() -> Result<Vec<Volume>, String> {
    parse_windows(&crate::powershell::run_script(WINDOWS_SCRIPT, &[], TIMEOUT)?)
}

fn parse_windows(json: &str) -> Result<Vec<Volume>, String> {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(json.trim()).map_err(|e| format!("Couldn't list drives: {e}"))?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let text = |k: &str| r[k].as_str().unwrap_or_default();
            let letter = text("letter").chars().next().filter(char::is_ascii_alphabetic)?;
            let fs = match text("fs") {
                "" | "Unknown" => "Unknown",
                fs => fs,
            };
            Some(Volume {
                id: format!(r"\\.\{letter}:"),
                name: match text("label") {
                    "" => format!("Drive {letter}:"),
                    label => label.into(),
                },
                file_system: fs.into(),
                size_bytes: r["size"].as_u64().unwrap_or(0),
                mount_point: Some(format!(r"{letter}:\")),
                removable: text("type") == "Removable" || text("bus") == "USB",
                ssd: text("media") == "SSD",
                blocked: blocked(fs),
            })
        })
        .collect())
}

pub fn list() -> Result<Vec<Volume>, String> {
    let mut volumes = match std::env::consts::OS {
        "macos" => list_macos()?,
        "windows" => list_windows()?,
        _ => list_linux()?,
    };
    // Cards and sticks first: they are both the likeliest and the most recoverable.
    volumes.sort_by_key(|v| (v.blocked.is_some(), !v.removable));
    Ok(volumes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsblk_lists_leaves_with_their_disk_name() {
        let json = r#"{"blockdevices":[
          {"path":"/dev/sda","type":"disk","fstype":null,"label":null,"model":"SanDisk Ultra","size":32000000000,"mountpoint":null,"rm":true,"hotplug":true,"rota":true,
           "children":[{"path":"/dev/sda1","type":"part","fstype":"exfat","label":null,"model":null,"size":31999000000,"mountpoint":"/media/x","rm":true,"hotplug":true,"rota":true}]},
          {"path":"/dev/nvme0n1","type":"disk","model":"Samsung","size":"100","rm":"0","hotplug":"0","rota":"0",
           "children":[{"path":"/dev/nvme0n1p1","type":"part","fstype":"crypto_LUKS","size":"100","rm":"0","hotplug":"0","rota":"0"}]},
          {"path":"/dev/sr0","type":"rom","size":1000}]}"#;
        let v = parse_lsblk(json).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].id.as_str(), v[0].name.as_str()), ("/dev/sda1", "SanDisk Ultra"));
        assert!(v[0].removable && !v[0].ssd && v[0].blocked.is_none());
        assert!(v[1].ssd && v[1].size_bytes == 100 && v[1].blocked.is_some());
    }

    #[test]
    fn windows_volumes_become_device_paths() {
        let v = parse_windows(r#"[{"letter":"E","label":"","fs":"FAT32","size":1000,"type":"Removable","media":"Unspecified","bus":"USB"},{"letter":"x\\y","label":"","fs":"NTFS","size":1}]"#).unwrap();
        assert_eq!(v[0].id, r"\\.\E:");
        assert_eq!(v[0].name, "Drive E:");
        assert!(v[0].removable);
        assert_eq!(v[1].id, r"\\.\x:");
    }
}
