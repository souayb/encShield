//! Site names for live connections on macOS.
//!
//! Windows keeps a DNS cache any app can read; macOS doesn't expose one, so the Network page
//! only saw addresses and the watchlist (adult sites, gambling, your words) could never match.
//! This runs `tcpdump` in the background through the standard password prompt, recording only
//! DNS answers and the first packet of each HTTPS/QUIC handshake (`privacy::live::WATCH_FILTER`),
//! never page content. `privacy::live::NameLearner` turns that into address → name pairs.
//!
//! Safety of the privileged part:
//! - tcpdump drops root right after opening the interface (`-Z <you>`), so the file it writes
//!   and the process itself belong to you.
//! - A small root watchdog stops it when this app exits (even if it crashes) or when the stop
//!   file appears (the Stop button), checked every 2 seconds.
//! - Everything put into the shell command is validated first.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::privacy::live::{NameLearner, WATCH_FILTER};

#[derive(Debug, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct WatchStatus {
    pub running: bool,
    pub interface: Option<String>,
    pub started_at_ms: Option<u64>,
    pub names_learned: u64,
    pub error: Option<String>,
}

pub struct SiteWatch {
    dir: PathBuf,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    status: Arc<Mutex<WatchStatus>>,
}

fn safe(text: &str, extra: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// The privileged command: tcpdump plus its watchdog. Prints tcpdump's process ID.
pub fn build_shell(
    interface: &str,
    user: &str,
    file: &Path,
    stop_file: &Path,
    app_pid: u32,
) -> Result<String, String> {
    if !safe(interface, "._-") {
        return Err(format!("Unexpected network interface name: {interface}"));
    }
    if !safe(user, "._-") {
        return Err(format!("Unexpected user name: {user}"));
    }
    let path = file
        .to_str()
        .ok_or("The temporary folder path isn't valid text")?;
    let stop = stop_file
        .to_str()
        .ok_or("The temporary folder path isn't valid text")?;
    if !safe(path, "/._-") || !safe(stop, "/._-") {
        return Err("The temporary folder path has unusual characters; refusing to run a privileged command with it".into());
    }
    Ok(format!(
        "/usr/sbin/tcpdump -i {interface} -n -U -s {snap} -Z {user} -w '{path}' '{WATCH_FILTER}' >/dev/null 2>&1 & T=$!; \
         (while /bin/kill -0 {app_pid} 2>/dev/null && /bin/kill -0 $T 2>/dev/null && [ ! -e '{stop}' ]; do /bin/sleep 2; done; /bin/kill $T 2>/dev/null) >/dev/null 2>&1 & \
         echo $T",
        snap = crate::privacy::SNAP_LEN,
    ))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl SiteWatch {
    /// Asks for the password and starts the watcher; `on_names` receives what it learns.
    /// Blocks while the password prompt is open, so call it without holding other locks.
    pub fn start(
        on_names: impl Fn(Vec<(String, IpAddr)>) + Send + 'static,
    ) -> Result<SiteWatch, String> {
        let interface = crate::privacy::mac::default_interface()
            .ok_or("No active network connection to watch")?;
        let user = super::run("/usr/bin/id", &["-un"], super::PROBE_TIMEOUT)?
            .stdout
            .trim()
            .to_string();
        let dir =
            std::env::temp_dir().join(format!("desktop-analyser-sites-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| format!("Couldn't create a temporary folder: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        let file = dir.join("sites.pcap");
        let shell = build_shell(
            &interface,
            &user,
            &file,
            &dir.join("stop"),
            std::process::id(),
        )?;
        let script = format!(
            "do shell script \"{shell}\" with prompt \"EncShield wants to learn which sites your apps connect to, so the Network page can show names and your watchlist can match them. Only site names are read, never page content, and it stops when you quit the app.\" with administrator privileges"
        );
        let out = super::run(
            "/usr/bin/osascript",
            &["-e", &script],
            Duration::from_secs(300),
        )?;
        if out.code != 0 {
            let _ = fs::remove_dir_all(&dir);
            return Err(if out.stderr.contains("-128") {
                "Permission was declined, so site names stay unavailable.".into()
            } else {
                format!(
                    "Couldn't start the site-name watcher: {}",
                    out.stderr.trim()
                )
            });
        }

        // tcpdump creates its file as soon as it's capturing.
        let started = Instant::now();
        while !file.exists() {
            if started.elapsed() > Duration::from_secs(6) {
                let _ = fs::write(dir.join("stop"), b"");
                return Err("The watcher didn't start capturing. Check that the network connection is up and try again.".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        let status = Arc::new(Mutex::new(WatchStatus {
            running: true,
            interface: Some(interface),
            started_at_ms: Some(now_ms()),
            names_learned: 0,
            error: None,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let (status, stop, file) = (status.clone(), stop.clone(), file.clone());
            let stop_file = dir.join("stop");
            std::thread::spawn(move || read_loop(&file, &stop_file, &stop, &status, on_names))
        };
        Ok(SiteWatch {
            dir,
            stop,
            reader: Some(reader),
            status,
        })
    }

    pub fn status(&self) -> WatchStatus {
        self.status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn is_running(&self) -> bool {
        self.status().running
    }

    pub fn stop(&mut self) {
        let _ = fs::write(self.dir.join("stop"), b"");
        self.stop.store(true, Ordering::Release);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let _ = fs::remove_dir_all(&self.dir);
        self.status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .running = false;
    }
}

impl Drop for SiteWatch {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Reads what tcpdump appends, about once a second, until stopped or tcpdump goes away.
fn read_loop(
    file: &Path,
    stop_file: &Path,
    stop: &AtomicBool,
    status: &Mutex<WatchStatus>,
    on_names: impl Fn(Vec<(String, IpAddr)>),
) {
    let mut learner = NameLearner::default();
    let mut offset = 0u64;
    let mut idle_since = Instant::now();
    let mut buf = Vec::new();
    let set_error = |e: String| {
        let mut s = status.lock().unwrap_or_else(|p| p.into_inner());
        s.running = false;
        s.error = Some(e);
    };
    while !stop.load(Ordering::Acquire) {
        buf.clear();
        let read = File::open(file).and_then(|mut f| {
            f.seek(SeekFrom::Start(offset))?;
            f.read_to_end(&mut buf)
        });
        match read {
            Ok(n) if n > 0 => {
                offset += n as u64;
                idle_since = Instant::now();
                match learner.feed(&buf) {
                    Ok(names) if !names.is_empty() => {
                        status
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .names_learned += names.len() as u64;
                        on_names(names);
                    }
                    Ok(_) => {}
                    Err(e) => return set_error(e),
                }
            }
            Ok(_) => {
                // No new packets for a while: if the stop file appeared or the file is gone,
                // the watchdog ended tcpdump.
                if idle_since.elapsed() > Duration::from_secs(10)
                    && (stop_file.exists() || !file.exists())
                {
                    return set_error("The site-name watcher stopped.".into());
                }
            }
            Err(_) => {
                return set_error(
                    "The site-name watcher stopped (its capture file is gone).".into(),
                )
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_validated_privileged_command() {
        let shell = build_shell(
            "en0",
            "souayb",
            Path::new("/tmp/x/sites.pcap"),
            Path::new("/tmp/x/stop"),
            4242,
        )
        .unwrap();
        assert!(shell.starts_with("/usr/sbin/tcpdump -i en0 -n -U -s 1600 -Z souayb -w '/tmp/x/sites.pcap' 'udp src port 53"));
        assert!(
            shell.contains("/bin/kill -0 4242")
                && shell.contains("[ ! -e '/tmp/x/stop' ]")
                && shell.ends_with("echo $T")
        );
        assert!(
            !shell.contains('"'),
            "must embed in an AppleScript string as is"
        );
        assert!(build_shell(
            "en0; rm -rf /",
            "me",
            Path::new("/tmp/a"),
            Path::new("/tmp/b"),
            1
        )
        .is_err());
        assert!(build_shell(
            "en0",
            "me$(id)",
            Path::new("/tmp/a"),
            Path::new("/tmp/b"),
            1
        )
        .is_err());
        assert!(build_shell("en0", "me", Path::new("/tmp/a b'"), Path::new("/tmp/b"), 1).is_err());
    }
}
