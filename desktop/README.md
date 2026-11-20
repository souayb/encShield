# Desktop Analyser

Cross-platform (Windows, macOS, Linux) system analyzer with a cleaner and a security checkup, built on Tauri
(Rust core + React frontend).

## Platform support

The app builds and runs on all three. Every tab works on Windows and macOS; on Linux, the tabs that aren't
implemented yet say so plainly.

| Tab | Windows | macOS | Linux |
| --- | --- | --- | --- |
| System Monitor, Disk Analyzer | ✓ | ✓ | ✓ |
| Cleaner | ✓ (full list below) | ✓ user caches (incl. browsers), logs, crash reports, Trash | `~/.cache` (`$XDG_CACHE_HOME`) |
| Security | ✓ 13 checks | ✓ 13 checks (see below) | not yet |
| Network | ✓ `netstat` + DNS cache + Authenticode | ✓ `nettop` + `codesign` (no host names: macOS has no readable DNS cache) | not yet |
| Privacy (ISP view) | ✓ `pktmon` + UAC | ✓ `tcpdump` + password prompt | ✓ `tcpdump` + polkit (`pkexec`) |
| Startup Apps | ✓ Run keys + Startup folders | ✓ LaunchAgents + LaunchDaemons (`launchctl enable/disable`) | not yet |
| Investigate & remove | ✓ | ✓ download URL/page/app (quarantine + "where from" attributes), signer, SHA-256, app bundle, launch items; stop, quarantine | stop, quarantine |

**macOS security checks:** FileVault, Gatekeeper, XProtect definition age, automatic security updates, days since the
last macOS update, System Integrity Protection, firewall and stealth mode, Remote Login (SSH), Screen Sharing,
password after sleep, automatic login, and the Guest account. All are read as a standard user with built-in tools
(`fdesetup`, `spctl`, `csrutil`, `socketfilterfw`, `system_profiler`, `defaults`, `launchctl`, `sysadminctl`) and
graded by the same scoring as Windows. Defender scans, firewall blocking and scheduled tasks are Windows features, so
those Investigate actions are hidden on macOS.


## Features

| Tab | What it does |
| --- | --- |
| **System Monitor** | Live CPU (per core), memory, swap and drive usage; host/OS/uptime; process list with filter, sort by CPU/memory/name, and **End process** (with confirmation; refuses the app itself and OS pseudo-processes). |
| **Security** | Windows security posture score (0–100) with per-check status and how-to-fix guidance: antivirus real-time protection (Defender or a third-party AV registered with Security Center), definition age, tamper protection, SmartScreen, firewall on every profile, SMBv1, Remote Desktop + NLA, BitLocker on the system drive, UAC, stored auto-logon password, Guest account, Secure Boot, and days since the last OS update. Checks that can't be read without admin rights are shown as *Unknown* and excluded from the score rather than counted as failures. |
| **Network** | Live map of **which app talks to which server**: apps on the left, servers on the right (grouped by the domain the app actually looked up, taken from the Windows DNS cache), edges colored by risk. The session is recorded, so connections that already closed stay visible (dashed). Click a node to filter the connection list. Each connection shows the publisher (Authenticode signer) and findings: **unsigned** executable, running from a **user-writable folder** (Temp, Downloads, Public, Recycle Bin), **raw-IP** connection with no DNS lookup, and **unusual remote port**. Also lists listening ports and flags those reachable from the network. |
| **Privacy** | "What can my ISP see?" Records 15–60 s of your own internet traffic (only DNS, DNS-over-TLS and HTTPS/QUIC ports) and reports what an observer on the wire can read despite HTTPS: **plaintext DNS lookups** and who answers them (your router, a public resolver, or likely the ISP), **server names (SNI)** in TLS handshakes (and which connections hide them with ECH), whether **encrypted DNS** is in use, and **where the data went** by volume. Findings come with plain-language fixes. Needs administrator rights: **macOS** runs `tcpdump` behind the standard password prompt, **Linux** runs `tcpdump` through `pkexec` (the desktop's polkit prompt; install `tcpdump` if it's missing), **Windows** runs the built-in `pktmon` behind UAC. QUIC (HTTP/3) is counted but its server names aren't decoded. |
| **Investigate & remove** | From any process (System Monitor) or connection (Network), click **Investigate**. The panel shows **where the program came from**: the download URL and the page that started the download (Mark-of-the-Web; query strings hidden by default because they often carry tokens), when it arrived, which process launched it, the installed program it belongs to, publisher/signature and SHA-256 (with a VirusTotal hash lookup). It also shows **how it restarts itself** (startup entries, scheduled tasks, services) and gives a verdict. Actions: **Stop it**, **Scan with Microsoft Defender** (Defender removes known malware itself), **Block internet access** (firewall rules, admin), disable each startup entry or scheduled task, and **Quarantine** (stop + move to a locked folder). Quarantined files are listed under Security with **Restore** and **Delete permanently**. |
| **Disk Analyzer** | Native folder picker or one-click drive scan, adjustable depth, size-sorted tree with share-of-parent bars, double-click to reveal in Explorer. |
| **Cleaner** | Temp files (user + system), Windows Update download cache, crash dumps, Windows error reports, INetCache, DirectX shader cache, Edge/Chrome/Brave/Firefox caches (every profile), and the Recycle Bin. Grouped by category with select-all. |
| **Startup Apps** | Everything launched at sign-in from the registry Run keys (user, machine, 32-bit) and Startup folders, with enable/disable toggles. |

## Layout

```
core/       desktop-core — plain Rust library, zero Tauri dependency. All real logic lives here:
              threat.rs          provenance probe, stop/quarantine/restore, Defender scan, firewall block, task disable
              system_monitor.rs  CPU/memory/disk/process sampling + process termination (sysinfo)
              disk_analyzer.rs   recursive folder-size tree scanner
              cleaner.rs         junk/cache/temp scan + safe delete (trash-based) + Recycle Bin (Shell API)
              macos/             macOS backends: security.rs (posture probe + grading), startup.rs (launchd),
                                 network.rs (nettop parser, parallel codesign), provenance.rs (quarantine/where-from xattrs)
              privacy/           ISP-visibility capture: mac.rs (tcpdump), linux.rs (tcpdump via pkexec), windows.rs (pktmon), capture_file.rs (pcap/pcapng + IP/TCP/UDP), protocols.rs (DNS, TLS ClientHello), mod.rs (analysis + findings)
              network.rs         netstat parser, IP scoping, DNS-cache + signature enrichment, suspicious-traffic heuristics
              security.rs        Windows posture probe + pure, unit-tested grading/scoring
              startup.rs         startup entry listing + enable/disable
              powershell.rs      hidden, time-limited PowerShell runner used by the Windows probes
src-tauri/  Tauri shell — thin async #[tauri::command] wrappers around desktop-core, window config, app entry point
src/        React + TypeScript frontend; src/lib/mock.ts provides fake data when run in a plain browser
```

`core` is deliberately independent of Tauri so it can be built, tested, and reasoned about without a GUI toolkit —
`src-tauri` just exposes it to the frontend. Every command runs on Tauri's blocking thread pool, so long scans
never freeze the window.

## Safety model

**Cleaner.** `clean_items` only deletes a path that, after canonicalization, lies strictly *inside* a directory
`scan_cleaner_candidates` itself identified as a junk root. A path from the frontend that doesn't match is refused,
even if the frontend has a bug — and canonicalizing first means `..` segments, junctions/symlinks pointing out of a
root, or case tricks can't slip past the check. Deletion goes through the OS Recycle Bin/trash (the `trash` crate)
rather than permanent removal. The exceptions are items already in the macOS trash and the Windows Recycle Bin
entry itself, which are permanently emptied (matching "empty trash" semantics). The UI asks for confirmation and
says explicitly when something is permanent.

**Startup apps (macOS).** Disabling runs `launchctl disable` for the item's label, the same override macOS uses for
its own Login Items switches; the plist and program are untouched. Labels are re-listed and validated (`[A-Za-z0-9._@-]`)
before use. Agents change in the user's own launchd domain; daemons go through the standard administrator password prompt.

**Startup apps (Windows).** Disabling writes the same `StartupApproved` registry value Task Manager uses; the entry and the
program are never deleted, so it's always reversible (here or in Task Manager). The frontend can only name an
entry id. The backend re-lists entries, checks that the id exists, picks the registry key from a fixed
table, and passes values to PowerShell through environment variables rather than string interpolation. Entries for
all users need the app to run as administrator.

**Network monitor (macOS).** Read-only and local: `nettop` (every process, no admin needed) every 3 s, and
`codesign` once per executable on a background thread, because verifying a large app takes seconds. Only real
modification counts as tampering; Finder metadata or legacy resource formats don't. Apple platform binaries are not
re-verified.

**Network monitor (Windows).** Read-only and local: `netstat -ano` every 3 s (only its non-localized parts are parsed), the DNS client cache every 15 s on a background thread, and `Get-AuthenticodeSignature` once per executable, with paths passed through the environment. Nothing is sent off the machine. Because it samples, calls that open and close within a few seconds can be missed. Catching every connection would need ETW tracing, which requires admin.

**Privacy capture.** Always user-initiated and time-boxed (10–60 s). Only ports 53, 853 and 443 are recorded, each packet truncated to 1600 bytes, so payloads beyond a TLS hello are never stored. The privileged command is built only from validated values (interface name, a folder this app just created); on Windows the elevated script is passed as an encoded command rather than a file, so there is nothing on disk to swap. The capture lives in a private temp folder that is deleted on every exit path as soon as it's parsed; only aggregate counts are returned to the UI and nothing leaves the machine. If a VPN is the default route, the report says the capture shows traffic inside the tunnel.

**Investigate & remove.** Every destructive action re-validates the path in Rust and refuses anything under `%SystemRoot%` (on macOS/Linux: `/System`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/lib`, …) and the app itself. Quarantine is a move, not a delete: the file goes to `%LOCALAPPDATA%DesktopAnalyseruarantine\`\ as\ \`\<id\>\.quarantine\`\ \(not\ executable\)\ with\ a\ JSON\ manifest\,\ so\ it\ can\ be\ restored\ to\ its\ original\ path\.\ Only\ \*Delete\ permanently\*\ removes\ it\.\ A\ scheduled\ task\ can\ only\ be\ disabled\ if\ the\ probe\ confirms\ it\ launches\ that\ program\.\ Paths\ and\ task\ names\ reach\ PowerShell\ through\ environment\ variables\,\ never\ string\ interpolation\.\
\
\*\*Security\ probe\.\*\*\ Read-only. One PowerShell script (no window, 45 s timeout) gathers facts; grading happens in
Rust (`security::evaluate`), which is unit-tested independently of Windows.

## Installing (end users)

`npm run tauri build` produces one self-contained installer per format: `Desktop Analyser_<version>_x64-setup.exe`
(NSIS, per-user, no admin needed for the app itself) and an `.msi`. Each one bundles the app *and* the WebView2
runtime's offline installer (`webviewInstallMode: offlineInstaller`). On a PC that doesn't already have WebView2,
it's installed silently in the same run with no download, which works on machines with no internet or behind
corporate proxies. Rust, Node and the C++ Build Tools are build-time only and are never needed by users.

The offline runtime makes the installer about 130 MB larger. Windows 11 and updated Windows 10 already ship
WebView2, so if you only target those, switch to `{ "type": "embedBootstrapper" }` (adds about 2 MB and downloads
the runtime only when it's missing).

On **macOS**, the build produces `Desktop Analyser_<version>_universal.dmg` (Apple Silicon + Intel). It isn't
signed or notarized yet, so the first launch needs right-click > **Open** (or `xattr -dr com.apple.quarantine
"/Applications/Desktop Analyser.app"`). On **Linux**, it produces a `.deb`, an `.rpm` and a portable `.AppImage`; the
packages recommend `tcpdump` for the Privacy tab, and WebKitGTK comes from the distribution.

## Building on Windows (one command)

On a fresh Windows machine, this installs every build prerequisite via winget (Node.js LTS, Rust/MSVC, VS 2022
C++ Build Tools + Windows SDK), skipping anything already present, then builds the installers:

```bash
powershell -ExecutionPolicy Bypass -File scripts/setup-windows.ps1 -Build
```

## Local dev (Windows)

Prerequisites: [Rust](https://rustup.rs) (MSVC toolchain), Node.js 20+, and the
[Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with the
"Desktop development with C++" workload (MSVC + Windows SDK). WebView2 ships with Windows 10/11.

```bash
cd desktop
npm install
npm run tauri dev              # launches the app with hot reload
cargo test -p desktop-core     # core unit tests
npm run tauri build            # MSI + NSIS installers in target/release/bundle/
npm run dev                    # frontend only, in a browser: live data from this PC (read-only), or mock data
```

## Local dev (macOS)

Prerequisites: Xcode Command Line Tools (`xcode-select --install`), [Rust](https://rustup.rs) and Node.js 20+.

```bash
cd desktop
npm install
npm run tauri dev
npm run tauri build                                            # .app + .dmg for this Mac's architecture
rustup target add aarch64-apple-darwin x86_64-apple-darwin
npm run tauri build -- --target universal-apple-darwin         # universal .dmg, as CI builds it
```

## Local dev (Linux)

Prerequisites: [Rust](https://rustup.rs), Node.js 20+, and WebKitGTK 4.1 with the usual build tools. On Debian/Ubuntu
(22.04 or newer):

```bash
sudo apt install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev \
  build-essential curl wget file patchelf tcpdump
cd desktop
npm install
npm run tauri dev
npm run tauri build            # .deb, .rpm and .AppImage in target/release/bundle/
```

Fedora: `sudo dnf install webkit2gtk4.1-devel openssl-devel libappindicator-gtk3-devel librsvg2-devel libxdo-devel tcpdump`
plus `@development-tools`.

## Live browser mode

`npm run dev` serves the UI in a plain browser at http://localhost:1420. Its dev server includes a **live bridge** (`live/`) that runs the same PowerShell probes as the app (`core/scripts/*.ps1`, compiled into the Rust code with `include_str!`), so the browser shows this PC's real data without compiling anything. That matters on managed machines where security policy blocks freshly built executables.

- **Read-only.** Ending processes, cleaning, quarantine, firewall and startup changes are refused by the bridge; they only work in the desktop app, where Rust re-validates every request.
- **Local only.** It exists only under `vite` (never in a build), answers only `localhost` requests carrying a custom header, and checks Host/Origin, so other websites can't read your data through it.
- **Same logic.** Grading, flags and the netstat parser are ported to TypeScript in `live/ports.ts`. The Rust versions are authoritative and unit-tested; keep the two in step.
- The sidebar badge shows the source (live or mock) and switches between them.
- **Windows only.** The bridge runs PowerShell, so on macOS and Linux the browser falls back to mock data. Use
  `npm run tauri dev` there for real data.

Run the app as administrator to unlock the BitLocker/SMB cmdlets, all-users startup entries and system temp folders.

CI: `.github/workflows/desktop.yml` runs the core tests and clippy and builds the installers on Windows
(`windows-latest`: MSI + NSIS), macOS (`macos-latest`: universal DMG) and Linux (`ubuntu-22.04`: deb, rpm,
AppImage) for every change under `desktop/`. Each platform's installers are uploaded as a workflow artifact.

## Status

- **Frontend**: type-checks and bundles (`npm run build`); all five tabs verified in a browser against the mock.
- **Windows probes**: the security, startup-listing, startup-toggle, DNS-cache and signature PowerShell scripts were run on Windows 11
  25H2 as a standard user, invoked exactly as the Rust code does (`-EncodedCommand`). Every posture field was readable
  without elevation.
- **Rust (`core` + `src-tauri`)**: compiles, passes clippy and the core tests, and builds the universal `.dmg` on
  macOS 26 (Apple Silicon); the app launches from it. The macOS probes have a live test (`live_probes_work_on_this_mac`)
  and were checked by hand against a real Mac: security report, launchd toggle round trip, network polling (~50 ms per
  poll after the first), and download provenance. `desktop-core` also type-checks for `x86_64-unknown-linux-gnu`.
  The Windows and Linux bundles are built by CI.
