# EncShield

Cross-platform (Windows, macOS, Linux) system analyzer with a cleaner and a security checkup, built on Tauri
(Rust core + React frontend).

[![EncShield promo video — click to play (33 s)](docs/media/desktop-analyser-promo.jpg)](docs/media/desktop-analyser-promo.mp4)

*Promo video (33 s): live System Monitor, hidden-process detection, AI review of flagged network traffic, camera and mic usage.
Screens use the app's built-in demo data.*

## Platform support

The app builds and runs on all three. Every tab, including the Advanced section, works on Windows and macOS; on
Linux, the tabs that aren't implemented yet say so plainly.

| Tab | Windows | macOS | Linux |
| --- | --- | --- | --- |
| System Monitor, Disk Analyzer | ✓ | ✓ | ✓ |
| Server Monitoring | ✓ | ✓ | ✓ |
| File Recovery | ✓ needs the app run as administrator (the page offers a restart) | ✓ external drives and cards; asks for the admin password (`authopen`). Not for APFS, so not for the built-in drive | ✓ asks for the password (`pkexec`). btrfs and XFS are searched by contents only |
| Cleaner | ✓ (full list below) | ✓ user caches (incl. browsers), logs, crash reports, Trash | `~/.cache` (`$XDG_CACHE_HOME`) |
| Security | ✓ 13 checks | ✓ 13 checks (see below) | not yet |
| Network | ✓ `netstat` + DNS cache + Authenticode | ✓ `nettop` + `codesign` (no host names: macOS has no readable DNS cache); virtual machines on a shared network (UTM and other vmnet VMs) with live volume | not yet |
| Privacy (ISP view) | ✓ `pktmon` + UAC | ✓ `tcpdump` + password prompt; also records VM bridges, per virtual machine | ✓ `tcpdump` + polkit (`pkexec`) |
| Admin Access | ✓ Security log (elevated and failed sign-ins, Run as, Administrators changes; needs the app run as administrator) | ✓ password dialogs with the app that asked, admin rights used without a prompt, `sudo`, `su`, SSH; no root needed | ✓ journal: `sudo`, `su`, `pkexec`, SSH (needs `systemd-journal` group) |
| Live Detection | ✓ new programs every 0.25 s; command-line rules, lineage, connections via netstat | ✓ every 0.05 s; also shells wired to a socket, connections read per process; no root needed | ✓ every 0.05 s from `/proc`; same as macOS (services run by other users are known by name) |
| Firewall Rules | ✓ Windows Defender Firewall: rules with their program, port and address filters, both directions; changes ask for UAC | ✓ Application Firewall (`socketfilterfw`): per-program incoming rules, stealth mode; changes ask for the admin password | ✓ `ufw`: loading and changing rules asks for the password (`pkexec`) |
| Startup Apps | ✓ Run keys + Startup folders | ✓ LaunchAgents + LaunchDaemons (`launchctl enable/disable`) | not yet |
| Investigate & remove | ✓ | ✓ download URL/page/app (quarantine + "where from" attributes), signer, SHA-256, app bundle, launch items; stop, quarantine | stop, quarantine |
| Installed Apps (Advanced) | ✓ registered programs, own uninstaller | ✓ apps in /Applications and ~/Applications; uninstall moves to the Trash (apps that are part of macOS refused) | not yet |
| Drivers (Advanced) | ✓ device drivers | ✓ loaded kernel extensions (`kmutil`) and system extensions | not yet |
| Power & Freq (Advanced) | ✓ clocks, thermal zones, power plan (no power draw: needs a hardware-sensor driver) | ✓ thermal state, P/E cores, battery, power mode; Apple silicon clocks, temperatures and power draw (whole computer from the battery gauge; CPU, GPU, Neural Engine, memory from IOReport), no root needed | ✓ cpufreq clocks, thermal zones and CPU sensor, battery, power profile; power draw from RAPL (CPU package, cores, graphics, memory, platform), the battery discharge rate and hwmon (amdgpu) |
| Benchmarks, Flight Recorder (Advanced) | ✓ | ✓ | ✓ |
| FaceLock (Advanced) | ✓ scheduled task, Python 3.12 | ✓ LaunchAgent, private Python environment (`install.sh`), lock via the login framework; no global pause hotkey (pause from the app) | not yet |
| AI Analyst (Advanced) | ✓ | ✓ finds `claude`/`codex` in ~/.local/bin, Homebrew, npm and nvm folders even when the app is opened from Finder | ✓ |

**macOS security checks:** FileVault, Gatekeeper, XProtect definition age, automatic security updates, days since the
last macOS update, System Integrity Protection, firewall and stealth mode, Remote Login (SSH), Screen Sharing,
password after sleep, automatic login, and the Guest account. All are read as a standard user with built-in tools
(`fdesetup`, `spctl`, `csrutil`, `socketfilterfw`, `system_profiler`, `defaults`, `launchctl`, `sysadminctl`) and
graded by the same scoring as Windows. Defender scans, firewall blocking and scheduled tasks are Windows features, so
those Investigate actions are hidden on macOS.


## Features

| Tab | What it does |
| --- | --- |
| **System Monitor** | Live CPU and memory graphs (last 3 minutes, hover for exact values), a small graph per logical processor, swap and drive usage; host/OS/uptime; process list with filter (Ctrl+F; name, PID or path), **Search online**, sort by CPU/memory/name, and **End process** (with confirmation; refuses the app itself and OS pseudo-processes). |
| **File Recovery** | Finds deleted files on a drive, card or raw disk image and copies them to another drive. Reads the file system's records first (FAT, exFAT and NTFS keep names, folders and dates), then a **deep scan** searches unused space for photos, videos, audio, documents, archives and databases by their contents. Each file is marked **Good** (checked), **Unverified**, **Incomplete** or **Lost**. Picture and text previews. ext2/3/4 and Mac OS Extended erase names, so those files get new ones. SSDs usually erase deleted data within minutes. |
| **Security** | Windows security posture score (0–100) with per-check status and how-to-fix guidance: antivirus real-time protection (Defender or a third-party AV registered with Security Center), definition age, tamper protection, SmartScreen, firewall on every profile, SMBv1, Remote Desktop + NLA, BitLocker on the system drive, UAC, stored auto-logon password, Guest account, Secure Boot, and days since the last OS update. Checks that can't be read without admin rights are shown as *Unknown* and excluded from the score rather than counted as failures. |
| **Admin Access** | **When administrator rights were used, by whom, and for what.** A timeline read from the system's own logs (nothing is changed): on macOS every administrator password dialog that was approved, cancelled or answered wrongly, with the right it unlocked in plain words ("Install software", "Change Privacy & Security settings", "Run a program with administrator privileges") and the app that asked; a third-party program that got an admin right **without a password dialog** (flagged, since a privileged helper or a hijacked one does that); `sudo` commands with the account and command line (and refusals: wrong password, not in sudoers), `su` and SSH sign-ins with the remote address. Linux reads the same from the systemd journal (`sudo`, `su`, `pkexec`, `sshd`); Windows from the Security log (sign-ins with an elevated token, failed sign-ins, Run as with another account's password, accounts added to Administrators or Domain Admins). Summary tiles, an hour-by-hour chart (midnight to 6 am shaded), a **Worth a look** list, filters, search, a details row with a plain-language explanation, and **Export CSV**. Watched in the background on every tab: new access raises a toast, a badge on the menu item, and a desktop notification when allowed. Parsers live in `core/src/admin_access.rs` and `core/src/macos/admin_access.rs` and are unit-tested on every platform. |
| **Live Detection** | **Remote code execution and what follows, as it happens.** An exploit itself is just a request or file the vulnerable program misreads; what shows is the next step, and that is what this watches (`core/src/live_watch.rs`). New programs are read about 20 times a second without admin rights (macOS: `proc_listallpids` and libproc, ~40 µs for the list; Linux: `/proc`; Windows: every 0.25 s), and each is judged at once: a **network service** (anything listening for other machines, or a known server such as nginx, PHP-FPM, Postgres, IIS) or a **browser or document app** starting a shell, interpreter or downloader; **reverse shells**, by their command line or because the shell's input and output are a network connection (so `bash -i >& /dev/tcp/…` is caught even after its command line is gone); **download-and-run** and **decode-and-run**; a program **just downloaded** to a temporary or downloads folder being run. A flagged chain becomes an **incident** whose timeline gathers what it starts next, classified as reconnaissance, downloads, asking for root, setting itself to start again, and **connections out** (read for its processes on every pass, so a short `curl` is seen); those follow-ups make a medium incident high. Interactive sessions (terminals, ssh, editors) and the app's own probes are left alone; reading tokens from the keychain only counts inside a chain. Incidents raise a toast on any tab, a menu badge and a desktop notification, are kept for 30 days, and open Investigate. **Run a harmless test** starts a shell that only sleeps, with a reverse-shell-looking command line, and shows how fast it was caught (about 0.05 s on a Mac). Cost: about 2% of one core. Limits: a command that lives only a few milliseconds can finish between two looks; catching every one needs the OS's privileged event feeds (Endpoint Security / `eslogger`, auditd or eBPF, ETW). |
| **Firewall Rules** | **See and change what the firewall lets through** (`core/src/firewall.rs`). Shows the firewall's state and settings, then every rule with what it matches, and checks each one: a rule for a program that is **no longer on disk** (left over), a program in a **temporary, shared or downloads folder** allowed to accept connections, an **unsigned** program let in (macOS), a rule that opens **every port to anyone**, and risky services (SSH, RDP, SMB, VNC, databases…) **open to anyone** on public networks. Settings that weaken it are flagged too (firewall off, stealth mode off, Windows profiles that allow incoming by default, ufw's default policy), with **Turn on** where it can be fixed from here. **Add rule** allows or blocks a program (macOS, Windows), ports, protocol and addresses, incoming or outgoing (Windows, ufw); rules added on Windows go in an `EncShield` group. **Remove** deletes any rule, with an extra warning for built-in ones. Values are validated before they reach a command, and every change goes through the OS's own administrator prompt. |
| **Processes** | Finds **hidden processes** and **abnormal behaviour**. Hidden: rootkits hide a process by filtering the usual process lists, but it still answers when asked for by its id, so the audit compares several independent views (`ps`, the system's own list, and on Windows Toolhelp32 and EnumProcesses) with a probe of every possible process id. A process the probe finds but every list leaves out is reported as hidden; one only some lists show is a disagreement. Every suspect is checked twice so processes that just started or exited aren't reported. Abnormal behaviour: simple, explainable rules for each running process, such as a deleted executable, running from a Temp, Downloads or hidden folder, a name that imitates a system process, library injection (`DYLD_INSERT_LIBRARIES`/`LD_PRELOAD`), a shell started by a browser or document app, download-and-run or encoded command lines, and miners. Results are grouped as high risk, worth a look and notes, with the signature (macOS), command line and **Investigate**/**Stop**. Runs on first visit and on **Scan again**. |
| **Network** | Live map of **which app talks to which server**: apps on the left, servers on the right (grouped by the domain the app actually looked up, taken from the Windows DNS cache), edges colored by risk. The session is recorded, so connections that already closed stay visible (dashed). Click a node to filter the connection list. Each connection shows the publisher (Authenticode signer) and findings: **unsigned** executable, running from a **user-writable folder** (Temp, Downloads, Public, Recycle Bin), **raw-IP** connection with no DNS lookup, and **unusual remote port**. Also lists listening ports and flags those reachable from the network. **History and alerts:** connections are recorded in the background on every tab and kept for 30 days (pick this session, 24 h, 7 days or all history). A new medium/high finding, or an app going online for the first time, raises an **alert**: a toast on any tab, a count on the Network menu item, an alert list with Show/Investigate, and optional desktop notifications. One alert per app and finding per day. **From DNS names** (`src/lib/domains.ts`): crypto-mining pools (high), dynamic-DNS hosts, random-looking machine-generated domains, tunnelling services and paste/file-drop sites (medium for background programs, informational for browsers), and rarely legitimate domain endings (informational). **Suspicious apps** summarises every app with a medium/high finding in the chosen period. **Watchlist** (opt-in): alert when any app reaches an adult or gambling site, or a host containing one of your own words; adult sites are matched against the bundled list of about 54,000 domains plus keywords, and short words match whole name parts ("sex-shop" matches, "essex" doesn't). Matches are listed under **Recent matches** and raise alerts. Site names come from three places: the Windows DNS cache (empty behind Netskope and similar clients, and the page says so); on **macOS**, the **site-name watcher** (`core/src/macos/site_watch.rs`): one password prompt starts `tcpdump` recording only DNS answers and the first packet of each HTTPS/QUIC handshake, never page content; it drops root at once (`-Z`), and a watchdog stops it when the app quits or you press Stop; and **browser history** (`core/src/browser_history.rs`: Chrome, Edge, Brave, Arc, Vivaldi, Chromium, Opera, Firefox, Safari), read every minute from a copy while the watchlist has a rule, site name and time only. Private windows keep no history, and the watcher can't see lookups made over encrypted DNS (iCloud Private Relay, browsers' secure DNS), so the two complement each other. On current macOS, other browsers' folders and Safari's history need **Full Disk Access** for the app; the card says which ones and opens the setting. **Virtual machines** (macOS): VMs on a shared network (UTM's default, and other apps built on Apple's vmnet) don't appear in the map, because the Mac's kernel forwards their traffic and no app owns it. They get their own list: the VM's name (from UTM), address and host name (from vmnet's DHCP leases), and live download/upload rates (from its `vmenet` interface's counters), with no admin rights. Which sites a VM visits needs a Privacy recording. |
| **Privacy** | "What can my ISP see?" Records 15–60 s of your own internet traffic (only DNS, DNS-over-TLS and HTTPS/QUIC ports) and reports what an observer on the wire can read despite HTTPS: **plaintext DNS lookups** and who answers them (your router, a public resolver, or likely the ISP), **server names (SNI)** in TLS handshakes (and which connections hide them with ECH), whether **encrypted DNS** is in use, and **where the data went** by volume. Findings come with plain-language fixes. Needs administrator rights: **macOS** runs `tcpdump` behind the standard password prompt, **Linux** runs `tcpdump` through `pkexec` (the desktop's polkit prompt; install `tcpdump` if it's missing), **Windows** runs the built-in `pktmon` behind UAC. QUIC (HTTP/3) handshakes are decoded too (their Initial packets use keys derived from the packet itself, RFC 9001), so sites reached over HTTP/3 show their names. **Adult sites** among the recorded names are flagged, from a bundled list (`core/data/adult-domains.txt`: Sinfonietta's MIT-licensed hosts list, about 54,000 domains, regenerated by `update-adult-domains.sh`) plus the `.xxx`, `.porn`, `.adult` and `.sex` endings; matching is local. **Virtual machines** (macOS): the same password prompt also records each vmnet bridge, before the Mac's NAT, so the report lists what each VM looked up and connected to, and which adult sites it visited, separately from the Mac (the VM's traffic is also in the Mac's totals, after NAT). Below the recording, **Your ISP's log of you** lists every internet server the recorded history contacted, whether its name was likely readable (looked up by name) or only its address, which apps, and when; filter it and **Export CSV**. It needs no admin rights, says when a VPN or traffic-steering client (Netskope, Zscaler, GlobalProtect, …) means the ISP sees the tunnel instead, and when this PC's DNS cache is unreadable. |
| **Camera & Mic** (Windows and macOS) | See recorded use of the camera, microphone, screen capture, and location. Windows shows the latest use per app for the capabilities in its privacy activity store, recorded per-app decisions, and shortcuts to Windows privacy settings. Desktop app coverage depends on how each app accesses the capability. macOS shows recent sessions from its privacy indicator log. Its permission table needs Full Disk Access and supports permission resets. |
| **Investigate & remove** | From any process (System Monitor) or connection (Network), click **Investigate**. The panel shows **where the program came from**: the download URL and the page that started the download (Mark-of-the-Web; query strings hidden by default because they often carry tokens), when it arrived, which process launched it, the installed program it belongs to, publisher/signature and SHA-256 (with a VirusTotal hash lookup). It also shows **how it restarts itself** (startup entries, scheduled tasks, services) and gives a verdict. Actions: **Stop it**, **Scan with Microsoft Defender** (Defender removes known malware itself), **Block internet access** (firewall rules, admin), disable each startup entry or scheduled task, and **Quarantine** (stop + move to a locked folder). Quarantined files are listed under Security with **Restore** and **Delete permanently**. |
| **Disk Analyzer** | Native folder picker or one-click drive scan, adjustable depth, size-sorted tree with share-of-parent bars, double-click to reveal in Explorer. |
| **Cleaner** | Temp files (user + system), Windows Update download cache, crash dumps, Windows error reports, INetCache, DirectX shader cache, Edge/Chrome/Brave/Firefox caches (every profile), and the Recycle Bin. Grouped by category with select-all. |
| **Startup Apps** | Everything launched at sign-in from the registry Run keys (user, machine, 32-bit) and Startup folders, with enable/disable toggles. |
| **Installed Apps** (Advanced) | Desktop programs registered with Windows (Settings › Apps), with publisher, version, install date and size; sort and filter; flags programs installed or updated in the last 14 days. **Uninstall** one or several: each runs the program's own uninstaller. The UI sends only an id (`<root>\|<key>`); `advanced.rs` and `uninstall-app.ps1` resolve it against the three Uninstall roots and reject any key name with a path separator. |
| **Drivers** (Advanced) | Every device driver in use, with provider, version, date and signature; views for unsigned, third-party, and third-party drivers older than 6 years. Read-only. |
| **Power & Freq** (Advanced) | Effective CPU speed (base clock × `% Processor Performance`, so boost shows above 100%), per-processor speed, ACPI thermal zones (no admin needed), power source, battery and power plan, with history graphs. CPU package power needs a hardware-sensor driver on Windows, so it isn't shown there. On macOS and Linux, **Power consumption** shows what the whole computer draws (macOS: the battery gauge, laptops only; Linux: the RAPL platform counter, or the battery's discharge rate when unplugged), charger input and battery flow, and each measured part (macOS: CPU, GPU, Neural Engine and memory; Linux: CPU package, cores, integrated graphics, memory and amdgpu GPUs), with a 3-minute graph. Linux limits RAPL counters to root; the page explains how to allow reading them (`sudo chmod o+r /sys/class/powercap/intel-rapl:*/energy_uj`, until the next restart). |
| **Benchmarks** (Advanced) | Single-core, multi-core and memory-bandwidth tests in Web Workers (about 12 s), a score where 1000 is an AMD Ryzen 7 250 laptop, and run history. They measure the app's JavaScript engine, so compare runs in this app, not with native benchmarks. |
| **Flight Recorder** (Advanced) | Records CPU, memory, per-core load, the busiest processes, open internet connections and alerts every 2 s on any tab (up to an hour), stored in IndexedDB. Replay with a timeline and 1×/4×/16× playback, or export JSON. |
| **FaceLock** (Advanced) | Locks the PC when the webcam sees a face that isn't an allowed person. It is a local Python program (`facelock/`, OpenCV, installed in `%USERPROFILE%\FaceLock`; **Install / Update FaceLock** copies the bundled version and runs its installer: Python packages, the two face models and start at sign-in, keeping enrolled faces; it needs Python 3.12) that this page drives through its command line. **Monitor**: state, pause/restart, locks and false locks in the last 7 days, your match score per hour against the lock threshold. **Review locks**: each lock shows the time, the score, how soon someone signed back in and a small photo of the face (kept 7 days by default, deleted once you answer; can be turned off); answering with an allowed person's name adds that face to their samples, answering *a stranger* keeps only its numbers to measure how well a threshold keeps others out. **Allowed people**: add a person or more samples from the webcam, rename or remove a person (never the last one). **Detection rules**: turn locking triggers on or off, choose how many detections a rule needs, and adjust the match cutoff, face size, and check interval. The monitor reloads saved rules automatically. **Settings**: lock photos and which camera to use. **Models**: add your own ONNX face-embedding model (112×112 aligned RGB crop scaled to −1…1, e.g. ArcFace or AdaFace); kept face crops are re-embedded with it, each model shows the share of allowed people it would reject and strangers it would accept, with a suggested threshold after 5 marked strangers; switching is refused while allowed people have fewer than 10 samples for that model. Nothing leaves the PC. |
| **AI Analyst** (Advanced) | Claude reviews the recorded network activity (last hour, 24 h or 7 days) and returns a structured report: overall risk, findings by severity and category (intrusion, malware, command & control, data exfiltration, anomaly, exposed service, policy, privacy) with the evidence and what to do, plus what looked normal. Four ways to run it, each answering against the same report schema: **Claude subscription** (default) runs the Claude Code CLI on this PC (`claude -p`, no tools, no saved session) with Claude Code's own sign-in or a `claude setup-token` token (passed as `CLAUDE_CODE_OAUTH_TOKEN`, API keys removed from that process); **ChatGPT subscription** runs the OpenAI Codex CLI (`codex exec`, read-only sandbox, empty temporary folder, no saved session) using your Codex CLI sign-in or an optional workspace access token; **Local or OpenAI-compatible model** talks to any OpenAI chat API (Ollama, LM Studio, llama.cpp, vLLM with GLM, Qwen and others, or GLM's cloud), lists the server's models, and uses strict structured output, falling back to JSON mode with the schema in the prompt where unsupported (reasoning blocks and code fences are stripped); **Anthropic API** takes an API key or gateway token and an optional Anthropic-compatible base URL (GLM's is `https://open.bigmodel.cn/api/anthropic`), with Claude Opus 5.5 by default and Sonnet 5.5 or Haiku 5.5 for lower cost. **See what is sent** shows the exact data before anything leaves the PC: app names, folders with the Windows user name replaced by `%USERPROFILE%`, destinations, IPs, ports, findings, alerts and listening ports, capped at 300 connections; never file contents or traffic payloads. The traffic is passed as untrusted data so names on the monitored machine can't steer the analysis. Server-side refusal fallbacks are on for Opus and Sonnet. API calls are sent by the app (Rust, `core/src/ai_proxy.rs`) or, in the browser preview, by the dev server (`live/aiProxy.ts`), never by the window itself, so organizations that disable browser (CORS) access work; the forwarder accepts only GET/POST to an `https` (or local `http`) URL with a `/v1/` path. Reports are kept locally (last 10). The key is stored in the app's local storage for now (an OS keychain is the planned upgrade). Subscription tokens can't be used with the Anthropic API option: Anthropic accepts them only from Claude Code, which is why the subscription option runs Claude Code. |

In **AI Analyst → Codex (ChatGPT subscription)**, enter an optional **Codex access token** from an eligible ChatGPT Business or Enterprise workspace, then use **Test connection** and **Save**. The app keeps the token in memory for the current window and sets it only for the Codex CLI process. Leave the field empty to use your existing CLI credentials. [Codex access tokens](https://learn.chatgpt.com/docs/enterprise/access-tokens)

## Project cleanup

Open **Disk Cleaner → Project artifacts** in EncShield and choose a project folder or a folder containing several projects. The scan recognizes Kondo-style build outputs and dependency caches across Rust, Node.js, React Native, .NET, Python, Java, game engines, and other toolchains. Filter by project type, folder age, or path, sort by size or age, and select individual folders or the filtered results. Sizes marked `≥` are lower bounds.

The confirmation moves selected folders to the system Trash. The cleaner rechecks the project and artifact before moving it, skips linked directories during discovery, and refuses folders that contain Git-tracked files or nested repositories. [Kondo project types and artifact rules](https://github.com/tbillington/kondo)

## Server Monitoring

Open **Infrastructure → Server Monitoring** in the desktop app or the local Vite preview. The compact status row shows the agent’s latest sample timestamp, current resource usage, network rates, uptime, and firing alerts. The graph grid covers CPU and per-core usage, load, memory, filesystems, disk I/O, network traffic and errors, alert history, and journal volume. Choose a server, a rolling or historical window, and a refresh rate. The default refresh is 15 seconds. Agent samples older than 60 seconds show as **Not reporting**.

Select **Explain** on a chart to expand it, read a plain-language description, ask the configured AI Analyst provider about its visible series, or export that graph's data as JSON. Use the series selector to switch devices and interfaces. Hover the chart or use its arrow-key controls to read a timestamp. **Logs** and **Alerts** provide journal search and the current alert list. Optional **Traces** uses Tempo and OpenTelemetry. **Connection → Demo** enables explicitly simulated readings.

On Windows, install Docker Desktop with Linux containers enabled. If the hub is unavailable, open **Infrastructure → Server Monitoring → Set up local hub**. The app starts the Fleet API, Prometheus, and Loki in its own Compose project and refreshes the server list when ready. Open **Technical details** if setup fails. The first build needs access to the Docker and Rust package registries. On networks that inspect TLS, set `FLEET_BUILD_CA_FILE` to an approved PEM CA certificate before launching the app. The certificate is used during the Docker build.

To configure a hub manually, run these commands from `desktop/monitoring` after updating the sample inventory:

```sh
cp servers.example.json servers.json
# Edit servers.json and assign each host a unique ID.
python generate-alerts.py
docker compose up --build -d
```

Install Alloy on each Linux host and adapt `alloy.example.alloy` with its inventory ID and the private Prometheus and Loki receiver addresses. The sample stack publishes the API on `127.0.0.1:18080` and the receivers on `127.0.0.1:19090` and `127.0.0.1:13100`. With SSH access to a Linux host, `./start-relay.ps1 -AgentHost user@host` (Windows) or `./start-relay.sh user@host` (macOS, Linux) makes both receiver ports available on that host’s loopback and retries if SSH disconnects. Point Alloy at `127.0.0.1:19090` and `127.0.0.1:13100` for this setup. Keep the ingestion receivers on a private interface or tunnel.

Use `FLEET_API_PORT` to change the hub’s published port and the browser preview’s API target. The native app also accepts the port in **Connection**. For a remote hub with a loopback listener, forward it with `ssh -N -L 127.0.0.1:18080:127.0.0.1:18080 user@monitoring-hub`. Run `npm run build` and `npm run preview` from `desktop` to serve the browser app on loopback port 1421 with the live bridge.

Use **Add server** to register an existing Debian or Ubuntu machine. Agent setup uses this computer’s OpenSSH key or SSH agent and an already trusted host key. It requires `sudo -n` on the server, starts reverse relays as needed, and checks for accepted metric samples. Synchronize the guest clock with the hub before enrolling. Select **Also install Wazuh** when a Wazuh Manager is configured. [Alloy packages for Linux](https://grafana.com/docs/alloy/latest/set-up/install/linux/)

On Windows, **Save server** adds an inventory entry and **Edit selected server** updates its name or SSH destination. **Test connection** checks the hub, SSH, sudo, server clock, receivers, relay, agent service, and live samples. Open the technical details or copy the diagnostic report to investigate a failure. **Save and install agents** saves the entry before attempting installation. The server ID stays attached to its metrics. Enroll a different machine with a different ID.

Docker reads registrations from the `FLEET_SETUP_DIR` host directory. The manual Compose default is `desktop/monitoring/.fleet-servers`. On Windows, setup reuses the app-managed container’s inventory mounts when available. It uses an existing source registration directory or defaults to `%LOCALAPPDATA%\encShield\Fleet\registrations` on first setup. For a custom installation, choose the Windows directory under **Registration folder** or set `FLEET_SETUP_DIR` before launching the app. The app verifies that the hub can see the folder before saving. Existing manually configured entries remain part of the inventory.

On macOS and Linux, **Register and install Alloy** runs `setup-server.pl` using the system Perl. For an existing registration, open **Set up selected server** to run agent setup again. Before launching a packaged app, set `FLEET_SETUP_DIR` to the absolute registration directory mounted by Compose. On macOS, use `launchctl setenv FLEET_SETUP_DIR /absolute/path` for apps started from Finder. The relay logs to `<id>-alloy-relay.log` in that directory and runs as a launchd agent on macOS or a systemd user service on Linux. To stop a relay on macOS, run `launchctl bootout gui/$(id -u)/com.encshield.relay.<id>-alloy` and delete its plist from `~/Library/LaunchAgents/`.

### Configure Fleet alerts

Open **Infrastructure → Alert Configuration** or **Configure alerts** in Server Monitoring. Set the threshold, hold time, severity, and enabled state for the CPU, memory, and root disk rules. The hub stores the saved rules in its Docker volume and Prometheus reloads them automatically.

New Windows hubs using the bundled default rules enable the editor during setup. For a manually managed stack, add `-f compose.alerts.yaml` after `-f compose.yaml` when bringing it up. This selects the app-managed rule set. Keep your existing Compose configuration if you maintain your own Prometheus rule file.

### Wazuh security monitoring

Open **Infrastructure → Server Monitoring → Security** for the selected server. This built-in view uses the Fleet Monitor hub’s Wazuh service credentials and opens within EncShield. The agent reports independently of Alloy.

The overview shows alert severity over time, the most frequent rules, and MITRE ATT&CK techniques. Select a severity, rule, or technique to open matching events. Events and file integrity follow the selected time window. Vulnerability findings, configuration checks, and software show the latest reported inventory. Search and filter at the source and move through 50 results per page. The rolling window refreshes at most every 30 seconds. Browsing later event pages holds the time window steady.

For a Debian or Ubuntu server, run `sudo sh install-wazuh-agent.sh <manager-address> <agent-name>`. The script installs the signed Wazuh 4.14.10 package and starts the agent. Use the Fleet inventory `id` for the agent name, or set the optional `wazuh_agent_name` field to match an existing enrollment. For Windows, macOS, RPM-based Linux or another manager version, use the appropriate [Wazuh agent installation guide](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/index.html). A local VM can use `127.0.0.1` as the manager address with a `./start-relay.ps1 -AgentHost user@host -WazuhOnly` (Windows) or `./start-relay.sh user@host --wazuh-only` (macOS, Linux) relay. It forwards TCP ports 1514 and 1515 without affecting the Alloy relay.

For Linux releases without a matching built-in policy, `wazuh-linux-baseline.yml` provides three read-only kernel checks. Add it as a local SCA policy under the agent’s `etc` directory and reference its path in the `<sca><policies>` block of `ossec.conf`. The agent reports the result alongside any matching built-in policies. [Wazuh SCA policy configuration](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/how-to-configure.html)

Connect an existing Manager and, for indexed alerts and vulnerabilities, an Indexer. Set their HTTPS service origins and read credentials using `wazuh.env.example` as a template for the ignored `.wazuh.env`. Copy the issuing public CA certificates to `wazuh-certs/manager-ca.pem` and `wazuh-certs/indexer-ca.pem` if using a private CA. The names in the URLs must match the server certificates. Keep credentials and private keys on the hub. Run `docker compose -f compose.yaml -f compose.wazuh.yaml up --build -d ui`. Set `FLEET_WAZUH_NETWORK` to the Docker network of your Wazuh services. The default is `fleet-wazuh_default`.

For a local Manager and Indexer, start from the [official single-node Wazuh Docker deployment](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html). Generate the certificates, set a new password in the Indexer’s internal user database, and copy `fleet-manager-tls.sh` to the single-node `config/` directory. Run the official Compose file with `wazuh-central.override.yaml` as a second `-f` file and `-p fleet-wazuh`. Supply `WAZUH_BOOTSTRAP_API_PASSWORD` and `WAZUH_BOOTSTRAP_INDEXER_PASSWORD` through a local Compose environment file and start only `wazuh.indexer wazuh.manager`. The override publishes the two agent ports on loopback. The EncShield app reads both services over the shared Docker network.

## Layout

```
core/       desktop-core — plain Rust library, zero Tauri dependency. All real logic lives here:
              threat.rs          provenance probe, stop/quarantine/restore, Defender scan, firewall block, task disable
              system_monitor.rs  CPU/memory/disk/process sampling + process termination (sysinfo)
              disk_analyzer.rs   recursive folder-size tree scanner
              recovery/          deleted-file recovery: source.rs (read-only device access), volumes.rs (drive list), partitions.rs (MBR/GPT),
                                 fat.rs, ntfs.rs, blockmaps.rs (ext2/3/4, HFS+), carve.rs (files by contents), save.rs, mod.rs (scan session)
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

**File Recovery.** The scanned drive is only ever opened for reading. The UI can name a drive but the backend opens it only
if it is in its own list, and EncShield itself never runs as root: macOS hands over a read-only descriptor, and on Linux a
small `dd` loop serves the reads. Saving onto the scanned drive is refused, existing files are never replaced, and names
read from the drive are cleaned so they can't point outside the chosen folder. The approach follows
[Reclaim](https://github.com/sudo-py-dev/reclaim) (MIT); the code is our own.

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

**Privacy capture.** Always user-initiated and time-boxed (10–60 s). Only ports 53, 853 and 443 are recorded, each packet truncated to 1600 bytes, so payloads beyond a TLS hello are never stored. The privileged command is built only from validated values (interface names, a folder this app just created); on Windows the elevated script is passed as an encoded command rather than a file, so there is nothing on disk to swap. The capture lives in a private temp folder that is deleted on every exit path as soon as it's parsed; only aggregate counts are returned to the UI and nothing leaves the machine. If a VPN is the default route, the report says the capture shows traffic inside the tunnel.

**Investigate & remove.** Every destructive action re-validates the path in Rust and refuses anything under `%SystemRoot%` (on macOS/Linux: `/System`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/lib`, …) and the app itself. Quarantine is a move, not a delete: the file goes to `%LOCALAPPDATA%DesktopAnalyseruarantine\`\ as\ \`\<id\>\.quarantine\`\ \(not\ executable\)\ with\ a\ JSON\ manifest\,\ so\ it\ can\ be\ restored\ to\ its\ original\ path\.\ Only\ \*Delete\ permanently\*\ removes\ it\.\ A\ scheduled\ task\ can\ only\ be\ disabled\ if\ the\ probe\ confirms\ it\ launches\ that\ program\.\ Paths\ and\ task\ names\ reach\ PowerShell\ through\ environment\ variables\,\ never\ string\ interpolation\.\
\
\*\*Security\ probe\.\*\*\ Read-only. One PowerShell script (no window, 45 s timeout) gathers facts; grading happens in
Rust (`security::evaluate`), which is unit-tested independently of Windows.

## Installing (end users)

`npm run tauri build` produces one self-contained installer per format: `EncShield_<version>_x64-setup.exe`
(NSIS, per-user, no admin needed for the app itself) and an `.msi`. Each one bundles the app *and* the WebView2
runtime's offline installer (`webviewInstallMode: offlineInstaller`). On a PC that doesn't already have WebView2,
it's installed silently in the same run with no download, which works on machines with no internet or behind
corporate proxies. Rust, Node and the C++ Build Tools are build-time only and are never needed by users.

The offline runtime makes the installer about 130 MB larger. Windows 11 and updated Windows 10 already ship
WebView2, so if you only target those, switch to `{ "type": "embedBootstrapper" }` (adds about 2 MB and downloads
the runtime only when it's missing).

On **macOS**, the build produces `EncShield_<version>_universal.dmg` (Apple Silicon + Intel). It isn't
signed or notarized yet, so the first launch needs right-click > **Open** (or `xattr -dr com.apple.quarantine
"/Applications/EncShield.app"`). On **Linux**, it produces a `.deb`, an `.rpm` and a portable `.AppImage`; the
packages recommend `tcpdump` for the Privacy tab, and WebKitGTK comes from the distribution.

## Building on Windows (one command)

On a fresh Windows machine, this installs every build prerequisite via winget (Node.js LTS, Rust/MSVC, VS 2022
C++ Build Tools + Windows SDK), skipping anything already present, then builds the installers:

```bash
powershell -ExecutionPolicy Bypass -File scripts/setup-windows.ps1 -Build
```

## Self-hosted CI runners

Both workflows (`.github/workflows/desktop.yml`, `mobile.yml`) run on GitHub's runners unless the repository variable
`CI_RUNNERS` names a self-hosted runner for a job. It is a JSON object: keys `windows`, `macos`, `linux` (desktop) and
`check`, `android`, `ios` (mobile); values are a runner label or a list of labels. Jobs without an entry stay on GitHub's runners.

```sh
gh variable set CI_RUNNERS --body '{"windows": ["self-hosted", "Windows"], "linux": ["self-hosted", "Linux"]}'
gh variable delete CI_RUNNERS   # back to GitHub's runners
```

### Fallback when GitHub's runners don't start

`CI_RUNNERS` moves a platform to your runner for good. `SELF_HOSTED_FALLBACK` keeps GitHub's runners first and uses yours only
when GitHub refuses to start a job (spending limit reached, billing problem, outage). After the GitHub-hosted builds, a small
planner job on your runner asks the API which platforms never got a runner (a job GitHub refused finishes as failed with no
runner and no steps) and rebuilds just those on your machines. A build that ran and failed is a real failure and isn't
retried. The fallback jobs are named `<platform> (self-hosted)`.

```sh
# One Linux runner as the fallback for Linux and Windows (and as the planner):
gh variable set SELF_HOSTED_FALLBACK --body '{"plan": ["self-hosted", "Linux"], "linux": ["self-hosted", "Linux"], "windows": ["self-hosted", "Linux"]}'
# ...and a Mac for macOS, if you have one:
gh variable set SELF_HOSTED_FALLBACK --body '{"plan": ["self-hosted", "Linux"], "linux": ["self-hosted", "Linux"], "windows": ["self-hosted", "Linux"], "macos": ["self-hosted", "macOS"]}'
gh variable delete SELF_HOSTED_FALLBACK   # turn the fallback off
```

**Windows on a Linux runner** is cross-compiled the way Tauri documents it: `cargo-xwin` with the
`x86_64-pc-windows-msvc` target, plus `nsis`, `lld`, `llvm` and `clang` (installed by the workflow with `sudo apt-get`).
It produces the NSIS installer (`-setup.exe`) only: the `.msi` needs WiX, which runs only on Windows. Clippy runs against
the Windows target so the Windows-only code is still checked. Tauri describes this route as working "with caveats" and
less tested than building on Windows. **macOS can only be built on a Mac**; asking a non-Mac runner for it fails with a
clear message.

The Mobile workflow uses the same variable with the keys `check`, `android` and `ios`, so one variable covers both
(desktop runs ignore the mobile keys and vice versa):

```sh
# This Mac as planner and as the fallback for macOS, the mobile checks and both mobile apps:
gh variable set SELF_HOSTED_FALLBACK --body '{"plan": ["self-hosted", "macOS"], "macos": ["self-hosted", "macOS"], "check": ["self-hosted", "macOS"], "android": ["self-hosted", "macOS"], "ios": ["self-hosted", "macOS"]}'
```

To register a machine as a runner (macOS or Linux), run `.github/runners/setup-runner.sh` on it: it downloads the
runner, registers it for this repository with `gh` and starts it as a service.

Desktop keys are `windows`, `macos`, `linux` and `plan` (the runner that runs the planner; any self-hosted runner works, default
label `self-hosted`). A platform without a key isn't rebuilt; the run summary says so. While the variable is set but no
matching runner is online, the planner waits in the queue (GitHub cancels it after 24 hours). The GitHub-hosted jobs that
didn't start still show as failed in the checks; the `(self-hosted)` jobs next to them carry the result.

A runner needs Git Bash (Windows), Node 22 and `rustup`; a Linux one also needs passwordless `sudo apt-get` for the WebKit
packages. A macOS runner needs the Xcode Command Line Tools (`xcode-select --install`); the universal build installs both Rust
targets itself. A PC whose Defender attack-surface rules block unsigned executables (as on the main development PC) can't compile Rust,
so it can't be the Windows runner. A mobile `android` fallback runner needs Java 17 (installed by the workflow) and
installs the Android SDK itself when `ANDROID_HOME` isn't set; an `ios` one needs Xcode and a Ruby 3.3 that
`ruby/setup-ruby` can provide (on a self-hosted Mac it needs a writable tool cache, see that action's README).

## Run a prebuilt Windows copy

Use a Windows installer from a [Desktop build](../README.md#builds), then open **EncShield** from the Start menu. If you already have the unpacked app, keep the bundled `monitoring` folder beside `EncShield.exe`. Open PowerShell in that folder and run the compiled app directly.

```powershell
$exe = (Resolve-Path '.\EncShield.exe').Path
Start-Process -FilePath $exe -WorkingDirectory (Split-Path -Parent $exe)
```

Use a Windows build approved by your device policy if Defender blocks Cargo's build helpers when you run `npm start`.

For live metrics on a Windows hub, start Docker Desktop with Linux containers enabled and open **Infrastructure → Server Monitoring**. Use **Set up local hub** if the hub is unavailable, then select a reporting server. [Server Monitoring setup](#server-monitoring)

## Local dev (Windows)

Prerequisites: [Rust](https://rustup.rs) (MSVC toolchain), Node.js 20+, and the
[Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with the
"Desktop development with C++" workload (MSVC + Windows SDK). WebView2 ships with Windows 10/11.

```bash
cd desktop
npm install
npm start                      # launches the desktop app with hot reload
cargo test -p desktop-core     # core unit tests
npm run tauri build            # MSI + NSIS installers in target/release/bundle/
npm run dev                    # frontend only, in a browser: live data from this PC (read-only), or mock data
```

## Local dev (macOS)

Prerequisites: Xcode Command Line Tools (`xcode-select --install`), [Rust](https://rustup.rs) and Node.js 20+.

```bash
cd desktop
npm install
npm start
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
npm start
npm run tauri build            # .deb, .rpm and .AppImage in target/release/bundle/
```

Fedora: `sudo dnf install webkit2gtk4.1-devel openssl-devel libappindicator-gtk3-devel librsvg2-devel libxdo-devel tcpdump`
plus `@development-tools`.

## Live browser mode

`npm run dev` serves the UI in a plain browser at http://localhost:1420. Its dev server includes a **live bridge** (`live/`) that runs the same PowerShell probes as the app (`core/scripts/*.ps1`, compiled into the Rust code with `include_str!`), so the browser shows this PC's real data without compiling anything. That matters on managed machines where security policy blocks freshly built executables.

- **Read-only.** Ending processes, cleaning, quarantine, firewall and startup changes are refused by the bridge; they only work in the desktop app, where Rust re-validates every request. The exception is FaceLock, whose commands only change FaceLock's own folder.
- **Local only.** It exists only under `vite` (never in a build), answers only `localhost` requests carrying a custom header, and checks Host/Origin, so other websites can't read your data through it.
- **Same logic.** Grading, flags and the netstat parser are ported to TypeScript in `live/ports.ts`. The Rust versions are authoritative and unit-tested; keep the two in step.
- The sidebar badge shows the source (live or mock) and switches between them.
- **Windows only.** The bridge runs PowerShell, so on macOS and Linux the browser falls back to mock data. Run
  `npm start` to launch the desktop app for real data.

Run the app as administrator to unlock the BitLocker/SMB cmdlets, all-users startup entries and system temp folders.

CI: `.github/workflows/desktop.yml` builds installers for all three systems on every change under `desktop/`:
Windows (`.msi`, `.exe`; plus clippy), macOS (one universal `.dmg` for Apple Silicon and Intel)
and Linux (`.AppImage`, `.deb`, `.rpm`, built on Ubuntu 22.04 so the AppImage runs on older distributions). The full core test suite runs on all three; on macOS that includes live probes against the runner. Each is
uploaded as a workflow artifact (kept 14 days); pushing a `v*` tag puts them on a GitHub Release instead. Branch builds
use the WebView2 bootstrapper to keep Windows artifacts small (the offline runtime makes each build ~420 MB and
exhausts the Actions storage quota); release builds keep the offline runtime described above. The macOS build isn't
notarized and the Windows installers aren't code-signed, so first launches show the usual warnings.

## Use with your own AI client (MCP): Claude Code, Codex, Claude Desktop, LM Studio

`mcp/server.ts` is an MCP server that gives your own AI client (and so your Claude or ChatGPT subscription, or a local model) read-only access
to this PC's security data. It reuses the browser preview's probes (`live/`), records connections every 5 s while it
runs, and exposes no tool that changes the machine.

| Tool | Returns |
| --- | --- |
| `suspicious_apps` | Apps with medium/high-risk network findings in the last N minutes |
| `network_activity` | Per-app connections: destinations, DNS names, IPs, ports, times, findings (same summary as the AI Analyst) |
| `listening_ports` | Programs accepting connections, and which are reachable from the network |
| `security_posture` | The Security tab's checkup and score |
| `startup_programs` | Everything launched at sign-in |
| `installed_programs` | Installed programs, optionally only the recently installed or updated |
| `system_overview` | CPU, memory and the busiest processes |
| `investigate_program` | Where a program came from, its signature and how it starts (the Investigate panel) |

Plus a `security_review` prompt that runs a full review and writes a report.

- **Claude Code:** the repo's `.mcp.json` registers it. Run `npm install` in `desktop/` once, start `claude` at the
  repo root, approve `desktop-analyser` when asked, then ask "review this PC for intrusions" or run
  `/mcp__desktop-analyser__security_review`.
- **Codex, Claude Desktop, LM Studio, or Claude Code outside this repo:** run `npm run mcp:config` in `desktop/`. It prints the
  `codex mcp add` / `claude mcp add` commands and the JSON for Claude Desktop and LM Studio with this checkout's paths filled in.

Tested end to end with Claude Code and with Codex (both called the tools and answered from the data, no shell commands).

History starts when the server starts (Claude launches it per session); the app's own 30-day history stays in the
app. Paths in summaries use `%USERPROFILE%` instead of your user name.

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
