// Live implementations of the Tauri commands for browser dev mode. Read-only
// by design: anything that changes the machine (ending processes, cleaning,
// quarantine, firewall, startup toggles) is refused here and only works in
// the desktop app, where the Rust code re-validates every request.

import { spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  CleanerCandidate,
  ConnectionView,
  DirEntryNode,
  FileFacts,
  Investigation,
  ListenerView,
  NetworkSnapshot,
  RunningInstance,
  SignatureInfo,
  StartupEntry,
  StartupReport,
  SystemSnapshot,
} from "../src/lib/tauri";
import { list, runHidden, runScript, script } from "./powershell";
import { rustCall } from "./rust";
import { forwardRequest, ProxyRequest } from "./aiProxy";
import { ClaudeCodeRequest, runClaudeCode } from "./claudeCode";
import { CodexRequest, runCodex } from "./codexCli";
import { runFaceLock, updateFaceLock } from "./facelock";
import {
  classifyIp,
  commandReferences,
  connectionFlags,
  evaluate,
  isUnspecified,
  originSummary,
  parseNetstat,
  protectedReason,
  rankHostNames,
  RawPosture,
  serviceName,
} from "./ports";

export const READ_ONLY_MESSAGE =
  "Live browser mode is read-only. Use the EncShield desktop app to make changes to this PC.";

const READ_ONLY_COMMANDS = new Set([
  "kill_process",
  "clean_items",
  "set_startup_entry_enabled",
  "stop_program",
  "defender_scan",
  "block_program_network",
  "disable_program_task",
  "quarantine_program",
  "restore_quarantined",
  "delete_quarantined",
  // Recording packets needs an admin prompt, which only the desktop app can show.
  "run_privacy_capture",
  // The site-name watcher also needs the admin prompt.
  "start_site_watch",
  "stop_site_watch",
  "uninstall_app",
  "reset_sensor_access",
]);

const PORTABLE_COMMANDS = new Set(["ai_http", "ai_claude_code", "ai_codex", "facelock", "facelock_update"]);

type Args = Record<string, unknown>;
type Handler = (args: Args) => Promise<unknown>;

// ---------- System Monitor ----------

let lastCpu: os.CpuInfo[] | null = null;
let lastProcCpu = new Map<number, number>();
let lastProcAt = 0;

function coreUsage(): number[] {
  const now = os.cpus();
  const prev = lastCpu ?? now;
  lastCpu = now;
  return now.map((cpu, i) => {
    const total = (t: os.CpuInfo["times"]) => t.user + t.nice + t.sys + t.idle + t.irq;
    const before = prev[i]?.times ?? cpu.times;
    const dt = total(cpu.times) - total(before);
    return dt > 0 ? Math.max(0, Math.min(100, (1 - (cpu.times.idle - before.idle) / dt) * 100)) : 0;
  });
}

interface RawSystem {
  processes: { pid: number; name: string; cpuSeconds: number | null; memoryBytes: number; exePath: string | null }[] | null;
  disks: SystemSnapshot["disks"] | null;
  swapTotalMb: number;
  swapUsedMb: number;
}

async function systemSnapshot(): Promise<SystemSnapshot> {
  const raw = JSON.parse(await runScript(script("./system.ps1"))) as RawSystem;
  const perCore = coreUsage();
  const now = Date.now();
  const elapsed = lastProcAt ? (now - lastProcAt) / 1000 : 0;
  const nextCpu = new Map<number, number>();

  const processes = list(raw.processes).map((p) => {
    if (p.cpuSeconds !== null) nextCpu.set(p.pid, p.cpuSeconds);
    const before = lastProcCpu.get(p.pid);
    // Same unit as sysinfo: percent of one core.
    const cpu = elapsed > 0 && p.cpuSeconds !== null && before !== undefined ? Math.max(0, ((p.cpuSeconds - before) / elapsed) * 100) : 0;
    return { pid: p.pid, name: p.name, cpuUsagePercent: cpu, memoryBytes: p.memoryBytes, exePath: p.exePath };
  });
  lastProcCpu = nextCpu;
  lastProcAt = now;

  processes.sort((a, b) => b.memoryBytes - a.memoryBytes);
  const total = os.totalmem();
  return {
    hostName: os.hostname(),
    osVersion: `${os.version()} (${os.release()})`,
    uptimeSeconds: Math.round(os.uptime()),
    cpuBrand: os.cpus()[0]?.model.trim() ?? "",
    cpuUsagePercent: perCore.reduce((a, b) => a + b, 0) / Math.max(1, perCore.length),
    perCoreUsagePercent: perCore,
    totalMemoryBytes: total,
    usedMemoryBytes: total - os.freemem(),
    totalSwapBytes: raw.swapTotalMb * 1024 * 1024,
    usedSwapBytes: raw.swapUsedMb * 1024 * 1024,
    disks: list(raw.disks),
    processCount: processes.length,
    topProcesses: processes.slice(0, 5000),
  };
}

// ---------- Security / Startup ----------

async function securityChecks() {
  const raw = JSON.parse(await runScript(script("../core/scripts/posture.ps1")));
  raw.antivirusProducts = list(raw.antivirusProducts);
  raw.firewallProfiles = list(raw.firewallProfiles);
  return evaluate(raw as RawPosture);
}

const STARTUP_SOURCES = new Set(["hkcu-run", "hklm-run", "hklm-run32", "user-folder", "common-folder"]);

async function startupEntries(): Promise<StartupReport> {
  const raw = JSON.parse(await runScript(script("../core/scripts/startup-list.ps1"))) as { isAdmin: boolean; entries: StartupEntry[] | null };
  const entries = list(raw.entries)
    .filter((e) => STARTUP_SOURCES.has(e.source))
    .map((e) => ({ ...e, id: `${e.source}|${e.name}`, canToggle: e.scope === "user" || raw.isAdmin }))
    .sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
  return { supported: true, isAdmin: raw.isAdmin, entries };
}

// ---------- Network ----------

const dns = new Map<string, Set<string>>();
let dnsRefreshedAt = 0;
let dnsRefreshing = false;
const signatures = new Map<string, SignatureInfo>();

function refreshDnsInBackground() {
  if (dnsRefreshing || Date.now() - dnsRefreshedAt < 15_000) return;
  dnsRefreshing = true;
  dnsRefreshedAt = Date.now();
  runScript(script("../core/scripts/dns-cache.ps1"))
    .then((out) => {
      for (const e of list(JSON.parse(out) as { name: string; ip: string }[])) {
        const ip = e.ip.toLowerCase();
        if (!dns.has(ip)) dns.set(ip, new Set());
        dns.get(ip)!.add(e.name.replace(/\.$/, "").toLowerCase());
      }
    })
    .catch(() => {})
    .finally(() => (dnsRefreshing = false));
}

async function networkSnapshot(): Promise<NetworkSnapshot> {
  const [{ stdout }, procOut] = await Promise.all([runHidden("netstat.exe", ["-ano"], {}, 10_000), runScript(script("./processes.ps1"))]);
  refreshDnsInBackground();
  const sockets = parseNetstat(stdout);
  const procs = new Map(list(JSON.parse(procOut) as { pid: number; name: string; exePath: string | null }[]).map((p) => [p.pid, p]));
  const nameOf = (pid: number) => procs.get(pid)?.name ?? (pid === 4 ? "System" : pid === 0 ? "System Idle Process" : `PID ${pid}`);

  const unchecked = [
    ...new Set(sockets.filter((s) => s.remote).map((s) => procs.get(s.pid)?.exePath).filter((p): p is string => Boolean(p) && !signatures.has(p!))),
  ].slice(0, 25);
  if (unchecked.length) {
    try {
      const out = await runScript(script("../core/scripts/signatures.ps1"), { ENC_PATHS: unchecked.join("|") });
      for (const s of list(JSON.parse(out) as { path: string; status: string; signer: string | null }[])) {
        signatures.set(s.path, { status: s.status, signer: s.signer || null });
      }
    } catch {
      // Only loses the "unsigned" flag for this poll.
    }
  }

  const connections: ConnectionView[] = [];
  const listeners: ListenerView[] = [];
  // PID 0 owns only closed (TIME_WAIT) sockets; same rule as network.rs.
  for (const s of sockets.filter((x) => x.pid !== 0)) {
    const exePath = procs.get(s.pid)?.exePath ?? null;
    if (s.remote) {
      const remoteScope = classifyIp(s.remote.ip);
      const remoteHosts = rankHostNames(dns.get(s.remote.ip) ?? []);
      const signature = exePath ? (signatures.get(exePath) ?? null) : null;
      connections.push({
        id: `${s.protocol}|${s.localPort}|${s.remote.ip}|${s.remote.port}|${s.pid}`,
        protocol: s.protocol,
        state: s.state,
        localAddress: s.localIp,
        localPort: s.localPort,
        remoteAddress: s.remote.ip,
        remotePort: s.remote.port,
        remoteScope,
        remoteHosts,
        service: serviceName(s.remote.port),
        pid: s.pid,
        processName: nameOf(s.pid),
        exePath,
        signature,
        flags: connectionFlags(remoteScope, s.remote.port, remoteHosts, exePath, signature),
      });
    } else {
      listeners.push({
        protocol: s.protocol,
        state: s.state,
        address: s.localIp,
        port: s.localPort,
        allInterfaces: isUnspecified(s.localIp),
        service: serviceName(s.localPort),
        pid: s.pid,
        processName: nameOf(s.pid),
        exePath,
      });
    }
  }
  listeners.sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol) || a.address.localeCompare(b.address));
  const seen = new Set<string>();
  return {
    supported: true,
    capturedAtMs: Date.now(),
    connections,
    listeners: listeners.filter((l) => {
      const key = `${l.protocol}|${l.address}|${l.port}|${l.pid}`;
      return !seen.has(key) && seen.add(key) !== undefined;
    }),
    dnsNamesKnown: [...dns.values()].reduce((n, s) => n + s.size, 0),
    error: null,
  };
}

// ---------- Investigate ----------

async function investigate(args: Args): Promise<Investigation> {
  const target = String(args.path ?? "");
  if (!path.win32.isAbsolute(target)) throw new Error("Expected a full path to an executable");
  const [factsOut, instancesOut, startup] = await Promise.all([
    runScript(script("../core/scripts/investigate.ps1"), { ENC_PATH: target }, 60_000),
    runScript(script("./instances.ps1"), { ENC_PATH: target }),
    startupEntries().catch(() => ({ isAdmin: false, entries: [] as StartupEntry[] })),
  ]);
  const file = JSON.parse(factsOut) as FileFacts;
  file.scheduledTasks = list(file.scheduledTasks);
  file.services = list(file.services);
  for (const key of ["createdUtc", "modifiedUtc", "sha256", "signatureStatus", "signer", "productName", "companyName", "fileDescription", "zoneId", "referrerUrl", "hostUrl", "installedProgram"] as const) {
    if (file[key] === undefined) (file as unknown as Record<string, unknown>)[key] = null;
  }
  file.sizeBytes ??= 0;
  const instances = list(JSON.parse(instancesOut) as RunningInstance[]);
  return {
    path: target,
    file,
    instances,
    startupEntries: startup.entries.filter((e) => commandReferences(e.command, target)),
    protectedReason: protectedReason(target),
    isAdmin: startup.isAdmin,
    originSummary: originSummary(file, instances),
  };
}

// ---------- Disk analyzer ----------

const MAX_CHILDREN = 200;

/** fs_utils::dir_size_until: bytes counted before `deadline`, and whether the walk finished. */
export async function dirSizeUntil(root: string, deadline: number): Promise<[number, boolean]> {
  let total = 0;
  let complete = true;
  const pending = [root];
  while (pending.length) {
    if (Date.now() >= deadline) return [total, false];
    const current = pending.pop()!;
    const entries = await fs.readdir(current, { withFileTypes: true }).catch(() => {
      complete = false;
      return [];
    });
    for (const e of entries) {
      if (Date.now() >= deadline) return [total, false];
      if (e.isSymbolicLink()) continue;
      const child = path.join(current, e.name);
      if (e.isDirectory()) pending.push(child);
      else if (e.isFile()) total += await fs.lstat(child).then((st) => st.isFile() ? st.size : 0).catch(() => {
        complete = false;
        return 0;
      });
    }
  }
  return [total, complete];
}

async function dirSize(p: string): Promise<number> {
  let total = 0;
  let entries: import("node:fs").Dirent[];
  try {
    entries = await fs.readdir(p, { withFileTypes: true });
  } catch {
    return 0;
  }
  for (const e of entries) {
    const child = path.join(p, e.name);
    if (e.isSymbolicLink()) continue;
    if (e.isDirectory()) total += await dirSize(child);
    else if (e.isFile()) total += await fs.stat(child).then((s) => s.size).catch(() => 0);
  }
  return total;
}

async function buildTree(p: string, depth: number, maxDepth: number): Promise<DirEntryNode> {
  const stat = await fs.lstat(p);
  const name = path.basename(p) || p;
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    return { name, path: p, sizeBytes: stat.size, isDir: false, children: [], omittedChildren: 0 };
  }
  let children: DirEntryNode[] = [];
  let total = 0;
  const entries = await fs.readdir(p).catch(() => [] as string[]);
  for (const entry of entries) {
    const child = path.join(p, entry);
    if (depth < maxDepth) {
      try {
        const node = await buildTree(child, depth + 1, maxDepth);
        total += node.sizeBytes;
        children.push(node);
      } catch {
        // unreadable entry: skip, like the Rust version
      }
    } else {
      const s = await fs.lstat(child).catch(() => null);
      if (s && !s.isSymbolicLink()) total += s.isDirectory() ? await dirSize(child) : s.size;
    }
  }
  children.sort((a, b) => b.sizeBytes - a.sizeBytes);
  const omittedChildren = Math.max(0, children.length - MAX_CHILDREN);
  children = children.slice(0, MAX_CHILDREN);
  return { name, path: p, sizeBytes: total, isDir: true, children, omittedChildren };
}

// ---------- Cleaner (scan only) ----------

export async function windowsJunkRoots(): Promise<[string, string, string | undefined][]> {
  const env = process.env;
  const roots: [string, string, string | undefined][] = [
    ["temp", "Windows temp file", env.TEMP],
    ["temp", "System temp file", env.SystemRoot && path.join(env.SystemRoot, "Temp")],
    ["updates", "Windows Update download cache", env.SystemRoot && path.join(env.SystemRoot, "SoftwareDistribution", "Download")],
  ];
  const local = env.LOCALAPPDATA;
  if (local) {
    roots.push(
      ["temp", "Local app data temp", path.join(local, "Temp")],
      ["crash-dumps", "Application crash dump", path.join(local, "CrashDumps")],
      ["logs", "Windows error report", path.join(local, "Microsoft", "Windows", "WER", "ReportArchive")],
      ["cache", "Internet cache", path.join(local, "Microsoft", "Windows", "INetCache")],
      ["cache", "DirectX shader cache", path.join(local, "D3DSCache")],
    );
    for (const [browser, userData] of [
      ["Microsoft Edge", path.join(local, "Microsoft", "Edge", "User Data")],
      ["Google Chrome", path.join(local, "Google", "Chrome", "User Data")],
      ["Brave", path.join(local, "BraveSoftware", "Brave-Browser", "User Data")],
    ]) {
      const profiles = (await fs.readdir(userData).catch(() => [] as string[])).filter((n) => n === "Default" || n.startsWith("Profile "));
      for (const profile of profiles) {
        for (const dir of ["Cache", "Code Cache", "GPUCache"]) roots.push(["browser", `${browser} ${dir}`, path.join(userData, profile, dir)]);
      }
    }
    const ff = path.join(local, "Mozilla", "Firefox", "Profiles");
    for (const profile of await fs.readdir(ff).catch(() => [] as string[])) roots.push(["browser", "Firefox cache", path.join(ff, profile, "cache2")]);
  }

  return roots;
}

export async function cleanerCandidates(): Promise<CleanerCandidate[]> {
  const roots = await windowsJunkRoots();
  // Same budget and recency rule as cleaner.rs (SIZE_BUDGET, RECENTLY_USED).
  const deadline = Date.now() + 20_000;
  const recent = Date.now() - 24 * 60 * 60 * 1000;
  const seen = new Set<string>();
  const candidates: CleanerCandidate[] = [];
  // Small, well-defined locations first; temp (can be millions of files) last.
  roots.sort((a, b) => Number(a[0] === "temp") - Number(b[0] === "temp"));
  for (const [category, description, root] of roots) {
    if (!root) continue;
    const real = await fs.realpath(root).catch(() => null);
    if (!real || seen.has(real.toLowerCase())) continue;
    seen.add(real.toLowerCase());
    for (const entry of await fs.readdir(root).catch(() => [] as string[])) {
      const p = path.join(root, entry);
      const s = await fs.lstat(p).catch(() => null);
      if (!s || s.isSymbolicLink() || (category === "temp" && s.mtimeMs > recent)) continue;
      const [size, complete] = !s.isDirectory() ? [s.size, true] : Date.now() < deadline ? await dirSizeUntil(p, deadline) : [0, false];
      if (complete && size === 0) continue;
      candidates.push({ id: p, category, path: p, sizeBytes: size, sizeComplete: complete, description: `${description}: ${entry}` });
    }
  }
  return candidates.sort((a, b) => b.sizeBytes - a.sizeBytes);
}

// ---------- dispatch ----------

const HANDLERS: Record<string, Handler> = {
  get_system_snapshot: systemSnapshot,
  run_security_checks: securityChecks,
  list_startup_entries: startupEntries,
  get_network_snapshot: networkSnapshot,
  get_sensor_report: async ({ hours }) => JSON.parse(await runScript(
    script("../core/scripts/sensors.ps1"), { ENCSHIELD_SENSOR_HOURS: String(hours ?? 24) }, 10_000,
  )),
  get_privacy_info: async () => ({
    platform: process.platform === "win32" ? "windows" : process.platform === "darwin" ? "macos" : "other",
    supported: process.platform === "win32" || process.platform === "darwin",
    tool: process.platform === "win32" ? "pktmon" : "tcpdump",
    note: "Capturing needs an administrator prompt, so it only runs in the desktop app.",
  }),
  investigate_program: investigate,
  // AI Analyst API calls, sent from here so they carry no browser Origin (see aiProxy.ts).
  ai_http: async (args) => forwardRequest(args.request as ProxyRequest),
  // AI Analyst through the Claude Code CLI on this PC (the user's own Claude plan).
  ai_claude_code: async (args) => runClaudeCode(args.request as ClaudeCodeRequest),
  // ... or the OpenAI Codex CLI (the user's ChatGPT plan).
  ai_codex: async (args) => runCodex(args.request as CodexRequest),
  // FaceLock (Advanced): its own command line, in the folder the user chose (see facelock.ts).
  facelock: async (args) => runFaceLock(args.folder, args.args),
  facelock_update: async (args) => updateFaceLock(args.folder),
  // Read-only probes shared with the app (core/src/pro.rs); the UI normalizes their arrays.
  list_installed_apps: async () => JSON.parse(await runScript(script("../core/scripts/installed-apps.ps1"))),
  list_drivers: async () => JSON.parse(await runScript(script("../core/scripts/drivers.ps1"))),
  get_power_info: async () => JSON.parse(await runScript(script("../core/scripts/power.ps1"))),
  scan_directory: async (args) => buildTree(String(args.path), 0, Number(args.maxDepth ?? 3)),
  scan_cleaner_candidates: cleanerCandidates,
  list_quarantine: async () => [],
  reveal_in_file_manager: async (args) => {
    const target = String(args.path);
    await fs.access(target);
    // Opening Explorer changes nothing on the machine. Explorer needs the raw
    // /select,"path" form (same as fs_utils::reveal); Windows paths can't contain quotes.
    spawn("explorer.exe", [`/select,"${target}"`], { windowsVerbatimArguments: true, detached: true, stdio: "ignore" }).unref();
  },
};

// Pollers (System Monitor every 2 s, Network every 3 s) can fire again before
// a slow probe finishes; share the in-flight result instead of starting
// another PowerShell, so slow probes can never pile up.
const inFlight = new Map<string, Promise<unknown>>();

export async function handle(command: string, args: Args): Promise<unknown> {
  if (READ_ONLY_COMMANDS.has(command)) throw new Error(READ_ONLY_MESSAGE);
  // macOS / Linux: no PowerShell, so the probes go to the Rust core the desktop
  // app runs. The AI and FaceLock handlers are plain Node and work everywhere.
  // The process audit is Rust on every platform (Win32 APIs on Windows), not a PowerShell probe.
  if (command === "audit_processes" || command === "get_admin_access" || command === "get_site_visits" || command === "get_live_report" || command === "run_live_self_test" || command.endsWith("_firewall_rule") || command === "get_firewall_report" || command === "fix_firewall_setting" || (process.platform !== "win32" && !PORTABLE_COMMANDS.has(command))) return rustCall(command, args);
  const handler = HANDLERS[command];
  if (!handler) throw new Error(`Unknown command ${command}`);
  const key = `${command}:${JSON.stringify(args)}`;
  let pending = inFlight.get(key);
  if (!pending) {
    pending = handler(args).finally(() => inFlight.delete(key));
    inFlight.set(key, pending);
  }
  return pending;
}
