import { resolveLanguage, translate, type Message } from "./messages";
import { invoke } from "@tauri-apps/api/core";
import { confirm as tauriConfirm, open as tauriOpen } from "@tauri-apps/plugin-dialog";

// Mirrors the serde `rename_all = "camelCase"` structs in desktop/core/src/*.rs.
// Keep these in sync by hand — there's no shared codegen between the two yet.

export interface DiskSnapshot {
  name: string;
  mountPoint: string;
  totalBytes: number;
  availableBytes: number;
  fileSystem: string;
  isRemovable: boolean;
}

export interface ProcessSnapshot {
  pid: number;
  name: string;
  /** Share of a single core; can exceed 100 on multi-core machines. */
  cpuUsagePercent: number;
  memoryBytes: number;
  exePath: string | null;
}

export interface SystemSnapshot {
  hostName: string | null;
  osVersion: string | null;
  uptimeSeconds: number;
  cpuBrand: string;
  cpuUsagePercent: number;
  perCoreUsagePercent: number[];
  totalMemoryBytes: number;
  usedMemoryBytes: number;
  totalSwapBytes: number;
  usedSwapBytes: number;
  disks: DiskSnapshot[];
  processCount: number;
  topProcesses: ProcessSnapshot[];
}

export interface DirEntryNode {
  name: string;
  path: string;
  sizeBytes: number;
  isDir: boolean;
  children: DirEntryNode[];
  omittedChildren: number;
}

export interface CleanerCandidate {
  id: string;
  category: string;
  path: string;
  sizeBytes: number;
  /** False when the scan's time budget ran out first; sizeBytes is then a lower bound. */
  sizeComplete: boolean;
  description: string;
}

export interface CleanResult {
  path: string;
  success: boolean;
  error: string | null;
}

export type CheckStatus = "pass" | "warn" | "fail" | "unknown";

export interface SecurityCheck {
  id: string;
  category: string;
  title: string;
  status: CheckStatus;
  detail: string;
  remediation: string | null;
  weight: number;
}

export interface SecurityReport {
  supported: boolean;
  score: number | null;
  osName: string | null;
  osBuild: string | null;
  isAdmin: boolean;
  checks: SecurityCheck[];
  error: string | null;
}

export interface StartupEntry {
  id: string;
  source: string;
  name: string;
  command: string;
  location: string;
  scope: "user" | "machine";
  enabled: boolean;
  canToggle: boolean;
}

export interface StartupReport {
  supported: boolean;
  isAdmin: boolean;
  entries: StartupEntry[];
}

/** True inside the Tauri webview; false when the frontend runs in a plain browser (`npm run dev`). */
export const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

interface ElectronBridge {
  invoke<T>(command: string, args?: Record<string, unknown>): Promise<T>;
  canElevateProcessAudit?(): Promise<boolean>;
  elevateProcessAudit?(): Promise<void>;
  elevateRecovery(): Promise<void>;
  confirm(message: string, title: string, labels: { cancel: string; accept: string }): Promise<boolean>;
  pickFolder(): Promise<string | null>;
  pickFile(name: string, extensions: string[]): Promise<string | null>;
  openExternal(url: string): Promise<void>;
}

declare global {
  interface Window { encShieldDesktop?: ElectronBridge }
}

export const electronDesktop = typeof window !== "undefined" ? window.encShieldDesktop : undefined;
export const isDesktop = isTauri || !!electronDesktop;

/**
 * Where data comes from: the Rust backend in the app, or in a plain browser
 * (`npm run dev`) either the dev server's live bridge (real, read-only data
 * from this PC, see live/) or fabricated mock data.
 */
export type DataSource = "app" | "live" | "mock" | "unavailable";

const SOURCE_KEY = "desktop-analyser:data-source";

function preferredBrowserSource(): "live" | "mock" {
  try {
    return localStorage.getItem(SOURCE_KEY) === "mock" ? "mock" : "live";
  } catch {
    return "live";
  }
}

/** Switches the browser preview between live and mock data, then reloads. */
export function setBrowserDataSource(source: "live" | "mock") {
  try {
    localStorage.setItem(SOURCE_KEY, source);
  } catch {
    // private window: the choice just won't stick
  }
  window.location.reload();
}

let liveAvailable: Promise<boolean> | null = null;

function checkLiveBridge(): Promise<boolean> {
  liveAvailable ??= fetch("/__live/ping", { headers: { "x-live-bridge": "1" } })
    .then(async (response) => response.ok && response.headers.get("content-type")?.includes("application/json") === true && (await response.json()).ok === true)
    .catch(() => false);
  return liveAvailable;
}

export async function dataSource(): Promise<DataSource> {
  if (isDesktop) return "app";
  if (preferredBrowserSource() === "mock") return "mock";
  return await checkLiveBridge() ? "live" : import.meta.env.DEV ? "mock" : "unavailable";
}

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  if (electronDesktop) return electronDesktop.invoke<T>(command, args);
  if (isTauri) return invoke<T>(command, args);
  const source = await dataSource();
  if (source === "unavailable") throw new Error("Open EncShield through the local app preview to read this computer’s data.");
  if (source === "live") {
    const res = await fetch(`/__live/${command}`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-live-bridge": "1" },
      body: JSON.stringify(args ?? {}),
    });
    const payload = (await res.json()) as { data?: T; error?: string };
    if (!res.ok) throw new Error(payload.error ?? `Live bridge error ${res.status}`);
    return payload.data as T;
  }
  // Lets the UI be developed and previewed in a browser without the Rust side.
  const { mockInvoke } = await import("./mock");
  return mockInvoke<T>(command, args);
}

let readingSystem: Promise<SystemSnapshot> | undefined;
export function getSystemSnapshot(): Promise<SystemSnapshot> {
  return readingSystem ??= call<SystemSnapshot>("get_system_snapshot").finally(() => { readingSystem = undefined; });
}

export function killProcess(pid: number): Promise<void> {
  return call("kill_process", { pid });
}

export function scanDirectory(path: string, maxDepth: number): Promise<DirEntryNode> {
  return call("scan_directory", { path, maxDepth });
}

export function revealInFileManager(path: string): Promise<void> {
  return call("reveal_in_file_manager", { path });
}

export function scanCleanerCandidates(): Promise<CleanerCandidate[]> {
  return call("scan_cleaner_candidates");
}

export function cleanItems(paths: string[]): Promise<CleanResult[]> {
  return call("clean_items", { request: { paths }, ...(electronDesktop ? { language: document.documentElement.lang } : {}) });
}

export interface ProjectArtifact {
  id: number;
  project: string;
  kind: string;
  folder: string;
  sizeBytes: number;
  sizeComplete: boolean;
  modifiedMs: number | null;
}

export interface ProjectScan {
  scanId: number;
  root: string;
  discoveryComplete: boolean;
  items: ProjectArtifact[];
}

export function scanProjectArtifacts(root: string): Promise<ProjectScan> {
  return call("scan_project_artifacts", { root });
}

export function cleanProjectArtifacts(scanId: number, ids: number[]): Promise<CleanResult[]> {
  return call("clean_project_artifacts", { scanId, ids });
}

export function runSecurityChecks(): Promise<SecurityReport> {
  return call("run_security_checks");
}

export function listStartupEntries(): Promise<StartupReport> {
  return call("list_startup_entries");
}

export function setStartupEntryEnabled(id: string, enabled: boolean): Promise<void> {
  return call("set_startup_entry_enabled", { id, enabled });
}

/** Native confirmation dialog in the app; falls back to `window.confirm` in a browser. */
export async function confirmAction(message: string, title = "EncShield"): Promise<boolean> {
  const language = resolveLanguage([document.documentElement.lang]);
  const cancel = translate(language, "Cancel");
  const accept = translate(language, "Continue");
  if (electronDesktop) return electronDesktop.confirm(message, title, { cancel, accept });
  if (isTauri) return tauriConfirm(message, { title, kind: "warning", cancelLabel: cancel, okLabel: accept });
  return window.confirm(message);
}

/** Native folder picker; `null` if cancelled or unavailable. */
export async function pickFolder(prompt: Message = "Folder to scan"): Promise<string | null> {
  if (electronDesktop) return electronDesktop.pickFolder();
  if (!isTauri) return window.prompt(translate(resolveLanguage([document.documentElement.lang]), prompt)) || null;
  const result = await tauriOpen({ directory: true, multiple: false });
  return typeof result === "string" ? result : null;
}

// ---------- File recovery ----------

export interface RecoveryVolume {
  id: string;
  name: string;
  fileSystem: string;
  sizeBytes: number;
  mountPoint: string | null;
  removable: boolean;
  ssd: boolean;
  /** Why it can't be scanned; null when it can. */
  blocked: string | null;
}

/** good: checked · unknown: probably fine, not provable · damaged: incomplete · lost: overwritten or erased. */
export type FileCondition = "good" | "unknown" | "damaged" | "lost";

export interface RecoveredFile {
  id: number;
  name: string;
  folder: string | null;
  sizeBytes: number;
  modifiedMs: number | null;
  condition: FileCondition;
  /** Found by its contents; the original name is gone. */
  carved: boolean;
}

export type RecoveryPhase = "idle" | "opening" | "records" | "searching" | "done" | "stopped" | "failed";

export interface RecoveryStatus {
  scan: number;
  phase: RecoveryPhase;
  sourceName: string | null;
  fileSystem: string | null;
  doneBytes: number;
  totalBytes: number;
  notes: string[];
  error: string | null;
  found: number;
  files: RecoveredFile[];
  saving: boolean;
  savedBytes: number;
  savingTotal: number;
}

export type RecoveryTarget = { kind: "volume"; id: string } | { kind: "image"; path: string };
export type RecoveryPreview = { kind: "image"; dataUrl: string } | { kind: "text"; text: string } | { kind: "none"; reason: string };

export interface RecoverySaveReport {
  folder: string;
  saved: number;
  savedBytes: number;
  stopped: boolean;
  failed: { name: string; error: string }[];
}

export const listRecoveryVolumes = (): Promise<RecoveryVolume[]> => call("recovery_volumes");
export const startRecovery = (target: RecoveryTarget, deep: boolean): Promise<void> => call("recovery_start", { target, deep });
/** Progress plus the files found since index `from`; a different `scan` starts from 0. */
export const getRecoveryStatus = (scan: number, from: number): Promise<RecoveryStatus> => call("recovery_status", { scan, from });
export const stopRecovery = (): Promise<void> => call("recovery_stop");
export const previewRecovered = (id: number): Promise<RecoveryPreview> => call("recovery_preview", { id });
export const saveRecovered = (ids: number[], dest: string, keepFolders: boolean): Promise<RecoverySaveReport> => call("recovery_save", { ids, dest, keepFolders });
export const restartAsAdmin = (): Promise<void> =>
  electronDesktop ? electronDesktop.elevateRecovery() : call("recovery_restart_as_admin");

export type IpScope = "public" | "private" | "loopback" | "linkLocal" | "multicast" | "unspecified";
export type Severity = "info" | "medium" | "high";

export interface NetFlag {
  code: string;
  severity: Severity;
  message: string;
}

export interface SignatureInfo {
  status: string;
  signer: string | null;
}

export interface ConnectionView {
  id: string;
  protocol: string;
  state: string;
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  remoteScope: IpScope;
  remoteHosts: string[];
  /** Names among remoteHosts on the bundled adult-site list (about 54,000 domains). */
  adultHosts?: string[];
  service: string | null;
  pid: number;
  processName: string;
  exePath: string | null;
  signature: SignatureInfo | null;
  flags: NetFlag[];
}

export interface ListenerView {
  protocol: string;
  state: string;
  address: string;
  port: number;
  allInterfaces: boolean;
  service: string | null;
  pid: number;
  processName: string;
  exePath: string | null;
}

/** A VM on a shared or bridged network (macOS vmnet): the kernel forwards its traffic, so no app owns it. */
export interface VmTraffic {
  /** The VM's name in UTM, else its host name, else its MAC address. */
  name: string;
  hostname: string | null;
  ip: string | null;
  mac: string;
  /** `vmenet0`: the VM's interface on the Mac. */
  interface: string;
  bridge: string;
  app: string | null;
  /** Bytes delivered to / sent by the VM since its interface came up. */
  rxBytes: number;
  txBytes: number;
  /** Download / upload rate since the previous snapshot; null on the first. */
  rxPerSec: number | null;
  txPerSec: number | null;
}

export interface NetworkSnapshot {
  supported: boolean;
  capturedAtMs: number;
  connections: ConnectionView[];
  listeners: ListenerView[];
  dnsNamesKnown: number;
  /** Where connection names come from: Windows' DNS cache, the macOS watcher, or nowhere yet. */
  siteNames?: SiteNames;
  /** macOS: virtual machines whose traffic the kernel forwards for them. */
  virtualMachines?: VmTraffic[];
  error: string | null;
}

export function getNetworkSnapshot(): Promise<NetworkSnapshot> {
  return call("get_network_snapshot");
}

export interface SiteWatchStatus {
  running: boolean;
  interface: string | null;
  startedAtMs: number | null;
  namesLearned: number;
  error: string | null;
}

export interface SiteNames {
  source: "dnsCache" | "watcher" | "none";
  watcherAvailable: boolean;
  watcher: SiteWatchStatus | null;
}

/** macOS: asks for the password and starts learning site names in the background. */
export function startSiteWatch(): Promise<void> {
  return call("start_site_watch");
}

export function stopSiteWatch(): Promise<void> {
  return call("stop_site_watch");
}

export interface SiteVisit {
  atMs: number;
  host: string;
  browser: string;
  adult: boolean;
}

export interface HistorySource {
  browser: string;
  status: "ok" | "needsAccess" | "error";
  detail: string | null;
}

export interface SiteVisits {
  visits: SiteVisit[];
  sources: HistorySource[];
}

/** Sites visited in browsers since `sinceMs` (site name and time only). */
export function getSiteVisits(sinceMs: number): Promise<SiteVisits> {
  return call("get_site_visits", { sinceMs });
}

export type PrivacyLevel = "high" | "medium" | "info" | "good";

export interface PrivacyInfo {
  platform: "windows" | "macos" | "linux" | "other";
  supported: boolean;
  tool: string;
  note: string;
}

export interface PrivacyFinding {
  level: PrivacyLevel;
  title: string;
  detail: string;
  remediation: string | null;
}

/** `adult` when the name is an adult site. */
export type SiteCategory = "adult";

export interface PrivacyName {
  name: string;
  count: number;
  category?: SiteCategory | null;
}

export interface PrivacyDestination {
  address: string;
  name: string | null;
  bytes: number;
  packets: number;
  quic: boolean;
  category?: SiteCategory | null;
}

/** What one VM did during the capture, recorded on its bridge before the Mac's NAT (macOS). */
export interface VmActivity {
  name: string;
  address: string;
  bytes: number;
  packets: number;
  domains: PrivacyName[];
  destinations: PrivacyDestination[];
  adultDomains: string[];
}

export interface PrivacyReport {
  supported: boolean;
  platform: string;
  tool: string;
  interface: string | null;
  durationSecs: number;
  capturedAtMs: number;
  totalPackets: number;
  totalBytes: number;
  plaintextDnsQueries: number;
  tlsHandshakes: number;
  quicPackets: number;
  dotPackets: number;
  visibleDomains: number;
  dnsQueries: PrivacyName[];
  tlsNames: (PrivacyName & { ech: boolean })[];
  resolvers: { address: string; queries: number; kind: "local" | "public" | "other"; label: string | null }[];
  destinations: PrivacyDestination[];
  encryptedDnsProviders: string[];
  /** Adult sites among the names this computer looked up or connected to. */
  adultDomains?: string[];
  /** macOS: virtual machines on a shared network and what they did. */
  virtualMachines?: VmActivity[];
  findings: PrivacyFinding[];
  error: string | null;
}

export function getPrivacyInfo(): Promise<PrivacyInfo> {
  return call("get_privacy_info");
}

/** Records traffic for `seconds` (the backend clamps to 10–60) after an admin prompt. */
export function runPrivacyCapture(seconds: number): Promise<PrivacyReport> {
  return call("run_privacy_capture", { seconds });
}

export interface ScheduledTaskRef {
  path: string;
  name: string;
  state: string;
  command: string;
}

export interface ServiceRef {
  name: string;
  displayName: string;
  state: string;
  startMode: string;
  pathName: string;
}

export interface FileFacts {
  exists: boolean;
  sizeBytes: number;
  createdUtc: string | null;
  modifiedUtc: string | null;
  sha256: string | null;
  signatureStatus: string | null;
  signer: string | null;
  productName: string | null;
  companyName: string | null;
  fileDescription: string | null;
  zoneId: number | null;
  referrerUrl: string | null;
  hostUrl: string | null;
  /** macOS: the app that downloaded the file. */
  downloadAgent?: string | null;
  scheduledTasks: ScheduledTaskRef[];
  services: ServiceRef[];
  installedProgram: { name: string; publisher: string; installLocation: string } | null;
}

export interface RunningInstance {
  pid: number;
  commandLine: string;
  startedAtMs: number;
  parentPid: number | null;
  parentName: string | null;
  parentExe: string | null;
}

export interface Investigation {
  path: string;
  file: FileFacts;
  instances: RunningInstance[];
  startupEntries: StartupEntry[];
  protectedReason: string | null;
  isAdmin: boolean;
  originSummary: string[];
}

export interface QuarantineItem {
  id: string;
  originalPath: string;
  fileName: string;
  sizeBytes: number;
  sha256: string | null;
  quarantinedAtMs: number;
}

export interface ScanResult {
  threatFound: boolean;
  message: string;
}

export function investigateProgram(path: string): Promise<Investigation> {
  return call("investigate_program", { path });
}

export function stopProgram(path: string): Promise<number> {
  return call("stop_program", { path });
}

export function defenderScan(path: string): Promise<ScanResult> {
  return call("defender_scan", { path });
}

export function disableProgramTask(path: string, taskPath: string, taskName: string): Promise<void> {
  return call("disable_program_task", { path, taskPath, taskName });
}

export function quarantineProgram(path: string): Promise<QuarantineItem> {
  return call("quarantine_program", { path });
}

export function listQuarantine(): Promise<QuarantineItem[]> {
  return call("list_quarantine");
}

export function restoreQuarantined(id: string): Promise<void> {
  return call("restore_quarantined", { id });
}

export function deleteQuarantined(id: string): Promise<void> {
  return call("delete_quarantined", { id });
}

/** Opens a URL in the user's default browser. */
export async function openExternal(url: string): Promise<void> {
  if (electronDesktop) return electronDesktop.openExternal(url);
  if (!isTauri) {
    window.open(url, "_blank", "noopener");
    return;
  }
  const { open } = await import("@tauri-apps/plugin-shell");
  await open(url);
}

/** PowerShell's ConvertTo-Json collapses a 1-item array to an object and an empty one to null. */
function many<T>(value: T | T[] | null | undefined): T[] {
  return value == null ? [] : Array.isArray(value) ? value : [value];
}

export interface InstalledApp {
  /** "<root>|<registry key>", stable across scans. */
  id: string;
  name: string;
  publisher: string;
  version: string;
  /** yyyy-mm-dd, when the installer recorded one. */
  installDate: string | null;
  sizeBytes: number | null;
  location: string;
  scope: "user" | "machine";
  canUninstall: boolean;
}

export async function listInstalledApps(): Promise<{ isAdmin: boolean; apps: InstalledApp[] }> {
  const raw = await call<{ isAdmin: boolean; apps: InstalledApp | InstalledApp[] | null }>("list_installed_apps");
  return { isAdmin: Boolean(raw.isAdmin), apps: many(raw.apps) };
}

/** Starts the program's own uninstaller (which may ask for elevation and confirmation itself). */
export function uninstallApp(id: string): Promise<void> {
  return call("uninstall_app", { id });
}

export interface DriverInfo {
  device: string;
  deviceClass: string;
  provider: string;
  version: string;
  /** yyyy-mm-dd */
  date: string | null;
  signed: boolean;
  signer: string;
  inf: string;
}

export async function listDrivers(): Promise<DriverInfo[]> {
  return many((await call<{ drivers: DriverInfo | DriverInfo[] | null }>("list_drivers")).drivers);
}

export interface PowerInfo {
  cpuName: string;
  baseMhz: number;
  cores: number;
  logical: number;
  /** Effective speed as % of base clock; above 100 means boosting. */
  performancePct: number;
  corePerformancePct: number[];
  /** `sensor`: the raw sensor name on macOS (`PMU tdie3`), shown as a tooltip. */
  thermalZones: { name: string; celsius: number; sensor?: string }[];
  batteryPercent: number | null;
  onAc: boolean;
  powerPlan: string | null;
  /** macOS only: the system's throttling signal ("Nominal", "Serious (throttling)", ...). */
  thermalState?: string | null;
  /** macOS (Apple silicon): performance and efficiency core counts. */
  performanceCores?: number | null;
  efficiencyCores?: number | null;
  /** What this system can't report, in plain words. */
  note?: string | null;
  /** Apple silicon: average of the CPU die sensors. */
  cpuCelsius?: number | null;
  /** Apple silicon: live clock per CPU cluster (IOReport), sampled over 250 ms. */
  clusters?: ClusterSpeed[];
  coreSpeeds?: CoreSpeed[];
  /** macOS and Linux; Windows reports none. */
  platform?: "macos" | "linux";
  /** Linux: `base` is the rated clock (above 100% is boosting), `max` the top clock. */
  baseKind?: "base" | "max";
  /** Power consumption (macOS, Linux); absent where the system exposes none. */
  power?: PowerDraw | null;
}

export interface PowerComponent {
  /** `CPU`, `GPU`, `Neural Engine`, `Memory`, `CPU package`... */
  name: string;
  watts: number;
  /** Measured inside another component (Linux: CPU cores within the CPU package); not added to the total. */
  partOf?: string;
}

export interface PowerDraw {
  /** What the whole computer is using right now. */
  systemWatts: number | null;
  /** Where `systemWatts` comes from, in plain words. */
  systemSource: string | null;
  /** Coming in from the charger. */
  adapterWatts: number | null;
  /** Battery flow: positive while discharging, negative while charging. */
  batteryWatts: number | null;
  /** Parts measured separately; they don't add up to the system total. */
  components: PowerComponent[];
  /** What couldn't be read, and how to enable it. */
  note: string | null;
}

export interface ClusterSpeed {
  name: string;
  kind: "performance" | "efficiency";
  /** Average clock while running; 0 when idle the whole sample. */
  mhz: number;
  maxMhz: number;
  activePct: number;
}

export interface CoreSpeed {
  name: string;
  kind: "performance" | "efficiency";
  mhz: number;
  activePct: number;
}

export async function getPowerInfo(): Promise<PowerInfo> {
  const raw = await call<PowerInfo>("get_power_info");
  return {
    ...raw,
    corePerformancePct: many(raw.corePerformancePct),
    thermalZones: many(raw.thermalZones),
    clusters: raw.clusters ? many(raw.clusters) : [],
    coreSpeeds: raw.coreSpeeds ? many(raw.coreSpeeds) : [],
  };
}

export interface ProxyRequest {
  url: string;
  method: string;
  headers: [string, string][];
  body: string | null;
}

export interface ProxyResponse {
  status: number;
  headers: [string, string][];
  body: string;
}

/** One AI Analyst API request, sent by the app (Rust) or the dev server instead of the web view. */
export function aiHttp(request: ProxyRequest): Promise<ProxyResponse> {
  return call("ai_http", { request });
}

export interface ClaudeCodeRequest {
  model: string;
  systemPrompt: string;
  jsonSchema: string;
  prompt: string;
  /** A token from `claude setup-token`; without one, Claude Code's own sign-in is used. */
  oauthToken?: string | null;
}

export interface ClaudeCodeResult {
  structuredOutput: unknown;
  isError: boolean;
  result: string;
  inputTokens: number;
  outputTokens: number;
  model: string;
}

/** Runs one review with the Claude Code CLI installed on this PC (the app or the dev server starts it). */
export function aiClaudeCode(request: ClaudeCodeRequest): Promise<ClaudeCodeResult> {
  return call("ai_claude_code", { request });
}

export interface CodexRequest {
  /** Empty: Codex's configured default model. */
  model: string;
  prompt: string;
  jsonSchema: string;
  accessToken?: string;
}

/** Runs one review with the OpenAI Codex CLI installed on this PC (the app or the dev server starts it). */
export function aiCodex(request: CodexRequest): Promise<ClaudeCodeResult> {
  return call("ai_codex", { request });
}

/** Native file picker; `null` if cancelled. In a browser, asks for the path. */
export async function pickFile(name: string, extensions: string[]): Promise<string | null> {
  if (electronDesktop) return electronDesktop.pickFile(name, extensions);
  if (!isTauri) return window.prompt(`Full path of the ${name} file`) || null;
  const result = await tauriOpen({ multiple: false, filters: [{ name, extensions }] });
  return typeof result === "string" ? result : null;
}

/** Native picker for a file of any type; `null` if cancelled. */
export async function pickAnyFile(prompt: Message): Promise<string | null> {
  if (electronDesktop) return electronDesktop.pickFile("", []);
  if (!isTauri) return window.prompt(translate(resolveLanguage([document.documentElement.lang]), prompt)) || null;
  const result = await tauriOpen({ multiple: false });
  return typeof result === "string" ? result : null;
}

// FaceLock prints snake_case JSON (desktop/facelock/facelock.py); kept as is.
export interface FaceLockRules {
  threshold: number;
  min_face_width: number;
  check_interval_sec: number;
  strikes_to_lock: number;
  unclear_strikes_to_lock: number;
  lock_on_clear_face: boolean;
  lock_on_unverified_face: boolean;
  lock_on_unverified_input: boolean;
  lock_on_camera_loss: boolean;
  camera_loss_sec: number;
  trust_enabled: boolean;
  trust_after_signins: number;
  trust_window_min: number;
  trust_minutes: number;
}

export interface FaceLockAngleResult {
  frames: number;
  original: number;
  matched: number;
  angles: number;
  added: number;
  timeouts: [number, number];
}

export interface FaceLockTrainingStatus {
  angles?: number;
  angle_cutoff?: number;
  active: boolean;
  saved: boolean;
  min_person: number;
  min_strangers: number;
  smallest_group: number;
  strangers: number;
}

type TrainingScores = { rejected: number; accepted: number; gap: number; angle_rejected?: number };
export interface FaceLockComparison {
  angles?: number;
  angle_cutoff?: number;
  token: string;
  eligible: boolean;
  cutoff: number;
  allowed: number;
  strangers: number;
  before: TrainingScores;
  after: TrainingScores;
}

export interface FaceLockStatus {
  training?: FaceLockTrainingStatus;
  version: number;
  monitor_version?: number | null;
  keyboard_supported?: boolean;
  keyboard_active?: boolean;
  home: string;
  running: boolean;
  state: "watching" | "paused" | "locked" | "trusted" | "inactive" | "stopped";
  state_until?: number | null;
  paused: boolean;
  model: string;
  threshold: number;
  camera: number;
  keep_lock_photos: boolean;
  photo_days: number;
  strikes_to_lock: number;
  detection_rules?: FaceLockRules;
  people: { name: string; samples: Record<string, number>; crops: number }[];
  models: { id: string; builtin: boolean; path: string; exists: boolean; threshold: number; dim: number | null; active: boolean; samples: number }[];
  locks: { day: number; week: number; false_week: number; to_review: number };
  /** The allowed person's match scores while in view, last 24 recorded hours. */
  score: { checks: number; typical: number | null; lowest: number | null };
  hours: { hour: string; checks: number; average: number; lowest: number }[];
}

export interface FaceLockEvent {
  id: string;
  /** Unix seconds. */
  time: number;
  kind: "clear" | "unclear" | "camera" | "keyboard";
  reason?: "startup" | "dark" | "offline" | "frozen" | "no_fresh_frame" | "no_face" | "unclear" | "mismatch" | null;
  score: number | null;
  model: string;
  /** Seconds until someone signed back in; null if nobody has yet. */
  signin_after: number | null;
  /** An allowed person's name, "stranger", or null while not reviewed. */
  label: string | null;
  has_photo: boolean;
  can_teach: boolean;
}

export interface FaceLockQuality {
  id: string;
  threshold: number;
  samples: number;
  strangers: number;
  suggested: number | null;
  you?: { median: number; worst5: number; rejected: number };
  others?: { median: number; highest5: number; accepted: number };
}

/** Runs one FaceLock command in its folder ("" = %USERPROFILE%\FaceLock) and returns what it prints. */
export function faceLock<T = unknown>(folder: string, args: string[]): Promise<T> {
  return call("facelock", { folder, args });
}

/** Installs this app's FaceLock scripts into the folder (the previous facelock.py is kept as .bak) and runs FaceLock's installer; returns its output. */
export function faceLockUpdate(folder: string): Promise<string> {
  return call("facelock_update", { folder });
}

// ---------- Camera, microphone, screen recording, location (core/src/sensors.rs) ----------

export type SensorKind = "camera" | "microphone" | "screen" | "location";

export interface SensorApp {
  bundleId: string;
  name: string;
  path: string | null;
  /** Part of macOS itself. */
  system: boolean;
}

export interface SensorSession {
  kind: SensorKind;
  app: SensorApp;
  startMs: number;
  /** null while still in use. */
  endMs: number | null;
}

export interface SensorGrant {
  kind: SensorKind;
  app: SensorApp;
  access: "allowed" | "denied" | "limited";
  changedMs: number | null;
}

export interface SensorReport {
  supported: boolean;
  availableKinds?: SensorKind[];
  active: SensorSession[];
  sessions: SensorSession[];
  historySinceMs: number;
  /** null when the permission list couldn't be read: see grantsError. */
  grants: SensorGrant[] | null;
  /** "full-disk-access" when macOS blocked reading the privacy database. */
  grantsError: string | null;
  error: string | null;
}

// ---------- Process audit: hidden processes and abnormal behaviour (core/src/processes.rs) ----------

export interface ProcessView {
  name: string;
  detail: string;
  count: number;
}

export interface HiddenProcess {
  pid: number;
  name: string | null;
  exePath: string | null;
  seenBy: string[];
  missingFrom: string[];
  severity: Severity;
  message: string;
}

export interface ProcessFinding {
  pid: number;
  parentPid: number | null;
  name: string;
  exePath: string | null;
  parentName: string | null;
  commandLine: string;
  userId: number | null;
  cpuPercent: number;
  startedMs: number;
  signature: { status: string; signer: string | null } | null;
  severity: Severity;
  flags: NetFlag[];
}

export interface ProcessAudit {
  /** Older native builds omit this field. */
  method?: "native" | "windows-lists";
  supported: boolean;
  scannedAtMs: number;
  durationMs: number;
  processCount: number;
  views: ProcessView[];
  hidden: HiddenProcess[];
  findings: ProcessFinding[];
  systemFlags: NetFlag[];
  error: string | null;
}

export function auditProcesses(): Promise<ProcessAudit> {
  return call("audit_processes");
}

export function getSensorReport(hours: number): Promise<SensorReport> {
  return call("get_sensor_report", { hours });
}

/** The app must ask again before it can use this device (macOS `tccutil reset`). */
export function resetSensorAccess(kind: SensorKind, bundleId: string): Promise<void> {
  return call("reset_sensor_access", { kind, bundleId });
}

export type PrivacyPane = "full-disk-access" | "camera" | "microphone" | "screen" | "location";

/** Opens the matching System Settings privacy pane. */
export function openPrivacyPane(pane: PrivacyPane): Promise<void> {
  return call("open_privacy_pane", { pane });
}

// ---------- Administrator access history (core/src/admin_access.rs) ----------

export type AdminEventKind = "prompt" | "no-prompt" | "sudo" | "su" | "pkexec" | "remote-login" | "sign-in" | "explicit-credentials" | "group-change";

export interface AdminEvent {
  atMs: number;
  kind: AdminEventKind;
  success: boolean;
  severity: Severity;
  title: string;
  /** What it was for: the right in plain words, the command, the group. */
  detail: string;
  /** Account whose credentials were used. */
  user: string | null;
  /** Account the action ran as (root, or a Windows group). */
  targetUser: string | null;
  /** Program that asked for the access. */
  app: string | null;
  appPath: string | null;
  command: string | null;
  remoteAddress: string | null;
  /** macOS authorization right, Windows event id, or sudo's failure reason. */
  raw: string | null;
}

export interface AdminAccessReport {
  supported: boolean;
  platform: string;
  /** Newest first. */
  events: AdminEvent[];
  historySinceMs: number;
  /** "needs-admin" (Windows), "needs-journal-group" (Linux), or a message. */
  error: string | null;
}

/** When administrator access was used, by whom and for what, over the last `hours`. */
export function getAdminAccess(hours: number): Promise<AdminAccessReport> {
  return call("get_admin_access", { hours });
}

// ---------- Live Detection (remote code execution) ----------

export type LiveStepKind = "trigger" | "exec" | "download" | "recon" | "escalate" | "persist" | "connect";

export interface LiveStep {
  atMs: number;
  kind: LiveStepKind;
  pid: number;
  process: string;
  detail: string;
  flags: NetFlag[];
}

export interface LiveProcRef {
  pid: number;
  name: string;
  exe: string | null;
  cmd: string;
}

export interface LiveIncident {
  commandAction?: "warning" | "stopped" | "allowed" | "expired" | "failed";
  id: string;
  startedAtMs: number;
  lastAtMs: number;
  severity: Severity;
  title: string;
  summary: string;
  origin: LiveProcRef;
  suspect: LiveProcRef;
  steps: LiveStep[];
  /** Found running when the watch started. */
  preexisting: boolean;
}

export interface LiveStats {
  startedAtMs: number;
  intervalMs: number;
  ticks: number;
  processesChecked: number;
  avgTickUs: number;
  maxTickUs: number;
  services: number;
  lastSocketReadMs: number | null;
}

export type CommandMode = "off" | "warning" | "lock";
export interface CommandStatus {
  mode: CommandMode;
  ready: boolean;
  native: boolean;
  error: string | null;
  reviewable: string[];
  approvals: { id: string; until: number }[];
}

export interface LiveReport {
  commandStatus?: CommandStatus;
  supported: boolean;
  running: boolean;
  stats: LiveStats;
  incidents: LiveIncident[];
  error: string | null;
}

/** The background watch's state: incidents since the app started, and how fast it checks. */
export function getLiveReport(): Promise<LiveReport> {
  return call("get_live_report");
}

export function setCommandMode(mode: CommandMode): Promise<CommandMode> {
  return call("set_command_mode", { mode, language: document.documentElement.lang });
}

export function reviewCommand(id: string): Promise<{ command: string; executable: string; parent: string }> {
  return call("review_command", { id });
}

export function allowCommand(id: string): Promise<void> {
  return call("allow_command_once", { id });
}

export function revokeCommand(id: string): Promise<void> {
  return call("revoke_command", { id });
}

/** Starts a harmless process that looks like a reverse shell, to see detection working. */
export function runLiveSelfTest(): Promise<number> {
  return call("run_live_self_test");
}
