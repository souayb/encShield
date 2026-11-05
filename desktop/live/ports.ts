// TypeScript ports of the pure logic in desktop-core, for the browser
// dev-mode live bridge only. The Rust versions (security.rs, network.rs,
// threat.rs) are authoritative and unit-tested; keep these in step with them.

import type {
  CheckStatus,
  FileFacts,
  IpScope,
  NetFlag,
  RunningInstance,
  SecurityCheck,
  SecurityReport,
  SignatureInfo,
} from "../src/lib/tauri";

// ---------- security.rs ----------

export interface RawPosture {
  osName?: string | null;
  osBuild?: string | null;
  isAdmin?: boolean | null;
  defenderAntivirusEnabled?: boolean | null;
  defenderRealtimeEnabled?: boolean | null;
  defenderTamperProtected?: boolean | null;
  defenderSignatureAgeDays?: number | null;
  antivirusProducts: { name: string; enabled: boolean; upToDate: boolean }[];
  firewallProfiles: { name: string; enabled: boolean }[];
  bitlockerProtection?: number | null;
  uacEnabled?: boolean | null;
  uacConsentPromptAdmin?: number | null;
  secureBootEnabled?: boolean | null;
  daysSinceLastUpdate?: number | null;
  smb1Enabled?: boolean | null;
  rdpEnabled?: boolean | null;
  rdpNlaRequired?: boolean | null;
  autoLogonWithStoredPassword?: boolean | null;
  guestAccountEnabled?: boolean | null;
  smartscreenEnabled?: boolean | null;
}

const UNREADABLE = "Could not be read (may require running as administrator)";

type Spec = { id: string; category: string; title: string; weight: number };

function check(spec: Spec, status: CheckStatus, detail: string, remediation: string): SecurityCheck {
  return { ...spec, status, detail, remediation: status === "pass" ? null : remediation };
}

const isDefender = (name: string) => /defender|windows security/i.test(name);

export function evaluate(raw: RawPosture): SecurityReport {
  const thirdParty = raw.antivirusProducts.find((p) => p.enabled && !isDefender(p.name));
  const checks: SecurityCheck[] = [];

  {
    const spec = { id: "antivirus", category: "Malware protection", title: "Antivirus real-time protection", weight: 3 };
    const fix = "Open Windows Security > Virus & threat protection and turn on Real-time protection.";
    if (raw.defenderRealtimeEnabled === true && raw.defenderAntivirusEnabled !== false) {
      checks.push(check(spec, "pass", "Microsoft Defender real-time protection is on", fix));
    } else if (thirdParty) {
      checks.push(check(spec, "pass", `${thirdParty.name} is active`, fix));
    } else if (raw.defenderRealtimeEnabled === false) {
      checks.push(check(spec, "fail", "No antivirus is providing real-time protection", fix));
    } else if (raw.antivirusProducts.some((p) => p.enabled)) {
      checks.push(check(spec, "pass", "An antivirus product reports itself as enabled", fix));
    } else if (raw.antivirusProducts.length > 0) {
      checks.push(check(spec, "fail", "Antivirus products are installed but none is enabled", fix));
    } else {
      checks.push(check(spec, "unknown", UNREADABLE, fix));
    }
  }
  {
    const spec = { id: "av-signatures", category: "Malware protection", title: "Antivirus definitions up to date", weight: 2 };
    const fix = "Open Windows Security > Virus & threat protection > Protection updates and click Check for updates.";
    const days = raw.defenderSignatureAgeDays;
    if (thirdParty) {
      const stale = raw.antivirusProducts.filter((p) => p.enabled && !p.upToDate).map((p) => p.name);
      checks.push(
        stale.length === 0
          ? check(spec, "pass", "Active antivirus reports up-to-date definitions", fix)
          : check(spec, "fail", `Out-of-date definitions: ${stale.join(", ")}`, fix),
      );
    } else if (days === null || days === undefined) checks.push(check(spec, "unknown", UNREADABLE, fix));
    else if (days <= 3) checks.push(check(spec, "pass", `Definitions are ${days} day(s) old`, fix));
    else if (days <= 7) checks.push(check(spec, "warn", `Definitions are ${days} days old`, fix));
    else checks.push(check(spec, "fail", `Definitions are ${days} days old`, fix));
  }
  {
    const spec = { id: "tamper-protection", category: "Malware protection", title: "Defender tamper protection", weight: 1 };
    const fix = "Open Windows Security > Virus & threat protection settings and turn on Tamper Protection.";
    if (thirdParty) checks.push(check(spec, "pass", "Not applicable: a third-party antivirus is active", fix));
    else if (raw.defenderTamperProtected === true) checks.push(check(spec, "pass", "Tamper protection is on", fix));
    else if (raw.defenderTamperProtected === false) checks.push(check(spec, "warn", "Tamper protection is off", fix));
    else checks.push(check(spec, "unknown", UNREADABLE, fix));
  }
  {
    const spec = { id: "firewall", category: "Network", title: "Firewall enabled on all profiles", weight: 3 };
    const fix = "Open Windows Security > Firewall & network protection and turn the firewall on for each network profile.";
    const off = raw.firewallProfiles.filter((p) => !p.enabled).map((p) => p.name);
    if (raw.firewallProfiles.length === 0) checks.push(check(spec, "unknown", UNREADABLE, fix));
    else if (off.length === 0) checks.push(check(spec, "pass", "Domain, private and public profiles are protected", fix));
    else checks.push(check(spec, off.some((n) => n.toLowerCase() === "public") ? "fail" : "warn", `Firewall is off for: ${off.join(", ")}`, fix));
  }
  {
    const spec = { id: "bitlocker", category: "Data protection", title: "System drive encrypted (BitLocker)", weight: 3 };
    const fix = 'Search for "Manage BitLocker" (or "Device encryption" in Settings > Privacy & security) and turn it on for the system drive.';
    const v = raw.bitlockerProtection;
    if (v === 1 || v === 6) checks.push(check(spec, "pass", "The system drive is encrypted and protected", fix));
    else if (v === 3) checks.push(check(spec, "warn", "Encryption is in progress", fix));
    else if (v === 5) checks.push(check(spec, "warn", "BitLocker protection is suspended", fix));
    else if (v === 2) checks.push(check(spec, "fail", "The system drive is not encrypted", fix));
    else if (v !== null && v !== undefined && v !== 0) checks.push(check(spec, "warn", `Unrecognized BitLocker state (${v})`, fix));
    else checks.push(check(spec, "unknown", "BitLocker is unavailable on this edition or could not be read", fix));
  }
  {
    const spec = { id: "uac", category: "Accounts", title: "User Account Control", weight: 3 };
    const fix = 'Search for "Change User Account Control settings" and set it to at least the default level.';
    if (raw.uacEnabled === false) checks.push(check(spec, "fail", "UAC is disabled", fix));
    else if (raw.uacEnabled === true && raw.uacConsentPromptAdmin === 0) checks.push(check(spec, "warn", "UAC elevates administrators without prompting", fix));
    else if (raw.uacEnabled === true) checks.push(check(spec, "pass", "UAC is enabled", fix));
    else checks.push(check(spec, "unknown", UNREADABLE, fix));
  }
  checks.push(
    tri(
      { id: "secure-boot", category: "Device", title: "Secure Boot", weight: 2 },
      raw.secureBootEnabled,
      ["pass", "Secure Boot is on"],
      ["warn", "Secure Boot is off or unsupported (legacy BIOS)"],
      "Enable Secure Boot in your PC's UEFI/BIOS firmware settings.",
    ),
  );
  {
    const spec = { id: "windows-update", category: "Device", title: "Recent Windows updates", weight: 3 };
    const fix = "Open Settings > Windows Update and install available updates.";
    const d = raw.daysSinceLastUpdate;
    if (d === null || d === undefined) checks.push(check(spec, "unknown", "Update history could not be read", fix));
    else if (d <= 35) checks.push(check(spec, "pass", `Last update installed ${d} day(s) ago`, fix));
    else if (d <= 60) checks.push(check(spec, "warn", `Last update installed ${d} days ago`, fix));
    else checks.push(check(spec, "fail", `Last update installed ${d} days ago`, fix));
  }
  checks.push(
    tri(
      { id: "smartscreen", category: "Malware protection", title: "SmartScreen for apps and files", weight: 1 },
      raw.smartscreenEnabled,
      ["pass", "SmartScreen checks downloaded apps and files"],
      ["warn", "SmartScreen is off"],
      'Open Windows Security > App & browser control > Reputation-based protection and turn on "Check apps and files".',
    ),
  );
  checks.push(
    tri(
      { id: "smb1", category: "Network", title: "Legacy SMBv1 file sharing disabled", weight: 2 },
      raw.smb1Enabled === null || raw.smb1Enabled === undefined ? null : !raw.smb1Enabled,
      ["pass", "SMBv1 is disabled"],
      ["fail", "SMBv1 is enabled (exploited by WannaCry-style worms)"],
      'Run "Turn Windows features on or off" and uncheck "SMB 1.0/CIFS File Sharing Support".',
    ),
  );
  {
    const spec = { id: "rdp", category: "Network", title: "Remote Desktop exposure", weight: 2 };
    const fix = "If you don't use it, turn off Settings > System > Remote Desktop. Otherwise require Network Level Authentication.";
    if (raw.rdpEnabled === false) checks.push(check(spec, "pass", "Remote Desktop is off", fix));
    else if (raw.rdpEnabled === true && raw.rdpNlaRequired === false)
      checks.push(check(spec, "fail", "Remote Desktop is on without Network Level Authentication", fix));
    else if (raw.rdpEnabled === true) checks.push(check(spec, "warn", "Remote Desktop is on (Network Level Authentication required)", fix));
    else checks.push(check(spec, "unknown", UNREADABLE, fix));
  }
  checks.push(
    tri(
      { id: "auto-logon", category: "Accounts", title: "No stored auto-logon password", weight: 2 },
      raw.autoLogonWithStoredPassword === null || raw.autoLogonWithStoredPassword === undefined ? null : !raw.autoLogonWithStoredPassword,
      ["pass", "Automatic logon with a stored password is not configured"],
      ["fail", "A plaintext auto-logon password is stored in the registry"],
      "Run netplwiz and require users to enter a password, or remove DefaultPassword from the Winlogon registry key.",
    ),
  );
  checks.push(
    tri(
      { id: "guest-account", category: "Accounts", title: "Guest account disabled", weight: 1 },
      raw.guestAccountEnabled === null || raw.guestAccountEnabled === undefined ? null : !raw.guestAccountEnabled,
      ["pass", "The built-in Guest account is disabled"],
      ["fail", "The built-in Guest account is enabled"],
      'Run "net user Guest /active:no" from an administrator terminal.',
    ),
  );

  return {
    supported: true,
    score: score(checks),
    osName: raw.osName ?? null,
    osBuild: raw.osBuild ?? null,
    isAdmin: raw.isAdmin ?? false,
    checks,
    error: null,
  };
}

/** A check whose "good" state is `true`. */
function tri(spec: Spec, good: boolean | null | undefined, ifTrue: [CheckStatus, string], ifFalse: [CheckStatus, string], fix: string) {
  if (good === true) return check(spec, ifTrue[0], ifTrue[1], fix);
  if (good === false) return check(spec, ifFalse[0], ifFalse[1], fix);
  return check(spec, "unknown", UNREADABLE, fix);
}

export function score(checks: SecurityCheck[]): number | null {
  let earned = 0;
  let possible = 0;
  for (const c of checks) {
    const w = c.weight * 2;
    if (c.status === "pass") (earned += w), (possible += w);
    else if (c.status === "warn") (earned += w / 2), (possible += w);
    else if (c.status === "fail") possible += w;
  }
  return possible > 0 ? Math.floor((earned * 100 + possible / 2) / possible) : null;
}

// ---------- network.rs ----------

export interface Socket {
  protocol: "TCP" | "UDP";
  localIp: string;
  localPort: number;
  remote: { ip: string; port: number } | null;
  state: string;
  pid: number;
}

export function parseNetstat(output: string): Socket[] {
  const sockets: Socket[] = [];
  for (const line of output.split(/\r?\n/)) {
    const cols = line.trim().split(/\s+/);
    if ((cols[0] !== "TCP" && cols[0] !== "UDP") || cols.length < 4) continue;
    const pid = Number(cols[cols.length - 1]);
    const local = parseEndpoint(cols[1]);
    if (!Number.isInteger(pid) || !local) continue;
    const remote = parseEndpoint(cols[2]);
    sockets.push({
      protocol: cols[0],
      localIp: local.ip,
      localPort: local.port,
      remote: remote && !isUnspecified(remote.ip) && remote.port !== 0 ? remote : null,
      state: cols.length >= 5 ? cols.slice(3, -1).join(" ") : "",
      pid,
    });
  }
  return sockets;
}

function parseEndpoint(text: string): { ip: string; port: number } | null {
  let host: string;
  let port: string;
  if (text.startsWith("[")) {
    const end = text.indexOf("]:");
    if (end < 0) return null;
    host = text.slice(1, end);
    port = text.slice(end + 2);
  } else {
    const i = text.lastIndexOf(":");
    if (i < 0) return null;
    host = text.slice(0, i);
    port = text.slice(i + 1);
  }
  host = host.split("%")[0].toLowerCase();
  const n = Number(port);
  if (!/^[0-9a-f:.]+$/.test(host) || !Number.isInteger(n)) return null;
  return { ip: host, port: n };
}

export const isUnspecified = (ip: string) => ip === "0.0.0.0" || ip === "::";

function v4(ip: string): number[] | null {
  const m = ip.match(/^(?:::ffff:)?(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  return m ? m.slice(1, 5).map(Number) : null;
}

export function classifyIp(ip: string): IpScope {
  const o = v4(ip);
  if (o) {
    const [a, b] = o;
    if (o.every((x) => x === 0)) return "unspecified";
    if (a === 127) return "loopback";
    if (a === 169 && b === 254) return "linkLocal";
    if (a >= 224 || o.every((x) => x === 255)) return "multicast";
    if (a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b < 128)) return "private";
    return "public";
  }
  if (ip === "::") return "unspecified";
  if (ip === "::1") return "loopback";
  const first = parseInt(ip.split(":")[0] || "0", 16);
  if ((first & 0xff00) === 0xff00) return "multicast";
  if ((first & 0xffc0) === 0xfe80) return "linkLocal";
  if ((first & 0xfe00) === 0xfc00) return "private";
  return "public";
}

const SERVICES: [number[], string][] = [
  [[20, 21], "FTP"], [[22], "SSH"], [[23], "Telnet"], [[25, 465, 587], "SMTP"], [[53], "DNS"], [[80], "HTTP"],
  [[110, 995], "POP3"], [[123], "NTP"], [[135], "RPC"], [[137, 138, 139], "NetBIOS"], [[143, 993], "IMAP"],
  [[389, 636], "LDAP"], [[443], "HTTPS"], [[445], "SMB"], [[853], "DNS over TLS"], [[1433], "SQL Server"],
  [[1900], "SSDP"], [[3306], "MySQL"], [[3389], "Remote Desktop"], [[5353], "mDNS"], [[5355], "LLMNR"],
  [[5432], "PostgreSQL"], [[5985, 5986], "WinRM"], [[6379], "Redis"], [[8080, 8000, 8888], "HTTP (alt)"], [[8443], "HTTPS (alt)"],
];

export function serviceName(port: number): string | null {
  return SERVICES.find(([ports]) => ports.includes(port))?.[1] ?? null;
}

const COMMON_OUTBOUND = new Set([80, 443, 53, 853, 123, 22, 465, 587, 993, 995, 143, 3478, 3479, 3480, 3481, 5228, 8080, 8443]);

export function connectionFlags(
  scope: IpScope,
  remotePort: number,
  remoteHosts: string[],
  exePath: string | null,
  signature: SignatureInfo | null,
): NetFlag[] {
  const flags: NetFlag[] = [];
  if (scope !== "public") return flags;
  if (signature && signature.status !== "Valid") {
    const message =
      signature.status === "NotSigned"
        ? "Executable is not digitally signed"
        : signature.status === "HashMismatch"
          ? "Executable's signature doesn't match its contents (possibly tampered)"
          : `Executable signature is not valid (${signature.status})`;
    flags.push({ code: "unsigned", severity: signature.status === "NotSigned" ? "medium" : "high", message });
  }
  if (exePath) {
    const lower = exePath.toLowerCase().replace(/\//g, "\\");
    const dir = ["\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\", "\\$recycle.bin\\", "\\users\\public\\"].find((d) => lower.includes(d));
    if (dir) flags.push({ code: "suspicious-location", severity: "high", message: `Running from a user-writable folder (${dir.replace(/^\\+|\\+$/g, "")})` });
  }
  if (remoteHosts.length === 0) flags.push({ code: "raw-ip", severity: "info", message: "Connected by IP address with no matching DNS lookup" });
  if (!COMMON_OUTBOUND.has(remotePort)) {
    const svc = serviceName(remotePort);
    flags.push({ code: "unusual-port", severity: "medium", message: `Uncommon remote port ${remotePort}${svc ? ` (${svc})` : ""}` });
  }
  return flags;
}

const PLUMBING = ["akamaiedge.net", "akamai.net", "edgekey.net", "edgesuite.net", "cloudfront.net", "trafficmanager.net", "azurefd.net", "fastly.net"];

export function rankHostNames(names: Iterable<string>): string[] {
  const sorted = [...names].sort();
  return [...sorted.filter((n) => !PLUMBING.some((p) => n.endsWith(p))), ...sorted.filter((n) => PLUMBING.some((p) => n.endsWith(p)))];
}

// ---------- threat.rs ----------

export function redactUrl(url: string): string {
  const i = url.search(/[?#]/);
  return i < 0 ? url : `${url.slice(0, i)}?…`;
}

export function commandReferences(command: string, exe: string): boolean {
  const norm = (s: string) => s.toLowerCase().replace(/\//g, "\\");
  return exe.length > 0 && norm(command).includes(norm(exe));
}

export function originSummary(file: FileFacts, instances: RunningInstance[]): string[] {
  const leads: string[] = [];
  if (file.hostUrl) leads.push(`Downloaded from ${redactUrl(file.hostUrl)}`);
  if (file.referrerUrl) leads.push(`The download was started from the page ${redactUrl(file.referrerUrl)}`);
  if (file.zoneId !== null && !file.hostUrl) leads.push("Windows marked this file as coming from the internet, but recorded no URL");
  if (file.installedProgram) {
    const by = file.installedProgram.publisher ? ` by ${file.installedProgram.publisher}` : "";
    leads.push(`Part of the installed program "${file.installedProgram.name}"${by}`);
  }
  const parents = [...new Set(instances.map((i) => i.parentName).filter((n): n is string => Boolean(n)))].sort();
  if (parents.length) leads.push(`Currently launched by ${parents.join(", ")}`);
  for (const t of file.scheduledTasks) leads.push(`Started by the scheduled task ${t.path}${t.name}`);
  for (const s of file.services) leads.push(`Runs as the Windows service "${s.displayName}"`);
  if (file.signatureStatus === "Valid" && file.signer) leads.push(`Digitally signed by ${file.signer}`);
  else if (file.signatureStatus === "NotSigned") leads.push("Not digitally signed: the publisher can't be verified");
  else if (file.signatureStatus) leads.push(`Signature problem: ${file.signatureStatus}`);
  if (leads.length === 0) {
    leads.push("No download record, installer or launcher found. It may have been copied, extracted from an archive, or created by another program");
  }
  return leads;
}

export function protectedReason(path: string): string | null {
  const windir = (process.env.SystemRoot ?? "C:\\Windows").toLowerCase().replace(/\\+$/, "");
  return path.toLowerCase().replace(/\//g, "\\").startsWith(`${windir}\\`)
    ? "This is a Windows system file. Removing it could break Windows; use a Defender scan instead."
    : null;
}
