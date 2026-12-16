import { createHash, randomUUID } from "node:crypto";
import { win32 } from "node:path";
import type { CommandMode, LiveIncident } from "../src/lib/tauri";

export type Shell = {
  token: string; pid: number; name: string; exe: string; cmd: string;
  parent: string | null; parentPid: number; created: number;
};

export function suspiciousCommand(shell: Pick<Shell, "name" | "cmd" | "parent">) {
  if (!/^(?:powershell|pwsh|cmd|bash|wscript|cscript|mshta)\.exe$/i.test(shell.name)) return null;
  const parent = win32.basename(shell.parent ?? "");
  if (/^(?:winword|excel|powerpnt|outlook|acrord32|chrome|msedge|firefox|w3wp|httpd|nginx)\.exe$/i.test(parent)) {
    return "A browser, document app or web service started a shell";
  }
  if (/^(?:powershell|pwsh)\.exe$/i.test(shell.name)) {
    if (/\s-(?:enc|encodedcommand)\s+[a-z0-9+/]{8,}={0,2}(?:\s|$)/i.test(shell.cmd)) return "Encoded PowerShell command";
    if (/\b(?:iex|invoke-expression)\b/i.test(shell.cmd) &&
        /\b(?:downloadstring|invoke-webrequest|invoke-restmethod|iwr|irm)\b/i.test(shell.cmd)) return "Download and run";
  }
  if (/\b(?:curl|wget)(?:\.exe)?\s+[^|\r\n]*\|\s*(?:bash|sh|powershell|pwsh|cmd)(?:\.exe)?\b/i.test(shell.cmd)) {
    return "Download piped into a shell";
  }
  if (/^mshta\.exe$/i.test(shell.name) && /\s"?https?:\/\//i.test(shell.cmd)) return "Remote HTML application";
  return null;
}

function fingerprint(shell: Shell) {
  // The next launch must have the same executable, arguments and launching program.
  return createHash("sha256").update(JSON.stringify([shell.exe, shell.cmd, shell.parent, shell.parentPid])).digest("hex");
}

const TTL = 5 * 60_000;
type Review = { shell: Shell; until: number; reviewed: boolean };
type Approval = { id: string; until: number; since: number };

export class CommandPolicy {
  private reviews = new Map<string, Review>();
  private allowed = new Map<string, Approval>();
  private revision = 0;
  private lockSince = 0;
  readonly incidents: LiveIncident[] = [];

  constructor(public mode: CommandMode, private now = Date.now) {}

  change(mode: CommandMode) {
    this.revision++;
    this.mode = mode;
    if (mode === "lock") this.lockSince = this.now();
    this.allowed.clear();
    this.reviews.clear();
  }

  status() {
    const now = this.now();
    for (const [id, review] of this.reviews) if (review.until <= now) this.reviews.delete(id);
    for (const [key, approval] of this.allowed) if (approval.until <= now) this.allowed.delete(key);
    return { mode: this.mode, reviewable: [...this.reviews.keys()], approvals: [...this.allowed.values()] };
  }

  private lookup(id: string) {
    this.status();
    const entry = this.reviews.get(id);
    if (!entry || this.mode === "off") throw new Error("This command is no longer available for review.");
    return entry;
  }

  review(id: string) {
    const entry = this.lookup(id);
    entry.reviewed = true;
    const { cmd, exe, parent } = entry.shell;
    return { command: cmd, executable: exe, parent: parent ?? "" };
  }

  allow(id: string) {
    const entry = this.lookup(id);
    if (!entry.reviewed || !entry.shell.parent) throw new Error("Review the command and its origin before allowing it.");
    if (this.allowed.size >= 32) throw new Error("Too many pending approvals.");
    const since = this.now();
    this.allowed.set(fingerprint(entry.shell), { id, since, until: since + TTL });
    this.reviews.delete(id);
  }

  revoke(id: string) {
    for (const [key, approval] of this.allowed) if (approval.id === id) this.allowed.delete(key);
    this.reviews.delete(id);
  }

  async inspect(shell: Shell, test: boolean, stop: () => Promise<"stopped" | "expired" | "failed">) {
    if (this.mode === "off") return;
    const revision = this.revision;
    const title = test ? "EncShield command test" : suspiciousCommand(shell);
    if (!title) return;
    this.status();
    const key = fingerprint(shell);
    const approval = this.allowed.get(key);
    const now = this.now();
    let action: NonNullable<LiveIncident["commandAction"]> = "warning";
    if (approval && shell.created >= approval.since) {
      this.allowed.delete(key);
      action = "allowed";
    } else if (this.mode === "lock" && shell.created >= this.lockSince) {
      try { action = await stop(); } catch { action = "failed"; }
    }
    const id = randomUUID();
    const suspect = { pid: shell.pid, name: shell.name, exe: shell.exe, cmd: "" };
    const severity = test || action === "allowed" ? "info" : "high";
    // Only the rule and outcome go into the persisted incident timeline.
    this.incidents.unshift({
      id, title, suspect, startedAtMs: now, lastAtMs: now, preexisting: false, severity,
      origin: { pid: shell.parentPid, name: win32.basename(shell.parent ?? ""), exe: shell.parent, cmd: "" },
      summary: title, commandAction: action,
      steps: [{ atMs: now, kind: "trigger", pid: shell.pid, process: shell.name, detail: title, flags: [] }],
    });
    if (action !== "allowed" && shell.parent && this.revision === revision) {
      this.reviews.set(id, { shell, until: now + TTL, reviewed: false });
    }
    while (this.incidents.length > 100) this.reviews.delete(this.incidents.pop()!.id);
  }
}
