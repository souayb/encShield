import { spawn, type ChildProcess } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { NativeClient } from "../live/nativeClient";
import { isHelperProcess } from "../live/rust";
import type { CommandMode, LiveReport } from "../src/lib/tauri";
import { CommandPolicy, type Shell } from "./command-policy";

const intervalMs = 400;
const powershell = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");

function preference(file: string): CommandMode {
  try {
    const mode = readFileSync(file, "utf8");
    if (mode === "off" || mode === "lock") return mode;
  } catch { /* First launch. */ }
  return "warning";
}

export class CommandWatch {
  private timer?: ReturnType<typeof setTimeout>;
  private worker?: NativeClient;
  private started = Date.now();
  private checks = 0;
  private ticks = 0;
  private ready = false;
  private error: string | null = null;
  private lastCheck = 0;
  private test?: ChildProcess;
  private marker = randomUUID();
  private file: string;
  private switching = false;
  readonly policy: CommandPolicy;

  constructor(private root: string, userData: string, private isolated: boolean) {
    this.file = join(userData, "command-mode");
    this.policy = new CommandPolicy(preference(this.file));
  }

  start() {
    if (this.policy.mode === "off" || this.worker) return;
    this.started = Date.now();
    this.checks = this.ticks = this.lastCheck = 0;
    const worker = new NativeClient(() => spawn(powershell, [
      "-NoProfile", "-NonInteractive", "-File", join(this.root, "electron", "command-watch.ps1"),
    ], { windowsHide: true }), { limit: 1, readOnly: false, disposable: true, timeoutMs: 12_000 });
    this.worker = worker;
    const poll = async () => {
      if (worker !== this.worker) return;
      try {
        const { rows } = await worker.call("scan", {}) as { rows: Shell[] };
        if (worker !== this.worker) return;
        for (const row of rows) {
          if (worker !== this.worker) return;
          // A scan can span a mode change. The worker has already marked the
          // batch seen, so check each launch time against the current policy.
          const test = row.parentPid === process.pid && row.pid === this.test?.pid && row.cmd.includes(this.marker);
          // Smoke tests must never stop another user's program. The app's own
          // shell probes are excluded before the classification step.
          if (!test && (this.isolated || row.parentPid === process.pid || isHelperProcess(row.parentPid))) continue;
          this.checks++;
          await this.policy.inspect(row, test, async () => {
            if (worker !== this.worker) return "expired";
            const result = await worker.call("stop-match", { token: row.token });
            return result === "stopped" || result === "expired" ? result : "failed";
          });
        }
        if (worker !== this.worker) return;
        this.lastCheck = Date.now();
        this.ticks++;
        this.ready = true;
        this.error = null;
      } catch (e) {
        if (worker !== this.worker) return;
        this.ready = false;
        this.error = e instanceof Error ? e.message : String(e);
      }
      this.timer = setTimeout(poll, this.ready ? intervalMs : 2000);
    };
    void poll();
  }

  stop() {
    clearTimeout(this.timer);
    this.worker?.restartMonitor("Command watcher stopped.");
    this.worker = undefined;
    this.ready = false;
    this.error = null;
  }

  async change(value: unknown, confirmLock: () => Promise<boolean>) {
    if (value !== "lock" && value !== "warning" && value !== "off") throw new Error("Invalid command mode");
    if (this.switching) throw new Error("A mode change is in progress.");
    if (value === this.policy.mode) return value;
    this.switching = true;
    try {
      if (value === "lock" && !await confirmLock()) return this.policy.mode;
      const temporary = this.file + "." + randomUUID();
      writeFileSync(temporary, value, { flag: "wx" });
      renameSync(temporary, this.file);
      if (value === "off") this.stop();
      this.policy.change(value);
      this.start();
      return value;
    } finally { this.switching = false; }
  }

  async selfTest() {
    if (!this.ready || this.policy.mode === "off") throw new Error("Wait for the command watcher to start.");
    if (this.test && this.test.exitCode === null && this.test.signalCode === null) throw new Error("The previous test is still running.");
    const child = spawn(powershell, ["-NoProfile", "-NonInteractive", "-Command",
      "Start-Sleep -Seconds 6 # EncShield test " + this.marker], { windowsHide: true, stdio: "ignore" });
    this.test = child;
    return new Promise<number>((resolve, reject) => {
      child.once("error", reject);
      child.once("spawn", () => resolve(child.pid!));
    });
  }

  report(native?: LiveReport): LiveReport {
    const ready = this.ready && Date.now() - this.lastCheck < 12_000;
    const events = [...this.policy.incidents, ...(native?.incidents ?? [])];
    return {
      supported: true, running: !!native?.running || ready, error: native?.error ?? null,
      stats: native?.stats ?? {
        startedAtMs: this.started, intervalMs, ticks: this.ticks, processesChecked: this.checks,
        avgTickUs: 0, maxTickUs: 0, services: 0, lastSocketReadMs: null,
      },
      incidents: events.sort((a, b) => b.lastAtMs - a.lastAtMs).slice(0, 100),
      commandStatus: { ...this.policy.status(), ready, native: !!native?.running, error: this.error },
    };
  }
}
