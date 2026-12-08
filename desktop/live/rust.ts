// macOS / Linux side of the live bridge: forwards commands to the Rust core
// (core/examples/live_bridge.rs) instead of the Windows PowerShell probes, so
// the browser preview shows the same real data the desktop app does.
//
// The helper is started once, on first use, with `cargo run` (the first call
// waits for it to compile) and talks JSON lines over stdin/stdout. No port.

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import readline from "node:readline";

type Pending = { resolve: (value: unknown) => void; reject: (error: Error) => void };

let child: ChildProcessWithoutNullStreams | null = null;
let nextId = 1;
const pending = new Map<number, Pending>();
let desktopMode = false;
let packaged = false;
let lastFailure: { message: string; retryAt: number } | undefined;

/** Enabled only by Electron's main process, never by the browser bridge. */
export function enableDesktopHelper(isPackaged: boolean) {
  desktopMode = true;
  packaged = isPackaged;
}

function failAll(message: string) {
  for (const p of pending.values()) p.reject(new Error(message));
  pending.clear();
}

function helper(): ChildProcessWithoutNullStreams {
  if (child) return child;
  if (lastFailure && Date.now() < lastFailure.retryAt) throw new Error(lastFailure.message);
  // vite.config.ts lives in desktop/; live/ is next to it.
  const desktopDir = path.resolve(process.env.DESKTOP_ANALYSER_LIVE_DIR ?? path.join(process.cwd(), "live"), "..");
  const helperFile = path.join(desktopDir, "native", process.platform === "win32" ? "live_bridge.exe" : "live_bridge");
  const modeArgs = desktopMode ? ["--desktop"] : [];
  const hasHelper = desktopMode && existsSync(helperFile);
  if (packaged && !hasHelper) throw new Error("This EncShield build is missing the native helper needed for this action.");
  let proc: ChildProcessWithoutNullStreams;
  const launchError = (error: Error) => hasHelper
    ? `The EncShield native helper could not start: ${error.message}. Check this device's application policy.`
    : `Couldn't start the Rust live helper (is Cargo installed?): ${error.message}`;
  try {
    proc = hasHelper
      ? spawn(helperFile, modeArgs, { cwd: desktopDir, windowsHide: true })
      : spawn("cargo", ["run", "--quiet", "-p", "desktop-core", "--example", "live_bridge", "--", ...modeArgs], {
          cwd: desktopDir, windowsHide: true,
        });
  } catch (error) {
    const message = launchError(error as Error);
    lastFailure = { message, retryAt: Date.now() + 60_000 };
    throw new Error(message, { cause: error });
  }
  let stderr = "";
  proc.stderr.on("data", (chunk) => {
    stderr = (stderr + chunk).slice(-4000);
  });
  readline.createInterface({ input: proc.stdout }).on("line", (line) => {
    let reply: { id?: number; data?: unknown; error?: string };
    try {
      reply = JSON.parse(line);
    } catch {
      return;
    }
    const p = reply.id !== undefined ? pending.get(reply.id) : undefined;
    if (!p) return;
    pending.delete(reply.id!);
    if (reply.error !== undefined) p.reject(new Error(reply.error));
    else p.resolve(reply.data ?? null);
  });
  const reset = (why: string) => {
    if (child !== proc) return;
    child = null;
    lastFailure = { message: why, retryAt: Date.now() + 60_000 };
    failAll(why);
  };
  proc.on("error", error => reset(launchError(error)));
  proc.stdin.on("error", () => reset("The native desktop helper closed its command stream."));
  proc.on("exit", (code) => reset(`The Rust live helper exited (code ${code}).${stderr ? ` ${stderr.trim().split("\n").slice(-3).join(" ")}` : ""}`));
  child = proc;
  return proc;
}

export function rustCall(command: string, args: unknown): Promise<unknown> {
  const proc = helper();
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    proc.stdin.write(`${JSON.stringify({ id, command, args })}\n`);
  });
}
