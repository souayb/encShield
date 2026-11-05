// Node counterpart of core/src/powershell.rs, used only by the browser
// dev-mode "live" bridge. Same prelude, same -EncodedCommand transport, and
// the same rule: values reach scripts through environment variables only.

import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";

const PRELUDE = `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
`;

const DEFAULT_TIMEOUT_MS = 45_000;

/** Reads a probe shared with the Rust app (../core/scripts) or live-only (./), relative to live/. */
export function script(relativePath: string): string {
  // Set by the Vite plugin from its project root; module URLs aren't reliable under ssrLoadModule.
  const liveDir = process.env.DESKTOP_ANALYSER_LIVE_DIR ?? path.resolve("live");
  return readFileSync(path.resolve(liveDir, relativePath), "utf8");
}

export function runHidden(program: string, args: string[], env: Record<string, string> = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  return new Promise<{ code: number; stdout: string }>((resolve, reject) => {
    execFile(
      program,
      args,
      { env: { ...process.env, ...env }, windowsHide: true, timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024, encoding: "utf8" },
      (error, stdout) => {
        if (error && (error as NodeJS.ErrnoException).code === "ENOENT") return reject(new Error(`${program} not found`));
        if (error && error.killed) return reject(new Error(`${program} timed out after ${timeoutMs / 1000}s`));
        const code = error ? Number((error as { code?: unknown }).code ?? 1) : 0;
        resolve({ code: Number.isFinite(code) ? code : 1, stdout: stdout.replace(/^﻿/, "").trim() });
      },
    );
  });
}

export async function runScript(body: string, env: Record<string, string> = {}, timeoutMs = DEFAULT_TIMEOUT_MS): Promise<string> {
  if (process.platform !== "win32") throw new Error("Live mode needs Windows: the probes are PowerShell scripts");
  const encoded = Buffer.from(PRELUDE + body, "utf16le").toString("base64");
  const { code, stdout } = await runHidden(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
    env,
    timeoutMs,
  );
  if (code !== 0) throw new Error(`powershell.exe exited with code ${code}`);
  return stdout;
}

/** `ConvertTo-Json` collapses 1-element arrays and empties to null; normalize like Rust's one_or_many. */
export function list<T>(value: T | T[] | null | undefined): T[] {
  if (value === null || value === undefined) return [];
  return Array.isArray(value) ? value : [value];
}
