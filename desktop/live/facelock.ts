// Node counterpart of core/src/facelock.rs: runs FaceLock's own command line (facelock/facelock.py,
// installed in a folder the user chooses) and returns the JSON object it prints. FaceLock only
// touches its own folder, the webcam and its login task, so the browser preview may run it too.

import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** The FaceLock commands the page may run; anything else (run, test, cameras) is refused. */
export const FACELOCK_COMMANDS = new Set([
  "status", "events", "evaluate", "photo", "label", "enroll", "cameras", "person-remove", "person-rename",
  "model-add", "model-use", "model-remove", "set", "save-rules", "pause", "resume", "restart",
  "train", "apply-training", "reset-training",
]);

/** The files "Update FaceLock" installs; the same list as core/src/facelock.rs. */
export const FACELOCK_FILES = [
  "metric_training.py",
  "facelock.py", "install.ps1", "uninstall.ps1", "emergency-stop.cmd", "requirements.txt",
  // macOS: a LaunchAgent instead of a scheduled task, and a private Python environment.
  "install.sh", "uninstall.sh", "emergency-stop.command",
];

const WINDOWS = process.platform === "win32";
const INSTALLER = WINDOWS ? "install.ps1" : "install.sh";
const PYTHON_HINT = WINDOWS
  ? "Python isn't installed. FaceLock needs Python 3.12 (winget install Python.Python.3.12 --scope user)."
  : "Python isn't installed. FaceLock needs Python 3.9 or later (xcode-select --install, or brew install python).";

const bundled = (name: string) => fileURLToPath(new URL(`../facelock/${name}`, import.meta.url));

export function checkFolder(folder: unknown): string {
  const home = WINDOWS ? process.env.USERPROFILE : process.env.HOME;
  if (folder === "" && home) return path.join(home, "FaceLock");
  if (typeof folder !== "string" || !path.isAbsolute(folder)) throw new Error("Choose the FaceLock folder (a full path).");
  return folder;
}

/** Where the installer put Python (install.ps1's Python 3.12, or install.sh's private environment); else PATH. */
function python(folder: string): string {
  if (!WINDOWS) {
    const venv = path.join(folder, ".venv", "bin", "python");
    return existsSync(venv) ? venv : "python3";
  }
  const local = path.join(process.env.LOCALAPPDATA ?? "", "Programs", "Python", "Python312", "python.exe");
  return existsSync(local) ? local : "python";
}

/** FaceLock prints one JSON object as its last line; `ok: false` carries the reason. */
export function parseFaceLockOutput(stdout: string, stderr: string): unknown {
  const last = stdout.trim().split(/\r?\n/).pop() ?? "";
  let value: { ok?: boolean; error?: string };
  try {
    value = JSON.parse(last);
  } catch {
    if (stderr.includes("invalid choice")) throw new Error("OUTDATED: this folder has an older FaceLock. Use “Update FaceLock” first.");
    if (stderr.includes("No module named")) throw new Error(`FaceLock's Python packages are missing. Run ${INSTALLER} in the FaceLock folder.`);
    throw new Error(`FaceLock failed: ${(stderr || stdout).trim().slice(-400) || "no output"}`);
  }
  if (!value || value.ok !== true) throw new Error(value?.error ?? "FaceLock failed");
  return value;
}

export async function runFaceLock(folderArg: unknown, args: unknown): Promise<unknown> {
  const folder = checkFolder(folderArg);
  if (!Array.isArray(args) || !args.every((a) => typeof a === "string") || !FACELOCK_COMMANDS.has(args[0])) {
    throw new Error("Unknown FaceLock command");
  }
  const script = path.join(folder, "facelock.py");
  if (!existsSync(script)) throw new Error("MISSING: FaceLock isn't in this folder.");
  return new Promise((resolve, reject) => {
    // Enrolling waits for 25 face captures; everything else answers in seconds.
    execFile(python(folder), [script, ...args], { cwd: folder, windowsHide: true, timeout: 300_000, maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) => {
      const e = error as NodeJS.ErrnoException | null;
      if (e?.code === "ENOENT") return reject(new Error(PYTHON_HINT));
      try {
        resolve(parseFaceLockOutput(String(stdout), String(stderr)));
      } catch (err) {
        reject(err);
      }
    });
  });
}

/**
 * Copies this app's FaceLock scripts into the folder (the previous facelock.py is kept as .bak), then
 * runs its installer: Python packages, the two face models, and (once somebody is enrolled) the
 * start-at-sign-in task. Returns what the installer printed.
 */
export async function updateFaceLock(folderArg: unknown): Promise<string> {
  const folder = checkFolder(folderArg);
  await fs.mkdir(folder, { recursive: true });
  const current = path.join(folder, "facelock.py");
  if (existsSync(current)) await fs.copyFile(current, current + ".bak");
  for (const name of FACELOCK_FILES) {
    await fs.copyFile(bundled(name), path.join(folder, name));
    if (/\.(sh|command)$/.test(name)) await fs.chmod(path.join(folder, name), 0o755);
  }
  return new Promise((resolve, reject) => {
    const [program, args] = WINDOWS
      ? ["powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path.join(folder, INSTALLER)]]
      : ["/bin/bash", [path.join(folder, INSTALLER)]];
    execFile(program, args, { cwd: folder, windowsHide: true, timeout: 900_000 }, (error, stdout, stderr) => {
      const output = `${stdout}\n${stderr}`.trim();
      if (error) reject(new Error(`FaceLock's installer failed: ${output.slice(-600) || error.message}`));
      else resolve(output);
    });
  });
}
