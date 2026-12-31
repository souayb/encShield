// Electron and the browser preview use private JSON-lines pipes to the Rust core.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { NativeClient } from "./nativeClient";

let desktopMode = false;
let packaged = false;
let unavailable: Error | undefined;

export function nativeUnavailable() {
  return unavailable !== undefined;
}

/** Enabled only by Electron's main process, never by the browser bridge. */
export function enableDesktopHelper(isPackaged: boolean) {
  desktopMode = true;
  packaged = isPackaged;
}

function launch(allowActions: boolean) {
  if (unavailable) throw unavailable;
  // vite.config.ts lives in desktop/; live/ is next to it.
  const desktopDir = path.resolve(process.env.DESKTOP_ANALYSER_LIVE_DIR ?? path.join(process.cwd(), "live"), "..");
  const executable = process.platform === "win32" ? "live_bridge.exe" : "live_bridge";
  const candidates = [path.join(desktopDir, "native", executable)];
  if (desktopMode && !packaged && process.platform === "win32") {
    candidates.push(
      path.join(desktopDir, "target", "x86_64-pc-windows-msvc", "release", "examples", executable),
      path.join(desktopDir, "target", "debug", "examples", executable),
    );
  }
  const helperFile = desktopMode ? candidates.find(file => existsSync(file)) : undefined;
  const modeArgs = desktopMode && allowActions ? ["--desktop"] : [];
  if (packaged && !helperFile) {
    unavailable = new Error("This EncShield build is missing the native helper needed for this action.");
    throw unavailable;
  }

  const installedCargo = path.join(process.env.CARGO_HOME || path.join(homedir(), ".cargo"), "bin", "cargo.exe");
  const cargo = process.platform === "win32" && existsSync(installedCargo) ? installedCargo : "cargo";
  // Don't keep attempting a launch that device policy has explicitly denied.
  const checkLaunch = (error: NodeJS.ErrnoException) => {
    if (error.code === "EPERM" || error.code === "EACCES" || error.code === "ENOENT") {
      unavailable = new Error(`The native helper could not start (${error.code}). Check the installation and device policy, then restart EncShield.`);
    }
  };
  try {
    const proc = helperFile
      ? spawn(helperFile, modeArgs, { cwd: desktopDir, windowsHide: true })
      : spawn(cargo, ["run", "--quiet", "-p", "desktop-core", "--example", "live_bridge", "--", ...modeArgs], {
          cwd: desktopDir, windowsHide: true,
        });
    proc.once("error", checkLaunch);
    return proc;
  } catch (error) {
    checkLaunch(error as NodeJS.ErrnoException);
    throw unavailable ?? error;
  }
}

// Isolate the watchdog from slow system queries and from commands with side effects.
export const detection = new NativeClient(() => launch(false), { limit: 1, readOnly: true, timeoutMs: 15_000 });
const samples = new NativeClient(() => launch(false), { limit: 8, readOnly: true, timeoutMs: 75_000 });
const commands = new NativeClient(() => launch(true), { limit: 16, readOnly: false, timeoutMs: 600_000 });

export function isHelperProcess(pid: number) {
  return [detection, samples, commands].some(client => client.owns(pid));
}

export function rustCall(command: string, args: unknown): Promise<unknown> {
  if (command === "kill_process") {
    const pid = (args as { pid?: number })?.pid;
    if (typeof pid === "number" && (pid === process.pid || isHelperProcess(pid))) {
      return Promise.reject(new Error("Refusing to end this app's own process"));
    }
  }
  if (command === "get_live_report") return detection.call(command, {});
  if (command === "get_admin_access" || command === "get_site_visits" ||
      command === "get_system_snapshot" || (command === "get_network_snapshot" && process.platform === "win32")) {
    // The Windows event-log query has its own 90 s deadline.
    return samples.call(command, args, command === "get_admin_access" ? 100_000 : undefined);
  }
  // Copying recovered files off a slow drive can take hours.
  if (command === "recovery_save") return commands.call(command, args, 24 * 60 * 60_000);
  // On macOS, the network sampler and start/stop_site_watch share native state.
  return commands.call(command, args);
}
