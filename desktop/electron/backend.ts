import { resolveLanguage, translate } from "../src/lib/messages";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { handle } from "../live/handlers";
import { enableDesktopHelper, nativeUnavailable, rustCall } from "../live/rust";
import { DesktopMonitoring } from "./monitoring";
import { CommandWatch } from "./command-watch";
import { runFleetSetup } from "../live/fleetSetup";
import { fleetRoute } from "../live/fleetBridge";
import { windowsFileCommands } from "./windows-files";
import { windowsProjectCommands } from "./windows-projects";
import { windowsProcessAudit } from "./windows-audit";
import { firewallChange, registeredSshHost, runServerFirewall, validateFirewallRule } from "./fleet-firewall";

const root = fileURLToPath(new URL("../", import.meta.url));
process.env.DESKTOP_ANALYSER_LIVE_DIR = join(root, "live");

const liveCommands = new Set([
  "get_privacy_info", "get_sensor_report",
  "run_security_checks", "list_startup_entries", "scan_directory", "scan_cleaner_candidates",
  "investigate_program", "list_installed_apps", "list_drivers", "get_power_info", "reveal_in_file_manager",
  "ai_http", "ai_claude_code", "ai_codex", "facelock", "facelock_update",
  "get_admin_access", "get_site_visits", "run_live_self_test",
]);
const nativeCommands = new Set([
  "kill_process", "clean_items", "scan_project_artifacts", "clean_project_artifacts",
  "set_startup_entry_enabled", "stop_program", "defender_scan",
  "disable_program_task", "quarantine_program", "list_quarantine", "restore_quarantined",
  "delete_quarantined", "run_privacy_capture", "uninstall_app", "reset_sensor_access", "open_privacy_pane",
  "start_site_watch", "stop_site_watch",
  "recovery_volumes", "recovery_start", "recovery_status", "recovery_stop", "recovery_preview", "recovery_save",
]);

function fleetPort(port: unknown): number {
  if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Enter a valid Fleet Monitor port");
  return port;
}

async function fleetRequest(args: Record<string, unknown>) {
  const port = fleetPort(args.port);
  if (typeof args.route !== "string" || args.route.length > 1024) throw new Error("Invalid Fleet Monitor route");
  const [route, search = ""] = args.route.split("?");
  const pathname = route.replace(/%3a/gi, ":");
  if (!fleetRoute.test(pathname) || pathname.split("/").some(part => part === "." || part === "..")) {
    throw new Error("Unknown monitoring endpoint");
  }
  const write = args.configuration !== undefined;
  if (write && pathname !== "alert-configuration") throw new Error("Invalid Fleet Monitor write");
  const body = write ? JSON.stringify(args.configuration) : undefined;
  if (body && Buffer.byteLength(body) > 8192) throw new Error("Alert configuration is too large");
  const response = await fetch(`http://127.0.0.1:${port}/api/${pathname}?${new URLSearchParams(search)}`, {
    method: write ? "PUT" : "GET",
    body,
    redirect: "error",
    headers: write
      ? { Accept: "application/json", "content-type": "application/json", "x-fleet-request": "1" }
      : { Accept: "application/json" },
    signal: AbortSignal.timeout(/\/security(?:\/detail)?$/.test(pathname) ? 48_000 : 12_000),
  }).catch(() => { throw new Error(`Could not reach Fleet Monitor at 127.0.0.1:${port}. Check the local hub.`); });
  if (!response.headers.get("content-type")?.includes("application/json") || !response.body) {
    throw new Error(`Fleet Monitor returned HTTP ${response.status} without JSON.`);
  }
  const chunks: Buffer[] = [];
  let bytes = 0;
  const reader = response.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > 8 * 1024 * 1024) {
      await reader.cancel();
      throw new Error("Fleet Monitor response exceeds 8 MiB");
    }
    chunks.push(Buffer.from(value));
  }
  const result = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (!response.ok) {
    throw new Error(typeof result?.error === "string" ? result.error.slice(0, 500) : `Fleet Monitor returned HTTP ${response.status}`);
  }
  return result;
}

// Only use a Windows alternative for specific reads when the helper can't launch.
async function monitorRead(command: string, args: unknown) {
  try {
    return await rustCall(command, args);
  } catch (error) {
    if (process.platform === "win32" && nativeUnavailable()) {
      if (command === "audit_processes") return windowsProcessAudit(root);
      if (command === "get_system_snapshot" || command === "get_network_snapshot") return handle(command, {});
    }
    throw error;
  }
}

export function createDesktopCommand(options: {
  packaged: boolean;
  userData: string;
  confirmLock: (language: unknown) => Promise<boolean>;
  trashItem: (file: string) => Promise<void>;
  confirmEmpty: (language: unknown) => Promise<boolean>;
  testStore?: string;
}) {
  enableDesktopHelper(options.packaged);
  const monitoring = new DesktopMonitoring(monitorRead);
  let audit: Promise<unknown> | undefined;
  const commandWatch = process.platform === "win32" ? new CommandWatch(root, options.userData, !!options.testStore) : undefined;
  const appFolder = options.packaged ? dirname(process.execPath) : root;
  const fileCommands = process.platform === "win32"
    ? {
      ...windowsFileCommands(appFolder, options.trashItem, options.confirmEmpty, options.testStore),
      ...windowsProjectCommands(appFolder, options.trashItem),
    }
    : null;

  const invoke = async (command: unknown, args: Record<string, unknown> = {}) => {
    if (typeof command !== "string" || !args || typeof args !== "object" || Array.isArray(args)) {
      throw new Error("Invalid EncShield command");
    }
    if (command === "get_live_report") {
      if (!commandWatch) return monitoring.report();
      const report = nativeUnavailable() ? undefined : await monitoring.report().catch(() => undefined);
      return commandWatch.report(report);
    }
    if (commandWatch) {
      if (command === "set_command_mode") return commandWatch.change(args.mode, () => options.confirmLock(args.language));
      if (command === "run_live_self_test") return commandWatch.selfTest();
      if (typeof args.id === "string") {
        if (command === "review_command") return commandWatch.policy.review(args.id);
        if (command === "allow_command_once") return commandWatch.policy.allow(args.id);
        if (command === "revoke_command") return commandWatch.policy.revoke(args.id);
      }
    }
    if (command === "get_admin_access" && args.hours === 72) return monitoring.adminReport();
    if (command === "audit_processes") {
      audit ??= monitorRead(command, {}).finally(() => { audit = undefined; });
      return audit;
    }
    if (command === "get_system_snapshot" || command === "get_network_snapshot") return monitorRead(command, {});
    if (command === "read_network_samples") return monitoring.readNetwork();
    if (command === "set_network_paused") {
      if (typeof args.paused !== "boolean") throw new Error("Invalid recorder state");
      return monitoring.setPaused(args.paused);
    }
    if (command === "fleet_request") return fleetRequest(args);
    if (command === "fleet_setup_hub") return runFleetSetup(root, fleetPort(args.port), "hub", {});
    if (command === "fleet_setup_server") return runFleetSetup(root, fleetPort(args.port), "server", args.request);
    if (command === "fleet_firewall_validate_rule") return validateFirewallRule(args.rule);
    if (command === "fleet_firewall") {
      const change = firewallChange(args);
      const inventory = await fleetRequest({ port: fleetPort(args.port), route: "servers" });
      return runServerFirewall(root, registeredSshHost(args, inventory), change);
    }
    if (fileCommands && Object.hasOwn(fileCommands, command)) return fileCommands[command as keyof typeof fileCommands](args);
    if (nativeCommands.has(command)) return rustCall(command, args);
    if (liveCommands.has(command)) return handle(command, args);
    throw new Error("Unknown EncShield command");
  };
  return { invoke, monitoring, commandWatch };
}

export function lockDialog(language: unknown) {
  const locale = resolveLanguage(typeof language === "string" ? [language] : []);
  return {
    title: translate(locale, "Command protection"),
    message: translate(locale, "Stop flagged commands after launch? A command may already have run. Unsaved work can be lost. Lock stays on until you change it."),
    buttons: [translate(locale, "Cancel"), translate(locale, "Enable Lock")],
  };
}

export function recycleBinDialog(preference: unknown, system: string) {
  const language = resolveLanguage(typeof preference === "string" ? [preference, system] : [system]);
  return {
    title: translate(language, "Empty the Windows Recycle Bin"),
    message: translate(language, "Permanently delete all items currently in the Windows Recycle Bin?"),
    buttons: [translate(language, "Cancel"), translate(language, "Empty Recycle Bin")],
  };
}
