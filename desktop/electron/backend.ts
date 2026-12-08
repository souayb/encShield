import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { handle } from "../live/handlers";
import { enableDesktopHelper, rustCall } from "../live/rust";
import { runFleetSetup } from "../live/fleetSetup";
import { fleetRoute } from "../live/fleetBridge";
import { windowsFileCommands } from "./windows-files";
import { windowsProjectCommands } from "./windows-projects";

const root = fileURLToPath(new URL("../", import.meta.url));
process.env.DESKTOP_ANALYSER_LIVE_DIR = join(root, "live");

const liveCommands = new Set([
  "get_system_snapshot", "get_network_snapshot", "get_privacy_info", "get_sensor_report",
  "run_security_checks", "list_startup_entries", "scan_directory", "scan_cleaner_candidates",
  "investigate_program", "list_installed_apps", "list_drivers", "get_power_info", "reveal_in_file_manager",
  "ai_http", "ai_claude_code", "ai_codex", "facelock", "facelock_update",
  "get_admin_access", "get_site_visits", "get_live_report", "run_live_self_test",
  "get_firewall_report", "add_firewall_rule", "remove_firewall_rule", "fix_firewall_setting",
]);
const nativeCommands = new Set([
  "audit_processes", "kill_process", "clean_items", "scan_project_artifacts", "clean_project_artifacts",
  "set_startup_entry_enabled", "stop_program", "defender_scan", "block_program_network",
  "disable_program_task", "quarantine_program", "list_quarantine", "restore_quarantined",
  "delete_quarantined", "run_privacy_capture", "uninstall_app", "reset_sensor_access", "open_privacy_pane",
  "start_site_watch", "stop_site_watch",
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

export function createDesktopCommand(options: {
  packaged: boolean;
  trashItem: (file: string) => Promise<void>;
  confirmEmpty: () => Promise<boolean>;
  testStore?: string;
}) {
  enableDesktopHelper(options.packaged);
  const appFolder = options.packaged ? dirname(process.execPath) : root;
  const fileCommands = process.platform === "win32"
    ? {
      ...windowsFileCommands(appFolder, options.trashItem, options.confirmEmpty, options.testStore),
      ...windowsProjectCommands(appFolder, options.trashItem),
    }
    : null;

  return async (command: unknown, args: Record<string, unknown> = {}) => {
    if (typeof command !== "string" || !args || typeof args !== "object" || Array.isArray(args)) {
      throw new Error("Invalid EncShield command");
    }
    if (command === "fleet_request") return fleetRequest(args);
    if (command === "fleet_setup_hub") return runFleetSetup(root, fleetPort(args.port), "hub", {});
    if (command === "fleet_setup_server") return runFleetSetup(root, fleetPort(args.port), "server", args.request);
    if (fileCommands && Object.hasOwn(fileCommands, command)) return fileCommands[command as keyof typeof fileCommands](args);
    if (nativeCommands.has(command)) return rustCall(command, args);
    if (liveCommands.has(command)) return handle(command, args);
    throw new Error("Unknown EncShield command");
  };
}
