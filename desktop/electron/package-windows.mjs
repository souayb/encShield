import { execFileSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, readdir, rename, writeFile } from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { electronRuntime } from "./launch.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const output = resolve(root, "../build/windows-electron");
const { name, version, main, type } = JSON.parse(await readFile(join(root, "package.json"), "utf8"));
const localTest = process.argv.includes("--local-test");
const productVersion = version.match(/^\d+\.\d+\.\d+/)?.[0];
if (!productVersion) throw new Error("EncShield needs a numeric version for the Windows installer.");

const resources = [
  "dist", "dist-electron", "electron/main.mjs", "electron/preload.cjs", "electron/command-watch.ps1",
  "electron/process-audit.ps1",
  "live/system.ps1", "live/processes.ps1", "live/instances.ps1", "core/scripts",
  "facelock/facelock.py", "facelock/metric_training.py", "facelock/install.ps1", "facelock/uninstall.ps1",
  "facelock/emergency-stop.cmd", "facelock/requirements.txt",
  "facelock/install.sh", "facelock/uninstall.sh", "facelock/emergency-stop.command",
  "monitoring/setup-hub.ps1", "monitoring/setup-server.ps1", "monitoring/start-relay.ps1",
  "monitoring/compose.yaml", "monitoring/compose.alerts.yaml", "monitoring/prometheus.yml",
  "monitoring/prometheus.managed.yml", "monitoring/alerts.default.yml", "monitoring/loki.yaml",
  "monitoring/tempo.yaml", "monitoring/hub/Dockerfile", "monitoring/hub/Cargo.toml",
  "monitoring/hub/Cargo.lock", "monitoring/hub/src",
  "monitoring/setup-server.pl", "monitoring/start-relay.sh", "monitoring/server-firewall.sh",
  "monitoring/install-alloy-agent.sh", "monitoring/install-wazuh-agent.sh",
];

const helper = process.env.ENCSHIELD_NATIVE_HELPER
  ? resolve(process.env.ENCSHIELD_NATIVE_HELPER)
  : join(root, "target", "x86_64-pc-windows-msvc", "release", "examples", "live_bridge.exe");
if (!localTest) {
  const signature = await readFile(helper).catch(() => null);
  if (!signature?.subarray(0, 2).equals(Buffer.from("MZ"))) {
    throw new Error("Build the Windows native helper first or set ENCSHIELD_NATIVE_HELPER to its executable.");
  }
}
const runtime = dirname(await electronRuntime("win32", "x64"));
await mkdir(output, { recursive: true });
const staging = await mkdtemp(join(output, "build-"));
const app = join(staging, "EncShield");
await cp(runtime, app, {
  recursive: true,
  filter: (source) => relative(runtime, source).replaceAll("\\", "/") !== "resources/default_app.asar",
});
await rename(join(app, "electron.exe"), join(app, "EncShield.exe"));
const appResources = join(app, "resources", "app");
await mkdir(appResources, { recursive: true });
await writeFile(join(appResources, "package.json"), JSON.stringify({ name, version, main, type, productName: "EncShield" }));
for (const resource of resources) {
  const target = join(appResources, resource);
  await mkdir(dirname(target), { recursive: true });
  await cp(join(root, resource), target, { recursive: true });
}
if (!localTest) {
  const target = join(appResources, "native", "live_bridge.exe");
  await mkdir(dirname(target), { recursive: true });
  await cp(helper, target);
}

if (process.argv.includes("--unpacked")) {
  console.log(`Unpacked app: ${join(app, "EncShield.exe")}`);
  process.exit(0);
}

// Remove only the files this installer owns. Keep any unrelated files and user data.
const uninstall = [];
async function uninstallEntries(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const item = join(directory, entry.name);
    const name = relative(app, item).replaceAll("/", "\\");
    if (/["$\r\n]/.test(name)) throw new Error(`Invalid installer payload name: ${name}`);
    if (entry.isDirectory()) await uninstallEntries(item);
    uninstall.push(`${entry.isDirectory() ? "RMDir" : "Delete"} "$INSTDIR\\${name}"`);
  }
}
await uninstallEntries(app);
const uninstallFile = join(staging, "uninstall-files.nsh");
await writeFile(uninstallFile, uninstall.join("\n") + "\n");

const prefix = process.platform === "win32" ? "/" : "-";
const setup = join(staging, `EncShield_${version}_x64${localTest ? "-local-test" : ""}-setup.exe`);
const definitions = {
  PAYLOAD: app,
  OUTPUT: setup,
  UNINSTALL_FILES: uninstallFile,
  BRAND_ICON: join(appResources, "dist", "favicon.ico"),
  DISPLAY_VERSION: version,
  PRODUCT_VERSION: `${productVersion}.0`,
  ...(localTest ? { LOCAL_TEST: 1 } : {}),
};
execFileSync(process.env.ENCSHIELD_MAKENSIS || (process.platform === "win32" ? "makensis.exe" : "makensis"), [
  `${prefix}V3`, ...Object.entries(definitions).map(([key, value]) => `${prefix}D${key}=${value}`),
  join(root, "electron", "windows.nsi"),
], { stdio: "inherit", timeout: 600_000, windowsHide: true });
console.log(`Windows installer: ${setup}`);
console.log(`Unpacked app: ${join(app, "EncShield.exe")}`);
