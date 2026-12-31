import { execFile } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { app, BrowserWindow, dialog, ipcMain, Menu, net, protocol, shell } from "electron";
import { mkdtempSync } from "node:fs";
import { access, mkdir, readFile, realpath, stat, unlink, utimes, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { join, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const output = resolve(root, "dist");
const origin = "encshield://app";
const smokeTest = process.argv.includes("--smoke-test");
const testFallback = smokeTest && process.argv.includes("--test-fallback");
const testFaceLock = testFallback && process.argv.includes("--view=facelock");
const elevatedRelaunch = process.argv.includes("--admin-process-audit");
const canRequestElevation = process.platform === "win32" && !elevatedRelaunch && !smokeTest;
const runFile = promisify(execFile);
let window;
let requestingElevation = false;

async function reopenAsAdministrator(view) {
  if (!canRequestElevation || requestingElevation) return;
  requestingElevation = true;
  try {
    const powershell = join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    // All launch inputs come from Electron. The renderer cannot pass paths or arguments.
    const command = [
      "$ErrorActionPreference = 'Stop'",
      `$arguments = '--view=${view} --admin-process-audit'`,
      "if ($env:ENCSHIELD_DEV_APP) { $arguments = [char]34 + $env:ENCSHIELD_DEV_APP + [char]34 + ' ' + $arguments }",
      "Start-Process -FilePath $env:ENCSHIELD_EXECUTABLE -Verb RunAs -ArgumentList $arguments",
    ].join("\n");
    await runFile(powershell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(command, "utf16le").toString("base64")], {
      windowsHide: true,
      env: { ...process.env, ENCSHIELD_EXECUTABLE: process.execPath, ENCSHIELD_DEV_APP: app.isPackaged ? "" : app.getAppPath() },
    });
    setImmediate(() => app.quit());
  } finally {
    requestingElevation = false;
  }
}

async function ownInstance() {
  // The elevated window can start before the original releases the profile lock.
  const retries = elevatedRelaunch ? 50 : 0;
  for (let attempt = 0; attempt <= retries; attempt++) {
    if (app.requestSingleInstanceLock()) return true;
    if (attempt < retries) await delay(200);
  }
  return false;
}

protocol.registerSchemesAsPrivileged([{
  scheme: "encshield",
  privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true },
}]);
app.setName("EncShield");
app.setAppUserModelId("com.encshield.electron");
if (smokeTest) app.setPath("userData", mkdtempSync(join(app.getPath("temp"), "encshield-electron-test-")));

function isAppPage(value) {
  const url = new URL(value);
  return url.protocol === "encshield:" && url.hostname === "app" && !url.port && !url.username && !url.password;
}

function onDesktop(channel, handler) {
  ipcMain.handle(`encshield:${channel}`, (event, ...args) => {
    if (!window || window.isDestroyed() || event.sender.isDestroyed() || !event.senderFrame ||
        event.sender !== window.webContents || event.senderFrame !== window.webContents.mainFrame ||
        !isAppPage(event.senderFrame.url)) {
      throw new Error("EncShield rejected a request from outside the desktop window.");
    }
    return handler(...args);
  });
}

const csp = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-src 'none'; base-uri 'none'";
async function serveApp(request) {
  if (!isAppPage(request.url) || request.method !== "GET") return new Response(null, { status: 404 });
  let name;
  try { name = decodeURIComponent(new URL(request.url).pathname); }
  catch { return new Response(null, { status: 400 }); }
  if (name.includes("\\") || name.includes("\0")) return new Response(null, { status: 400 });
  const file = resolve(output, `.${name === "/" ? "/index.html" : name}`);
  if (!file.startsWith(output + sep)) return new Response(null, { status: 404 });
  try {
    if (!(await stat(file)).isFile()) return new Response(null, { status: 404 });
    const response = await net.fetch(pathToFileURL(file).href);
    const headers = new Headers(response.headers);
    headers.set("Content-Security-Policy", csp);
    return new Response(response.body, { status: response.status, headers });
  } catch {
    return new Response(null, { status: 404 });
  }
}

async function start() {
  if (testFaceLock) {
    // Both the script and its data belong to this temporary test profile.
    const folder = join(app.getPath("userData"), "FaceLock");
    await mkdir(folder);
    for (const file of ["metric_training.py", "facelock.py"]) {
      await writeFile(join(folder, file), await readFile(join(root, "facelock", file)));
    }
    process.env.FACELOCK_HOME = folder;
  }
  const { createDesktopCommand, recycleBinDialog, lockDialog } = await import("../dist-electron/backend.mjs");
  const desktopCommand = createDesktopCommand({
    packaged: app.isPackaged || testFallback,
    userData: app.getPath("userData"),
    confirmLock: async language => smokeTest || (await dialog.showMessageBox(window, {
      ...lockDialog(language), type: "warning", defaultId: 0, cancelId: 0,
    })).response === 1,
    trashItem: file => shell.trashItem(file),
    testStore: smokeTest ? join(app.getPath("userData"), "Quarantine") : undefined,
    confirmEmpty: async (language) => (await dialog.showMessageBox(window, {
      ...recycleBinDialog(language, app.getLocale()),
      type: "warning", defaultId: 0, cancelId: 0,
    })).response === 1,
  });
  protocol.handle("encshield", serveApp);
  onDesktop("invoke", (command, args) => {
    if (testFaceLock && (command === "facelock" || command === "facelock_update")) {
      if (command !== "facelock" || !["status", "events", "evaluate", "save-rules"].includes(args?.args?.[0])) {
        throw new Error("FaceLock tests cannot control the login task or camera.");
      }
      const request = desktopCommand.invoke(command, { ...args, folder: process.env.FACELOCK_HOME });
      // The laptop may have an unrelated monitor running under the same Windows mutex.
      return args.args[0] === "status" ? request.then(value => ({ ...value, running: false, state: "stopped" })) : request;
    }
    if (command === "kill_process" && app.getAppMetrics().some(entry => entry.pid === args?.pid)) {
      throw new Error("Refusing to end this app's own process");
    }
    return desktopCommand.invoke(command, args);
  });
  desktopCommand.monitoring.start();
  desktopCommand.commandWatch?.start();
  app.once("before-quit", () => {
    desktopCommand.monitoring.stop();
    desktopCommand.commandWatch?.stop();
  });
  onDesktop("can-elevate-process-audit", () => canRequestElevation);
  onDesktop("elevate-process-audit", () => reopenAsAdministrator("processes"));
  onDesktop("elevate-recovery", () => reopenAsAdministrator("recovery"));
  onDesktop("confirm", async (message, title, labels) => {
    if (typeof message !== "string" || typeof title !== "string") throw new Error("Invalid confirmation");
    const buttons = [labels?.cancel, labels?.accept];
    if (!buttons.every(label => typeof label === "string" && label.length > 0 && label.length <= 64)) {
      throw new Error("Invalid confirmation buttons");
    }
    const response = await dialog.showMessageBox(window, {
      title, message, type: "warning", buttons, defaultId: 0, cancelId: 0,
    });
    return response.response === 1;
  });
  onDesktop("folder", async () => {
    const result = await dialog.showOpenDialog(window, { properties: ["openDirectory"] });
    return result.canceled ? null : result.filePaths[0];
  });
  onDesktop("file", async (name, extensions) => {
    if (typeof name !== "string" || !Array.isArray(extensions) ||
        !extensions.every((value) => typeof value === "string" && /^[a-z0-9]+$/i.test(value))) {
      throw new Error("Invalid file filter");
    }
    const result = await dialog.showOpenDialog(window, {
      properties: ["openFile"], filters: extensions.length ? [{ name, extensions }] : undefined,
    });
    return result.canceled ? null : result.filePaths[0];
  });
  onDesktop("external", (value) => {
    if (typeof value !== "string") throw new Error("Invalid URL");
    const url = new URL(value);
    if (!["https:", "http:"].includes(url.protocol) || url.username || url.password) throw new Error("Only web links can be opened");
    return shell.openExternal(url.href);
  });

  Menu.setApplicationMenu(null);
  window = new BrowserWindow({
    title: "EncShield", width: 1240, height: 820, minWidth: 860, minHeight: 560, show: false,
    icon: join(output, "favicon.ico"),
    webPreferences: {
      preload: join(root, "electron", "preload.cjs"), contextIsolation: true, sandbox: true, nodeIntegration: false,
    },
  });
  window.webContents.session.setPermissionRequestHandler((_contents, _permission, respond) => respond(false));
  window.webContents.session.setPermissionCheckHandler(() => false);
  window.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  window.webContents.on("will-frame-navigate", (event) => {
    if (!event.isMainFrame || !isAppPage(event.url)) event.preventDefault();
  });
  window.webContents.on("will-redirect", (event) => {
    if (!isAppPage(event.url)) event.preventDefault();
  });
  const argument = process.argv.find((arg) => /^--view=[a-z-]+$/.test(arg));
  superviseRenderer(window);
  await window.loadURL(`${origin}/${argument ? "?" + argument.slice(2) : ""}`);
  if (smokeTest) {
    if (testFaceLock) {
      await testFaceLockPage(window.webContents);
      app.exit(0);
      return;
    }
    if (testFallback && argument === "--view=processes") {
      await testWindowsProcessPage(window.webContents);
      await testGermanLocale(window.webContents);
      if (lockDialog("de-DE").buttons[1] !== "Sperrmodus aktivieren" ||
          recycleBinDialog(undefined, "de-AT").buttons[1] !== "Papierkorb leeren") {
        throw new Error("Missing German confirmation text.");
      }
      console.log("German language selection, persistence, process scan and dialogs passed.");
      app.exit(0);
      return;
    }
    if (testFallback || process.argv.includes("--test-recovery")) {
      await testRecovery();
      app.exit(0);
      return;
    }
    const result = await window.webContents.executeJavaScript(`(async () => {
      const desktop = window.encShieldDesktop;
      const sockets = await desktop.invoke("get_network_snapshot");
      const rejectsUnknown = await desktop.invoke("unknown_test_command").then(() => false, () => true);
      return { render: !!document.querySelector("#root > *"), isolated: typeof window.require === "undefined",
        snapshot: Array.isArray(sockets.connections) && Array.isArray(sockets.listeners), rejectsUnknown };
    })()`);
    if (!Object.values(result).every(Boolean)) throw new Error(`Electron smoke test failed: ${JSON.stringify(result)}`);
    console.log("Electron renderer, isolated preload, network snapshot and unknown-command guard passed.");
    const checks = [
      ["Native Processes audit", async () => {
        const audit = await invokeForTest("audit_processes");
        if (!audit?.supported || audit.method === "windows-lists" || audit.error || !Array.isArray(audit.findings) || !Array.isArray(audit.views)) {
          throw new Error(audit?.error || "No supported process audit was returned.");
        }
        console.log("Native Processes audit passed.");
      }],
    ];
    if (process.platform === "win32") {
      checks.push(["Windows file operations", testWindowsFiles], ["Project Cleaner", testProjectCleanup]);
    }
    const failures = [];
    for (const [label, check] of checks) {
      try { await check(); }
      catch (error) { failures.push(new Error(label + ": " + error.message, { cause: error })); }
    }
    if (failures.length) throw new AggregateError(failures, failures.map(error => error.message).join("\n"));
    app.exit(0);
    return;
  }
  window.show();
  console.log(`EncShield opened in Electron ${process.versions.electron}.`);
}

// Reload only the sandboxed UI. IPC operations already submitted to the main
// process run to completion and are never replayed by the supervisor.
function superviseRenderer(win) {
  const contents = win.webContents;
  const restarts = [];
  let hung, reload, stopping = false;
  function stop() {
    stopping = true;
    clearTimeout(hung);
    clearTimeout(reload);
  }
  app.once("before-quit", stop);
  win.once("closed", stop);
  win.on("responsive", () => clearTimeout(hung));
  win.on("unresponsive", () => {
    clearTimeout(hung);
    if (!stopping) hung = setTimeout(() => {
      if (!stopping && !contents.isDestroyed()) contents.forcefullyCrashRenderer();
    }, 30_000);
  });
  contents.on("render-process-gone", async (_event, details) => {
    clearTimeout(hung);
    if (stopping || reload || details.reason === "clean-exit") return;
    const now = Date.now();
    while (restarts.length && now - restarts[0] > 60_000) restarts.shift();
    if (restarts.length >= 3) {
      const { response } = await dialog.showMessageBox(win, {
        type: "error", title: "EncShield", message: "The interface stopped repeatedly. Reload it or quit EncShield?",
        buttons: ["Reload", "Quit"], defaultId: 0, cancelId: 0,
      });
      if (stopping) return;
      if (response === 1) return app.quit();
      restarts.length = 0;
    }
    restarts.push(Date.now());
    reload = setTimeout(() => {
      reload = undefined;
      if (!stopping && !contents.isDestroyed()) contents.reload();
    }, 500 * 2 ** (restarts.length - 1));
  });
}

async function testFaceLockPage(contents) {
  async function check(expected) {
    const deadline = Date.now() + 40_000;
    while (Date.now() < deadline) {
      const state = await contents.executeJavaScript(`(() => {
        const toggle = document.querySelector('[name="lock_on_unverified_input"]');
        if (!toggle || toggle.matches(':disabled') || !toggle.form.querySelector('[type=submit]').disabled) return null;
        const fields = toggle.form.elements;
        if (!document.querySelector('[data-train-facelock]')?.disabled) {
          throw new Error("Local training must be visible and disabled without samples.");
        }
        if (!fields.trust_enabled?.checked || fields.trust_after_signins?.valueAsNumber !== 2 ||
            fields.trust_window_min?.valueAsNumber !== 10 || fields.trust_minutes?.valueAsNumber !== 10) {
          throw new Error("The two-unlock override must survive keyboard rule changes and reloads.");
        }
        return toggle.checked;
      })()`);
      if (state === expected) return;
      await delay(250);
    }
    throw new Error("FaceLock keyboard setting did not settle to " + expected);
  }
  await check(false);
  for (const enabled of [true, false]) {
    await contents.executeJavaScript(`document.querySelector('[name="lock_on_unverified_input"]').click()`);
    await contents.executeJavaScript(`document.querySelector('[name="lock_on_unverified_input"]').form.requestSubmit()`);
    await check(enabled);
    await contents.loadURL(contents.getURL());
    await check(enabled);
  }
  console.log("FaceLock keyboard toggle, save, reload and two-unlock override settings passed in a temporary profile.");
}

async function testGermanLocale(contents) {
  // Smoke tests use an isolated user profile. Exercise the same picker as the user.
  await contents.executeJavaScript(`(() => {
    const picker = document.querySelector('option[lang="de"]')?.closest("select");
    if (!picker) throw new Error("Missing Deutsch option");
    picker.value = "de";
    picker.dispatchEvent(new Event("change", { bubbles: true }));
  })()`);
  for (const reload of [false, true]) {
    if (reload) await contents.loadURL(contents.getURL());
    const deadline = Date.now() + 40_000;
    while (!await contents.executeJavaScript(`document.documentElement.lang === "de" &&
        document.querySelector('option[lang="de"]')?.selected &&
        document.querySelector("nav")?.innerText.includes("Systemmonitor") &&
        document.querySelector("[data-process-audit] h1")?.textContent === "Prozesse" &&
        document.querySelector("[data-scan-processes]")?.textContent === "Erneut prüfen" &&
        document.querySelector("[data-process-audit]")?.innerText.includes("Geprüfte Prozesse")`)) {
      if (Date.now() > deadline) throw new Error("German UI failed " + (reload ? "after reload" : "after selection"));
      await delay(200);
    }
  }
}

async function testWindowsProcessPage(contents) {
  let previous = 0;
  for (let scan = 1; scan <= 2; scan++) {
    if (scan === 2) await contents.executeJavaScript('document.querySelector("[data-scan-processes]").click()');
    const deadline = Date.now() + 40_000;
    while (true) {
      const state = await contents.executeJavaScript(`(() => {
        const page = document.querySelector('[data-process-audit="windows-lists"]');
        if (!page || page.querySelector('[data-scan-processes]').disabled) return null;
        return {
          time: Number(page.dataset.scannedAt),
          count: Number(page.querySelector('[data-process-count]')?.dataset.processCount),
          views: Array.from(page.querySelectorAll('[data-process-view]'), badge => Number(badge.dataset.processView)),
          failed: !!page.querySelector('[role="alert"]')
        };
      })()`);
      if (state?.failed) throw new Error("Processes displayed a scan error.");
      if (state?.time > previous) {
        if (!(state.count > 0) || state.views.length !== 2 || !state.views.every(count => count > 0 && count <= state.count)) {
          throw new Error("Missing Windows process counts.");
        }
        console.log("Windows Processes scan", scan, state.count, state.views);
        previous = state.time;
        break;
      }
      if (Date.now() > deadline) throw new Error("Windows Processes page did not finish scan " + scan);
      await delay(200);
    }
  }
}

async function testRecovery() {
  const system = await invokeForTest("get_system_snapshot");
  if (!system.totalMemoryBytes || !Array.isArray(system.topProcesses)) throw new Error("Missing native system snapshot");
  const network = await invokeForTest("get_network_snapshot");
  if (!Array.isArray(network.connections) || network.error) throw new Error(network.error || "Missing native network snapshot");
  console.log("System and network snapshots passed.");
  const before = await invokeForTest("get_live_report").catch(() => null);
  if (testFallback && before?.commandStatus?.native) throw new Error("Fallback test requires a build without a bundled native helper");
  const contents = window.webContents;
  if (testFallback && process.argv.includes("--view=live")) await testCommandControls(contents);
  const baseline = await invokeForTest("get_live_report");
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Renderer recovery timed out")), 40_000);
    contents.once("render-process-gone", (_event, details) => console.log("Test renderer exited:", details.reason));
    contents.once("did-finish-load", () => { clearTimeout(timer); resolve(); });
    contents.forcefullyCrashRenderer();
  });
  await delay(1200);
  if (!await contents.executeJavaScript('!!document.querySelector("#root > *")')) throw new Error("UI did not remount");
  console.log("Renderer recovery passed.");
  const after = await invokeForTest("get_live_report");
  if (!baseline.running || !after.running || after.stats.startedAtMs !== baseline.stats.startedAtMs || after.stats.ticks <= baseline.stats.ticks) {
    throw new Error("Live Detection did not continue across renderer recovery");
  }
  if (testFallback) {
    if (!after.commandStatus?.ready || after.commandStatus.native) throw new Error("Expected Windows command checks without Rust");
    console.log("Windows command watcher survived renderer recovery.");
    return;
  }
  if (after.commandStatus && !after.commandStatus.native) throw new Error("Native detection unavailable");
  console.log("Native snapshots, renderer recovery and continuous Live Detection passed.");
}

async function testCommandControls(contents) {
  async function waitForMode(mode) {
    for (let i = 0; i < 60; i++) {
      const { commandStatus: status } = await invokeForTest("get_live_report");
      if (status.mode === mode && status.ready === (mode !== "off") &&
          await contents.executeJavaScript(`!!document.querySelector('[data-command-mode="${mode}"]')`)) return;
      await delay(200);
    }
    throw new Error("Command mode failed to update: " + mode);
  }
  await waitForMode("warning");
  for (const mode of ["lock", "off", "warning"]) {
    await contents.executeJavaScript(`document.querySelector('[data-mode="${mode}"]').click()`);
    await waitForMode(mode);
    if (mode === "lock") {
      const pid = await invokeForTest("run_live_self_test");
      let found;
      for (let i = 0; i < 35 && !found; i++) {
        await delay(200);
        found = (await invokeForTest("get_live_report")).incidents.find(item => item.suspect.pid === pid);
      }
      if (found?.commandAction !== "stopped") throw new Error("Lock failed to stop the disposable test shell.");
      const review = await invokeForTest("review_command", { id: found.id });
      if (!review.command.includes("Start-Sleep")) throw new Error("Review did not show the actual command");
      await invokeForTest("allow_command_once", { id: found.id });
      if (!(await invokeForTest("get_live_report")).commandStatus.approvals.length) throw new Error("Approval was not recorded");
    }
  }
  console.log("Command controls, test detection, stopping and review passed.");
}

function invokeForTest(command, args) {
  return window.webContents.executeJavaScript(
    `window.encShieldDesktop.invoke(${JSON.stringify(command)}, ${JSON.stringify(args ?? {})})`);
}

async function testWindowsFiles() {
  const trash = join(process.env.TEMP, `encshield-cleaner-test-${randomUUID()}.txt`);
  const source = join(app.getPath("userData"), "quarantine-test.txt");
  const content = "Disposable EncShield test data.\n";
  const invoke = invokeForTest;
  try {
    await writeFile(trash, content, { flag: "wx" });
    const old = new Date(Date.now() - 172_800_000);
    await utimes(trash, old, old);
    await writeFile(source, content, { flag: "wx" });
    const denied = await invoke("clean_items", { request: { paths: [source] } });
    if (denied[0]?.success) throw new Error("Cleaner accepted a path outside the allowed locations.");
    const cleaned = await invoke("clean_items", { request: { paths: [trash] } });
    if (!cleaned[0]?.success) throw new Error(`Cleaner failed: ${cleaned[0]?.error}`);
    if (await access(trash).then(() => true, () => false)) throw new Error("Cleanup did not move the test file.");

    const quarantined = await invoke("quarantine_program", { path: source });
    const entries = await invoke("list_quarantine");
    if (!entries.some(entry => entry.id === quarantined.id) ||
      await access(source).then(() => true, () => false)) throw new Error("Quarantine did not isolate the file.");
    await writeFile(source, "New file at original path", { flag: "wx" });
    if (await invoke("restore_quarantined", { id: quarantined.id }).then(() => true, () => false)) {
      throw new Error("Quarantine restore overwrote an existing file.");
    }
    await unlink(source);
    await invoke("restore_quarantined", { id: quarantined.id });
    if (await readFile(source, "utf8") !== content) throw new Error("Restored bytes do not match.");
    const second = await invoke("quarantine_program", { path: source });
    await invoke("delete_quarantined", { id: second.id });
    if ((await invoke("list_quarantine")).length !== 0) throw new Error("Quarantine did not delete the test record.");
    console.log("Windows Recycle Bin clean, out-of-scope guard, quarantine, restore, overwrite guard and delete passed.");
  } finally {
    await Promise.allSettled([unlink(trash), unlink(source)]);
  }
}

async function testProjectCleanup() {
  const project = join(app.getPath("userData"), "test-project");
  const generated = join(project, "node_modules");
  const protectedCache = join(project, ".angular", "cache");
  const manifest = join(project, "package.json");
  await mkdir(generated, { recursive: true });
  await writeFile(manifest, '{"name":"encshield-cleaner-test"}', { flag: "wx" });
  await writeFile(join(generated, "disposable.txt"), "EncShield test content\n", { flag: "wx" });
  await mkdir(join(protectedCache, ".git"), { recursive: true });
  const report = await invokeForTest("scan_project_artifacts", { root: project });
  const [generatedPath, checkoutPath] = await Promise.all([realpath(generated), realpath(protectedCache)]);
  const item = report.items.find(item => item.folder.toLowerCase() === generatedPath.toLowerCase());
  const checkout = report.items.find(item => item.folder.toLowerCase() === checkoutPath.toLowerCase());
  if (!item || !checkout) throw new Error(`Project Cleaner found ${report.items.length} of the expected generated folders.`);
  const [cleaned, refused] = await invokeForTest("clean_project_artifacts", { scanId: report.scanId, ids: [item.id, checkout.id] });
  if (!cleaned?.success || await access(generated).then(() => true, () => false)) {
    throw new Error(`Project Cleaner failed: ${cleaned?.error}`);
  }
  if (refused?.success || !refused?.error?.includes("source-control checkout")) throw new Error("Project Cleaner accepted a checkout.");
  await access(join(protectedCache, ".git"));
  await access(manifest);
  console.log("Project Cleaner recycled a generated folder and preserved the project manifest and nested checkout.");
}

if (await ownInstance()) {
  app.on("second-instance", () => {
    if (!window) return;
    if (window.isMinimized()) window.restore();
    window.focus();
  });
  app.whenReady().then(start).catch((error) => {
    console.error(error);
    if (!smokeTest) dialog.showErrorBox("EncShield could not start", error.message);
    app.exit(1);
  });
  app.on("window-all-closed", () => app.quit());
} else {
  app.quit();
}
