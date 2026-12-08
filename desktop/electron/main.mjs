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
let window;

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
    if (!window || event.sender !== window.webContents || event.senderFrame !== window.webContents.mainFrame ||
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
  const { createDesktopCommand } = await import("../dist-electron/backend.mjs");
  const desktopCommand = createDesktopCommand({
    packaged: app.isPackaged,
    trashItem: file => shell.trashItem(file),
    testStore: smokeTest ? join(app.getPath("userData"), "Quarantine") : undefined,
    confirmEmpty: async () => (await dialog.showMessageBox(window, {
      title: "Empty the Windows Recycle Bin",
      message: "Permanently delete all items currently in the Windows Recycle Bin?",
      type: "warning", buttons: ["Cancel", "Empty Recycle Bin"], defaultId: 0, cancelId: 0,
    })).response === 1,
  });
  protocol.handle("encshield", serveApp);
  onDesktop("invoke", desktopCommand);
  onDesktop("confirm", async (message, title) => {
    if (typeof message !== "string" || typeof title !== "string") throw new Error("Invalid confirmation");
    const response = await dialog.showMessageBox(window, {
      title, message, type: "warning", buttons: ["Cancel", "Continue"], defaultId: 0, cancelId: 0,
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
  await window.loadURL(`${origin}/${argument ? "?" + argument.slice(2) : ""}`);
  if (smokeTest) {
    const result = await window.webContents.executeJavaScript(`(async () => {
      const desktop = window.encShieldDesktop;
      const sockets = await desktop.invoke("get_network_snapshot");
      const rejectsUnknown = await desktop.invoke("unknown_test_command").then(() => false, () => true);
      return { render: !!document.querySelector("#root > *"), isolated: typeof window.require === "undefined",
        snapshot: Array.isArray(sockets.connections) && Array.isArray(sockets.listeners), rejectsUnknown };
    })()`);
    if (!Object.values(result).every(Boolean)) throw new Error(`Electron smoke test failed: ${JSON.stringify(result)}`);
    console.log("Electron renderer, isolated preload, live IPC and unknown-command guard passed.");
    if (process.platform === "win32") {
      await testWindowsFiles();
      await testProjectCleanup();
    }
    app.exit(0);
    return;
  }
  window.show();
  console.log(`EncShield opened in Electron ${process.versions.electron}.`);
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

if (app.requestSingleInstanceLock()) {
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
