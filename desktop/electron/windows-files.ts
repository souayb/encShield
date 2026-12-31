import { createHash, randomUUID } from "node:crypto";
import { constants, createReadStream, type Stats } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import type { QuarantineItem } from "../src/lib/tauri";
import { cleanerCandidates, windowsJunkRoots } from "../live/handlers";
import { runScript } from "../live/powershell";
import { protectedReason } from "../live/ports";

const bin = "::recycle-bin::";
const recent = 24 * 60 * 60 * 1000;
export const key = (file: string) => path.normalize(file).toLowerCase();
export const sameFile = (a: Stats, b: Stats) =>
  a.dev === b.dev && a.ino === b.ino && a.birthtimeMs === b.birthtimeMs &&
  a.size === b.size && a.mtimeMs === b.mtimeMs;
const message = (error: unknown) => error instanceof Error ? error.message : String(error);

export function localPath(value: unknown): string {
  if (typeof value !== "string" || !/^[a-z]:[\\/]/i.test(value) || /[:\0]/.test(value.slice(2))) {
    throw new Error("Choose a full path on a local Windows drive.");
  }
  if (value.slice(3).split(/[\\/]/).some(part => part === "." || part === ".." || /[ .]$/.test(part))) {
    throw new Error("Windows path aliases are not allowed.");
  }
  return path.normalize(value);
}

export async function plain(file: string): Promise<Stats> {
  const details = await fs.lstat(file);
  if (details.isSymbolicLink()) {
    throw new Error("Files and folders reached through links are protected.");
  }
  // Windows can publish a DOS short path for TEMP. Accept that spelling only
  // if none of its ancestors is a junction or symbolic link.
  if (key(await fs.realpath(file)) !== key(file)) {
    let parent = path.dirname(file);
    while (parent !== path.dirname(parent)) {
      if ((await fs.lstat(parent)).isSymbolicLink()) {
        throw new Error("Files and folders reached through links are protected.");
      }
      parent = path.dirname(parent);
    }
  }
  return details;
}

async function digest(file: string) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest("hex");
}

async function scanCleaner() {
  const [items, binStats] = await Promise.all([
    cleanerCandidates(),
    runScript(`
      $items = (New-Object -ComObject Shell.Application).NameSpace(10).Items()
      if ($items.Count -gt 0) {
        $size = ($items | ForEach-Object { [long]$_.Size } | Measure-Object -Sum).Sum
        @{ count = [int]$items.Count; bytes = [long]$size } | ConvertTo-Json -Compress
      }`, {}, 5_000).then(raw => raw ? JSON.parse(raw) as { count: number; bytes: number } : null).catch(() => null),
  ]);
  if (binStats?.count) items.push({
    id: bin, path: bin, category: "recycle-bin", sizeBytes: binStats.bytes, sizeComplete: false,
    description: `Recycle Bin: ${binStats.count} item(s)`,
  });
  return items;
}

async function cleanItems(request: unknown, trashItem: (file: string) => Promise<void>, confirmEmpty: () => Promise<boolean>) {
  const paths = (request as { paths?: unknown } | null)?.paths;
  if (!Array.isArray(paths) || paths.some(item => typeof item !== "string") || paths.length > 10_000) {
    throw new Error("Select up to 10,000 cleanup items.");
  }
  const roots = await windowsJunkRoots();
  const results = [];
  for (const candidate of new Set<string>(paths)) {
    try {
      if (candidate === bin) {
        if (!(await confirmEmpty())) throw new Error("Emptying the Recycle Bin was canceled.");
        await runScript("$ErrorActionPreference = 'Stop'; Clear-RecycleBin -Force -ErrorAction Stop");
      } else {
        const file = localPath(candidate);
        const root = roots.find(([, , directory]) => directory && key(directory) === key(path.dirname(file)));
        if (!root) throw new Error("This path is outside the recognized cleanup locations.");
        const details = await plain(file);
        if (!(details.isFile() || details.isDirectory())) throw new Error("This item is not a regular file or folder.");
        if (root[0] === "temp" && Date.now() - details.mtimeMs < recent) {
          throw new Error("Windows used this temporary item in the last 24 hours.");
        }
        await trashItem(file);
      }
      results.push({ path: candidate, success: true, error: null });
    } catch (error) {
      results.push({ path: candidate, success: false, error: message(error) });
    }
  }
  return results;
}

export function programPath(value: unknown, protectedDirectories: string[]) {
  const file = localPath(value);
  const reason = protectedReason(file);
  if (reason) throw new Error(reason);
  if (key(file) === key(process.execPath) || protectedDirectories.some(directory =>
    key(file) === key(directory) || key(file).startsWith(key(directory) + path.sep))) {
    throw new Error("EncShield protects its own files and its quarantine store.");
  }
  return file;
}

async function stopProgram(file: string) {
  const count = await runScript(`
    $ErrorActionPreference = 'Stop'
    $matches = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -ieq $env:ENC_STOP_FILE })
    foreach ($process in $matches) {
      $current = Get-CimInstance Win32_Process -Filter "ProcessId = $($process.ProcessId)"
      if ($current.ExecutablePath -ieq $env:ENC_STOP_FILE -and $current.CreationDate -eq $process.CreationDate) {
        Stop-Process -Id $current.ProcessId -Force -ErrorAction Stop
        Wait-Process -Id $current.ProcessId -Timeout 5 -ErrorAction SilentlyContinue
      }
    }
    $matches.Count`, { ENC_STOP_FILE: file });
  return Number(count);
}

export function windowsFileCommands(root: string, trashItem: (file: string) => Promise<void>, confirmEmpty: (language: unknown) => Promise<boolean>, testStore?: string) {
  const quarantine = testStore ?? path.join(process.env.LOCALAPPDATA ?? "", "DesktopAnalyser", "Quarantine");
  const fileArg = (value: unknown) => programPath(value, [root, quarantine]);
  // Keep copies, manifests and restores consistent when several IPC calls overlap.
  let queue: Promise<unknown> = Promise.resolve();
  function serial<T>(work: () => Promise<T>): Promise<T> {
    const operation = queue.then(work);
    queue = operation.catch(() => {});
    return operation;
  }

  async function ensureStore() {
    localPath(quarantine);
    await fs.mkdir(quarantine, { recursive: true });
    if (!(await plain(quarantine)).isDirectory()) throw new Error("Quarantine storage is not a folder.");
  }

  async function load(id: unknown) {
    if (typeof id !== "string" || !/^[\w.-]{1,220}$/.test(id) || id.includes("..") || id.endsWith(".")) {
      throw new Error("Invalid quarantine ID.");
    }
    const manifest = path.join(quarantine, `${id}.json`);
    const payload = path.join(quarantine, `${id}.quarantine`);
    const manifestInfo = await plain(manifest);
    if (!manifestInfo.isFile() || manifestInfo.size > 64 * 1024 || !(await plain(payload)).isFile()) {
      throw new Error("The quarantine item is incomplete.");
    }
    const item = JSON.parse(await fs.readFile(manifest, "utf8")) as QuarantineItem;
    if (item.id !== id || typeof item.originalPath !== "string" || typeof item.fileName !== "string" ||
      typeof item.sizeBytes !== "number" || typeof item.quarantinedAtMs !== "number" ||
      (item.sha256 !== null && !/^[a-f\d]{64}$/i.test(item.sha256))) {
      throw new Error("The quarantine record is invalid.");
    }
    return { manifest, payload, item };
  }

  return {
    scan_cleaner_candidates: () => scanCleaner(),
    clean_items: (args: Record<string, unknown>) => serial(() => cleanItems(args.request, trashItem, () => confirmEmpty(args.language))),
    stop_program: async (args: Record<string, unknown>) => {
      const file = fileArg(args.path);
      await plain(file);
      return stopProgram(fileArg(await fs.realpath(file)));
    },
    quarantine_program: (args: Record<string, unknown>) => serial(async () => {
      await ensureStore();
      const provided = fileArg(args.path);
      const details = await plain(provided);
      const source = fileArg(await fs.realpath(provided));
      if (!details.isFile() || details.nlink > 1) throw new Error("Quarantine accepts individual files with one link.");
      await stopProgram(source);
      const id = randomUUID();
      const payload = path.join(quarantine, `${id}.quarantine`);
      const manifest = path.join(quarantine, `${id}.json`);
      await fs.copyFile(source, payload, constants.COPYFILE_EXCL);
      try {
        const item: QuarantineItem = {
          id, originalPath: source, fileName: path.basename(source), sizeBytes: details.size,
          sha256: await digest(payload), quarantinedAtMs: Date.now(),
        };
        if (!sameFile(details, await plain(source)) || item.sha256 !== await digest(source)) {
          throw new Error("The file changed during quarantine. Try again when it is closed.");
        }
        await fs.writeFile(manifest, JSON.stringify(item), { flag: "wx" });
        await fs.unlink(source);
        return item;
      } catch (error) {
        await Promise.allSettled([fs.unlink(manifest), fs.unlink(payload)]);
        throw error;
      }
    }),
    list_quarantine: () => serial(async () => {
      await ensureStore();
      const files = await fs.readdir(quarantine);
      const records = await Promise.all(files.filter(file => file.endsWith(".json")).map(file =>
        load(file.slice(0, -5)).then(record => record.item).catch(() => null)));
      return records.filter(item => item !== null).sort((a, b) => b.quarantinedAtMs - a.quarantinedAtMs);
    }),
    restore_quarantined: (args: Record<string, unknown>) => serial(async () => {
      await ensureStore();
      const { item, manifest, payload } = await load(args.id);
      const original = fileArg(item.originalPath);
      const parent = path.dirname(original);
      if (!(await plain(parent)).isDirectory()) throw new Error("Create the original parent folder first.");
      const destination = fileArg(path.join(await fs.realpath(parent), path.basename(original)));
      if (item.sha256 && (await digest(payload)) !== item.sha256.toLowerCase()) {
        throw new Error("The quarantine file has changed and could not be restored.");
      }
      await fs.copyFile(payload, destination, constants.COPYFILE_EXCL).catch(error => {
        if (error.code === "EEXIST") throw new Error("The original path already exists. Move that file before restoring.");
        throw error;
      });
      await fs.unlink(payload);
      await fs.unlink(manifest);
    }),
    delete_quarantined: (args: Record<string, unknown>) => serial(async () => {
      await ensureStore();
      const { manifest, payload } = await load(args.id);
      await fs.unlink(payload);
      await fs.unlink(manifest);
    }),
  };
}
