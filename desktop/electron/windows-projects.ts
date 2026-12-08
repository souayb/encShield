import { execFile } from "node:child_process";
import type { Dirent, Stats } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import catalog from "../core/data/project-cleaner.json";
import { dirSizeUntil } from "../live/handlers";
import type { CleanResult, ProjectScan } from "../src/lib/tauri";
import { key, localPath, plain, programPath, sameFile } from "./windows-files";

type Recipe = typeof catalog[number];
type Target = { project: string; folder: string; recipe: Recipe; directory: string; details: Stats };
const maxCandidates = 750;
const discoveryBudget = 10_000;
const sizeBudget = 15_000;
const sourceControl = new Set([".git", ".hg", ".svn"]);
const skip = new Set([...sourceControl, "node_modules", "__pycache__", ".venv", ".terraform"]);
const exec = promisify(execFile);

async function fileAt(file: string) {
  const info = await fs.lstat(file).catch(() => null);
  return info?.isFile() ? info : null;
}

async function matches(recipe: Recipe, project: string, files: Set<string>) {
  let found = false;
  for (const marker of recipe.markers) {
    const lower = marker.toLowerCase();
    if (marker.startsWith("*")) found = [...files].some(file => file.endsWith(lower.slice(1)));
    else if (marker.includes("/")) found = (await plain(path.join(project, marker)).catch(() => null))?.isFile() === true;
    else found = files.has(lower);
    if (found) break;
  }
  if (!found || recipe.label !== "React Native") return found;
  const manifest = path.join(project, "package.json");
  const details = await fileAt(manifest);
  if (!details || details.size > 1_048_576) return false;
  try {
    const settings = JSON.parse(await fs.readFile(manifest, "utf8"));
    return ["dependencies", "devDependencies", "peerDependencies"].some(field => {
      const dependencies = settings?.[field];
      return dependencies && (Object.hasOwn(dependencies, "react-native") || Object.hasOwn(dependencies, "expo"));
    });
  } catch {
    return false;
  }
}

async function artifact(recipe: Recipe, project: string, directory: string, volume: number) {
  const folder = path.join(project, directory);
  const details = await plain(folder).catch(() => null);
  if (!details?.isDirectory() || details.dev !== volume) return null;
  const proof = recipe.label === "CMake" ? path.join(folder, "CMakeCache.txt")
    : recipe.label === "Python" && [".venv", "venv"].includes(directory) ? path.join(folder, "pyvenv.cfg")
    : recipe.label === "React Native" && directory === "ios/Pods" ? path.join(project, "ios", "Podfile")
    : null;
  if (proof && !(await fileAt(proof))) return null;
  return details;
}

function markerNames(entries: Dirent[]) {
  return new Set(entries.filter(entry => entry.isFile()).map(entry => entry.name.toLowerCase()));
}

async function ensureUntracked(folder: string) {
  for (let repo = path.dirname(folder);; repo = path.dirname(repo)) {
    const git = await fs.lstat(path.join(repo, ".git")).catch(error => {
      if (error.code !== "ENOENT") throw error;
      return null;
    });
    if (git) {
      const env = { ...process.env };
      for (const name of ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"]) delete env[name];
      const relative = path.relative(repo, folder).replaceAll("\\", "/");
      const report = await exec("git.exe", [
        "-C", repo, "-c", "core.fsmonitor=false", "--literal-pathspecs", "ls-files", "-z", "--", relative,
      ], { env, windowsHide: true, timeout: 5_000, maxBuffer: 1024 * 1024 }).catch(() => {
        throw new Error("Could not verify that this folder is untracked by Git.");
      });
      if (report.stdout) throw new Error("This folder contains Git-tracked files.");
      return;
    }
    if (repo === path.dirname(repo)) return;
  }
}

async function ensureNoCheckout(folder: string) {
  const deadline = Date.now() + sizeBudget;
  const pending = [folder];
  while (pending.length) {
    if (Date.now() >= deadline) throw new Error("Could not finish verifying this artifact's contents.");
    for (const entry of await fs.readdir(pending.pop()!, { withFileTypes: true })) {
      if (Date.now() >= deadline) throw new Error("Could not finish verifying this artifact's contents.");
      if (sourceControl.has(entry.name.toLowerCase())) throw new Error("This folder contains a source-control checkout.");
      if (entry.isDirectory()) pending.push(path.join(entry.parentPath, entry.name));
    }
  }
}

export function windowsProjectCommands(appFolder: string, trashItem: (file: string) => Promise<void>) {
  let latest: { id: number; root: string; volume: number; targets: (Target | null)[] } | null = null;
  let id = 0;
  let queue: Promise<unknown> = Promise.resolve();
  function serial<T>(work: () => Promise<T>): Promise<T> {
    const result = queue.then(work);
    queue = result.catch(() => {});
    return result;
  }

  return {
    scan_project_artifacts: ({ root: selected }: Record<string, unknown> = {}) => serial(async (): Promise<ProjectScan> => {
      latest = null;
      const requestedPath = localPath(selected);
      const details = await plain(requestedPath);
      const root = programPath(await fs.realpath(requestedPath), [appFolder]);
      if (!details.isDirectory() || path.dirname(root) === root) throw new Error("Choose a project folder.");
      const targets: Target[] = [];
      const pending = [root];
      const artifacts = new Set<string>();
      const deadline = Date.now() + discoveryBudget;
      let discoveryComplete = true;
      scan: for (let index = 0; index < pending.length; index++) {
        if (Date.now() >= deadline) {
          discoveryComplete = false;
          break;
        }
        const project = pending[index];
        if (artifacts.has(key(project))) continue;
        const current = await plain(project).catch(() => null);
        if (!current?.isDirectory() || current.dev !== details.dev) continue;
        const entries = await fs.readdir(project, { withFileTypes: true }).catch(() => null);
        if (!entries) {
          discoveryComplete = false;
          continue;
        }
        const files = markerNames(entries);
        for (const recipe of catalog) {
          if (Date.now() >= deadline) {
            discoveryComplete = false;
            break scan;
          }
          if (!(await matches(recipe, project, files))) continue;
          for (const directory of recipe.directories) {
            const folder = path.join(project, directory);
            if (artifacts.has(key(folder))) continue;
            const stats = await artifact(recipe, project, directory, details.dev);
            if (!stats) continue;
            artifacts.add(key(folder));
            targets.push({ project, folder, recipe, directory, details: stats });
            if (targets.length >= maxCandidates) {
              discoveryComplete = false;
              break scan;
            }
          }
        }
        for (const entry of entries) {
          if (entry.isDirectory() && !skip.has(entry.name.toLowerCase())) pending.push(path.join(project, entry.name));
        }
      }

      const sizeDeadline = Date.now() + sizeBudget;
      const items: ProjectScan["items"] = [];
      for (const [id, target] of targets.entries()) {
        const [sizeBytes, sizeComplete] = await dirSizeUntil(target.folder, sizeDeadline);
        items.push({
          id, project: target.project, kind: target.recipe.label, folder: target.folder, sizeBytes, sizeComplete,
          modifiedMs: Math.trunc(target.details.mtimeMs),
        });
      }
      items.sort((a, b) => b.sizeBytes - a.sizeBytes || a.folder.localeCompare(b.folder));
      latest = { id: ++id, root, volume: details.dev, targets };
      return { scanId: id, root, discoveryComplete, items };
    }),
    clean_project_artifacts: ({ scanId, ids }: Record<string, unknown>) => serial(async (): Promise<CleanResult[]> => {
      const plan = latest;
      if (!plan || plan.id !== scanId) throw new Error("The scan changed. Review the current results before cleaning.");
      if (!Array.isArray(ids) || ids.length > maxCandidates || !ids.every(Number.isSafeInteger)) {
        throw new Error("Invalid project cleanup selection.");
      }
      const root = await plain(plan.root);
      if (!root.isDirectory() || root.dev !== plan.volume) throw new Error("The scan folder changed. Scan again.");
      const results: CleanResult[] = [];
      for (const id of new Set<number>(ids)) {
        const target = plan.targets[id];
        try {
          if (!target) throw new Error("This scan item is unavailable. Scan again.");
          programPath(target.folder, [appFolder]);
          const files = markerNames(await fs.readdir(target.project, { withFileTypes: true }));
          const current = await artifact(target.recipe, target.project, target.directory, plan.volume);
          if (!current || !sameFile(target.details, current) || !(await matches(target.recipe, target.project, files))) {
            throw new Error("The project or artifact changed after scanning. Scan again.");
          }
          await ensureUntracked(target.folder);
          await ensureNoCheckout(target.folder);
          if (!sameFile(target.details, await plain(target.folder))) throw new Error("The artifact changed. Scan again.");
          await trashItem(target.folder);
          plan.targets[id] = null;
          results.push({ path: target.folder, success: true, error: null });
        } catch (error) {
          results.push({ path: target?.folder ?? "", success: false, error: error instanceof Error ? error.message : String(error) });
        }
      }
      return results;
    }),
  };
}
