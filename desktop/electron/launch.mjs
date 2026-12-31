import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { access, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

const version = "45.6.0";
const root = fileURLToPath(new URL("../", import.meta.url));
const release = `https://github.com/electron/electron/releases/download/v${version}`;

const exists = (file) => access(file).then(() => true, () => false);

async function download(cache, name) {
  const destination = join(cache, name);
  if (await exists(destination)) return;
  const temporary = `${destination}.${process.pid}.part`;
  try {
    const response = await fetch(`${release}/${name}`, { signal: AbortSignal.timeout(160_000) });
    if (!response.ok || !response.body) throw new Error(`Electron download returned HTTP ${response.status}`);
    await pipeline(response.body, createWriteStream(temporary, { flags: "wx" }));
    await rename(temporary, destination);
  } catch (error) {
    try {
      execFileSync("gh", ["release", "download", `v${version}`, "--repo", "electron/electron",
        "--pattern", name, "--dir", cache, "--skip-existing"], { stdio: "inherit", timeout: 180_000 });
    } catch {
      throw new Error(`Could not download the official Electron release: ${error.message}`, { cause: error });
    }
  }
}

export async function electronRuntime(platform = process.platform, arch = process.arch) {
  const cache = fileURLToPath(new URL(`../../build/electron-${version}-${platform}-${arch}/`, import.meta.url));
  const asset = `electron-v${version}-${platform}-${arch}.zip`;
  const runtimeName = platform === "win32" ? "electron.exe"
    : platform === "darwin" ? "Electron.app/Contents/MacOS/Electron" : "electron";
  const installed = join(cache, "runtime", runtimeName);
  const verified = join(cache, "verified.sha256");
  if (await exists(installed) && await exists(verified)) return installed;
  await mkdir(cache, { recursive: true });
  console.log(`Preparing Electron ${version} for ${platform}/${arch}…`);
  await Promise.all([download(cache, "SHASUMS256.txt"), download(cache, asset)]);
  const manifest = await readFile(join(cache, "SHASUMS256.txt"), "utf8");
  const expected = manifest.split(/\r?\n/).map(line => line.trim().split(/\s+\*?/))
    .find(([, name]) => name === asset)?.[0];
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(join(cache, asset))) hash.update(chunk);
  if (!expected || hash.digest("hex") !== expected.toLowerCase()) {
    throw new Error(`The Electron archive failed its checksum. Replace the cached archive in ${cache}.`);
  }

  const staging = join(cache, `runtime-${process.pid}`);
  await mkdir(staging);
  // Use Windows' ZIP-capable bsdtar even when Git's GNU tar is first on PATH.
  const archive = `../${asset}`;
  const extractOptions = { cwd: staging, stdio: "inherit" };
  if (process.platform === "win32") {
    const tar = join(process.env.SystemRoot || "C:\\Windows", "System32", "tar.exe");
    execFileSync(tar, ["-xf", archive], extractOptions);
  }
  else execFileSync("unzip", ["-q", archive], extractOptions);
  await access(join(staging, runtimeName));
  await rename(staging, join(cache, "runtime"));
  await writeFile(verified, `${expected}  ${asset}\n`);
  return installed;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const executable = await electronRuntime();
    const child = spawn(executable, [root, ...process.argv.slice(2)], { cwd: root, stdio: "inherit" });
    child.on("error", (error) => {
      console.error(`EncShield could not open: ${error.message}`);
      process.exitCode = 1;
    });
    child.on("exit", (code) => { process.exitCode = code ?? 1; });
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
