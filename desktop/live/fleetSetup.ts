import { spawn } from "node:child_process";
import { join } from "node:path";

const hubSetupTimeout = 1_800_000;

export function runFleetSetup(root: string, port: number, kind: "hub" | "server", request: unknown): Promise<unknown> {
  const windows = process.platform === "win32";
  if (kind === "hub" && !windows) throw new Error("Local Fleet hub setup is available on Windows.");
  const script = kind === "hub" ? "setup-hub.ps1" : "setup-server.ps1";
  const [program, args] = windows
    ? ["powershell.exe", ["-NoProfile", "-NonInteractive", "-File", join(root, "monitoring", script), "-HubPort", String(port)]]
    : ["perl", [join(root, "monitoring", "setup-server.pl"), "--hub-port", String(port)]];
  return new Promise((resolve, reject) => {
    const child = spawn(program, args, { windowsHide: true, timeout: kind === "hub" ? hubSetupTimeout : 440_000 });
    let output = "";
    let errors = "";
    let pipeCleanup: ReturnType<typeof setTimeout> | undefined;
    child.stdout.setEncoding("utf8").on("data", (chunk) => { output = (output + chunk).slice(-32_768); });
    child.stderr.setEncoding("utf8").on("data", (chunk) => { errors = (errors + chunk).slice(-4096); });
    child.on("error", reject);
    child.stdin.on("error", reject);
    child.once("exit", () => {
      // The detached Windows relay can inherit the setup script's output pipes.
      // Drain the setup response, then close our read handles independently.
      pipeCleanup = setTimeout(() => {
        child.stdout.destroy();
        child.stderr.destroy();
      }, 750);
    });
    child.on("close", (code) => {
      clearTimeout(pipeCleanup);
      try {
        if (code !== 0) throw new Error(errors.trim() || "The Fleet setup process could not finish.");
        resolve(JSON.parse(output));
      } catch (error) { reject(error); }
    });
    child.stdin.end(JSON.stringify(request));
  });
}
