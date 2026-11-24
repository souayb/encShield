import { spawn } from "node:child_process";
import { join } from "node:path";

export function setupServer(root: string, port: number, request: unknown): Promise<unknown> {
  if (process.platform !== "win32") throw new Error("SSH setup is available on a Windows hub.");
  return new Promise((resolve, reject) => {
    const args = ["-NoProfile", "-NonInteractive", "-File", join(root, "monitoring", "setup-server.ps1"), "-HubPort", String(port)];
    const child = spawn("powershell.exe", args, { windowsHide: true, timeout: 440_000 });
    let output = "";
    let errors = "";
    child.stdout.setEncoding("utf8").on("data", (chunk) => { output = (output + chunk).slice(-32_768); });
    child.stderr.setEncoding("utf8").on("data", (chunk) => { errors = (errors + chunk).slice(-4096); });
    child.on("error", reject);
    child.stdin.on("error", reject);
    child.on("close", (code) => {
      try {
        if (code !== 0) throw new Error(errors.trim() || "The Windows server setup process could not finish.");
        resolve(JSON.parse(output));
      } catch (error) { reject(error); }
    });
    child.stdin.end(JSON.stringify(request));
  });
}
