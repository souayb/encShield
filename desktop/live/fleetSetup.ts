import { spawn } from "node:child_process";
import { join } from "node:path";

// Windows runs the PowerShell setup; macOS and Linux run its Perl counterpart. Both read the
// request as JSON on stdin and print the result as JSON on stdout.
function setupCommand(root: string, port: number): [string, string[]] {
  if (process.platform === "win32") {
    return ["powershell.exe", ["-NoProfile", "-NonInteractive", "-File", join(root, "monitoring", "setup-server.ps1"), "-HubPort", String(port)]];
  }
  return ["perl", [join(root, "monitoring", "setup-server.pl"), "--hub-port", String(port)]];
}

export function setupServer(root: string, port: number, request: unknown): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const [program, args] = setupCommand(root, port);
    const child = spawn(program, args, { windowsHide: true, timeout: 440_000 });
    let output = "";
    let errors = "";
    child.stdout.setEncoding("utf8").on("data", (chunk) => { output = (output + chunk).slice(-32_768); });
    child.stderr.setEncoding("utf8").on("data", (chunk) => { errors = (errors + chunk).slice(-4096); });
    child.on("error", reject);
    child.stdin.on("error", reject);
    child.on("close", (code) => {
      try {
        if (code !== 0) throw new Error(errors.trim() || "The server setup process could not finish.");
        resolve(JSON.parse(output));
      } catch (error) { reject(error); }
    });
    child.stdin.end(JSON.stringify(request));
  });
}
