import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { runFleetSetup } from "./fleetSetup";

test("Windows agent setup returns while its detached relay remains running", {
  skip: process.platform !== "win32",
  timeout: 15_000,
}, async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "encshield-agent-test-"));
  const monitoring = path.join(root, "monitoring");
  await fs.mkdir(monitoring);
  await fs.writeFile(path.join(monitoring, "setup-server.ps1"), `
param([int]$HubPort)
$ErrorActionPreference = 'Stop'
$null = [Console]::In.ReadToEnd()
$settings = @{
    FilePath = 'powershell.exe'
    ArgumentList = @('-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 6')
    WindowStyle = 'Hidden'
    PassThru = $true
    RedirectStandardOutput = Join-Path $PSScriptRoot 'relay.log'
    RedirectStandardError = Join-Path $PSScriptRoot 'relay.error.log'
}
$child = Start-Process @settings
@{ registered = $true; relayPid = $child.Id } | ConvertTo-Json -Compress
`);
  let relayPid: number | undefined;
  try {
    const result = await runFleetSetup(root, 18080, "server", {}) as { registered: boolean; relayPid: number };
    relayPid = result.relayPid;
    assert.equal(result.registered, true);
    assert.doesNotThrow(() => process.kill(result.relayPid, 0), "the relay should survive completion of setup");
  } finally {
    if (relayPid) {
      try { process.kill(relayPid); } catch { /* The disposable relay may already have exited. */ }
    }
    await fs.rm(root, { force: true, recursive: true, maxRetries: 5, retryDelay: 100 });
  }
});
