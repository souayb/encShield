import test from "node:test";
import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CommandWatch } from "./command-watch";

test("Windows catches a real sleeping test process and enforces Warning, Lock, approval and Off", {
  skip: process.platform !== "win32", timeout: 65_000,
}, async () => {
  const dir = await mkdtemp(join(tmpdir(), "encshield-watch-"));
  const watcher = new CommandWatch(process.cwd(), dir, true);
  async function ready() {
    for (let i = 0; i < 80; i++) {
      const status = watcher.report().commandStatus!;
      if (status.error) throw new Error(status.error);
      if (status.ready) return;
      await delay(200);
    }
    throw new Error("Command watcher did not start");
  }
  async function run(expected: string) {
    await ready();
    const previous = watcher.report().incidents[0]?.id;
    const pid = await watcher.selfTest();
    for (let i = 0; i < 30; i++) {
      await delay(150);
      const report = watcher.report();
      if (report.commandStatus?.error) throw new Error(report.commandStatus.error);
      const hit = report.incidents.find(entry => entry.suspect.pid === pid && entry.id !== previous);
      if (!hit) continue;
      assert.equal(hit.commandAction, expected);
      assert.equal(hit.suspect.cmd, "");
      if (expected === "stopped") assert.throws(() => process.kill(pid, 0));
      else {
        assert.doesNotThrow(() => process.kill(pid, 0));
        await delay(7100);
        assert.throws(() => process.kill(pid, 0));
      }
      console.log("Verified real command outcome", expected);
      return hit.id;
    }
    throw new Error("The sleeping command was missed.");
  }

  try {
    watcher.start();
    await run("warning");
    assert.equal(await watcher.change("lock", async () => false), "warning");
    await watcher.change("lock", async () => true);
    const id = await run("stopped");
    assert.match(watcher.policy.review(id).command, /Start-Sleep/);
    watcher.policy.allow(id);
    await run("allowed");
    await run("stopped");
    await watcher.change("off", async () => false);
    await assert.rejects(watcher.selfTest(), /watcher/);
    assert.equal(watcher.report().running, false);
    const restarted = new CommandWatch(process.cwd(), dir, true);
    assert.equal(restarted.policy.mode, "off");
    await watcher.change("warning", async () => false);
    await ready();
  } finally {
    watcher.stop();
    await rm(dir, { recursive: true, force: true });
  }
});
