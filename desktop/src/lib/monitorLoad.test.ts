import assert from "node:assert/strict";
import test from "node:test";
import { loadMode, monitorLoop, refreshMs, type LoadMode } from "./monitorLoad";

function usage(cpu: number, ram = 50) {
  return { cpuUsagePercent: cpu, usedMemoryBytes: ram, totalMemoryBytes: 100 };
}

test("CPU and RAM pressure slow the panel with separate recovery thresholds", () => {
  assert.deepEqual(refreshMs, { normal: 2000, high: 5000, critical: 10000, emergency: 0 });
  assert.equal(loadMode("normal", usage(80)), "high");
  assert.equal(loadMode("high", usage(76)), "high");
  assert.equal(loadMode("high", usage(70)), "normal");
  assert.equal(loadMode("normal", usage(100)), "critical");
  assert.equal(loadMode("critical", usage(99)), "emergency");
  assert.equal(loadMode("emergency", usage(97)), "emergency");
  assert.equal(loadMode("emergency", usage(50)), "normal");
  assert.equal(loadMode("normal", usage(40, 85)), "high");
  assert.equal(loadMode("normal", usage(40, 94)), "critical");
  assert.equal(loadMode("normal", usage(40, 98)), "emergency");
  assert.equal(loadMode("critical", usage(40, 91)), "critical");
});

test("emergency waits for a manual refresh, then resumes timed sampling", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const updates: LoadMode[] = [];
  const readings = [usage(100), usage(100), usage(20)];
  const loop = monitorLoop("normal", async () => readings.shift()!, (_, mode) => updates.push(mode), e => assert.fail(String(e)));
  await Promise.resolve();
  t.mock.timers.tick(9999);
  assert.deepEqual(updates, ["critical"]);
  t.mock.timers.tick(1);
  await Promise.resolve();
  assert.deepEqual(updates, ["critical", "emergency"]);
  t.mock.timers.tick(120_000);
  await Promise.resolve();
  assert.equal(updates.length, 2);
  await loop.refresh();
  assert.equal(updates.at(-1), "normal");
  loop.stop();
  t.mock.timers.tick(10_000);
  assert.equal(updates.length, 3);
});

test("a slow read never overlaps a refresh or updates an inactive view", async () => {
  let calls = 0;
  let updates = 0;
  let complete!: (snapshot: ReturnType<typeof usage>) => void;
  const loop = monitorLoop("normal", () => {
    calls++;
    return new Promise<ReturnType<typeof usage>>(resolve => { complete = resolve; });
  }, () => updates++, e => assert.fail(String(e)));
  await loop.refresh();
  assert.equal(calls, 1);
  loop.stop();
  complete(usage(40));
  await Promise.resolve();
  assert.equal(updates, 0);
});
