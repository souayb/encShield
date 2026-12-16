import assert from "node:assert/strict";
import test from "node:test";
import { DesktopMonitoring } from "./monitoring";

const report = (ticks: number, startedAtMs = 1) => ({
  supported: true, running: true, stats: { startedAtMs, ticks },
  incidents: [{ id: String(startedAtMs), lastAtMs: startedAtMs }],
});

test("detection and admin polling continue without a renderer and start only once", async t => {
  t.mock.timers.enable({ apis: ["setInterval", "Date"] });
  const commands: string[] = [];
  const monitor = new DesktopMonitoring(async command => {
    commands.push(command);
    return report(commands.length);
  }, undefined, true);
  monitor.start();
  monitor.start();
  await monitor.report();
  assert.deepEqual(commands, ["get_live_report", "get_admin_access", "get_network_snapshot"]);
  t.mock.timers.tick(1000);
  await monitor.report();
  assert.equal(commands.filter(cmd => cmd === "get_live_report").length, 2);
  monitor.stop();
  t.mock.timers.tick(60_000);
  assert.equal(commands.length, 4);
});

test("a responding helper with frozen detection ticks is restarted without losing incidents", async t => {
  t.mock.timers.enable({ apis: ["Date"] });
  let generation = 1;
  const monitor = new DesktopMonitoring(async () => report(10, generation), () => generation++);
  await monitor.report();
  t.mock.timers.tick(29_000);
  await monitor.report();
  t.mock.timers.tick(1000);
  await assert.rejects(monitor.report(), /stopped making progress/);
  assert.equal(generation, 2);
  const restored = await monitor.report();
  assert.deepEqual(restored.incidents.map(item => item.id), ["2", "1"]);
});

test("network backlog stays bounded, drains once in order and obeys pause", async () => {
  let n = 0;
  const monitor = new DesktopMonitoring(async () => ({ capturedAtMs: ++n }), undefined, true);
  for (let i = 0; i < 10; i++) await monitor.capture();
  assert.deepEqual((await monitor.readNetwork()).snapshots, [5, 6, 7, 8, 9, 10].map(capturedAtMs => ({ capturedAtMs })));
  assert.deepEqual((await monitor.readNetwork()).snapshots, []);
  const stale = monitor.capture();
  monitor.setPaused(true);
  await stale;
  await monitor.capture();
  assert.equal(n, 11);
  assert.deepEqual(await monitor.readNetwork(), { paused: true, snapshots: [] });
  monitor.setPaused(false);
  await Promise.all([monitor.capture(), monitor.capture()]);
  assert.deepEqual((await monitor.readNetwork()).snapshots, [{ capturedAtMs: 12 }]);
});
