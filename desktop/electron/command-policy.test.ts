import test from "node:test";
import assert from "node:assert/strict";
import { CommandPolicy, suspiciousCommand, type Shell } from "./command-policy";

const sample: Shell = {
  token: "scoped", name: "powershell.exe", exe: "C:\\Windows\\powershell.exe", created: 100,
  cmd: "powershell.exe -EncodedCommand AAAAAAAA", pid: 72, parent: "C:\\Terminal.exe", parentPid: 12,
};

test("a shell by itself is not a match and unrelated work stays untouched", async () => {
  const ordinary = { ...sample, cmd: "powershell.exe -Command Get-Date" };
  assert.equal(suspiciousCommand(ordinary), null);
  assert.ok(suspiciousCommand({ ...ordinary, parent: "C:\\Browser\\chrome.exe" }));
  const policy = new CommandPolicy("lock");
  await policy.inspect(ordinary, false, async () => assert.fail("ordinary process stopped"));
  assert.deepEqual(policy.incidents, []);
});

test("Warning records a finding without saving the command and requires review for approval", async () => {
  const policy = new CommandPolicy("warning", () => 100);
  await policy.inspect(sample, false, async () => assert.fail("Warning stopped a process"));
  assert.equal(policy.incidents[0].commandAction, "warning");
  assert.ok(!JSON.stringify(policy.incidents).includes("AAAAAAAA"));
  const id = policy.incidents[0].id;
  assert.throws(() => policy.allow(id));
  assert.equal(policy.review(id).command, sample.cmd);
  policy.allow(id);
  await policy.inspect(sample, false, async () => assert.fail());
  assert.equal(policy.incidents[0].commandAction, "allowed");
  assert.deepEqual(policy.status().approvals, []);
});

test("Lock grants exactly one reviewed retry, bound to executable, arguments and parent", async () => {
  const policy = new CommandPolicy("lock", () => 100);
  let stops = 0;
  const check = (changes: Partial<Shell> = {}) => policy.inspect({ ...sample, ...changes }, false, async () => {
    stops++; return "stopped";
  });
  await check();
  const id = policy.incidents[0].id;
  policy.review(id);
  policy.allow(id);
  assert.throws(() => policy.allow(id));
  await check({ exe: "D:\\powershell.exe" });
  await check({ cmd: sample.cmd + " extra" });
  await check({ parentPid: 15 });
  await check({ parent: "other.exe" });
  await check({ created: 90 });
  assert.equal(stops, 6);
  await check({ pid: 88 });
  assert.equal(stops, 6);
  await check({ pid: 89 });
  assert.equal(stops, 7);
});

test("a scan spanning a mode change only enforces Lock on new matches", async () => {
  const policy = new CommandPolicy("warning", () => 101);
  policy.change("lock");
  await policy.inspect(sample, false, async () => assert.fail("stopped a command started in Warning"));
  assert.equal(policy.incidents[0].commandAction, "warning");
  await policy.inspect({ ...sample, created: 102 }, false, async () => "stopped");
  assert.equal(policy.incidents[0].commandAction, "stopped");
  policy.change("warning");
  await policy.inspect({ ...sample, created: 103 }, false, async () => assert.fail("Lock was deactivated"));
  assert.equal(policy.incidents[0].commandAction, "warning");
});

test("approvals expire, can be revoked, and Off stops checks", async () => {
  let now = 0;
  const policy = new CommandPolicy("lock", () => now);
  const grant = async () => {
    await policy.inspect({ ...sample, created: now }, false, async () => "expired");
    const id = policy.incidents[0].id;
    policy.review(id);
    policy.allow(id);
    return id;
  };
  policy.revoke(await grant());
  assert.deepEqual(policy.status().approvals, []);
  await grant();
  now += 300_000;
  assert.deepEqual(policy.status().approvals, []);
  await grant();
  policy.change("off");
  assert.deepEqual(policy.status().approvals, []);
  assert.deepEqual(policy.status().reviewable, []);
  const count = policy.incidents.length;
  await policy.inspect(sample, false, async () => assert.fail());
  assert.equal(policy.incidents.length, count);
});
