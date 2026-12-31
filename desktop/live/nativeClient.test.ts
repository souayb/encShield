import assert from "node:assert/strict";
import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import test from "node:test";
import { NativeClient } from "./nativeClient";

function fixture(readOnly = true) {
  const workers: ReturnType<typeof spawn>[] = [];
  function spawn() {
    const proc = Object.assign(new EventEmitter(), {
      stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(),
      pid: 123, exitCode: null, killed: false, sent: "", kill() { this.killed = true; },
      reply(id: number, data: string) { this.stdout.write(JSON.stringify({ id, data }) + "\n"); },
    });
    proc.stdin.on("data", chunk => { proc.sent += chunk; });
    return proc;
  }
  const client = new NativeClient(() => {
    const proc = spawn();
    workers.push(proc);
    return proc as unknown as ChildProcessWithoutNullStreams;
  }, { readOnly, limit: 2, timeoutMs: 1000 });
  return { client, workers };
}

test("duplicate reads share one request, unique requests are capped and replies can arrive out of order", async () => {
  const { client, workers } = fixture();
  const first = client.call("a", {});
  const second = client.call("b", {});
  assert.equal(client.call("a", {}), first);
  await assert.rejects(client.call("c", {}), /busy/);
  workers[0].reply(2, "second");
  workers[0].reply(1, "first");
  assert.deepEqual(await Promise.all([first, second]), ["first", "second"]);
});

test("a hung sampler rejects all waiters, backs off, then ignores obsolete worker output", async t => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const { client, workers } = fixture();
  const first = client.call("a", {});
  const second = client.call("b", {});
  t.mock.timers.tick(1000);
  await assert.rejects(first, /timed out/);
  await assert.rejects(second, /timed out/);
  assert.equal(workers[0].killed, true);
  await assert.rejects(client.call("a", {}), /timed out/);
  assert.equal(workers.length, 1);
  t.mock.timers.tick(1000);
  const next = client.call("a", {});
  workers[0].reply(4, "stale");
  workers[0].emit("exit", 1);
  workers[1].reply(4, "fresh");
  assert.equal(await next, "fresh");
});

test("a worker exit clears outstanding requests", async () => {
  const { client, workers } = fixture();
  const request = client.call("a", {});
  workers[0].emit("exit", 7);
  await assert.rejects(request, /exited \(7\)/);
});

test("actions are never merged, replayed or terminated on deadline and keep their slot until done", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { client, workers } = fixture(false);
  const first = client.call("action", {});
  const second = client.call("action", {});
  assert.notEqual(first, second);
  t.mock.timers.tick(1000);
  await assert.rejects(first, /may still be running/);
  await assert.rejects(second, /may still be running/);
  await assert.rejects(client.call("action", {}), /busy/);
  assert.equal(workers[0].killed, false);
  assert.equal(workers[0].sent.trim().split("\n").length, 2);
  workers[0].reply(1, "late");
  const third = client.call("action", {});
  workers[0].reply(3, "done");
  assert.equal(await third, "done");
});
