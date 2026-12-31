import assert from "node:assert/strict";
import { test } from "node:test";
import { mergeSnapshot, socketStateLabel } from "./network";
import type { ConnectionView } from "./tauri";

const connection: ConnectionView = {
  id: "tcp-1",
  protocol: "TCP",
  state: "ESTABLISHED",
  localAddress: "127.0.0.1",
  localPort: 52001,
  remoteAddress: "192.0.2.1",
  remotePort: 443,
  remoteScope: "public",
  remoteHosts: [],
  service: "HTTPS",
  pid: 123,
  processName: "Browser",
  exePath: null,
  signature: null,
  flags: [],
};

test("labels UDP endpoints and formats observed TCP states", () => {
  assert.equal(socketStateLabel("UDP", ""), "Datagram");
  assert.equal(socketStateLabel("TCP", "ABHÖREN"), "Listening");
  assert.equal(socketStateLabel("TCP", "ESTABLISHED"), "Established");
  assert.equal(socketStateLabel("TCP", "CloseWait"), "Close wait");
  assert.equal(socketStateLabel("TCP", "TIME_WAIT"), "Time wait");
  assert.equal(socketStateLabel("TCP", "BOUND"), "Bound");
  assert.equal(socketStateLabel("TCP", "Other OS value"), "Other OS value");
  assert.equal(socketStateLabel("TCP", ""), null);
});

test("keeps each protocol and state pair from the latest observation of a grouped connection", () => {
  const connections = [
    connection,
    { ...connection, id: "tcp-2", localPort: 52002 },
    { ...connection, id: "tcp-3", localPort: 52003, state: "FIN_WAIT_2" },
    { ...connection, id: "udp-1", localPort: 52004, protocol: "UDP", state: "" },
  ];
  const first = mergeSnapshot(new Map(), connections, 1000);
  const [entry] = first.values();
  assert.ok(entry);
  assert.equal(first.size, 1);
  assert.equal(entry.liveCount, 4);
  assert.deepEqual(entry.socketStatuses, [
    { protocol: "TCP", state: "Established" },
    { protocol: "TCP", state: "FIN wait 2" },
    { protocol: "UDP", state: "Datagram" },
  ]);

  const { socketStatuses: _, ...oldRecord } = entry;
  const history = new Map([[entry.key, { ...oldRecord, liveCount: 0 }]]);
  assert.equal(mergeSnapshot(history, [], 1500).get(entry.key)?.socketStatuses, undefined);
  const closeWait = { ...connection, state: "CLOSE_WAIT" };
  const updated = mergeSnapshot(first, [closeWait], 2000);
  const latest = updated.get(entry.key);
  assert.ok(latest);
  assert.equal(latest.firstSeen, 1000);
  assert.equal(latest.liveCount, 1);
  assert.equal(latest.peakCount, 4);
  assert.deepEqual(latest.socketStatuses, [{ protocol: "TCP", state: "Close wait" }]);
  assert.deepEqual(mergeSnapshot(history, [closeWait], 2000).get(entry.key), latest);
  const ended = mergeSnapshot(updated, [], 3000).get(entry.key);
  assert.equal(ended?.liveCount, 0);
  assert.deepEqual(ended?.socketStatuses, latest.socketStatuses);
  assert.equal(ended?.lastSeen, 2000);
});
