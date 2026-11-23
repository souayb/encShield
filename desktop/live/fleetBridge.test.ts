import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, type RequestListener, type Server } from "node:http";
import { after, before, test } from "node:test";
import { fleetMiddleware } from "./fleetBridge";

async function listen(server: Server): Promise<{ port: number; url: string }> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address === "object");
  return { port: address.port, url: `http://127.0.0.1:${address.port}` };
}

let lastSample = 100;
let requests = 0;
let bridgeUrl: string;
let middleware: RequestListener;
const localHeaders = { "x-fleet-request": "1" };
const upstream = createServer((req, res) => {
  requests += 1;
  const url = new URL(req.url ?? "", "http://localhost");
  if (url.pathname === "/api/alerts") {
    res.writeHead(503).end();
    return;
  }
  res.setHeader("Content-Type", "application/json");
  if (url.pathname === "/api/servers") {
    res.end(JSON.stringify([{ id: "node:01", online: true, last_sample: lastSample }]));
    return;
  }
  res.end(JSON.stringify({ path: url.pathname, params: Object.fromEntries(url.searchParams) }));
});
const bridge = createServer((req, res) => middleware(req, res));

before(async () => {
  const original = process.env.FLEET_API_PORT;
  const { port: upstreamPort } = await listen(upstream);
  const { port, url } = await listen(bridge);
  bridgeUrl = url;
  try {
    process.env.FLEET_API_PORT = String(upstreamPort);
    const handler = fleetMiddleware(port);
    middleware = (req, res) => void handler(req, res, () => res.writeHead(404).end());
  } finally {
    if (original === undefined) delete process.env.FLEET_API_PORT;
    else process.env.FLEET_API_PORT = original;
  }
});

after(async () => {
  for (const server of [bridge, upstream]) {
    if (server.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("passes each live sample through with caching disabled", async () => {
  for (lastSample of [100, 115, 130]) {
    const response = await fetch(`${bridgeUrl}/__fleet/servers`, { headers: localHeaders });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.deepEqual(await response.json(), [{ id: "node:01", online: true, last_sample: lastSample }]);
  }
});

test("passes historical range and journal filters to the hub", async () => {
  const params = { minutes: "15", search: "error & retry", end: "1700000000", limit: "120" };
  const query = new URLSearchParams(params);
  const response = await fetch(`${bridgeUrl}/__fleet/servers/node%3A01/logs?${query}`, { headers: localHeaders });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { path: "/api/servers/node:01/logs", params });
});

test("rejects unauthorized reads, writes, and unknown routes before contacting the hub", async () => {
  const beforeRequests = requests;
  const attempts: Array<[string, RequestInit, number]> = [
    ["servers", {}, 403],
    ["servers", { headers: { ...localHeaders, Origin: "https://example.com" } }, 403],
    ["servers", { method: "POST", headers: localHeaders }, 405],
    ["unlisted", { headers: localHeaders }, 404],
  ];
  for (const [route, options, expected] of attempts) {
    const response = await fetch(`${bridgeUrl}/__fleet/${route}`, options);
    assert.equal(response.status, expected);
    await response.json();
  }
  assert.equal(requests, beforeRequests);
});

test("reports upstream failure to the dashboard", async () => {
  const response = await fetch(`${bridgeUrl}/__fleet/alerts`, { headers: localHeaders });
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: "Fleet Monitor returned HTTP 503." });
});
