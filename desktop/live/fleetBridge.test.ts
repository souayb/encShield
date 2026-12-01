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
  if (url.pathname === "/api/alert-configuration" && req.method === "PUT") {
    let body = "";
    req.setEncoding("utf8").on("data", (chunk: string) => { body += chunk; }).on("end", () => {
      assert.equal(req.headers.origin, undefined);
      assert.equal(req.headers["x-fleet-request"], "1");
      const settings = JSON.parse(body);
      if (settings.revision === 0) {
        res.writeHead(409).end(JSON.stringify({ error: "Reload the settings before saving." }));
        return;
      }
      res.end(JSON.stringify({ ...settings, revision: 2 }));
    });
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
    const handler = fleetMiddleware(port, process.cwd());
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

test("forwards the selected server and time range to Wazuh security", async () => {
  const params = { minutes: "60", end: "1700000000" };
  const response = await fetch(`${bridgeUrl}/__fleet/servers/node%3A01/security?${new URLSearchParams(params)}`, { headers: localHeaders });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { path: "/api/servers/node:01/security", params });
});

test("forwards native security search and pagination without opening adjacent routes", async () => {
  const params = { section: "events", minutes: "1440", offset: "50", search: "read & write", severity: "high" };
  const response = await fetch(`${bridgeUrl}/__fleet/servers/node%3A01/security/detail?${new URLSearchParams(params)}`, { headers: localHeaders });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { path: "/api/servers/node:01/security/detail", params });
  const unlisted = await fetch(`${bridgeUrl}/__fleet/servers/node%3A01/security/credentials`, { headers: localHeaders });
  assert.equal(unlisted.status, 404);
  await unlisted.json();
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

test("forwards same-origin alert configuration saves and surfaces hub conflicts", async () => {
  const url = `${bridgeUrl}/__fleet/alert-configuration`;
  const save = (revision: number, origin?: string) => fetch(url, {
    method: "PUT",
    headers: { ...localHeaders, "content-type": "application/json", ...(origin && { Origin: origin }) },
    body: JSON.stringify({ revision, cpu: { thresholdPercent: 94 } }),
  });
  const beforeRequests = requests;
  for (const origin of [undefined, "https://example.com"]) {
    const rejected = await save(1, origin);
    assert.equal(rejected.status, 403);
    await rejected.json();
  }
  assert.equal(requests, beforeRequests);
  const saved = await save(1, bridgeUrl);
  assert.equal(saved.status, 200);
  assert.deepEqual(await saved.json(), { revision: 2, cpu: { thresholdPercent: 94 } });
  const conflict = await save(0, bridgeUrl);
  assert.equal(conflict.status, 409);
  assert.deepEqual(await conflict.json(), { error: "Reload the settings before saving." });
});

test("Fleet setup routes require same-origin POST requests with a valid JSON body", async () => {
  for (const route of ["setup", "hub/setup"]) {
    const path = `${bridgeUrl}/__fleet/${route}`;
    const missingOrigin = await fetch(path, { method: "POST", headers: localHeaders, body: "{}" });
    assert.equal(missingOrigin.status, 403);
    await missingOrigin.json();
    const get = await fetch(path, { headers: localHeaders });
    assert.equal(get.status, 405);
    await get.json();
    const invalid = await fetch(path, { method: "POST", headers: { ...localHeaders, Origin: bridgeUrl }, body: "{" });
    assert.equal(invalid.status, 400);
    await invalid.json();
  }
});
