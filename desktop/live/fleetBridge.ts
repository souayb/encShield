import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";
import { runFleetSetup } from "./fleetSetup";

const prefix = "/__fleet/";
export const fleetRoute = /^(servers|config|alerts|alert-configuration|servers\/[a-zA-Z0-9_.:-]{1,64}\/(dashboard|logs|security(?:\/detail)?)|traces\/[a-fA-F0-9]{32})$/;
const limit = 8 * 1024 * 1024;

export function fleetMiddleware(port: number, root?: string) {
  const hosts = new Set([`localhost:${port}`, `127.0.0.1:${port}`]);
  const upstreamPort = Number(process.env.FLEET_API_PORT ?? "18080");
  return async (req: IncomingMessage, res: ServerResponse, next: () => void) => {
    if (!req.url?.startsWith(prefix)) return next();
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Cache-Control", "no-store");
    const send = (status: number, error: string) => {
      res.statusCode = status;
      res.end(JSON.stringify({ error }));
    };
    const host = req.headers.host ?? "";
    if (!hosts.has(host) || (req.headers.origin && req.headers.origin !== `http://${host}`) || req.headers["x-fleet-request"] !== "1") {
      return send(403, "Fleet monitoring requires a local app request.");
    }
    const hubSetup = req.url === `${prefix}hub/setup`;
    const alertWrite = req.method === "PUT" && req.url === `${prefix}alert-configuration`;
    let writeBody: string | undefined;
    if (hubSetup || req.url === `${prefix}setup` || alertWrite) {
      if (!root && !alertWrite) return send(404, "Setup is unavailable.");
      if (!alertWrite && req.method !== "POST") return send(405, "POST only.");
      if (req.headers.origin !== `http://${host}`) return send(403, "Changes require a same-origin app request.");
      if (!Number.isInteger(upstreamPort) || upstreamPort < 1 || upstreamPort > 65535) return send(503, "Invalid Fleet Monitor API port.");
      const chunks: Buffer[] = [];
      let bytes = 0;
      try {
        for await (const chunk of req) {
          bytes += chunk.length;
          if (bytes > 8192) return send(413, "Request is too large.");
          chunks.push(chunk);
        }
        let request: unknown;
        try { request = JSON.parse(Buffer.concat(chunks).toString("utf8")); }
        catch { return send(400, "Invalid JSON request."); }
        if (alertWrite) {
          writeBody = JSON.stringify(request);
        } else {
          const result = await runFleetSetup(root!, upstreamPort, hubSetup ? "hub" : "server", request);
          return res.end(JSON.stringify(result));
        }
      } catch (failure) {
        return send(502, failure instanceof Error ? failure.message : "Could not run Fleet setup.");
      }
    }
    if (req.method !== "GET" && !alertWrite) return send(405, "GET only.");
    const [rawPath, search = ""] = req.url.slice(prefix.length).split("?", 2);
    const path = rawPath.replace(/%3a/gi, ":");
    if (!fleetRoute.test(path) || path.split("/").some((part) => part === "." || part === "..")) return send(404, "Unknown monitoring endpoint.");
    if (!Number.isInteger(upstreamPort) || upstreamPort < 1 || upstreamPort > 65535) return send(503, "Invalid Fleet Monitor API port.");

    try {
      const params = new URLSearchParams(search);
      const upstream = await fetch(`http://127.0.0.1:${upstreamPort}/api/${path}?${params}`, {
        method: alertWrite ? "PUT" : "GET",
        body: writeBody,
        redirect: "error",
        headers: alertWrite
          ? { Accept: "application/json", "content-type": "application/json", "x-fleet-request": "1" }
          : { Accept: "application/json" },
        signal: AbortSignal.timeout(/\/security(?:\/detail)?$/.test(path) ? 48_000 : 12_000),
      });
      if (!upstream.ok && !alertWrite) return send(upstream.status, `Fleet Monitor returned HTTP ${upstream.status}.`);
      if (!upstream.headers.get("content-type")?.includes("application/json") || !upstream.body) {
        if (!upstream.ok) return send(upstream.status, `Fleet Monitor rejected the alert configuration (HTTP ${upstream.status}).`);
        return send(502, "Fleet Monitor did not return JSON.");
      }
      const buffers: Buffer[] = [];
      let size = 0;
      for await (const block of upstream.body as unknown as AsyncIterable<Uint8Array>) {
        size += block.length;
        if (size > limit) return send(502, "Fleet Monitor response is too large.");
        buffers.push(Buffer.from(block));
      }
      res.statusCode = upstream.status;
      res.end(Buffer.concat(buffers));
    } catch {
      send(502, `Could not reach the Fleet Monitor API on 127.0.0.1:${upstreamPort}.`);
    }
  };
}

export function fleetBridge(): Plugin {
  return {
    name: "fleet-monitoring-local-bridge",
    configureServer(server) {
      server.middlewares.use(fleetMiddleware(server.config.server.port ?? 1420, server.config.root));
    },
    configurePreviewServer(server) {
      server.middlewares.use(fleetMiddleware(server.config.preview.port ?? 1421, server.config.root));
    },
  };
}
