// Vite dev-server plugin: serves the live (real-data) bridge at /__live/*.
// Only active under `vite` (serve), never in a production build, and only
// answers same-origin requests to localhost so other websites open in the
// browser can't use it to read information about this PC.

import type { IncomingMessage, ServerResponse } from "node:http";
import path from "node:path";
import type { Plugin } from "vite";

const PREFIX = "/__live/";

function allowed(req: IncomingMessage, port: number): boolean {
  const hosts = new Set([`localhost:${port}`, `127.0.0.1:${port}`]);
  if (!hosts.has(req.headers.host ?? "")) return false; // blocks DNS rebinding
  const origin = req.headers.origin;
  if (origin && !hosts.has(origin.replace(/^http:\/\//, ""))) return false;
  // A custom header forces a CORS preflight, which this server never approves,
  // so cross-site pages can't even trigger a probe.
  return req.headers["x-live-bridge"] === "1";
}

function send(res: ServerResponse, status: number, body: unknown) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(body));
}

export function liveBridge(): Plugin {
  return {
    name: "desktop-analyser-live-bridge",
    apply: "serve",
    configureServer(server) {
      const port = server.config.server.port ?? 1420;
      process.env.DESKTOP_ANALYSER_LIVE_DIR = path.join(server.config.root, "live");
      server.middlewares.use(async (req, res, next) => {
        if (!req.url?.startsWith(PREFIX)) return next();
        if (!allowed(req, port)) return send(res, 403, { error: "Forbidden" });
        const command = req.url.slice(PREFIX.length).split("?")[0];
        if (command === "ping") return send(res, 200, { ok: true, platform: process.platform });
        if (req.method !== "POST") return send(res, 405, { error: "POST only" });

        let body = "";
        for await (const chunk of req) body += chunk;
        try {
          // Loaded lazily so a broken probe never stops the dev server starting.
          const { handle } = await server.ssrLoadModule("/live/handlers.ts");
          const data = await handle(command, body ? JSON.parse(body) : {});
          send(res, 200, { data: data ?? null });
        } catch (e) {
          send(res, 500, { error: e instanceof Error ? e.message : String(e) });
        }
      });
    },
  };
}
