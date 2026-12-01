// Vite plugin: serves local computer data at /__live/*.
// Only active on the local Vite servers, never in a static production build, and only
// answers same-origin requests to localhost so other websites open in the
// browser can't use it to read information about this PC.

import type { IncomingMessage, ServerResponse } from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { tsImport } from "tsx/esm/api";
import type { Plugin } from "vite";

const PREFIX = "/__live/";
const previewCommands = new Set([
  "get_system_snapshot", "get_network_snapshot", "get_privacy_info", "list_startup_entries",
  "list_installed_apps", "list_drivers", "get_power_info", "scan_directory", "scan_cleaner_candidates",
  "run_security_checks", "list_quarantine", "investigate_program", "audit_processes",
  "get_sensor_report",
]);

function allowed(req: IncomingMessage, port: number): boolean {
  const hosts = new Set([`localhost:${port}`, `127.0.0.1:${port}`]);
  if (!hosts.has(req.headers.host ?? "")) return false; // blocks DNS rebinding
  const origin = req.headers.origin;
  if (origin && origin !== `http://${req.headers.host}`) return false;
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
      process.env.DESKTOP_ANALYSER_LIVE_DIR = path.join(server.config.root, "live");
      server.middlewares.use(middleware(server.config.server.port ?? 1420, async () => {
        const { handle } = await server.ssrLoadModule("/live/handlers.ts");
        return handle as Handler;
      }));
    },
    configurePreviewServer(server) {
      const root = path.join(server.config.root, "live");
      process.env.DESKTOP_ANALYSER_LIVE_DIR = root;
      let load: Promise<Handler> | undefined;
      server.middlewares.use(middleware(server.config.preview.port ?? 1421, () => {
        load ??= tsImport(pathToFileURL(path.join(root, "handlers.ts")).href, import.meta.url).then((module) => module.handle as Handler);
        return load;
      }, previewCommands));
    },
  };
}

type Handler = (command: string, args: Record<string, unknown>) => Promise<unknown>;

function middleware(port: number, load: () => Promise<Handler>, commands?: Set<string>) {
  return async (req: IncomingMessage, res: ServerResponse, next: () => void) => {
    if (!req.url?.startsWith(PREFIX)) return next();
    if (!allowed(req, port)) return send(res, 403, { error: "Forbidden" });
    const command = req.url.slice(PREFIX.length).split("?")[0];
    if (command === "ping" && req.method === "GET") return send(res, 200, { ok: true, platform: process.platform });
    if (req.method !== "POST") return send(res, 405, { error: "POST only" });
    if (commands && !commands.has(command)) return send(res, 403, { error: "This action requires the desktop app." });

    try {
      const chunks: Buffer[] = [];
      let bytes = 0;
      for await (const chunk of req) {
        bytes += chunk.length;
        if (bytes > 1024 * 1024) return send(res, 413, { error: "Request is too large" });
        chunks.push(chunk);
      }
      const body = Buffer.concat(chunks).toString("utf8");
      const handle = await load();
      const data = await handle(command, body ? JSON.parse(body) : {});
      send(res, 200, { data: data ?? null });
    } catch (e) {
      send(res, 500, { error: e instanceof Error ? e.message : String(e) });
    }
  };
}
