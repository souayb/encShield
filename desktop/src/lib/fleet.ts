import { invoke } from "@tauri-apps/api/core";
import { isTauri } from "./tauri";

export interface FleetServer {
  id: string;
  name: string;
  group: string;
  region: string;
  kind: string;
  online: boolean;
  last_sample?: number | null;
  cpu: number | null;
  memory: number | null;
  disk: number | null;
  network_rx: number | null;
  network_tx: number | null;
  uptime_seconds: number | null;
}

export type FleetPoint = [timestamp: number, value: number];
export interface FleetSeries { name: string; points: FleetPoint[] }
export interface FleetPanel { series: FleetSeries[]; partial: boolean }
export interface FleetDashboardData {
  start: number;
  end: number;
  step: number;
  panels: Record<string, FleetPanel>;
}
export interface FleetLog { timestamp_ns: string; message: string; labels: Record<string, string> }
export interface FleetAlert { state: string; labels: Record<string, string>; annotations?: Record<string, string>; activeAt?: string }
export interface FleetConfig { tracingEnabled: boolean }

interface Results {
  servers: FleetServer[];
  config: FleetConfig;
  alerts: { alerts: FleetAlert[] };
  dashboard: FleetDashboardData;
  logs: FleetLog[];
  trace: unknown;
}

type Queries = {
  [K in "servers" | "config" | "alerts"]: { kind: K };
} & {
  dashboard: { kind: "dashboard"; id: string; minutes: number; end?: number };
  logs: { kind: "logs"; id: string; minutes: number; search: string; end?: number };
  trace: { kind: "trace"; id: string };
};

const demoServers: FleetServer[] = [
  { id: "vps-01", name: "Production VPS", group: "Cloud", region: "Frankfurt", kind: "vps", online: true, cpu: 33, memory: 61, disk: 47, network_rx: 400000, network_tx: 120000, uptime_seconds: 2000000 },
  { id: "home-01", name: "Home Lab", group: "On-premises", region: "Local network", kind: "local", online: true, cpu: 14, memory: 41, disk: 32, network_rx: 80000, network_tx: 24000, uptime_seconds: 700000 },
  { id: "backup-01", name: "Backup Node", group: "On-premises", region: "Local network", kind: "local", online: false, cpu: null, memory: null, disk: null, network_rx: null, network_tx: null, uptime_seconds: null },
];

function demoQuery(query: Queries[keyof Queries]): Results[keyof Results] {
  switch (query.kind) {
    case "servers":
      return demoServers.map((server) => ({ ...server, last_sample: server.online ? Date.now() / 1000 : null }));
    case "config":
      return { tracingEnabled: true };
    case "alerts":
      return { alerts: [{ state: "firing", labels: { alertname: "ServerDown", instance: "backup-01", severity: "critical" }, annotations: { summary: "No agent metrics for 5 minutes" } }] };
    case "dashboard": {
      const server = demoServers.find((item) => item.id === query.id);
      const end = query.end ?? Date.now() / 1000;
      const step = query.minutes * 60 / 48;
      const series = (name: string, base: number | null | undefined, wave: number): FleetSeries => ({
        name,
        points: base == null || !server?.online ? [] : Array.from({ length: 49 }, (_, i) => [
          end - (48 - i) * step, Math.max(0, base + Math.sin((i - 48) / 4) * wave),
        ]),
      });
      const panel = (...items: FleetSeries[]) => ({ series: items.filter((item) => item.points.length > 0), partial: false });
      return { start: end - 48 * step, end, step, panels: {
        cpu: panel(series("Host average", server?.cpu, 9)),
        memory: panel(series("Used", server?.memory, 3)),
        disk: panel(series("Root filesystem", server?.disk, 1)),
        cores: panel(series("Core 0", server?.cpu, 8), series("Core 1", server?.cpu, 12)),
        load: panel(series("1 minute", 1, 0.6), series("5 minutes", 0.8, 0.3), series("15 minutes", 0.6, 0.1)),
        mounts: panel(series("/", 14e9, 0.5e9)),
        diskIo: panel(series("Read · sda", 220000, 150000), series("Write · sda", 70000, 65000)),
        traffic: panel(series("Received", server?.network_rx, 57000), series("Sent", server?.network_tx, 29000)),
        interfaces: panel(series("Received · eth0", server?.network_rx, 57000), series("Sent · eth0", server?.network_tx, 29000)),
        packetLoss: panel(series("Receive errors · eth0", 0, 0), series("Transmit drops · eth0", 0, 0)),
        firing: panel(series("Firing", 0, 0)),
        journal: panel(series("Entries", 8, 7)),
      } };
    }
    case "logs": {
      if (!demoServers.some((item) => item.id === query.id && item.online)) return [];
      const logs = Array.from({ length: 8 }, (_, i) => ({
        timestamp_ns: String(BigInt((query.end === undefined ? Date.now() : query.end * 1000) - i * query.minutes * 7500) * 1000000n),
        message: i % 4 === 0 ? "ERROR database connection timed out" : "INFO request completed",
        labels: { unit: "api.service", instance: query.id },
      }));
      return logs.filter((line) => line.message.includes(query.search));
    }
    case "trace":
      return { traceID: query.id, spans: [{ name: "GET /api", durationMs: 850 }, { name: "database.query", durationMs: 625 }] };
  }
}

export interface FleetSource {
  demo: boolean;
  port: number;
}

export async function queryFleet<K extends keyof Queries>(source: FleetSource, query: Queries[K] & { kind: K }): Promise<Results[K]> {
  if (source.demo) return demoQuery(query) as Results[K];
  if (isTauri) return invoke<Results[K]>("fleet_query", { port: source.port, query });

  const args: Queries[keyof Queries] = query;
  let route: string = args.kind;
  if (args.kind === "dashboard" || args.kind === "logs") {
    const params = new URLSearchParams({ minutes: String(args.minutes) });
    if (args.kind === "logs") {
      params.set("search", args.search);
      params.set("limit", "120");
    }
    if (args.end !== undefined) {
      params.set("end", String(args.end));
    }
    route = `servers/${encodeURIComponent(args.id)}/${args.kind}?${params}`;
  } else if (args.kind === "trace") {
    route = `traces/${encodeURIComponent(args.id)}`;
  }
  const response = await fetch(`/__fleet/${route}`, { headers: { "x-fleet-request": "1" }, signal: AbortSignal.timeout(13_000) });
  if (!response.headers.get("content-type")?.includes("application/json")) {
    throw new Error("Live monitoring requires the desktop app or the local Vite preview with its Fleet Monitor bridge.");
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error ?? `Fleet Monitor returned HTTP ${response.status}.`);
  return data as Results[K];
}
