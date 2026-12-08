import { invoke } from "@tauri-apps/api/core";
import { electronDesktop, isTauri } from "./tauri";

export interface FleetServer {
  id: string;
  name: string;
  group: string;
  region: string;
  kind: string;
  online: boolean;
  telemetry_available?: boolean;
  last_sample?: number | null;
  ssh_host?: string;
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
export interface FleetConfig { tracingEnabled: boolean; enrollmentEnabled?: boolean; wazuhEnabled?: boolean }

export type ServerSetupAction = "save" | "diagnose" | "install";

export interface ServerSetupRequest {
  action: ServerSetupAction;
  id: string;
  name: string;
  sshHost: string;
  installWazuh: boolean;
  existingServer: boolean;
  registrationDirectory?: string;
}

export interface ServerSetupCheck {
  step: string;
  status: "passed" | "warning" | "failed";
  message: string;
  detail?: string;
}

export interface ServerSetupResult {
  id: string;
  registered: boolean;
  alloy: "pending" | "active" | "failed";
  wazuh: "skipped" | "active" | "failed";
  reporting: boolean;
  message: string;
  checks?: ServerSetupCheck[];
}
export interface SecurityList<T> { total: number; items: T[] }
export type SecuritySeverity = "critical" | "high" | "medium" | "low";
export type SecurityCounts = Record<SecuritySeverity, number>;
export interface WazuhOverview {
  start: number;
  end: number;
  counts: SecurityCounts;
  timeline: Array<{ at: number; counts: SecurityCounts }>;
  rules: Array<{ id: string; name: string; count: number }>;
  techniques: Array<{ id: string; count: number }>;
}
export interface WazuhAlert {
  timestamp: string;
  rule: { id: string; description: string; level: number; groups?: string[]; mitre?: { id: string[] } };
  syscheck?: { path?: string };
}
export interface WazuhVulnerability {
  vulnerability: { id: string; severity?: string; score?: { base?: number } };
  package?: { name?: string; version?: string };
}
export interface WazuhPackage { name: string; version: string; architecture?: string }
export interface WazuhCheck {
  id: number;
  title: string;
  result?: string;
  status?: string;
  description?: string;
  rationale?: string;
  remediation?: string;
}
export type WazuhSection = "events" | "integrity" | "vulnerabilities" | "software" | "checks";
export type WazuhRow = WazuhAlert | WazuhVulnerability | WazuhPackage | WazuhCheck;
export interface WazuhDetail extends SecurityList<WazuhRow> {
  offset: number;
  pageSize: number;
  hasNext: boolean;
  end: number;
}
export type WazuhReport = { status: "disabled" } | { status: "unregistered"; agentName: string } | {
  status: "enrolled";
  agent: { id: string; name: string; status: string; lastKeepAlive?: string; version?: string; os?: { name?: string; version?: string } };
  alerts: SecurityList<WazuhAlert> | null;
  fileIntegrity: SecurityList<WazuhAlert> | null;
  vulnerabilities: (SecurityList<WazuhVulnerability> & { severity?: SecurityCounts }) | null;
  overview?: WazuhOverview | null;
  packages: SecurityList<WazuhPackage> | null;
  policies: SecurityList<{ policy_id: string; name: string; pass: number; fail: number; invalid: number; score: number }> | null;
  unavailable: string[];
  indexerConfigured: boolean;
};

interface Results {
  servers: FleetServer[];
  config: FleetConfig;
  alerts: { alerts: FleetAlert[] };
  dashboard: FleetDashboardData;
  logs: FleetLog[];
  trace: unknown;
  security: WazuhReport;
  securityDetail: WazuhDetail;
}

type Queries = {
  [K in "servers" | "config" | "alerts"]: { kind: K };
} & {
  dashboard: { kind: "dashboard"; id: string; minutes: number; end?: number };
  logs: { kind: "logs"; id: string; minutes: number; search: string; end?: number };
  trace: { kind: "trace"; id: string };
  security: { kind: "security"; id: string; minutes: number; end?: number };
  securityDetail: { kind: "securityDetail"; id: string; section: WazuhSection; minutes: number; end?: number; offset: number; search: string; severity?: SecuritySeverity; policy?: string };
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
    case "security":
      return { status: "disabled" };
    case "securityDetail":
      return { total: 0, items: [], offset: 0, pageSize: 50, hasNext: false, end: 0 };
  }
}

export interface FleetSource {
  demo: boolean;
  port: number;
}

export const fleetPortKey = "desktop-analyser:fleet-port";

export function savedFleetPort(): number {
  try {
    const port = Number(localStorage.getItem(fleetPortKey));
    if (Number.isInteger(port) && port >= 1 && port <= 65535) return port;
  } catch {
    // Storage can be unavailable in browser previews.
  }
  return 18080;
}

export interface FleetThreshold {
  enabled: boolean;
  thresholdPercent: number;
  forMinutes: number;
  severity: "info" | "warning" | "critical";
}

export interface FleetAlertRules {
  revision: number;
  cpu: FleetThreshold;
  memory: FleetThreshold;
  disk: FleetThreshold;
}

export type FleetAlertConfiguration = { editable: false } | { editable: true; configuration: FleetAlertRules };

export function loadFleetAlertConfiguration(port: number): Promise<FleetAlertConfiguration> {
  if (electronDesktop) return electronDesktop.invoke("fleet_request", { port, route: "alert-configuration" });
  if (isTauri) return invoke("fleet_query", { port, query: { kind: "alertConfiguration" } });
  return requestAlertConfiguration();
}

export function saveFleetAlertConfiguration(port: number, configuration: FleetAlertRules): Promise<FleetAlertRules> {
  if (electronDesktop) return electronDesktop.invoke("fleet_request", { port, route: "alert-configuration", configuration });
  if (isTauri) return invoke("fleet_query", { port, query: { kind: "saveAlertConfiguration", configuration } });
  return requestAlertConfiguration(configuration);
}

async function requestAlertConfiguration<T>(configuration?: FleetAlertRules): Promise<T> {
  const response = await fetch("/__fleet/alert-configuration", {
    method: configuration ? "PUT" : "GET",
    headers: { "x-fleet-request": "1", Accept: "application/json", ...(configuration && { "content-type": "application/json" }) },
    body: configuration && JSON.stringify(configuration),
    signal: AbortSignal.timeout(13_000),
  });
  if (!response.headers.get("content-type")?.includes("application/json")) throw new Error("Alert configuration requires the local Fleet bridge.");
  const data = await response.json();
  if (!response.ok) throw new Error(data.error ?? `Fleet Monitor returned HTTP ${response.status}.`);
  return data as T;
}

export interface FleetHubSetupResult {
  ready: boolean;
  message: string;
  detail?: string;
}

export async function setupFleetHub(source: FleetSource): Promise<FleetHubSetupResult> {
  if (source.demo) throw new Error("Switch to live data to set up the local hub.");
  if (electronDesktop) return electronDesktop.invoke("fleet_setup_hub", { port: source.port });
  if (isTauri) return invoke("fleet_setup_hub", { port: source.port });
  return postFleetSetup("hub/setup", {}, 1_810_000);
}

export async function setupFleetServer(source: FleetSource, request: ServerSetupRequest): Promise<ServerSetupResult> {
  if (source.demo) throw new Error("Switch to live data to set up a server.");
  if (electronDesktop) return electronDesktop.invoke("fleet_setup_server", { port: source.port, request });
  if (isTauri) return invoke("fleet_setup_server", { port: source.port, request });
  return postFleetSetup("setup", request, 450_000);
}

async function postFleetSetup<T>(path: "hub/setup" | "setup", request: unknown, timeout: number): Promise<T> {
  const response = await fetch(`/__fleet/${path}`, {
    method: "POST", headers: { "x-fleet-request": "1", "content-type": "application/json" },
    body: JSON.stringify(request), signal: AbortSignal.timeout(timeout),
  });
  if (!response.headers.get("content-type")?.includes("application/json")) throw new Error("Fleet setup requires the local EncShield preview.");
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error ?? `Setup returned HTTP ${response.status}.`);
  return payload as T;
}

export async function queryFleet<K extends keyof Queries>(source: FleetSource, query: Queries[K] & { kind: K }): Promise<Results[K]> {
  if (source.demo) return demoQuery(query) as Results[K];
  if (isTauri) return invoke<Results[K]>("fleet_query", { port: source.port, query });

  const args: Queries[keyof Queries] = query;
  let route: string = args.kind;
  if (args.kind === "dashboard" || args.kind === "logs" || args.kind === "security" || args.kind === "securityDetail") {
    const params = new URLSearchParams({ minutes: String(args.minutes) });
    if (args.kind === "logs") {
      params.set("search", args.search);
      params.set("limit", "120");
    }
    if (args.kind === "securityDetail") {
      params.set("section", args.section);
      params.set("offset", String(args.offset));
      if (args.search) params.set("search", args.search);
      if (args.severity) params.set("severity", args.severity);
      if (args.policy) params.set("policy", args.policy);
    }
    if (args.end !== undefined) {
      params.set("end", String(args.end));
    }
    const endpoint = args.kind === "securityDetail" ? "security/detail" : args.kind;
    route = `servers/${encodeURIComponent(args.id)}/${endpoint}?${params}`;
  } else if (args.kind === "trace") {
    route = `traces/${encodeURIComponent(args.id)}`;
  }
  if (electronDesktop) return electronDesktop.invoke<Results[K]>("fleet_request", { port: source.port, route });
  const security = args.kind === "security" || args.kind === "securityDetail";
  const response = await fetch(`/__fleet/${route}`, { headers: { "x-fleet-request": "1" }, signal: AbortSignal.timeout(security ? 49_000 : 13_000) });
  if (!response.headers.get("content-type")?.includes("application/json")) {
    throw new Error("Live monitoring requires the desktop app or the local Vite preview with its Fleet Monitor bridge.");
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error ?? `Fleet Monitor returned HTTP ${response.status}.`);
  return data as Results[K];
}
