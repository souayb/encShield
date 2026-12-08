import type { ConnectionView, IpScope, NetFlag, Severity, SignatureInfo } from "./tauri";

// Turns successive network snapshots into a session-long picture of
// "app X talked to host Y". Sockets come and go between polls, so a call that
// lasted a second is still visible here after its socket closes.

interface SocketStatus {
  protocol: string;
  state: string | null;
}

export interface FlowEntry {
  key: string;
  app: string;
  exePath: string | null;
  signature: SignatureInfo | null;
  pids: Set<number>;
  hostKey: string;
  hostLabel: string;
  hostNames: Set<string>;
  /** Names among hostNames on the bundled adult-site list (from the core). */
  adultNames: Set<string>;
  addresses: Set<string>;
  remotePort: number;
  service: string | null;
  scope: IpScope;
  flags: Map<string, NetFlag>;
  firstSeen: number;
  lastSeen: number;
  /** Protocol and state pairs from the last sample containing this flow. Older history lacks these. */
  socketStatuses?: SocketStatus[];
  /** Open sockets for this flow in the most recent snapshot. */
  liveCount: number;
  /** Highest socket count seen in any single snapshot. */
  peakCount: number;
}

const TCP_STATES: Record<string, string> = {
  LISTEN: "Listening",
  LISTENING: "Listening",
  ABHÖREN: "Listening",
  ESTABLISHED: "Established",
  HERGESTELLT: "Established",
  SYNSENT: "SYN sent",
  SYNRECEIVED: "SYN received",
  SYNRCVD: "SYN received",
  FINWAIT1: "FIN wait 1",
  FINWAIT2: "FIN wait 2",
  CLOSEWAIT: "Close wait",
  LASTACK: "Last ACK",
  TIMEWAIT: "Time wait",
  CLOSING: "Closing",
  CLOSED: "Closed",
  BOUND: "Bound",
  DELETETCB: "Delete TCB",
};

export function socketStateLabel(protocol: string, state?: string): string | null {
  if (protocol === "UDP") return "Datagram";
  const raw = state?.trim();
  if (!raw) return null;
  return protocol === "TCP" ? TCP_STATES[raw.toUpperCase().replace(/[\s_-]+/g, "")] ?? raw : raw;
}

const SEVERITY_RANK: Record<Severity, number> = { info: 0, medium: 1, high: 2 };

export function maxSeverity(flags: Iterable<NetFlag>): Severity | null {
  let best: Severity | null = null;
  for (const f of flags) if (best === null || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity;
  return best;
}

// Second-level labels that act like TLDs (example.co.uk, example.com.au).
const COMPOUND_SLD = new Set(["co", "com", "net", "org", "gov", "ac", "edu"]);

/** `eu-west.api.example.co.uk` -> `example.co.uk`. Good enough for grouping, not a full PSL. */
export function registrableDomain(host: string): string {
  const labels = host.toLowerCase().replace(/\.$/, "").split(".");
  if (labels.length <= 2) return labels.join(".");
  const tld = labels[labels.length - 1];
  const sld = labels[labels.length - 2];
  const take = tld.length === 2 && COMPOUND_SLD.has(sld) ? 3 : 2;
  return labels.slice(-take).join(".");
}

/** Groups by the domain the app looked up, falling back to the raw IP. */
export function hostKeyFor(c: ConnectionView): { key: string; label: string } {
  const name = c.remoteHosts[0];
  if (name) {
    const domain = registrableDomain(name);
    return { key: `d:${domain}`, label: domain };
  }
  return { key: `ip:${c.remoteAddress}`, label: c.remoteAddress };
}

export function mergeSnapshot(flows: Map<string, FlowEntry>, connections: ConnectionView[], at: number): Map<string, FlowEntry> {
  const next = new Map(flows);
  const liveNow = new Map<string, { count: number; statuses: Map<string, SocketStatus> }>();

  for (const c of connections) {
    const { key: hostKey, label: hostLabel } = hostKeyFor(c);
    // Keyed by IP, not host name: DNS names often arrive a poll or two after
    // the socket, and a name-based key would split one flow into two.
    const key = `${c.processName}|${c.remoteAddress}|${c.remotePort}`;
    const sample = liveNow.get(key) ?? { count: 0, statuses: new Map<string, SocketStatus>() };
    const state = socketStateLabel(c.protocol, c.state);
    sample.count++;
    sample.statuses.set(`${c.protocol}|${state ?? ""}`, { protocol: c.protocol, state });
    liveNow.set(key, sample);

    const prev = next.get(key);
    const entry: FlowEntry = prev
      ? {
          ...prev,
          pids: new Set(prev.pids),
          hostNames: new Set(prev.hostNames),
          adultNames: new Set(prev.adultNames),
          addresses: new Set(prev.addresses),
          flags: new Map(prev.flags),
        }
      : {
          key,
          app: c.processName,
          exePath: c.exePath,
          signature: c.signature,
          pids: new Set(),
          hostKey,
          hostLabel,
          hostNames: new Set(),
          adultNames: new Set(),
          addresses: new Set(),
          remotePort: c.remotePort,
          service: c.service,
          scope: c.remoteScope,
          flags: new Map(),
          firstSeen: at,
          lastSeen: at,
          liveCount: 0,
          peakCount: 0,
        };
    entry.pids.add(c.pid);
    entry.addresses.add(c.remoteAddress);
    c.remoteHosts.forEach((h) => entry.hostNames.add(h));
    c.adultHosts?.forEach((h) => entry.adultNames.add(h));
    c.flags.forEach((f) => entry.flags.set(f.code, f));
    // Signatures and DNS names arrive a poll or two later than the socket.
    entry.signature = c.signature ?? entry.signature;
    entry.exePath = c.exePath ?? entry.exePath;
    if (c.remoteHosts.length > 0) {
      entry.flags.delete("raw-ip");
      entry.hostKey = hostKey;
      entry.hostLabel = hostLabel;
    }
    entry.lastSeen = at;
    next.set(key, entry);
  }

  for (const [key, entry] of next) {
    const sample = liveNow.get(key);
    const live = sample?.count ?? 0;
    if (sample || entry.liveCount !== live) {
      next.set(key, {
        ...entry,
        socketStatuses: sample ? [...sample.statuses.values()] : entry.socketStatuses,
        liveCount: live,
        peakCount: Math.max(entry.peakCount, live),
      });
    }
  }
  return next;
}

export interface GraphNode {
  id: string;
  label: string;
  detail: string;
  weight: number;
  severity: Severity | null;
  live: boolean;
}

export interface GraphEdge {
  from: string;
  to: string;
  weight: number;
  severity: Severity | null;
  live: boolean;
}

export interface FlowGraph {
  apps: GraphNode[];
  hosts: GraphNode[];
  edges: GraphEdge[];
  hiddenApps: number;
  hiddenHosts: number;
}

/** Bipartite app -> host graph, keeping the busiest/most suspicious nodes. */
export function buildGraph(flows: FlowEntry[], maxApps = 18, maxHosts = 28): FlowGraph {
  const apps = new Map<string, GraphNode>();
  const hosts = new Map<string, GraphNode & { names: Set<string> }>();
  const edges = new Map<string, GraphEdge>();

  const bump = (sev: Severity | null, other: Severity | null) =>
    other === null || (sev !== null && SEVERITY_RANK[sev] >= SEVERITY_RANK[other]) ? sev : other;

  for (const f of flows) {
    const sev = maxSeverity(f.flags.values());
    const weight = Math.max(1, f.peakCount);
    const live = f.liveCount > 0;

    const app = apps.get(f.app) ?? { id: f.app, label: f.app, detail: f.exePath ?? "", weight: 0, severity: null, live: false };
    app.weight += weight;
    app.severity = bump(sev, app.severity);
    app.live ||= live;
    apps.set(f.app, app);

    const host = hosts.get(f.hostKey) ?? { id: f.hostKey, label: f.hostLabel, detail: "", weight: 0, severity: null, live: false, names: new Set() };
    host.weight += weight;
    host.severity = bump(sev, host.severity);
    host.live ||= live;
    (f.hostNames.size ? f.hostNames : f.addresses).forEach((n) => host.names.add(n));
    hosts.set(f.hostKey, host);

    const edgeKey = `${f.app}→${f.hostKey}`;
    const edge = edges.get(edgeKey) ?? { from: f.app, to: f.hostKey, weight: 0, severity: null, live: false };
    edge.weight += weight;
    edge.severity = bump(sev, edge.severity);
    edge.live ||= live;
    edges.set(edgeKey, edge);
  }

  // Suspicious nodes first so they're never the ones cut off, then by traffic.
  const rank = (a: GraphNode, b: GraphNode) =>
    (b.severity ? SEVERITY_RANK[b.severity] + 1 : 0) - (a.severity ? SEVERITY_RANK[a.severity] + 1 : 0) || b.weight - a.weight;
  const keptApps = [...apps.values()].sort(rank).slice(0, maxApps);
  const keptHosts = [...hosts.values()]
    .map((h) => ({ ...h, detail: [...h.names].slice(0, 8).join("\n") }))
    .sort(rank)
    .slice(0, maxHosts);
  const appIds = new Set(keptApps.map((a) => a.id));
  const hostIds = new Set(keptHosts.map((h) => h.id));

  return {
    apps: keptApps,
    hosts: keptHosts.map(({ names: _names, ...h }) => h),
    edges: [...edges.values()].filter((e) => appIds.has(e.from) && hostIds.has(e.to)),
    hiddenApps: apps.size - keptApps.length,
    hiddenHosts: hosts.size - keptHosts.length,
  };
}
