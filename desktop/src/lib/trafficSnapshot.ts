import { hostOs } from "./format";
import { FlowEntry, maxSeverity } from "./network";
import type { ListenerView, NetworkSnapshot } from "./tauri";
import type { NetAlert } from "./recorder";

// The traffic summary sent for AI review: by the AI Analyst page (to the Anthropic API) and by
// the MCP server (to the user's own Claude client). Privacy-trimmed: the Windows user name is
// removed from folders, at most MAX_CONNECTIONS connections, never payloads.

const WINDOWS = [
  { id: "1h", label: "Last hour", ms: 3600_000 },
  { id: "24h", label: "Last 24 hours", ms: 24 * 3600_000 },
  { id: "7d", label: "Last 7 days", ms: 7 * 24 * 3600_000 },
] as const;
export { WINDOWS };
export type WindowId = (typeof WINDOWS)[number]["id"];

/** Upper bound on connections sent, flagged ones first, to keep the request small and its cost predictable. */
const MAX_CONNECTIONS = 300;

/**
 * Hides the account name wherever a home folder appears (paths, and commands that quote them):
 * C:\Users\<name>\... -> %USERPROFILE%\..., /Users/<name>/... (macOS) and /home/<name>/... (Linux) -> ~/...
 */
export function redactPath(p: string | null): string | null {
  return p
    ? p
        .replace(/[A-Za-z]:\\Users\\[^\\"]+/gi, "%USERPROFILE%")
        .replace(/\/(?:Users|home)\/[^/"\s]+/g, "~")
    : p;
}

/** The folder holding an executable, for Windows (\\) and macOS/Linux (/) paths. */
export function folderOf(exePath: string | null | undefined): string | null {
  return exePath ? exePath.replace(/[\\/][^\\/]+$/, "") : null;
}

const iso = (ms: number) => new Date(ms).toISOString().slice(0, 19) + "Z";

/** What the summary reads: the recorder's state in the app, or the MCP server's own recording. */
export interface TrafficSource {
  flows: Map<string, FlowEntry>;
  latest: (Pick<NetworkSnapshot, "dnsNamesKnown"> & { listeners: ListenerView[] }) | null;
  alerts: NetAlert[];
  historyStart: number;
}

export function buildTrafficSnapshot(state: TrafficSource, windowId: WindowId, now = Date.now()) {
  return buildTrafficSnapshotSince(state, now - WINDOWS.find((w) => w.id === windowId)!.ms, now);
}

export function buildTrafficSnapshotSince(state: TrafficSource, since: number, now = Date.now(), only?: Set<string>) {
  const flows = [...state.flows.values()].filter((f) => f.lastSeen >= since && (!only || only.has(f.app)));
  const rank = (f: (typeof flows)[number]) => {
    const s = maxSeverity(f.flags.values());
    return s === "high" ? 3 : s === "medium" ? 2 : s === "info" ? 1 : 0;
  };
  const kept = [...flows].sort((a, b) => rank(b) - rank(a) || b.lastSeen - a.lastSeen).slice(0, MAX_CONNECTIONS);

  const apps = new Map<string, { app: string; folder: string | null; signature: string; connections: object[] }>();
  for (const f of kept) {
    const sig = f.signature ? (f.signature.status === "Valid" ? `signed by ${f.signature.signer ?? "unknown"}` : f.signature.status) : "unknown";
    const entry = apps.get(f.app) ?? { app: f.app, folder: redactPath(folderOf(f.exePath)), signature: sig, connections: [] };
    entry.connections.push({
      destination: f.hostLabel,
      dns_names: [...f.hostNames].slice(0, 3),
      ips: [...f.addresses].slice(0, 3),
      port: f.remotePort,
      service: f.service,
      network: f.scope,
      first_seen: iso(f.firstSeen),
      last_seen: iso(f.lastSeen),
      open_now: f.liveCount > 0,
      peak_sockets: f.peakCount,
      findings: [...f.flags.values()].map((x) => `${x.code} (${x.severity})`),
    });
    apps.set(f.app, entry);
  }

  return {
    context: {
      source:
        hostOs === "windows"
          ? "Endpoint monitor on one Windows PC: netstat sampled every 3 s, host names from the Windows DNS cache, Authenticode signatures."
          : "Endpoint monitor on one Mac: nettop sampled every 3 s, no host names (macOS has no readable DNS cache, so destinations are IPs), code signatures from codesign (AdHoc = signed without a publisher identity).",
      window: `${iso(since)} to ${iso(now)}`,
      recording_started: iso(state.historyStart),
      dns_names_readable: (state.latest?.dnsNamesKnown ?? 0) > 0,
      ...(only ? { focus: "Only the apps the local rules flagged are included, with all their connections in the window." } : {}),
      connections_in_window: flows.length,
      connections_included: kept.length,
    },
    apps: [...apps.values()],
    alerts: state.alerts
      .filter((a) => a.at >= since && (!only || only.has(a.app)))
      .slice(0, 50)
      .map((a) => ({ time: iso(a.at), app: a.app, destination: a.host, finding: a.code, severity: a.severity, detail: a.message })),
    listening_on_all_interfaces: (state.latest?.listeners ?? [])
      .filter((l) => l.allInterfaces && (!only || only.has(l.processName)))
      .slice(0, 60)
      .map((l) => ({ app: l.processName, protocol: l.protocol, port: l.port, service: l.service })),
  };
}


/** Apps with a medium/high finding (watchlist hits included) seen since `since`. */
export function flaggedApps(flows: Map<string, FlowEntry>, since: number): Set<string> {
  const apps = new Set<string>();
  for (const f of flows.values()) {
    if (f.lastSeen < since) continue;
    if ([...f.flags.values()].some((x) => x.severity !== "info")) apps.add(f.app);
  }
  return apps;
}

/**
 * Just the flagged traffic: every connection of the apps the local rules flagged (so the model sees
 * how each one behaves overall), their alerts and their open ports. `app` narrows it to one app.
 */
export function buildSuspiciousSnapshot(state: TrafficSource, since: number, app?: string, now = Date.now()) {
  const flagged = flaggedApps(state.flows, since);
  const only = app ? new Set(flagged.has(app) ? [app] : []) : flagged;
  return buildTrafficSnapshotSince(state, since, now, only);
}
