import { useRef, useSyncExternalStore } from "react";
import { getNetworkSnapshot, NetFlag, NetworkSnapshot, Severity } from "./tauri";
import { FlowEntry, mergeSnapshot } from "./network";
import { errorMessage } from "./format";
import { domainFindings, EMPTY_WATCHLIST, Watchlist } from "./domains";

// Records network flows in the background, whichever tab is open, so history
// survives restarts and alerts fire even when nobody is looking at Network.
// shortcut: records only while the app window is open; a Rust background service would be needed to watch while it's closed.

const POLL_MS = 3000;
const HISTORY_KEY = "desktop-analyser:network-history";
const ALERTS_KEY = "desktop-analyser:network-alerts";
const WATCHLIST_KEY = "desktop-analyser:watchlist";
const KEEP_MS = 30 * 24 * 3600_000;
// shortcut: localStorage caps history at ~5 MB; move to IndexedDB if 5000 flows ever proves too few.
const MAX_FLOWS = 5000;
const MAX_ALERTS = 200;
/** Don't call an app "new" until there has been this much history to compare against. */
const BASELINE_MS = 10 * 60_000;
/** One alert per app and finding per day, so an unsigned app with 40 servers doesn't raise 40. */
const REALERT_MS = 24 * 3600_000;
const SAVE_EVERY_MS = 15_000;

export interface NetAlert {
  id: string;
  at: number;
  severity: Severity;
  code: string;
  app: string;
  exePath: string | null;
  host: string;
  message: string;
  read: boolean;
}

export interface RecorderState {
  flows: Map<string, FlowEntry>;
  latest: NetworkSnapshot | null;
  error: string | null;
  alerts: NetAlert[];
  /** When the current history began (first recording, or the last Clear). */
  historyStart: number;
  sessionStart: number;
  paused: boolean;
  watchlist: Watchlist;
}

type StoredFlow = Omit<FlowEntry, "pids" | "hostNames" | "addresses" | "flags"> & {
  pids: number[];
  hostNames: string[];
  addresses: string[];
  flags: NetFlag[];
};

function read<T>(key: string): T | null {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : null;
  } catch {
    return null;
  }
}

function loadFlows(): { flows: Map<string, FlowEntry>; historyStart: number } {
  const stored = read<{ historyStart: number; flows: StoredFlow[] }>(HISTORY_KEY);
  const flows = new Map<string, FlowEntry>();
  for (const f of stored?.flows ?? []) {
    flows.set(f.key, {
      ...f,
      pids: new Set(f.pids),
      hostNames: new Set(f.hostNames),
      addresses: new Set(f.addresses),
      flags: new Map(f.flags.map((x) => [x.code, x])),
      liveCount: 0,
    });
  }
  return { flows, historyStart: stored?.historyStart ?? Date.now() };
}

/** Drops flows older than the retention window, then the oldest beyond the cap. */
export function prune(flows: Map<string, FlowEntry>, now: number): FlowEntry[] {
  return [...flows.values()]
    .filter((f) => f.lastSeen >= now - KEEP_MS)
    .sort((a, b) => b.lastSeen - a.lastSeen)
    .slice(0, MAX_FLOWS);
}

/**
 * Alerts for what changed between two polls: a medium/high finding a flow didn't
 * have before, and (after the baseline) an app going online for the first time.
 */
export function detectAlerts(prev: Map<string, FlowEntry>, next: Map<string, FlowEntry>, existing: NetAlert[], historyStart: number, now: number): NetAlert[] {
  const out: NetAlert[] = [];
  const recent = (app: string, code: string) =>
    existing.some((a) => a.app === app && a.code === code && a.at > now - REALERT_MS) || out.some((a) => a.app === app && a.code === code);
  const knownApps = new Set([...prev.values()].map((f) => f.app));
  const make = (f: FlowEntry, severity: Severity, code: string, message: string): NetAlert => ({
    id: `${now}-${out.length}-${f.key}`,
    at: now,
    severity,
    code,
    app: f.app,
    exePath: f.exePath,
    host: f.hostLabel,
    message,
    read: false,
  });

  for (const f of next.values()) {
    if (f.lastSeen !== now) continue;
    const before = prev.get(f.key);
    for (const flag of f.flags.values()) {
      // Watchlist hits alert whenever seen live (once a day per app and rule): turning a rule on
      // labels past connections at once, so "new on this flow" would never fire for them.
      const alreadyKnown = before?.flags.has(flag.code) && !flag.code.startsWith("watch:");
      if (flag.severity === "info" || alreadyKnown || recent(f.app, flag.code)) continue;
      out.push(make(f, flag.severity, flag.code, flag.message));
    }
    if (!knownApps.has(f.app) && f.scope === "public" && now - historyStart >= BASELINE_MS && !recent(f.app, "new-app")) {
      out.push(make(f, "info", "new-app", "Went online for the first time since recording began"));
    }
  }
  return out;
}

const DOMAIN_CODES = new Set(["mining-pool", "dynamic-dns", "tunnel", "paste-site", "generated-domain", "abused-tld"]);

/** Recomputes the DNS-name findings (and watchlist matches) of one flow from its current names. */
function withDomainFlags(f: FlowEntry, watchlist: Watchlist): FlowEntry {
  const flags = new Map([...f.flags].filter(([code]) => !DOMAIN_CODES.has(code) && !code.startsWith("watch:")));
  for (const finding of domainFindings(f.app, f.hostNames, watchlist)) flags.set(finding.code, finding);
  return { ...f, flags };
}

const loaded = loadFlows();
let state: RecorderState = {
  flows: loaded.flows,
  latest: null,
  error: null,
  alerts: read<NetAlert[]>(ALERTS_KEY) ?? [],
  historyStart: loaded.historyStart,
  sessionStart: Date.now(),
  paused: false,
  watchlist: { ...EMPTY_WATCHLIST, ...read<Watchlist>(WATCHLIST_KEY) },
};
const listeners = new Set<() => void>();
let lastSave = 0;
let started = false;

function set(patch: Partial<RecorderState>) {
  state = { ...state, ...patch };
  listeners.forEach((l) => l());
}

function save(force = false) {
  const now = Date.now();
  if (!force && now - lastSave < SAVE_EVERY_MS) return;
  lastSave = now;
  // Serialising the history can take tens of ms: do routine saves when the UI is idle, exits right away.
  if (force || !("requestIdleCallback" in window)) write();
  else window.requestIdleCallback(write, { timeout: 5000 });
}

function write() {
  const flows: StoredFlow[] = prune(state.flows, Date.now()).map((f) => ({
    ...f,
    pids: [...f.pids],
    hostNames: [...f.hostNames],
    addresses: [...f.addresses],
    flags: [...f.flags.values()],
  }));
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify({ historyStart: state.historyStart, flows }));
    localStorage.setItem(ALERTS_KEY, JSON.stringify(state.alerts));
  } catch {
    // Storage full or blocked: keep recording in memory rather than lose the session.
  }
}

function notify(alerts: NetAlert[]) {
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  for (const a of alerts.filter((x) => x.severity !== "info")) {
    try {
      new Notification(`${a.app}: ${a.severity === "high" ? "high risk" : "worth a look"}`, { body: `${a.message}\n→ ${a.host}`, tag: a.id });
    } catch {
      // Some webviews expose Notification but refuse to construct it.
    }
  }
}

async function poll() {
  if (state.paused) return;
  try {
    const snapshot = await getNetworkSnapshot();
    if (!snapshot.supported) {
      set({ latest: snapshot, error: snapshot.error });
      return;
    }
    const flows = mergeSnapshot(state.flows, snapshot.connections, snapshot.capturedAtMs);
    for (const [key, f] of flows) if (f.lastSeen === snapshot.capturedAtMs) flows.set(key, withDomainFlags(f, state.watchlist));
    const fresh = detectAlerts(state.flows, flows, state.alerts, state.historyStart, snapshot.capturedAtMs);
    set({ flows, latest: snapshot, error: snapshot.error, alerts: fresh.length ? [...fresh, ...state.alerts].slice(0, MAX_ALERTS) : state.alerts });
    if (fresh.length) {
      notify(fresh);
      save(true);
    } else save();
  } catch (e) {
    set({ error: errorMessage(e) });
  }
}

/** Starts background recording once for the life of the window. */
export function startRecorder() {
  if (started) return;
  started = true;
  poll();
  window.setInterval(poll, POLL_MS);
  window.addEventListener("pagehide", () => save(true));
}

export const recorder = {
  setPaused: (paused: boolean) => set({ paused }),
  clearHistory: () => {
    set({ flows: new Map(), historyStart: Date.now(), sessionStart: Date.now() });
    save(true);
  },
  markAllRead: () => {
    set({ alerts: state.alerts.map((a) => (a.read ? a : { ...a, read: true })) });
    save(true);
  },
  /** Saves the watchlist. Past connections are re-labelled now; live ones on the next poll, which also alerts. */
  setWatchlist: (watchlist: Watchlist) => {
    const flows = new Map(state.flows);
    for (const [key, f] of flows) if (f.liveCount === 0) flows.set(key, withDomainFlags(f, watchlist));
    set({ watchlist, flows });
    try {
      localStorage.setItem(WATCHLIST_KEY, JSON.stringify(watchlist));
    } catch {
      // Kept for this session only.
    }
  },
  clearAlerts: () => {
    set({ alerts: [] });
    save(true);
  },
};

/** Current state outside React (the flight recorder samples it). */
export const getRecorderState = (): RecorderState => state;

const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
};

/**
 * Subscribes to part of the recorder. `select` must return something already in
 * the state (or a primitive) so unrelated polls don't re-render. While `active`
 * is false the component keeps its last value and skips re-rendering on polls.
 */
export function useRecorder<T = RecorderState>(select: (s: RecorderState) => T = (s) => s as T, active = true): T {
  const last = useRef<{ value: T } | null>(null);
  return useSyncExternalStore(subscribe, () => {
    if (active || last.current === null) last.current = { value: select(state) };
    return last.current.value;
  });
}
