import { resolveLanguage, translate } from "./messages";
import { useRef, useSyncExternalStore } from "react";
import { electronDesktop, getNetworkSnapshot, getSiteVisits, HistorySource, NetFlag, NetworkSnapshot, Severity } from "./tauri";
import { FlowEntry, mergeSnapshot } from "./network";
import { errorMessage } from "./format";
import { domainFindings, EMPTY_WATCHLIST, watchMatch, Watchlist } from "./domains";

// Records network flows in the background, whichever tab is open, so history
// survives restarts and alerts fire even when nobody is looking at Network.
// shortcut: records only while the app window is open; a Rust background service would be needed to watch while it's closed.

const POLL_MS = 3000;
const HISTORY_KEY = "desktop-analyser:network-history";
const ALERTS_KEY = "desktop-analyser:network-alerts";
const WATCHLIST_KEY = "desktop-analyser:watchlist";
const SITE_HITS_KEY = "desktop-analyser:watchlist-hits";
const HISTORY_CURSOR_KEY = "desktop-analyser:browser-history-cursor";
/** Browser history is read at most this often, and only while the watchlist has a rule. */
const HISTORY_POLL_MS = 60_000;
/** Turning the watchlist on looks back this far, so today's visits show up at once. */
const HISTORY_LOOKBACK_MS = 24 * 3600_000;
const MAX_SITE_HITS = 300;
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

/** A watchlist match, from a live connection or from browser history. */
export interface SiteHit {
  id: string;
  at: number;
  host: string;
  /** The app or browser that reached it. */
  where: string;
  via: "connection" | "history";
  code: string;
  label: string;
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
  /** Recent watchlist matches, newest first. */
  siteHits: SiteHit[];
  /** Which browsers' history could be read (empty until the watchlist has a rule). */
  historySources: HistorySource[];
}

type StoredFlow = Omit<FlowEntry, "pids" | "hostNames" | "adultNames" | "addresses" | "flags"> & {
  pids: number[];
  hostNames: string[];
  adultNames?: string[];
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
      adultNames: new Set(f.adultNames ?? []),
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
  for (const finding of domainFindings(f.app, f.hostNames, watchlist, f.adultNames)) flags.set(finding.code, finding);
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
  siteHits: read<SiteHit[]>(SITE_HITS_KEY) ?? [],
  historySources: [],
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
    adultNames: [...f.adultNames],
    addresses: [...f.addresses],
    flags: [...f.flags.values()],
  }));
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify({ historyStart: state.historyStart, flows }));
    localStorage.setItem(ALERTS_KEY, JSON.stringify(state.alerts));
    localStorage.setItem(SITE_HITS_KEY, JSON.stringify(state.siteHits));
  } catch {
    // Storage full or blocked: keep recording in memory rather than lose the session.
  }
}

function notify(alerts: NetAlert[]) {
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  for (const a of alerts.filter((x) => x.severity !== "info")) {
    try {
      new Notification(translate(resolveLanguage([document.documentElement.lang]), "Network alert"), { body: a.app + " → " + a.host, tag: a.id });
    } catch {
      // Some webviews expose Notification but refuse to construct it.
    }
  }
}

function record(snapshot: NetworkSnapshot) {
  if (!snapshot.supported) {
    set({ latest: snapshot, error: snapshot.error });
    return;
  }
  const flows = mergeSnapshot(state.flows, snapshot.connections, snapshot.capturedAtMs);
  for (const [key, f] of flows) if (f.lastSeen === snapshot.capturedAtMs) flows.set(key, withDomainFlags(f, state.watchlist));
  const fresh = detectAlerts(state.flows, flows, state.alerts, state.historyStart, snapshot.capturedAtMs);
  const hits = connectionHits(state.flows, flows, snapshot.capturedAtMs);
  set({
    flows: flows.size > MAX_FLOWS ? new Map(prune(flows, snapshot.capturedAtMs).map(flow => [flow.key, flow])) : flows,
    latest: snapshot,
    error: snapshot.error,
    alerts: fresh.length ? [...fresh, ...state.alerts].slice(0, MAX_ALERTS) : state.alerts,
    siteHits: hits.length ? mergeHits(hits) : state.siteHits,
  });
  if (fresh.length) {
    notify(fresh);
    save(true);
  } else save();
}

let polling = false;
let pauseVersion = 0;
async function poll() {
  if (state.paused || polling) return;
  const version = pauseVersion;
  polling = true;
  try {
    const batch = electronDesktop
      ? await electronDesktop.invoke<{ paused: boolean; snapshots: NetworkSnapshot[] }>("read_network_samples")
      : { paused: false, snapshots: [await getNetworkSnapshot()] };
    if (version !== pauseVersion) return;
    if (batch.paused) set({ paused: true });
    for (const snapshot of batch.snapshots) record(snapshot);
  } catch (e) {
    set({ error: errorMessage(e) });
  } finally {
    polling = false;
  }
}

async function setPaused(paused: boolean) {
  const version = ++pauseVersion;
  set({ paused });
  try {
    await electronDesktop?.invoke("set_network_paused", { paused });
    if (version === pauseVersion && !paused) void poll();
  } catch (e) {
    if (version === pauseVersion) set({ paused: !paused, error: errorMessage(e) });
  }
}

const hasRules = (w: Watchlist) => Object.values(w.categories).some(Boolean) || w.words.length > 0;

/** Watchlist matches that appeared on live connections in this poll. */
function connectionHits(prev: Map<string, FlowEntry>, next: Map<string, FlowEntry>, now: number): SiteHit[] {
  const out: SiteHit[] = [];
  for (const f of next.values()) {
    if (f.lastSeen !== now) continue;
    for (const flag of f.flags.values()) {
      if (!flag.code.startsWith("watch:") || prev.get(f.key)?.flags.has(flag.code)) continue;
      const host = flag.message.split(": ").pop() ?? f.hostLabel;
      out.push({ id: `c|${f.key}|${flag.code}|${now}`, at: now, host, where: f.app, via: "connection", code: flag.code, label: flag.message.replace(/^Watchlist \((.*)\):.*$/, "$1") });
    }
  }
  return out;
}

function mergeHits(hits: SiteHit[]): SiteHit[] {
  const seen = new Set(state.siteHits.map((h) => h.id));
  return [...hits.filter((h) => !seen.has(h.id)), ...state.siteHits].sort((a, b) => b.at - a.at).slice(0, MAX_SITE_HITS);
}

let historyBusy = false;
let historyLastPoll = 0;

/** Reads new browser-history visits and turns watchlist matches into hits and alerts. */
async function pollHistory(force = false) {
  const now = Date.now();
  if (historyBusy || state.paused || !hasRules(state.watchlist) || (!force && now - historyLastPoll < HISTORY_POLL_MS)) return;
  historyBusy = true;
  historyLastPoll = now;
  try {
    const cursor = Number(read<number>(HISTORY_CURSOR_KEY)) || 0;
    const since = Math.max(cursor, now - HISTORY_LOOKBACK_MS);
    const { visits, sources } = await getSiteVisits(since);
    const hits: SiteHit[] = [];
    for (const v of visits) {
      const m = watchMatch(v.host, state.watchlist, v.adult);
      if (m) hits.push({ id: `h|${v.browser}|${v.host}|${v.atMs}`, at: v.atMs, host: v.host, where: v.browser, via: "history", code: m.code, label: m.label });
    }
    const seen = new Set(state.siteHits.map((h) => h.id));
    const fresh = hits.filter((h) => !seen.has(h.id));
    const alerts: NetAlert[] = fresh
      .filter((h) => !state.alerts.some((a) => a.app === h.where && a.code === h.code && a.host === h.host && a.at > now - REALERT_MS))
      .map((h, i) => ({
        id: `${now}-h${i}-${h.host}`,
        at: h.at,
        severity: "medium" as Severity,
        code: h.code,
        app: h.where,
        exePath: null,
        host: h.host,
        message: `Watchlist (${h.label}): visited ${h.host} in ${h.where}`,
        read: false,
      }));
    set({
      historySources: sources,
      siteHits: fresh.length ? mergeHits(fresh) : state.siteHits,
      alerts: alerts.length ? [...alerts, ...state.alerts].sort((a, b) => b.at - a.at).slice(0, MAX_ALERTS) : state.alerts,
    });
    try {
      // A little overlap, so a visit written while we read isn't skipped; ids dedupe it.
      localStorage.setItem(HISTORY_CURSOR_KEY, JSON.stringify(now - 5000));
    } catch {
      // Re-reads the window next time.
    }
    if (alerts.length) {
      notify(alerts);
      save(true);
    }
  } catch (e) {
    set({ historySources: [{ browser: "Browsers", status: "error", detail: errorMessage(e) }] });
  } finally {
    historyBusy = false;
  }
}

/** Starts background recording once for the life of the window. */
export function startRecorder() {
  if (started) return;
  started = true;
  void poll().then(() => pollHistory(true));
  window.setInterval(() => {
    poll();
    pollHistory();
  }, POLL_MS);
  window.addEventListener("pagehide", () => save(true));
}

export const recorder = {
  setPaused,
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
    set({ watchlist, flows, ...(hasRules(watchlist) ? {} : { historySources: [] }) });
    try {
      localStorage.setItem(WATCHLIST_KEY, JSON.stringify(watchlist));
      // A fresh start looks back a day again, and a new rule re-checks that day too.
      localStorage.removeItem(HISTORY_CURSOR_KEY);
    } catch {
      // Kept for this session only.
    }
    if (hasRules(watchlist)) pollHistory(true);
  },
  clearSiteHits: () => {
    set({ siteHits: [] });
    save(true);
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
