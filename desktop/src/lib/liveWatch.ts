import { resolveLanguage, translate } from "./messages";
// Live Detection in the background, on every tab: polls the core's watch (which checks for new
// programs about ten times a second), keeps incidents across restarts, counts the ones not yet
// looked at (the menu badge), and raises a toast and a desktop notification for new or worsening
// ones.

import { useSyncExternalStore } from "react";
import { getLiveReport, LiveIncident, LiveReport, runLiveSelfTest } from "./tauri";

const POLL_MS = 1000;
const STORE_KEY = "desktop-analyser.live-incidents";
const SEEN_KEY = "desktop-analyser.live-seen";
const DISMISSED_KEY = "desktop-analyser.live-dismissed";
const KEEP = 100;
const KEEP_MS = 30 * 86_400_000;

interface LiveState {
  report: LiveReport | null;
  /** Every incident kept (this run and earlier ones), newest first. */
  incidents: LiveIncident[];
  seenUntil: number;
  dismissed: string[];
  /** New or worsened while the app was open, for toasts. */
  fresh: LiveIncident[];
  error: string | null;
}

function read<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function write(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Kept for this session only.
  }
}

let state: LiveState = {
  report: null,
  incidents: read<LiveIncident[]>(STORE_KEY, []),
  seenUntil: read<number>(SEEN_KEY, 0) || Date.now(),
  dismissed: read<string[]>(DISMISSED_KEY, []),
  fresh: [],
  error: null,
};
const listeners = new Set<() => void>();

function set(patch: Partial<LiveState>) {
  state = { ...state, ...patch };
  listeners.forEach((l) => l());
}

const RANK = { info: 0, medium: 1, high: 2 } as const;

function notify(list: LiveIncident[]) {
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  for (const i of list.slice(0, 2)) {
    try {
      new Notification(translate(resolveLanguage([document.documentElement.lang]), "Possible intrusion"), { body: i.suspect.name, tag: i.id });
    } catch {
      // Some webviews expose Notification but refuse to construct it.
    }
  }
}

let lastSaved = "";
let polling = false;
let nextRead = 0;
let retryMs = POLL_MS;

async function poll() {
  if (polling || Date.now() < nextRead) return;
  polling = true;
  try {
    const report = await getLiveReport();
    retryMs = POLL_MS;
    nextRead = 0;
    const byId = new Map(state.incidents.map((i) => [i.id, i]));
    const fresh: LiveIncident[] = [];
    for (const i of report.incidents) {
      const before = byId.get(i.id);
      // New, or worse than before (a medium chain that connected out): worth a toast.
      if (!before || RANK[i.severity] > RANK[before.severity]) fresh.push(i);
      byId.set(i.id, i);
    }
    const cutoff = Date.now() - KEEP_MS;
    const incidents = [...byId.values()].filter((i) => i.lastAtMs >= cutoff).sort((a, b) => b.startedAtMs - a.startedAtMs).slice(0, KEEP);
    const serialized = JSON.stringify(incidents);
    if (serialized !== lastSaved) {
      lastSaved = serialized;
      write(STORE_KEY, incidents);
    }
    if (fresh.length) notify(fresh);
    set({ report, incidents, error: report.error, fresh: fresh.length ? [...fresh, ...state.fresh.filter((f) => !fresh.some((n) => n.id === f.id))].slice(0, 5) : state.fresh });
  } catch (e) {
    nextRead = Date.now() + retryMs;
    retryMs = Math.min(30_000, retryMs * 2);
    set({ report: null, error: e instanceof Error ? e.message : String(e) });
  } finally {
    polling = false;
  }
}

export async function refreshLiveWatch() {
  nextRead = 0;
  await poll();
}

let started = false;
/** Starts polling once (call from the app shell). */
export function startLiveWatch(): () => void {
  if (started) return () => {};
  started = true;
  poll();
  const timer = window.setInterval(poll, POLL_MS);
  return () => {
    window.clearInterval(timer);
    started = false;
  };
}

/** The Live Detection page is open: everything up to now has been seen. */
export function markLiveSeen() {
  const now = Date.now();
  write(SEEN_KEY, now);
  set({ seenUntil: now });
}

export function dismissLiveFresh(id: string) {
  set({ fresh: state.fresh.filter((i) => i.id !== id) });
}

/** Hides an incident from the list (it stays dismissed after restarts). */
export function dismissIncident(id: string) {
  const dismissed = [...state.dismissed, id].slice(-500);
  write(DISMISSED_KEY, dismissed);
  set({ dismissed, fresh: state.fresh.filter((i) => i.id !== id) });
}

/** Clears the list: everything shown now is dismissed (the core still holds this run's). */
export function clearIncidents() {
  const dismissed = [...new Set([...state.dismissed, ...state.incidents.map((i) => i.id)])].slice(-500);
  write(DISMISSED_KEY, dismissed);
  set({ dismissed, fresh: [] });
}

/** Runs the harmless self-test and polls right after, so the result shows within a second. */
export async function selfTest(): Promise<number> {
  const pid = await runLiveSelfTest();
  window.setTimeout(poll, 250);
  window.setTimeout(poll, 600);
  return pid;
}

/** Not dismissed. Builds a new array: call it in a memo, not as a `useLiveWatch` selector. */
export const visibleIncidents = (incidents: LiveIncident[], dismissed: string[]) => incidents.filter((i) => !dismissed.includes(i.id));

/** Incidents with activity since the page was last open (the menu badge). */
export function unseenIncidents(s: LiveState): number {
  return visibleIncidents(s.incidents, s.dismissed).filter((i) => i.lastAtMs > s.seenUntil && i.severity !== "info").length;
}

const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
};

export function useLiveWatch<T>(select: (s: LiveState) => T): T {
  return useSyncExternalStore(subscribe, () => select(state));
}
