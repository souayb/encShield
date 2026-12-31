import { resolveLanguage, translate } from "./messages";
// Watches for administrator access in the background, on every tab: counts events the user
// hasn't looked at yet (the badge on the Admin Access menu item), raises a toast for new
// ones while the app is open, and a desktop notification when they're allowed.
//
// The Rust side keeps the history and only reads new log entries on each call, so polling
// once a minute is cheap after the first read.

import { useSyncExternalStore } from "react";
import { AdminAccessReport, AdminEvent, getAdminAccess } from "./tauri";

const POLL_MS = 60_000;
const HOURS = 72;
const SEEN_KEY = "desktop-analyser.admin-access.seen";

interface WatchState {
  report: AdminAccessReport | null;
  /** Events newer than this were not seen on the Admin Access page yet. */
  seenUntil: number;
  /** New events that arrived while the app was open, for toasts. */
  fresh: AdminEvent[];
  error: string | null;
}

const startedAt = Date.now();
let state: WatchState = { report: null, seenUntil: loadSeen(), fresh: [], error: null };
const listeners = new Set<() => void>();

function loadSeen(): number {
  try {
    const saved = Number(localStorage.getItem(SEEN_KEY));
    if (saved > 0) return saved;
  } catch {
    // Storage unavailable: count from now.
  }
  // First run: earlier history is shown on the page but isn't "new".
  return Date.now();
}

function set(patch: Partial<WatchState>) {
  state = { ...state, ...patch };
  listeners.forEach((l) => l());
}

export const eventKey = (e: AdminEvent) => `${e.atMs}|${e.kind}|${e.detail}`;

function notify(events: AdminEvent[]) {
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  for (const e of events.slice(0, 3)) {
    try {
      const who = [e.user, e.app].filter(Boolean).join(" · ");
      new Notification(translate(resolveLanguage([document.documentElement.lang]), "Administrator access event"), { body: who, tag: eventKey(e) });
    } catch {
      // Some webviews expose Notification but refuse to construct it.
    }
  }
}

let polling = false;
async function poll() {
  if (polling) return;
  polling = true;
  try {
    const report = await getAdminAccess(HOURS);
    const known = new Set((state.report?.events ?? []).map(eventKey));
    // Only events that happened after the app opened pop up; older history doesn't.
    const arrived = state.report ? report.events.filter((e) => !known.has(eventKey(e)) && e.atMs >= startedAt) : [];
    if (arrived.length) notify(arrived);
    set({ report, error: null, fresh: [...arrived, ...state.fresh].slice(0, 10) });
  } catch (e) {
    set({ error: e instanceof Error ? e.message : String(e) });
  } finally {
    polling = false;
  }
}

let started = false;
/** Starts the background watcher once (call from the app shell). */
export function startAdminWatch(): () => void {
  if (started) return () => {};
  started = true;
  poll();
  const timer = window.setInterval(poll, POLL_MS);
  return () => {
    window.clearInterval(timer);
    started = false;
  };
}

/** Polls right away (the page's Refresh button and its faster polling while open). */
export const refreshAdminWatch = poll;

/** Marks everything up to now as seen (the Admin Access page is open). */
export function markAdminSeen() {
  const now = Date.now();
  try {
    localStorage.setItem(SEEN_KEY, String(now));
  } catch {
    // Not saved; still cleared for this session.
  }
  set({ seenUntil: now });
}

export function dismissFresh(key: string) {
  set({ fresh: state.fresh.filter((e) => eventKey(e) !== key) });
}

/** Events newer than the last visit to the Admin Access page (the menu badge). */
export function unseenCount(s: WatchState): number {
  return (s.report?.events ?? []).filter((e) => e.atMs > s.seenUntil).length;
}

const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => listeners.delete(l);
};

export function useAdminWatch<T>(select: (s: WatchState) => T): T {
  return useSyncExternalStore(subscribe, () => select(state));
}
