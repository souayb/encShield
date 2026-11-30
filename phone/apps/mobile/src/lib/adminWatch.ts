// Tracks administrator-level access on the phone over time.
//
// Neither Android nor iOS lets an app read a log of "who was given admin rights when", so this
// keeps the last snapshot of privileged access on the phone and compares each new one with it:
// an app that became a device administrator, an accessibility service switched on, USB
// debugging enabled, root appearing. Each difference becomes a timeline event. When Android's
// settings watcher triggered the check, the time is exact; otherwise the change happened
// between the previous check and this one, and the event says so.
//
// Checks run when the app starts, whenever it comes back to the foreground, every two minutes
// while it's open, and (Android) the moment a watched setting changes.

import { AppState } from 'react-native';
import type { Severity } from '../native/SecurityEngine';
import { AdminSnapshot, HolderKind, PrivilegeFlag, PrivilegeHolder, takeSnapshot, watchChanges } from '../native/AdminProbe';
import { createStore } from './store';
import { load, save } from './storage';

export type AdminEventKind = 'baseline' | 'granted' | 'revoked' | 'enabled' | 'disabled' | 'installed' | 'updated';

export interface AdminEvent {
  id: string;
  at: number;
  /** When not exact: the change happened after this time (the previous check) and before `at`. */
  since?: number;
  exact: boolean;
  kind: AdminEventKind;
  severity: Severity;
  title: string;
  detail: string;
  holderKind?: HolderKind;
  package?: string;
  flag?: string;
}

export const HOLDER_INFO: Record<HolderKind, { label: string; plural: string; power: string }> = {
  device_owner: { label: 'Device owner', plural: 'Device owner', power: 'Fully manages this phone: can wipe it, lock it and control every setting.' },
  profile_owner: { label: 'Work profile owner', plural: 'Work profile owner', power: 'Manages the work profile and the apps and data inside it.' },
  device_admin: { label: 'Device administrator', plural: 'Device administrators', power: 'Can lock the screen, enforce password rules and erase the phone.' },
  accessibility: { label: 'Accessibility service', plural: 'Accessibility services', power: "Can read everything on screen and tap or type for you." },
  notification_listener: { label: 'Notification access', plural: 'Notification access', power: 'Can read every notification, including sign-in codes sent by text.' },
  mdm: { label: 'Device management (MDM)', plural: 'Device management', power: 'An organisation manages settings on this phone.' },
};

const FLAG_SEVERITY: Record<string, Severity> = {
  root: 'critical',
  jailbreak: 'critical',
  code_injection: 'critical',
  debugger_attached: 'high',
  wireless_debugging: 'high',
  usb_debugging: 'medium',
  proxy: 'medium',
  developer_options: 'low',
  passcode_set: 'high',
};

/** How much a holder matters: system components are expected, third-party ones are not. */
export function holderSeverity(h: PrivilegeHolder): Severity {
  switch (h.kind) {
    case 'device_owner':
    case 'profile_owner':
      return h.system ? 'low' : 'high';
    case 'device_admin':
    case 'accessibility':
      return h.system ? 'low' : 'high';
    case 'notification_listener':
      return h.system ? 'info' : 'medium';
    case 'mdm':
      return 'medium';
  }
}

export const flagRisky = (f: PrivilegeFlag) => f.on === f.riskyWhenOn;
const flagSeverity = (f: PrivilegeFlag): Severity => FLAG_SEVERITY[f.key] ?? 'medium';
const holderKey = (h: PrivilegeHolder) => `${h.kind}|${h.id}`;

const LOOKBACK_MS = 90 * 86_400_000;

/**
 * The events between two snapshots. With no previous snapshot, it records the starting point,
 * plus install and update dates (real times the OS keeps) of apps that hold access now.
 */
export function diffSnapshots(prev: AdminSnapshot | null, next: AdminSnapshot, opts: { exact: boolean }): AdminEvent[] {
  const at = next.takenAt;
  const events: AdminEvent[] = [];
  const mk = (e: Omit<AdminEvent, 'id'>): AdminEvent => ({ ...e, id: `${e.at}|${e.kind}|${e.holderKind ?? e.flag ?? ''}|${e.package ?? ''}` });

  if (!prev) {
    const risky = next.flags.filter(flagRisky);
    const thirdParty = next.holders.filter((h) => !h.system);
    events.push(
      mk({
        at,
        exact: true,
        kind: 'baseline',
        severity: risky.some((f) => ['critical', 'high'].includes(flagSeverity(f))) ? 'high' : 'info',
        title: 'Admin access monitoring started',
        detail:
          `${next.holders.length} app${next.holders.length === 1 ? '' : 's'} with elevated access` +
          (thirdParty.length ? ` (${thirdParty.length} not part of the system)` : '') +
          (risky.length ? `; on now: ${risky.map((f) => f.label).join(', ')}` : '') +
          '. Changes from here on are recorded.',
      }),
    );
    for (const h of next.holders) {
      if (h.installedAt && at - h.installedAt < LOOKBACK_MS) {
        events.push(
          mk({
            at: h.installedAt,
            exact: true,
            kind: 'installed',
            severity: holderSeverity(h),
            title: `${h.label} installed`,
            detail: `It now has ${HOLDER_INFO[h.kind].label.toLowerCase()} access. The phone doesn't record when that was granted, only that it was after this install.`,
            holderKind: h.kind,
            package: h.package,
          }),
        );
      }
      if (h.updatedAt && h.updatedAt !== h.installedAt && at - h.updatedAt < LOOKBACK_MS) {
        events.push(updatedEvent(mk, h));
      }
    }
    return events;
  }

  const timing = opts.exact ? { exact: true } : { exact: false, since: prev.takenAt };
  const before = new Map(prev.holders.map((h) => [holderKey(h), h]));
  const after = new Map(next.holders.map((h) => [holderKey(h), h]));

  for (const [k, h] of after) {
    const old = before.get(k);
    if (!old) {
      const freshInstall = h.installedAt && h.installedAt > prev.takenAt;
      events.push(
        mk({
          at,
          ...timing,
          kind: 'granted',
          severity: holderSeverity(h),
          title: `${h.label} was given ${HOLDER_INFO[h.kind].label.toLowerCase()} access`,
          detail: HOLDER_INFO[h.kind].power + (freshInstall ? ` The app was installed at ${new Date(h.installedAt!).toLocaleString()}.` : ''),
          holderKind: h.kind,
          package: h.package,
        }),
      );
    } else if (h.updatedAt && h.updatedAt !== old.updatedAt && h.updatedAt > prev.takenAt) {
      events.push(updatedEvent(mk, h));
    }
  }
  for (const [k, h] of before) {
    if (!after.has(k)) {
      events.push(
        mk({
          at,
          ...timing,
          kind: 'revoked',
          severity: 'info',
          title: `${h.label} no longer has ${HOLDER_INFO[h.kind].label.toLowerCase()} access`,
          detail: 'The access was removed, or the app was uninstalled.',
          holderKind: h.kind,
          package: h.package,
        }),
      );
    }
  }

  const prevFlags = new Map(prev.flags.map((f) => [f.key, f]));
  for (const f of next.flags) {
    const old = prevFlags.get(f.key);
    if (!old || old.on === f.on) continue;
    const nowRisky = flagRisky(f);
    events.push(
      mk({
        at,
        ...timing,
        kind: f.on ? 'enabled' : 'disabled',
        severity: nowRisky ? flagSeverity(f) : 'info',
        title: `${f.label} ${f.on ? 'turned on' : 'turned off'}`,
        detail: f.detail,
        flag: f.key,
      }),
    );
  }
  return events;
}

function updatedEvent(mk: (e: Omit<AdminEvent, 'id'>) => AdminEvent, h: PrivilegeHolder): AdminEvent {
  return mk({
    at: h.updatedAt!,
    exact: true,
    kind: 'updated',
    severity: h.system ? 'info' : 'low',
    title: `${h.label} updated`,
    detail: `An app with ${HOLDER_INFO[h.kind].label.toLowerCase()} access was updated; an update can change what it does with that access.`,
    holderKind: h.kind,
    package: h.package,
  });
}

export interface Concern {
  key: string;
  severity: Severity;
  title: string;
  detail: string;
  holder?: PrivilegeHolder;
  flag?: PrivilegeFlag;
}

const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** What deserves a look right now: third-party holders and risky modes, worst first. */
export function concerns(s: AdminSnapshot | null): Concern[] {
  if (!s) return [];
  const list: Concern[] = [];
  for (const f of s.flags) {
    if (flagRisky(f)) list.push({ key: `flag|${f.key}`, severity: flagSeverity(f), title: `${f.label} ${/s$/.test(f.label) ? 'are' : 'is'} ${f.on ? 'on' : 'off'}`, detail: f.detail, flag: f });
  }
  for (const h of s.holders) {
    const sev = holderSeverity(h);
    if (sev === 'info' || sev === 'low') continue;
    list.push({ key: holderKey(h), severity: sev, title: `${h.label}: ${HOLDER_INFO[h.kind].label.toLowerCase()}`, detail: HOLDER_INFO[h.kind].power, holder: h });
  }
  return list.sort((a, b) => RANK[a.severity] - RANK[b.severity]);
}

// ---- Background watcher and its store -------------------------------------------------------

const SNAPSHOT_KEY = 'admin.snapshot.v1';
const EVENTS_KEY = 'admin.events.v1';
const SEEN_KEY = 'admin.seen.v1';
const EVENTS_MAX = 400;
const POLL_MS = 120_000;
/** A settings-change event triggers a check; changes found within this window count as exact. */
const EXACT_WINDOW_MS = 10_000;

export const admin = createStore<{
  loaded: boolean;
  snapshot: AdminSnapshot | null;
  events: AdminEvent[];
  checking: boolean;
  error: string | null;
  seenUntil: number;
}>({ loaded: false, snapshot: null, events: [], checking: false, error: null, seenUntil: 0 });

let inFlight: Promise<void> | null = null;
let lastWatcherSignal = 0;

/** Takes a snapshot now and records any changes since the last one. */
export function checkAdmin(): Promise<void> {
  if (inFlight) return inFlight;
  inFlight = (async () => {
    admin.set({ checking: true });
    try {
      const next = await takeSnapshot();
      const { snapshot: prev, events } = admin.get();
      const exact = Date.now() - lastWatcherSignal < EXACT_WINDOW_MS;
      const found = diffSnapshots(prev, next, { exact });
      const merged = found.length ? dedupe([...found, ...events]).sort((a, b) => b.at - a.at).slice(0, EVENTS_MAX) : events;
      admin.set({ snapshot: next, events: merged, error: null });
      await Promise.all([save(SNAPSHOT_KEY, next), found.length ? save(EVENTS_KEY, merged) : Promise.resolve()]);
    } catch (e) {
      admin.set({ error: e instanceof Error ? e.message : String(e) });
    } finally {
      admin.set({ checking: false });
      inFlight = null;
    }
  })();
  return inFlight;
}

function dedupe(events: AdminEvent[]): AdminEvent[] {
  const seen = new Set<string>();
  return events.filter((e) => (seen.has(e.id) ? false : (seen.add(e.id), true)));
}

let started = false;
/** Loads saved history and starts watching (call once from the app root). */
export function startAdminWatch(): () => void {
  if (started) return () => {};
  started = true;
  let timer: ReturnType<typeof setInterval> | null = null;
  const poll = () => {
    if (!timer) timer = setInterval(checkAdmin, POLL_MS);
  };
  const stopPoll = () => {
    if (timer) clearInterval(timer);
    timer = null;
  };

  (async () => {
    const [snapshot, events, seen] = await Promise.all([
      load<AdminSnapshot | null>(SNAPSHOT_KEY, null),
      load<AdminEvent[]>(EVENTS_KEY, []),
      load<number>(SEEN_KEY, 0),
    ]);
    // First run: what is already there is the baseline, not "new".
    admin.set({ snapshot, events, seenUntil: seen || Date.now(), loaded: true });
    await checkAdmin();
    poll();
  })();

  const appState = AppState.addEventListener('change', (s) => {
    if (s === 'active') {
      checkAdmin();
      poll();
    } else {
      stopPoll();
    }
  });
  const unwatch = watchChanges(() => {
    lastWatcherSignal = Date.now();
    checkAdmin();
  });

  return () => {
    started = false;
    stopPoll();
    appState.remove();
    unwatch();
  };
}

/** The Admin Access page is open: everything up to now has been seen. */
export function markAdminSeen() {
  const now = Date.now();
  admin.set({ seenUntil: now });
  save(SEEN_KEY, now);
}

/** Changes the user hasn't looked at (the tab badge). The baseline itself isn't a change. */
export function unseenChanges(events: AdminEvent[], seenUntil: number): number {
  return events.filter((e) => e.kind !== 'baseline' && e.at > seenUntil && e.severity !== 'info').length;
}
