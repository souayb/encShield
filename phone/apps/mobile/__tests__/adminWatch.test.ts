jest.mock('@react-native-async-storage/async-storage', () => ({
  __esModule: true,
  default: { getItem: jest.fn(async () => null), setItem: jest.fn(async () => {}), removeItem: jest.fn(async () => {}) },
}));

import { concerns, diffSnapshots, unseenChanges } from '../src/lib/adminWatch';
import type { AdminSnapshot, PrivilegeFlag, PrivilegeHolder } from '../src/native/AdminProbe';

const T0 = Date.UTC(2026, 10, 30, 10, 0);
const MIN = 60_000;

const holder = (over: Partial<PrivilegeHolder>): PrivilegeHolder => ({
  kind: 'device_admin',
  id: 'com.example/.Admin',
  package: 'com.example',
  label: 'Example',
  system: false,
  ...over,
});
const flag = (key: string, on: boolean, riskyWhenOn = true): PrivilegeFlag => ({ key, label: key, on, riskyWhenOn, detail: '' });
const snap = (takenAt: number, holders: PrivilegeHolder[] = [], flags: PrivilegeFlag[] = []): AdminSnapshot => ({ platform: 'android', takenAt, holders, flags });

describe('diffSnapshots', () => {
  it('records a baseline plus recent install dates on the first check', () => {
    const h = holder({ installedAt: T0 - 2 * 86_400_000, updatedAt: T0 - 2 * 86_400_000 });
    const events = diffSnapshots(null, snap(T0, [h], [flag('usb_debugging', true)]), { exact: false });
    expect(events.map((e) => e.kind)).toEqual(['baseline', 'installed']);
    expect(events[0].detail).toContain('usb_debugging');
    expect(events[1].at).toBe(h.installedAt);
    expect(events[1].severity).toBe('high');
  });

  it('dates a new grant between the two checks unless the watcher saw it', () => {
    const prev = snap(T0);
    const next = snap(T0 + 10 * MIN, [holder({ kind: 'accessibility', id: 'com.spy/.Svc', package: 'com.spy', label: 'Spy' })]);
    const [between] = diffSnapshots(prev, next, { exact: false });
    expect(between).toMatchObject({ kind: 'granted', exact: false, since: T0, at: T0 + 10 * MIN, severity: 'high' });
    expect(between.title).toBe('Spy was given accessibility service access');

    const [live] = diffSnapshots(prev, next, { exact: true });
    expect(live.exact).toBe(true);
    expect(live.since).toBeUndefined();
  });

  it('records revoked access and flag changes, rating only the risky direction', () => {
    const h = holder({});
    const prev = snap(T0, [h], [flag('usb_debugging', false), flag('passcode_set', true, false)]);
    const next = snap(T0 + MIN, [], [flag('usb_debugging', true), flag('passcode_set', false, false)]);
    const events = diffSnapshots(prev, next, { exact: false });
    const byKind = Object.fromEntries(events.map((e) => [`${e.kind}:${e.flag ?? e.package}`, e]));
    expect(byKind['revoked:com.example'].severity).toBe('info');
    expect(byKind['enabled:usb_debugging'].severity).toBe('medium');
    expect(byKind['disabled:passcode_set'].severity).toBe('high');
  });

  it('notices an update to an app that holds access', () => {
    const before = holder({ installedAt: T0 - 86_400_000, updatedAt: T0 - 86_400_000 });
    const after = { ...before, updatedAt: T0 + 5 * MIN };
    const [e] = diffSnapshots(snap(T0, [before]), snap(T0 + 10 * MIN, [after]), { exact: false });
    expect(e).toMatchObject({ kind: 'updated', at: T0 + 5 * MIN, exact: true });
  });

  it('reports nothing when nothing changed', () => {
    const s = snap(T0, [holder({})], [flag('root', false)]);
    expect(diffSnapshots(s, { ...s, takenAt: T0 + MIN }, { exact: false })).toEqual([]);
  });
});

describe('concerns', () => {
  it('lists risky modes and third-party holders, worst first, skipping system ones', () => {
    const s = snap(T0, [holder({ system: true }), holder({ kind: 'notification_listener', id: 'n', label: 'Notes' })], [flag('root', true), flag('developer_options', true), flag('passcode_set', true, false)]);
    const list = concerns(s);
    expect(list.map((c) => c.title)).toEqual(['root is on', 'Notes: notification access', 'developer_options are on']);
  });
});

describe('unseenChanges', () => {
  it('counts changes after the last visit, not the baseline or info events', () => {
    const events = diffSnapshots(snap(T0, [holder({})]), snap(T0 + MIN, [], [flag('root', true)]), { exact: true });
    // revoked (info) + nothing else counted; root has no previous value so isn't an event.
    expect(unseenChanges(events, T0)).toBe(0);
    const more = diffSnapshots(snap(T0, [], [flag('root', false)]), snap(T0 + MIN, [], [flag('root', true)]), { exact: true });
    expect(unseenChanges(more, T0)).toBe(1);
    expect(unseenChanges(more, T0 + 2 * MIN)).toBe(0);
  });
});
