import { BIG_CACHE_BYTES, bigCaches, cleanupPlan, searchApps, sortApps, unusedApps } from '../src/lib/cleanup';
import type { InstalledApp } from '../src/native/PhoneTools';

const DAY = 86_400_000;
const NOW = 1_800_000_000_000;
const MB = 1024 * 1024;

function app(over: Partial<InstalledApp>): InstalledApp {
  return {
    package: 'com.example',
    label: 'Example',
    version: '1.0',
    installedAt: NOW - 400 * DAY,
    updatedAt: NOW - 10 * DAY,
    system: false,
    updatedSystem: false,
    enabled: true,
    self: false,
    canUninstall: true,
    ...over,
  };
}

describe('unusedApps', () => {
  it('suggests apps not opened in 30 days, largest first', () => {
    const apps = [
      app({ package: 'small', lastUsedAt: NOW - 90 * DAY, appBytes: 10 * MB }),
      app({ package: 'big', lastUsedAt: NOW - 45 * DAY, appBytes: 500 * MB }),
      app({ package: 'recent', lastUsedAt: NOW - 2 * DAY, appBytes: 900 * MB }),
    ];
    expect(unusedApps(apps, NOW).map((a) => a.package)).toEqual(['big', 'small']);
  });

  it('counts an app with no recorded use only once it has been installed 30 days', () => {
    const apps = [app({ package: 'old' }), app({ package: 'new', installedAt: NOW - 3 * DAY })];
    expect(unusedApps(apps, NOW).map((a) => a.package)).toEqual(['old']);
  });

  it('never suggests system apps or this app', () => {
    const apps = [app({ package: 'sys', system: true, canUninstall: false }), app({ package: 'me', self: true, canUninstall: false })];
    expect(unusedApps(apps, NOW)).toEqual([]);
  });
});

describe('bigCaches', () => {
  it('keeps caches at or above the threshold, largest first', () => {
    const apps = [
      app({ package: 'a', cacheBytes: BIG_CACHE_BYTES }),
      app({ package: 'b', cacheBytes: BIG_CACHE_BYTES - 1 }),
      app({ package: 'c', cacheBytes: 3 * BIG_CACHE_BYTES }),
    ];
    expect(bigCaches(apps).map((a) => a.package)).toEqual(['c', 'a']);
  });
});

describe('cleanupPlan', () => {
  it('without Usage Access only offers this app’s cache', () => {
    const plan = cleanupPlan(5 * MB, [app({ cacheBytes: 900 * MB })], false, NOW);
    expect(plan.total).toBe(5 * MB);
    expect(plan.caches.apps).toEqual([]);
    expect(plan.unused.apps).toEqual([]);
  });

  it('counts an unused app’s big cache once', () => {
    const unusedWithCache = app({ package: 'u', lastUsedAt: NOW - 60 * DAY, appBytes: 100 * MB, dataBytes: 20 * MB, cacheBytes: 80 * MB });
    const activeWithCache = app({ package: 'a', lastUsedAt: NOW - DAY, cacheBytes: 60 * MB });
    const plan = cleanupPlan(MB, [unusedWithCache, activeWithCache], true, NOW);
    expect(plan.caches.bytes).toBe(140 * MB);
    expect(plan.unused.bytes).toBe(200 * MB);
    expect(plan.total).toBe(MB + 60 * MB + 200 * MB);
  });
});

describe('sortApps / searchApps', () => {
  const apps = [
    app({ package: 'com.b', label: 'Beta', appBytes: 10, installedAt: 2, lastUsedAt: 50 }),
    app({ package: 'com.a', label: 'alpha', appBytes: 30, installedAt: 1 }),
    app({ package: 'com.c', label: 'Gamma', appBytes: 20, installedAt: 3, lastUsedAt: 10 }),
  ];
  it('sorts by size, name, recency and disuse', () => {
    expect(sortApps(apps, 'size').map((a) => a.label)).toEqual(['alpha', 'Gamma', 'Beta']);
    expect(sortApps(apps, 'name').map((a) => a.label)).toEqual(['alpha', 'Beta', 'Gamma']);
    expect(sortApps(apps, 'recent').map((a) => a.label)).toEqual(['Gamma', 'Beta', 'alpha']);
    expect(sortApps(apps, 'unused').map((a) => a.label)).toEqual(['alpha', 'Gamma', 'Beta']);
  });
  it('searches label and package, ignoring case', () => {
    expect(searchApps(apps, 'GAM').map((a) => a.label)).toEqual(['Gamma']);
    expect(searchApps(apps, 'com.b').map((a) => a.label)).toEqual(['Beta']);
    expect(searchApps(apps, '  ')).toHaveLength(3);
  });
});
