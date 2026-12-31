// What the Storage page suggests cleaning up, worked out from the installed-app list.
// Pure functions so the rules are unit-tested (__tests__/cleanup.test.ts).

import type { InstalledApp } from '../native/PhoneTools';

const DAY = 86_400_000;
/** Not opened for this long: suggested for uninstall. */
export const UNUSED_AFTER_DAYS = 30;
/** A cache this big is worth clearing from the app's settings page. */
export const BIG_CACHE_BYTES = 50_000_000; // shown as "50 MB" (sizes are formatted in units of 1000)

export const appSize = (a: InstalledApp) => (a.appBytes ?? 0) + (a.dataBytes ?? 0) + (a.cacheBytes ?? 0);

/**
 * Apps the user could remove: user-installed, not this app, and not opened in UNUSED_AFTER_DAYS.
 * Needs last-use data (Usage Access); an app with no recorded use counts once it has been installed
 * that long, since the system keeps a year of history. Largest first.
 */
export function unusedApps(apps: InstalledApp[], now = Date.now()): InstalledApp[] {
  const cutoff = now - UNUSED_AFTER_DAYS * DAY;
  return apps
    .filter((a) => a.canUninstall && !a.self && a.installedAt < cutoff && (a.lastUsedAt === undefined || a.lastUsedAt < cutoff))
    .sort((a, b) => appSize(b) - appSize(a));
}

/** Apps whose cache is at least BIG_CACHE_BYTES, largest first. */
export function bigCaches(apps: InstalledApp[]): InstalledApp[] {
  return apps.filter((a) => (a.cacheBytes ?? 0) >= BIG_CACHE_BYTES && !a.self).sort((a, b) => (b.cacheBytes ?? 0) - (a.cacheBytes ?? 0));
}

export interface CleanupPlan {
  ownCache: number;
  caches: { apps: InstalledApp[]; bytes: number };
  unused: { apps: InstalledApp[]; bytes: number };
  /** Everything above together: what following every suggestion would free. */
  total: number;
}

export function cleanupPlan(ownCache: number, apps: InstalledApp[] | null, usageAccess: boolean, now = Date.now()): CleanupPlan {
  const withData = usageAccess && apps ? apps : [];
  const caches = bigCaches(withData);
  const unused = unusedApps(withData, now);
  const cacheBytes = caches.reduce((s, a) => s + (a.cacheBytes ?? 0), 0);
  // An unused app's cache is counted once, under the app.
  const unusedBytes = unused.reduce((s, a) => s + appSize(a), 0);
  const overlap = caches.filter((c) => unused.some((u) => u.package === c.package)).reduce((s, a) => s + (a.cacheBytes ?? 0), 0);
  return {
    ownCache,
    caches: { apps: caches, bytes: cacheBytes },
    unused: { apps: unused, bytes: unusedBytes },
    total: ownCache + cacheBytes + unusedBytes - overlap,
  };
}

export type AppSort = 'size' | 'name' | 'recent' | 'unused';

export function sortApps(apps: InstalledApp[], by: AppSort): InstalledApp[] {
  const list = [...apps];
  switch (by) {
    case 'size':
      return list.sort((a, b) => appSize(b) - appSize(a) || a.label.localeCompare(b.label));
    case 'name':
      return list.sort((a, b) => a.label.localeCompare(b.label));
    case 'recent':
      return list.sort((a, b) => b.installedAt - a.installedAt);
    case 'unused':
      // Never-used first, then the longest since last use.
      return list.sort((a, b) => (a.lastUsedAt ?? 0) - (b.lastUsedAt ?? 0) || appSize(b) - appSize(a));
  }
}

export function searchApps(apps: InstalledApp[], q: string): InstalledApp[] {
  const s = q.trim().toLowerCase();
  if (!s) return apps;
  return apps.filter((a) => a.label.toLowerCase().includes(s) || a.package.toLowerCase().includes(s));
}
