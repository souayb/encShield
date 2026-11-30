import SecurityEngine, { Category, CheckFinding, ScanResult } from '../native/SecurityEngine';
import { collectDeviceFacts } from './probes/deviceProbe';
import { collectNetworkFacts } from './probes/networkProbe';
import { collectAppFacts } from './probes/appProbe';
import { collectPrivacyFacts } from './probes/privacyProbe';
import { DEFAULT_RULESET, evaluate } from '../lib/scoring';
import { createStore } from '../lib/store';
import { load, save } from '../lib/storage';

export type ScanKind = 'quick' | 'full_device' | 'network' | 'privacy' | 'config_review';

const PROBES: Record<Category, () => Promise<CheckFinding[]>> = {
  device: collectDeviceFacts,
  network: collectNetworkFacts,
  apps: collectAppFacts,
  privacy: collectPrivacyFacts,
};

export const SCAN_KINDS: Record<ScanKind, { label: string; description: string; categories: Category[] }> = {
  full_device: {
    label: 'Full scan',
    description: 'Device, network, apps and privacy: the complete security score.',
    categories: ['device', 'network', 'apps', 'privacy'],
  },
  quick: { label: 'Quick scan', description: 'Device protection and the current network.', categories: ['device', 'network'] },
  network: { label: 'Network', description: 'Wi-Fi, VPN and encrypted DNS.', categories: ['network'] },
  privacy: { label: 'Privacy', description: 'Which apps can use the camera, microphone, location and more.', categories: ['privacy'] },
  config_review: { label: 'Configuration', description: 'Screen lock, encryption, updates and root or jailbreak.', categories: ['device'] },
};

export interface ScanRecord extends ScanResult {
  id: string;
  kind: ScanKind;
  at: number;
  durationMs: number;
  /** Categories this scan looked at; the others keep the engine's default score. */
  categories: Category[];
  /** Probes that failed, so the result says what it couldn't check. */
  errors: { category: Category; message: string }[];
  /** "native" when the Rust engine scored it, "app" for the built-in copy of its rules. */
  scoredBy: 'native' | 'app';
}

const HISTORY_KEY = 'scan.history.v1';
const HISTORY_MAX = 60;

export const scans = createStore<{ history: ScanRecord[]; loaded: boolean; running: ScanKind | null }>({
  history: [],
  loaded: false,
  running: null,
});

export async function loadHistory() {
  if (scans.get().loaded) return;
  scans.set({ history: await load<ScanRecord[]>(HISTORY_KEY, []), loaded: true });
}

export async function clearHistory() {
  scans.set({ history: [] });
  await save(HISTORY_KEY, []);
}

async function score(findings: CheckFinding[]): Promise<{ result: ScanResult; scoredBy: 'native' | 'app' }> {
  try {
    const ruleset = await SecurityEngine.defaultRuleset();
    return { result: await SecurityEngine.evaluateScan(findings, ruleset), scoredBy: 'native' };
  } catch {
    // The Rust bindings aren't generated in this build (NOT_IMPLEMENTED): same rules, in JS.
    return { result: evaluate(findings, DEFAULT_RULESET), scoredBy: 'app' };
  }
}

/** Runs the scan's probes (one failing doesn't stop the others), scores and saves it. */
export async function runScan(kind: ScanKind): Promise<ScanRecord> {
  const { categories } = SCAN_KINDS[kind];
  const started = Date.now();
  scans.set({ running: kind });
  try {
    const settled = await Promise.allSettled(categories.map((c) => PROBES[c]()));
    const findings: CheckFinding[] = [];
    const errors: ScanRecord['errors'] = [];
    settled.forEach((r, i) => {
      if (r.status === 'fulfilled') findings.push(...r.value);
      else errors.push({ category: categories[i], message: r.reason instanceof Error ? r.reason.message : String(r.reason) });
    });
    if (!findings.length && errors.length) throw new Error(errors[0].message);

    const { result, scoredBy } = await score(findings);
    const record: ScanRecord = { ...result, id: `${started}`, kind, at: started, durationMs: Date.now() - started, categories, errors, scoredBy };
    await loadHistory();
    const history = [record, ...scans.get().history].slice(0, HISTORY_MAX);
    scans.set({ history });
    await save(HISTORY_KEY, history);
    return record;
  } finally {
    scans.set({ running: null });
  }
}

/** Collects one category's findings without scoring or saving (the Device and Network pages). */
export const probe = (c: Category) => PROBES[c]();
