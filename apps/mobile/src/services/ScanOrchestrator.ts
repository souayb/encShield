import SecurityEngine, { CheckFinding, ScanResult } from '../native/SecurityEngine';
import { collectDeviceFacts } from './probes/deviceProbe';
import { collectNetworkFacts } from './probes/networkProbe';
import { collectAppFacts } from './probes/appProbe';
import { collectPrivacyFacts } from './probes/privacyProbe';

export type ScanKind = 'quick' | 'full_device' | 'network' | 'privacy' | 'config_review';

const PROBES_BY_SCAN_KIND: Record<ScanKind, Array<() => Promise<CheckFinding[]>>> = {
  quick: [collectDeviceFacts, collectNetworkFacts],
  full_device: [collectDeviceFacts, collectNetworkFacts, collectAppFacts, collectPrivacyFacts],
  network: [collectNetworkFacts],
  privacy: [collectPrivacyFacts],
  config_review: [collectDeviceFacts],
};

export async function runScan(kind: ScanKind): Promise<ScanResult> {
  const probes = PROBES_BY_SCAN_KIND[kind];
  const findingGroups = await Promise.all(probes.map((probe) => probe()));
  const findings = findingGroups.flat();
  const ruleset = await SecurityEngine.defaultRuleset();
  return SecurityEngine.evaluateScan(findings, ruleset);
}
