// The scoring rules of packages/security-engine (scoring.rs), in TypeScript. The native
// SecurityEngine module will call the Rust crate once its UniFFI bindings are generated; until
// then (it answers NOT_IMPLEMENTED) scans are scored here, with the same weights and maths, so
// a score means the same thing either way. Keep the two in step.

import type { Category, CheckFinding, Ruleset, ScanResult, Severity } from '../native/SecurityEngine';

export const CATEGORIES: Category[] = ['device', 'network', 'apps', 'privacy'];

/** The Rust engine names categories "Device", "Network"…; findings use lowercase. */
export const categoryKey = (c: Category) => c.charAt(0).toUpperCase() + c.slice(1);

const PENALTY: Record<Severity, number> = { info: 0, low: 2, medium: 8, high: 20, critical: 40 };

export const DEFAULT_RULESET: Ruleset = {
  version: 'dev-local',
  categoryWeights: { Device: 0.35, Network: 0.3, Apps: 0.2, Privacy: 0.15 },
  scoreBands: [
    { band: 'excellent', minScore: 90 },
    { band: 'good', minScore: 75 },
    { band: 'needs_attention', minScore: 50 },
    { band: 'high_risk', minScore: 0 },
  ],
};

/** Each category starts at 100 and loses a severity penalty per failed check. */
export function evaluate(findings: CheckFinding[], ruleset: Ruleset = DEFAULT_RULESET): ScanResult {
  const totals: Record<string, number> = {};
  for (const c of CATEGORIES) totals[categoryKey(c)] = 100;
  for (const f of findings) {
    if (f.passed) continue;
    const key = categoryKey(f.category);
    totals[key] = (totals[key] ?? 100) - (PENALTY[f.severity] ?? 0);
  }

  const categoryScores: Record<string, number> = {};
  let weighted = 0;
  let weightTotal = 0;
  for (const [key, raw] of Object.entries(totals)) {
    const clamped = Math.max(0, Math.min(100, raw));
    categoryScores[key] = Math.round(clamped);
    const w = ruleset.categoryWeights[key] ?? 0;
    weighted += clamped * w;
    weightTotal += w;
  }
  const overallScore = weightTotal > 0 ? Math.round(weighted / weightTotal) : 0;
  const band = [...ruleset.scoreBands].sort((a, b) => b.minScore - a.minScore).find((b) => overallScore >= b.minScore);

  return {
    overallScore,
    scoreBand: (band?.band ?? 'high_risk') as ScanResult['scoreBand'],
    categoryScores,
    findings,
    rulesetVersion: ruleset.version,
  };
}

export const BAND_LABEL: Record<ScanResult['scoreBand'], string> = {
  excellent: 'Excellent',
  good: 'Good',
  needs_attention: 'Needs attention',
  high_risk: 'High risk',
};

/**
 * The score of what a scan actually checked. The engine scores every area and counts an
 * unchecked one as perfect, so a privacy-only scan would read 100 on a phone with no screen
 * lock; a focused scan is scored on its own areas instead, with the same weights.
 */
export function checkedScore(
  r: Pick<ScanResult, 'overallScore' | 'categoryScores'> & { categories?: Category[] },
  ruleset: Ruleset = DEFAULT_RULESET,
): { score: number; band: ScanResult['scoreBand'] } {
  const areas = r.categories ?? CATEGORIES;
  let score = r.overallScore;
  if (areas.length < CATEGORIES.length) {
    let sum = 0;
    let weights = 0;
    for (const c of areas) {
      const w = ruleset.categoryWeights[categoryKey(c)] ?? 0;
      sum += (r.categoryScores[categoryKey(c)] ?? 100) * w;
      weights += w;
    }
    if (weights > 0) score = Math.round(sum / weights);
  }
  const band = [...ruleset.scoreBands].sort((a, b) => b.minScore - a.minScore).find((b) => score >= b.minScore);
  return { score, band: (band?.band ?? 'high_risk') as ScanResult['scoreBand'] };
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** Failed checks, most severe first: what the user should look at. */
export function issues(findings: CheckFinding[]): CheckFinding[] {
  return findings.filter((f) => !f.passed && f.severity !== 'info').sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
}
