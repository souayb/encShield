import { checkedScore, evaluate, issues } from '../src/lib/scoring';
import type { CheckFinding } from '../src/native/SecurityEngine';

const f = (over: Partial<CheckFinding>): CheckFinding => ({
  id: over.id ?? 'x',
  category: 'device',
  severity: 'info',
  passed: true,
  title: 't',
  detail: '',
  recommendation: '',
  ...over,
});

// Same cases as packages/security-engine/src/scoring.rs, so the two copies can't drift apart.
describe('evaluate', () => {
  it('scores 100 and "excellent" when everything passes', () => {
    const r = evaluate([f({ category: 'device' }), f({ category: 'network' }), f({ category: 'apps' }), f({ category: 'privacy' })]);
    expect(r.overallScore).toBe(100);
    expect(r.scoreBand).toBe('excellent');
  });

  it('applies severity penalties per category and weights them', () => {
    // Device: 100 - 20 (high) - 8 (medium) = 72; others 100.
    // Overall = 72*.35 + 100*.30 + 100*.20 + 100*.15 = 90.2 -> 90.
    const r = evaluate([
      f({ id: 'a', severity: 'high', passed: false }),
      f({ id: 'b', severity: 'medium', passed: false }),
      f({ id: 'c', category: 'network', severity: 'critical', passed: true }),
    ]);
    expect(r.categoryScores.Device).toBe(72);
    expect(r.categoryScores.Network).toBe(100);
    expect(r.overallScore).toBe(90);
    expect(r.scoreBand).toBe('excellent');
  });

  it('clamps a category at zero', () => {
    const many = Array.from({ length: 4 }, (_, i) => f({ id: `${i}`, severity: 'critical', passed: false }));
    expect(evaluate(many).categoryScores.Device).toBe(0);
    // 0*.35 + 100*.65 = 65 -> needs attention.
    expect(evaluate(many).scoreBand).toBe('needs_attention');
  });
});

describe('issues', () => {
  it('lists failed, non-info checks worst first', () => {
    const list = issues([
      f({ id: 'low', severity: 'low', passed: false }),
      f({ id: 'ok', severity: 'high', passed: true }),
      f({ id: 'crit', severity: 'critical', passed: false }),
      f({ id: 'info', severity: 'info', passed: false }),
    ]);
    expect(list.map((x) => x.id)).toEqual(['crit', 'low']);
  });
});

describe('checkedScore', () => {
  // A phone with no screen lock (high) and stale patches (medium): Device 72.
  const findings = [f({ id: 'lock', severity: 'high', passed: false }), f({ id: 'patch', severity: 'medium', passed: false }), f({ id: 'cam', category: 'privacy' })];

  it('scores a focused scan on the areas it checked, not as perfect elsewhere', () => {
    const privacyOnly = { ...evaluate([findings[2]]), categories: ['privacy' as const] };
    expect(checkedScore(privacyOnly)).toEqual({ score: 100, band: 'excellent' });

    const quick = { ...evaluate(findings.slice(0, 2)), categories: ['device' as const, 'network' as const] };
    expect(quick.overallScore).toBe(90); // the engine counts apps and privacy as 100
    // (72 * .35 + 100 * .30) / .65 = 84.9
    expect(checkedScore(quick)).toEqual({ score: 85, band: 'good' });
  });

  it('keeps the engine score for a full scan', () => {
    const full = { ...evaluate(findings), categories: ['device' as const, 'network' as const, 'apps' as const, 'privacy' as const] };
    expect(checkedScore(full).score).toBe(full.overallScore);
  });
});
