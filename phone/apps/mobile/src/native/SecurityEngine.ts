import { NativeModules } from 'react-native';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type Category = 'device' | 'network' | 'apps' | 'privacy';

export interface CheckFinding {
  id: string;
  category: Category;
  severity: Severity;
  passed: boolean;
  title: string;
  detail: string;
  recommendation: string;
}

export interface Ruleset {
  version: string;
  categoryWeights: Record<string, number>;
  scoreBands: { band: string; minScore: number }[];
}

export interface ScanResult {
  overallScore: number;
  scoreBand: 'excellent' | 'good' | 'needs_attention' | 'high_risk';
  categoryScores: Record<string, number>;
  findings: CheckFinding[];
  rulesetVersion: string;
}

/**
 * Bridge to the native module (Kotlin/Swift) that wraps the Rust security-engine
 * crate's UniFFI-generated bindings. Native modules collect raw OS facts and turn
 * them into `CheckFinding`s locally; this call only performs scoring/aggregation.
 */
interface SecurityEngineNativeModule {
  evaluateScan(findings: CheckFinding[], ruleset: Ruleset): Promise<ScanResult>;
  defaultRuleset(): Promise<Ruleset>;
}

const { SecurityEngine } = NativeModules as { SecurityEngine?: SecurityEngineNativeModule };

const NOT_LINKED_MESSAGE =
  'SecurityEngine native module is not linked. Run the native module codegen against ' +
  'packages/security-engine before building the iOS/Android targets.';

const unlinkedStub: SecurityEngineNativeModule = {
  evaluateScan: () => Promise.reject(new Error(NOT_LINKED_MESSAGE)),
  defaultRuleset: () => Promise.reject(new Error(NOT_LINKED_MESSAGE)),
};

export default SecurityEngine ?? unlinkedStub;
