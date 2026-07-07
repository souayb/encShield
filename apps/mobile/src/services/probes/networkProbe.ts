import { NativeModules } from 'react-native';
import { CheckFinding } from '../../native/SecurityEngine';

interface NetworkProbeModule {
  collect(): Promise<CheckFinding[]>;
}

const { NetworkProbe } = NativeModules as { NetworkProbe?: NetworkProbeModule };

/**
 * Backed by native OS APIs: Wi-Fi encryption/open-network state, DNS config
 * (DoH/DoT detection), VPN status, TLS/certificate trust store checks.
 */
export function collectNetworkFacts(): Promise<CheckFinding[]> {
  if (!NetworkProbe) {
    return Promise.reject(new Error('NetworkProbe native module is not linked'));
  }
  return NetworkProbe.collect();
}
