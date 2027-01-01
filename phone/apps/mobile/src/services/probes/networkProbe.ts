import { NativeModules } from 'react-native';
import { CheckFinding } from '../../native/SecurityEngine';

/** The current connection, for the Network page. Fields a platform can't read are left out. */
export interface NetworkDetails {
  connected: boolean;
  type: 'wifi' | 'cellular' | 'ethernet' | 'vpn' | 'other' | 'unknown' | 'none';
  vpn: boolean;
  /** Android: the system confirmed internet access. iOS: a usable path exists. */
  internet: boolean;
  captivePortal?: boolean;
  metered: boolean;
  /** iOS Low Data Mode. */
  lowDataMode?: boolean;
  interface?: string;
  addresses: string[];
  dnsServers: string[];
  privateDns?: boolean;
  privateDnsServer?: string;
  downKbps?: number;
  upKbps?: number;
  wifiSignalDbm?: number;
  wifiLinkMbps?: number;
  wifiFrequencyMhz?: number;
}

interface NetworkProbeModule {
  collect(): Promise<CheckFinding[]>;
  details?(): Promise<NetworkDetails>;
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

export function networkDetails(): Promise<NetworkDetails> {
  if (!NetworkProbe?.details) {
    return Promise.reject(new Error('NetworkProbe native module is not linked'));
  }
  return NetworkProbe.details();
}
