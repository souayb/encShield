import { NativeModules } from 'react-native';
import { CheckFinding } from '../../native/SecurityEngine';

/** Facts about the phone itself, for the Device page (no scoring). */
export interface DeviceInfo {
  manufacturer: string;
  model: string;
  osName: string;
  osVersion: string;
  /** Android only: "YYYY-MM-DD". */
  securityPatch?: string;
  storageTotal: number;
  storageFree: number;
  memoryTotal: number;
  memoryFree?: number;
  /** Milliseconds since the phone last restarted. */
  uptimeMs: number;
}

interface DeviceProbeModule {
  collect(): Promise<CheckFinding[]>;
  info?(): Promise<DeviceInfo>;
}

const { DeviceProbe } = NativeModules as { DeviceProbe?: DeviceProbeModule };

/**
 * Backed by native OS APIs: patch level, root/jailbreak indicators, developer
 * options, bootloader/Secure Boot state, encryption, screen lock, biometrics.
 */
export function collectDeviceFacts(): Promise<CheckFinding[]> {
  if (!DeviceProbe) {
    return Promise.reject(new Error('DeviceProbe native module is not linked'));
  }
  return DeviceProbe.collect();
}

export function deviceInfo(): Promise<DeviceInfo> {
  if (!DeviceProbe?.info) {
    return Promise.reject(new Error('DeviceProbe native module is not linked'));
  }
  return DeviceProbe.info();
}
