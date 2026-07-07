import { NativeModules } from 'react-native';
import { CheckFinding } from '../../native/SecurityEngine';

interface DeviceProbeModule {
  collect(): Promise<CheckFinding[]>;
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
