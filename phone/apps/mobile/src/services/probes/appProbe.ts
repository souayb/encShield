import { NativeModules } from 'react-native';
import { CheckFinding } from '../../native/SecurityEngine';

interface AppProbeModule {
  collect(): Promise<CheckFinding[]>;
}

const { AppProbe } = NativeModules as { AppProbe?: AppProbeModule };

/**
 * Backed by native OS APIs: installed app inventory, broad permission grants,
 * accessibility service usage, device admin, overlay/notification-listener access.
 */
export function collectAppFacts(): Promise<CheckFinding[]> {
  if (!AppProbe) {
    return Promise.reject(new Error('AppProbe native module is not linked'));
  }
  return AppProbe.collect();
}
