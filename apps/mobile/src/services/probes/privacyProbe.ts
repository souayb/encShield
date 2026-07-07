import { NativeModules } from 'react-native';
import { CheckFinding } from '../../native/SecurityEngine';

interface PrivacyProbeModule {
  collect(): Promise<CheckFinding[]>;
}

const { PrivacyProbe } = NativeModules as { PrivacyProbe?: PrivacyProbeModule };

/**
 * Backed by native OS APIs: camera/microphone/location/contacts/calendar
 * permission grants and background-activity access.
 */
export function collectPrivacyFacts(): Promise<CheckFinding[]> {
  if (!PrivacyProbe) {
    return Promise.reject(new Error('PrivacyProbe native module is not linked'));
  }
  return PrivacyProbe.collect();
}
