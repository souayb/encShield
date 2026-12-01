import { NativeEventEmitter, NativeModules, Platform } from 'react-native';

/**
 * Who holds elevated ("administrator") access to the phone, and which privileged modes are on.
 *
 * Android: device administrator apps, device/profile owners (MDM), accessibility services and
 * notification listeners, plus root, developer options and USB / wireless debugging.
 * iOS: apps can't see other apps' privileges, so this reports what is observable from inside the
 * sandbox: jailbreak, code injection, an attached debugger, MDM management, a configured proxy,
 * and whether a passcode is set.
 *
 * Neither OS keeps a history an app may read, so *when* access changed comes from comparing
 * snapshots (lib/adminWatch.ts). On Android the module also watches the relevant settings while
 * the app runs and emits `AdminProbeChanged`, which gives the exact moment.
 */
export type HolderKind = 'device_owner' | 'profile_owner' | 'device_admin' | 'accessibility' | 'notification_listener' | 'mdm';

export interface PrivilegeHolder {
  kind: HolderKind;
  /** Package or component (unique per kind). */
  id: string;
  package: string;
  label: string;
  system: boolean;
  installedAt?: number;
  updatedAt?: number;
}

export interface PrivilegeFlag {
  key: string;
  label: string;
  on: boolean;
  /** Whether "on" is the risky state (false for e.g. passcode_set, where off is the risk). */
  riskyWhenOn: boolean;
  detail: string;
}

export interface AdminSnapshot {
  platform: 'android' | 'ios';
  takenAt: number;
  holders: PrivilegeHolder[];
  flags: PrivilegeFlag[];
}

export type SettingsTarget = 'device_admin' | 'accessibility' | 'notification_listener' | 'developer' | 'app';

interface AdminProbeModule {
  snapshot(): Promise<AdminSnapshot>;
  startWatching?(): void;
  stopWatching?(): void;
  openSettings?(target: SettingsTarget, pkg: string | null): Promise<boolean>;
}

const { AdminProbe } = NativeModules as { AdminProbe?: AdminProbeModule };

export const adminProbeLinked = !!AdminProbe;

export function takeSnapshot(): Promise<AdminSnapshot> {
  if (!AdminProbe) return Promise.reject(new Error('AdminProbe native module is not linked'));
  return AdminProbe.snapshot();
}

/** Opens the system page where this access is managed (Android only). */
export function openSettings(target: SettingsTarget, pkg?: string): Promise<boolean> {
  if (!AdminProbe?.openSettings) return Promise.resolve(false);
  return AdminProbe.openSettings(target, pkg ?? null);
}

/** Calls `onChange` when an observed setting changes, with what changed. Android only. */
export function watchChanges(onChange: (what: string) => void): () => void {
  if (Platform.OS !== 'android' || !AdminProbe?.startWatching) return () => {};
  const emitter = new NativeEventEmitter(NativeModules.AdminProbe);
  const sub = emitter.addListener('AdminProbeChanged', (e: { what?: string }) => onChange(e?.what ?? 'settings'));
  AdminProbe.startWatching();
  return () => {
    sub.remove();
    AdminProbe.stopWatching?.();
  };
}
