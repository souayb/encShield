import { NativeModules, Platform } from 'react-native';

/**
 * Storage, cleanup and app management (android/.../PhoneToolsModule.kt, ios/.../PhoneTools.swift).
 *
 * Android: storage, this app's cache, installed apps (with size and last use once the user grants
 * Usage Access), the system uninstall confirmation, app settings and "Free up space".
 * iOS: storage and this app's cache only; apps can't see or remove other apps there.
 */
export interface StorageInfo {
  total: number;
  /** Space available for things the user asks for (iOS counts caches it would purge). */
  free: number;
  /** This app's own cache, which it can delete. */
  ownCache: number;
  /** Android: Usage Access granted, so app sizes and last use are known. */
  usageAccess: boolean;
  canListApps: boolean;
  canUninstall: boolean;
  canOpenFreeUpSpace: boolean;
}

export interface InstalledApp {
  package: string;
  label: string;
  version: string;
  installedAt: number;
  updatedAt: number;
  system: boolean;
  updatedSystem: boolean;
  enabled: boolean;
  self: boolean;
  canUninstall: boolean;
  installer?: string;
  /** Only with Usage Access. */
  lastUsedAt?: number;
  appBytes?: number;
  dataBytes?: number;
  cacheBytes?: number;
}

export type SettingsPage = 'usage_access' | 'free_up_space' | 'storage' | 'app';

interface PhoneToolsModule {
  storage(): Promise<StorageInfo>;
  clearOwnCache(): Promise<number>;
  apps?(includeSystem: boolean): Promise<InstalledApp[]>;
  isInstalled?(pkg: string): Promise<boolean>;
  uninstall?(pkg: string): Promise<boolean>;
  openSettings?(target: SettingsPage, pkg: string | null): Promise<boolean>;
}

const { PhoneTools } = NativeModules as { PhoneTools?: PhoneToolsModule };

const missing = () => Promise.reject(new Error('PhoneTools native module is not linked'));
const androidOnly = (what: string) => Promise.reject(new Error(`${what} isn't possible on ${Platform.OS === 'ios' ? 'iOS' : 'this phone'}`));

export const storageInfo = (): Promise<StorageInfo> => (PhoneTools ? PhoneTools.storage() : missing());
export const clearOwnCache = (): Promise<number> => (PhoneTools ? PhoneTools.clearOwnCache() : missing());
export const listApps = (includeSystem = false): Promise<InstalledApp[]> =>
  PhoneTools?.apps ? PhoneTools.apps(includeSystem) : androidOnly('Listing other apps');
export const isInstalled = (pkg: string): Promise<boolean> => (PhoneTools?.isInstalled ? PhoneTools.isInstalled(pkg) : androidOnly('Checking other apps'));
/** Shows the system's uninstall confirmation; the user still has to tap OK there. */
export const uninstallApp = (pkg: string): Promise<boolean> => (PhoneTools?.uninstall ? PhoneTools.uninstall(pkg) : androidOnly('Uninstalling other apps'));
export const openPhoneSettings = (target: SettingsPage, pkg?: string): Promise<boolean> =>
  PhoneTools?.openSettings ? PhoneTools.openSettings(target, pkg ?? null) : Promise.resolve(false);
