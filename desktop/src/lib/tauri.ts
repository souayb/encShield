import { invoke } from "@tauri-apps/api/core";

// Mirrors the serde `rename_all = "camelCase"` structs in desktop/core/src/*.rs.
// Keep these in sync by hand — there's no shared codegen between the two yet.

export interface DiskSnapshot {
  name: string;
  mountPoint: string;
  totalBytes: number;
  availableBytes: number;
}

export interface ProcessSnapshot {
  pid: number;
  name: string;
  cpuUsagePercent: number;
  memoryBytes: number;
}

export interface SystemSnapshot {
  cpuUsagePercent: number;
  perCoreUsagePercent: number[];
  totalMemoryBytes: number;
  usedMemoryBytes: number;
  totalSwapBytes: number;
  usedSwapBytes: number;
  disks: DiskSnapshot[];
  topProcesses: ProcessSnapshot[];
}

export interface DirEntryNode {
  name: string;
  path: string;
  sizeBytes: number;
  isDir: boolean;
  children: DirEntryNode[];
}

export interface CleanerCandidate {
  id: string;
  category: string;
  path: string;
  sizeBytes: number;
  description: string;
}

export interface CleanResult {
  path: string;
  success: boolean;
  error: string | null;
}

export function getSystemSnapshot(): Promise<SystemSnapshot> {
  return invoke("get_system_snapshot");
}

export function scanDirectory(path: string, maxDepth: number): Promise<DirEntryNode> {
  return invoke("scan_directory", { path, maxDepth });
}

export function scanCleanerCandidates(): Promise<CleanerCandidate[]> {
  return invoke("scan_cleaner_candidates");
}

export function cleanItems(paths: string[]): Promise<CleanResult[]> {
  return invoke("clean_items", { request: { paths } });
}
