import { join, win32 } from "node:path";
import { runHidden } from "../live/powershell";
import type { NetFlag, ProcessAudit, ProcessFinding } from "../src/lib/tauri";
import { suspiciousCommand } from "./command-policy";

type ProcessRow = { pid: number; name: string };
type Details = ProcessRow & {
  parentPid: number; exePath: string | null; startedMs: number; shell: string | null;
};
type Samples = { firstCim: number[]; firstList: number[]; details: Details[]; list: ProcessRow[] };

const windows = process.env.SystemRoot ?? "C:\\Windows";
const systemNames = /^(?:svchost|lsass|csrss|winlogon|services|smss|wininit|spoolsv|taskhostw|dllhost|conhost|rundll32)\.exe$/i;

function assess(row: Details, parent: Details | undefined): ProcessFinding | undefined {
  const { pid, name, parentPid, exePath, startedMs } = row;
  // A new process may already be using the original parent's PID.
  const parentName = parent && parent.startedMs <= startedMs ? parent.name : null;
  const flags: NetFlag[] = [];
  if (exePath) {
    // CIM can return a drive path with the Windows extended-length prefix.
    const relative = win32.relative(windows, exePath.replace(/^\\\\\?\\(?=[a-z]:\\)/i, ""));
    if (systemNames.test(name) && !/^(?:system32|syswow64)\\/i.test(relative)) {
      flags.push({ code: "masquerading", severity: "high", message: "Windows system name outside the expected system folders" });
    }
    if (/\\(?:appdata\\local\\temp|windows\\temp|users\\public|\$recycle\.bin)\\/i.test(exePath)) {
      flags.push({ code: "temp-folder", severity: "high", message: "Runs from a temporary or public folder" });
    } else if (/\\downloads\\/i.test(exePath)) {
      flags.push({ code: "downloads-folder", severity: "medium", message: "Runs straight from the Downloads folder" });
    }
  }
  if (typeof row.shell === "string" && parentPid !== process.pid) {
    const message = suspiciousCommand({ name, cmd: row.shell, parent: parentName });
    if (message) flags.push({ code: "suspicious-shell", severity: "high", message });
  }
  if (!flags.length) return;
  return {
    pid, name, exePath, parentPid, parentName, startedMs, flags,
    severity: flags.some(flag => flag.severity === "high") ? "high" : "medium",
    // Shell arguments can contain secrets. Never forward them to the renderer.
    commandLine: "", userId: null, cpuPercent: 0, signature: null,
  };
}

export function compareWindowsProcesses(samples: Samples, start: number): ProcessAudit {
  const { firstCim, firstList, details, list } = samples;
  const validPid = (pid: number) => Number.isSafeInteger(pid) && pid >= 0;
  if (![firstCim, firstList, details, list].every(rows => Array.isArray(rows) && rows.length) ||
      !firstCim.every(validPid) || !firstList.every(validPid) ||
      ![...details, ...list].every(row => validPid(row.pid) && typeof row.name === "string")) {
    throw new Error("Windows returned incomplete process lists.");
  }
  const cim = new Map(details.map(row => [row.pid, row]));
  const processes = new Map(list.map(row => [row.pid, row]));
  const beforeCim = new Set(firstCim);
  const beforeList = new Set(firstList);
  const ids = new Set([...cim.keys(), ...processes.keys()]);
  const hidden: ProcessAudit["hidden"] = [];
  const findings: ProcessFinding[] = [];
  for (const pid of ids) {
    const row = cim.get(pid);
    if (row) {
      const finding = assess(row, cim.get(row.parentPid));
      if (finding) findings.push(finding);
    }
    const listed = processes.get(pid);
    if (pid === 0 || (row && listed) || !!row !== beforeCim.has(pid) || !!listed !== beforeList.has(pid)) continue;
    const seen = row ? "Win32_Process" : "Get-Process";
    const missing = row ? "Get-Process" : "Win32_Process";
    hidden.push({
      pid, name: row?.name ?? listed?.name ?? null, exePath: row?.exePath ?? null,
      seenBy: [seen], missingFrom: [missing], severity: "medium",
      message: seen + " reported PID " + pid + " twice. " + missing + " did not report it in either sample.",
    });
  }
  findings.sort((a, b) => Number(b.severity === "high") - Number(a.severity === "high") || a.pid - b.pid);
  const scannedAtMs = Date.now();
  return {
    supported: true, method: "windows-lists", scannedAtMs, durationMs: scannedAtMs - start, processCount: ids.size,
    views: [
      { name: "Win32_Process", detail: "CIM", count: cim.size },
      { name: "Get-Process", detail: "PowerShell", count: processes.size },
    ],
    hidden, findings, systemFlags: [], error: null,
  };
}

export async function windowsProcessAudit(root: string) {
  const start = Date.now();
  const { code, stdout } = await runHidden(
    join(windows, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
    ["-NoProfile", "-NonInteractive", "-File", join(root, "electron", "process-audit.ps1")], {}, 30_000,
  );
  if (code !== 0 || !stdout) throw new Error("Windows could not read the process lists (PowerShell exit " + code + ").");
  return compareWindowsProcesses(JSON.parse(stdout), start);
}
