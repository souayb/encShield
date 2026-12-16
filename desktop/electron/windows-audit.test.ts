import assert from "node:assert/strict";
import test from "node:test";
import { win32 } from "node:path";
import { compareWindowsProcesses } from "./windows-audit";

function row(pid: number, name = "app.exe") {
  return { pid, name, parentPid: 0, startedMs: 2000, exePath: null, shell: null };
}

test("Windows list comparison ignores changes unless the same PID is missing in both rounds", () => {
  const report = compareWindowsProcesses({
    firstCim: [0, 1, 2, 3, 5], firstList: [1, 3, 4, 5],
    details: [0, 1, 2, 3, 6].map(pid => row(pid)), list: [1, 4, 5, 7].map(pid => row(pid)),
  }, Date.now());
  assert.equal(report.method, "windows-lists");
  assert.equal(report.processCount, 8);
  assert.deepEqual(report.views.map(view => view.count), [5, 4]);
  assert.deepEqual(report.hidden.map(item => [item.pid, item.severity, item.seenBy, item.missingFrom]), [
    [2, "medium", ["Win32_Process"], ["Get-Process"]],
    [4, "medium", ["Get-Process"], ["Win32_Process"]],
  ]);
  assert.deepEqual(report.findings, []);
});

test("Edge children, Office print helpers and extended System32 paths are not shell or location findings", () => {
  const root = process.env.SystemRoot ?? "C:\\Windows";
  const details = [
    row(10, "msedge.exe"), { ...row(11, "msedge.exe"), parentPid: 10, shell: "" },
    row(12, "EXCEL.EXE"), { ...row(13, "splwow64.exe"), parentPid: 12, shell: "" },
    { ...row(14, "conhost.exe"), exePath: win32.toNamespacedPath(win32.join(root, "system32", "conhost.exe")) },
    { ...row(15, "conhost.exe"), exePath: win32.toNamespacedPath(win32.join(root, "other", "conhost.exe")) },
    { ...row(16, "pwsh.exe"), parentPid: 10, shell: "" },
  ];
  const ids = details.map(item => item.pid);
  const result = compareWindowsProcesses({ firstCim: ids, firstList: ids, details, list: details }, Date.now());
  assert.deepEqual(result.findings.map(item => [item.pid, item.flags[0].code]), [
    [15, "masquerading"], [16, "suspicious-shell"],
  ]);
});

test("incomplete Windows samples cannot yield an all-clear result", () => {
  const samples = { firstCim: [1], firstList: [1], details: [row(1)], list: [row(1)] };
  for (const key of Object.keys(samples)) {
    assert.throws(() => compareWindowsProcesses({ ...samples, [key]: [] }, 0), /incomplete/);
  }
  assert.throws(() => compareWindowsProcesses({ ...samples, list: [row(-2)] }, 0), /incomplete/);
});

test("Windows findings use known locations, ignore inaccessible paths and omit raw shell text", () => {
  const root = process.env.SystemRoot ?? "C:\\Windows";
  const details = [
    { ...row(1, "svchost.exe"), exePath: win32.join(root, "System32", "svchost.exe") },
    { ...row(2, "svchost.exe"), exePath: win32.join(root, "System32-copy", "svchost.exe") },
    { ...row(3), exePath: "C:\\Users\\me\\Downloads\\app.exe" },
    { ...row(4, "cmd.exe"), parentPid: 5, shell: "cmd.exe echo private-marker" },
    row(5, "chrome.exe"),
    row(6, "lsass.exe"),
    { ...row(7, "cmd.exe"), parentPid: 5, shell: "cmd.exe", startedMs: 1000 },
    { ...row(8), exePath: "C:\\Windows\\Temp\\app.exe" },
    { ...row(9, "pwsh.exe"), parentPid: process.pid, shell: "pwsh.exe -enc AAAAAAAA" },
  ];
  const ids = details.map(item => item.pid);
  const report = compareWindowsProcesses({ firstCim: ids, firstList: ids, details, list: details }, Date.now());
  assert.deepEqual(report.findings.map(item => [item.pid, item.flags[0].code]), [
    [2, "masquerading"], [4, "suspicious-shell"], [8, "temp-folder"], [3, "downloads-folder"],
  ]);
  assert.equal(JSON.stringify(report).includes("private-marker"), false);
  assert.equal(report.hidden.length, 0);
});
