export const refreshMs = { normal: 2000, high: 5000, critical: 10_000, emergency: 0 };
export type LoadMode = keyof typeof refreshMs;

interface Usage {
  cpuUsagePercent: number;
  usedMemoryBytes: number;
  totalMemoryBytes: number;
}

// A brief CPU spike can slow polling, but only sustained saturation or very
// low free memory puts the panel into manual mode. Exit thresholds are lower
// than entry thresholds so that readings near a boundary don't flap.
export function loadMode(previous: LoadMode, usage: Usage): LoadMode {
  const cpu = usage.cpuUsagePercent;
  const ram = usage.totalMemoryBytes > 0 ? 100 * usage.usedMemoryBytes / usage.totalMemoryBytes : 0;
  if (ram >= 98 || (previous === "critical" && cpu >= 99) ||
      (previous === "emergency" && (cpu >= 96 || ram >= 95))) return "emergency";
  if (cpu >= 92 || ram >= 94 ||
      ((previous === "critical" || previous === "emergency") && (cpu >= 87 || ram >= 90))) return "critical";
  if (cpu >= 80 || ram >= 85 || (previous !== "normal" && (cpu >= 74 || ram >= 80))) return "high";
  return "normal";
}

// Only schedule the next read after this one settles. A hidden panel never
// schedules another request, and late responses cannot update an old view.
export function monitorLoop<T extends Usage>(
  initial: LoadMode,
  read: () => Promise<T>,
  update: (snapshot: T, mode: LoadMode) => void,
  fail: (error: unknown) => void,
) {
  let mode = initial;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let busy = false;
  let stopped = false;

  async function refresh() {
    if (stopped || busy) return;
    clearTimeout(timer);
    busy = true;
    try {
      const snapshot = await read();
      if (stopped) return;
      mode = loadMode(mode, snapshot);
      update(snapshot, mode);
    } catch (error) {
      if (!stopped) fail(error);
    } finally {
      busy = false;
      if (!stopped && refreshMs[mode]) timer = setTimeout(refresh, refreshMs[mode]);
    }
  }

  if (refreshMs[mode]) void refresh();
  return { refresh, stop() { stopped = true; clearTimeout(timer); } };
}
