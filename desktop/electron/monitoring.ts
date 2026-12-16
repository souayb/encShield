import type { LiveReport, NetworkSnapshot } from "../src/lib/tauri";
import { detection, rustCall } from "../live/rust";

const STALL_MS = 30_000;
const MAX_INCIDENTS = 100;
const NETWORK_BACKLOG = 6;

// These timers belong to Electron's main process. Replacing the web page must
// neither stop detection nor start a second polling loop.
export class DesktopMonitoring {
  private timers: ReturnType<typeof setInterval>[] = [];
  private live?: Promise<LiveReport>;
  private latest?: LiveReport;
  private lastProgress = 0;
  private lastRead = 0;
  private admin?: Promise<unknown>;
  private adminAt = 0;
  private network?: Promise<void>;
  private backlog: NetworkSnapshot[] = [];
  private networkError?: Error;
  private paused = false;
  private generation = 0;

  constructor(
    private readonly call = rustCall,
    private readonly restart = (reason: string) => detection.restartMonitor(reason),
    private readonly windows = process.platform === "win32",
  ) {}

  start() {
    if (this.timers.length) return;
    const schedule = (read: () => Promise<unknown>, interval: number) => {
      // The next renderer request observes the failure. Keep the supervisor alive.
      const tick = () => { void read().catch(() => {}); };
      this.timers.push(setInterval(tick, interval));
      tick();
    };
    schedule(() => this.report(), 1000);
    schedule(() => this.adminReport(), 60_000);
    if (this.windows) schedule(() => this.capture(), 3000);
  }

  stop() {
    this.timers.forEach(clearInterval);
    this.timers = [];
  }

  report() {
    if (this.live) return this.live;
    if (this.latest && Date.now() - this.lastRead < 500) return Promise.resolve(this.latest);
    this.live = this.call("get_live_report", {}).then(data => {
      const report = data as LiveReport;
      const previous = this.latest;
      const now = Date.now();
      if (!previous || report.stats.startedAtMs !== previous.stats.startedAtMs ||
          report.stats.ticks !== previous.stats.ticks) this.lastProgress = now;
      if (report.supported && (!report.running || now - this.lastProgress >= STALL_MS)) {
        const reason = "Live Detection stopped making progress. Restarting its helper.";
        this.restart(reason);
        throw new Error(reason);
      }
      // A replacement helper starts with an empty incident list. Keep incidents
      // caught before the restart even if the UI hasn't collected them yet.
      const incidents = new Map(previous?.incidents.map(item => [item.id, item]));
      for (const item of report.incidents) incidents.set(item.id, item);
      this.latest = { ...report, incidents: [...incidents.values()]
        .sort((a, b) => b.lastAtMs - a.lastAtMs).slice(0, MAX_INCIDENTS) };
      this.lastRead = now;
      return this.latest;
    }).finally(() => { this.live = undefined; });
    return this.live;
  }

  adminReport() {
    // Share the periodic poll with the UI, including requests just after a tick.
    if (!this.admin || Date.now() - this.adminAt >= 5000) {
      this.adminAt = Date.now();
      this.admin = this.call("get_admin_access", { hours: 72 });
    }
    return this.admin;
  }

  setPaused(paused: boolean) {
    if (paused === this.paused) return;
    this.paused = paused;
    this.generation++;
    this.backlog = [];
    this.networkError = undefined;
  }

  async capture() {
    if (this.paused || !this.windows) return;
    if (this.network) return this.network;
    const generation = this.generation;
    this.network = this.call("get_network_snapshot", {}).then(data => {
      if (generation !== this.generation) return;
      this.networkError = undefined;
      this.backlog.push(data as NetworkSnapshot);
      if (this.backlog.length > NETWORK_BACKLOG) this.backlog.shift();
    }).catch(error => {
      if (generation === this.generation) this.networkError = error;
    }).finally(() => { this.network = undefined; });
    return this.network;
  }

  async readNetwork() {
    if (this.paused) return { paused: true, snapshots: [] };
    if (!this.windows) return { paused: false, snapshots: [await this.call("get_network_snapshot", {})] };
    if (!this.backlog.length && this.network) await this.network;
    if (!this.backlog.length && this.networkError) throw this.networkError;
    return { paused: this.paused, snapshots: this.backlog.splice(0) };
  }
}
