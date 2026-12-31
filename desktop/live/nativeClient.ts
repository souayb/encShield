import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface } from "node:readline";

type Worker = ChildProcessWithoutNullStreams;
type Pending = {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
};

// The Rust helper spawns one thread per request. Limit actual outstanding work,
// including commands whose caller has already stopped waiting for a reply.
export class NativeClient {
  private child?: Worker;
  private nextId = 1;
  private pending = new Map<number, Pending>();
  private reads = new Map<string, Promise<unknown>>();
  private retryAt = 0;
  private failures = 0;
  private failure = "";

  constructor(
    private launch: () => Worker,
    private readonly options: { limit: number; readOnly: boolean; timeoutMs: number; disposable?: boolean },
  ) {}

  private backoff(reason: string) {
    this.failure = reason;
    this.retryAt = Date.now() + Math.min(60_000, 1000 * 2 ** Math.min(this.failures++, 6));
  }

  private disconnect(proc: Worker, reason: string) {
    if (proc !== this.child) return;
    this.child = undefined;
    this.backoff(reason);
    this.reads.clear();
    for (const request of this.pending.values()) {
      clearTimeout(request.timer);
      request.reject(new Error(reason));
    }
    this.pending.clear();
    proc.stdin.end();
    if ((this.options.readOnly || this.options.disposable) && proc.pid && proc.exitCode === null && !proc.killed) proc.kill();
  }

  restartMonitor(reason: string) {
    if ((this.options.readOnly || this.options.disposable) && this.child) this.disconnect(this.child, reason);
  }

  owns(pid: number) {
    return this.child?.pid === pid;
  }

  private connect(): Worker {
    if (this.child) return this.child;
    if (Date.now() < this.retryAt) throw new Error(this.failure);
    let proc: Worker;
    try {
      proc = this.launch();
    } catch (error) {
      this.backoff(String(error));
      throw error;
    }
    this.child = proc;
    let stderr = "";
    proc.stderr.on("data", chunk => { stderr = (stderr + chunk).slice(-4000); });
    const fail = (error: Error) => this.disconnect(proc, error.message);
    proc.on("error", fail);
    proc.stdin.on("error", fail);
    proc.stdout.on("error", fail);
    proc.on("exit", code => this.disconnect(proc, `Native helper exited (${code}). ${stderr.trim()}`));
    const output = createInterface({ input: proc.stdout });
    output.on("error", fail);
    output.on("line", line => {
      if (proc !== this.child) return;
      let reply;
      try { reply = JSON.parse(line); } catch { return; }
      const request = this.pending.get(reply?.id);
      if (!request) return;
      this.failures = 0;
      clearTimeout(request.timer);
      this.pending.delete(reply.id);
      if (reply.error !== undefined) request.reject(new Error(reply.error));
      else request.resolve(reply.data ?? null);
    });
    return proc;
  }

  call(command: string, args: unknown, timeoutMs = this.options.timeoutMs): Promise<unknown> {
    const key = this.options.readOnly ? JSON.stringify([command, args]) : undefined;
    const shared = key && this.reads.get(key);
    if (shared) return shared;
    if (this.pending.size >= this.options.limit) return Promise.reject(new Error("Native helper is busy. Try again later."));
    const id = this.nextId++;
    const result = new Promise<unknown>((resolve, reject) => {
      const line = JSON.stringify({ id, command, args }) + "\n";
      const proc = this.connect();
      const timer = setTimeout(() => {
        const reason = `Native request timed out (${command}).`;
        if (this.options.readOnly || this.options.disposable) this.disconnect(proc, reason);
        // No automatic retries or forced termination of a potentially mutating operation.
        else reject(new Error(reason + " The operation may still be running. Check its result before retrying."));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        proc.stdin.write(line, error => { if (error) this.disconnect(proc, error.message); });
      } catch (error) {
        this.disconnect(proc, String(error));
      }
    });
    if (key) {
      this.reads.set(key, result);
      const release = () => { if (this.reads.get(key) === result) this.reads.delete(key); };
      result.then(release, release);
    }
    return result;
  }
}
