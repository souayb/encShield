// Benchmark kernels, run in a Web Worker so the window stays responsive.
// Each runs for a fixed time and reports throughput.

export type BenchKind = "cpu" | "memory";
export interface BenchRequest {
  kind: BenchKind;
  ms: number;
}
/** cpu: million operations per second. memory: gigabytes copied per second. */
export interface BenchResult {
  kind: BenchKind;
  value: number;
}

/** Integer hashing plus floating-point math, the mix most desktop code does. Returns iterations/s. */
function cpu(ms: number): number {
  let x = 0x9e3779b9 | 0;
  let f = 1.0001;
  let iterations = 0;
  const end = performance.now() + ms;
  while (performance.now() < end) {
    for (let i = 0; i < 100_000; i++) {
      x ^= x << 13;
      x ^= x >>> 17;
      x ^= x << 5;
      x = Math.imul(x, 0x5bd1e995);
      f = Math.sqrt(f * 1.000001 + (x & 0xff)) + 0.5;
    }
    iterations += 100_000;
  }
  // Keeps the optimizer from deleting the loop.
  if (x === 42 && f === 42) postMessage({ kind: "cpu", value: -1 });
  return iterations / (ms / 1000);
}

/** Copies a 64 MB buffer back and forth (well beyond CPU caches). Returns bytes/s. */
function memory(ms: number): number {
  const a = new Float64Array(8 * 1024 * 1024);
  const b = new Float64Array(a.length);
  a.fill(1.5);
  let copied = 0;
  const start = performance.now();
  const end = start + ms;
  while (performance.now() < end) {
    b.set(a);
    a.set(b);
    copied += 2 * a.byteLength;
  }
  return copied / ((performance.now() - start) / 1000);
}

self.onmessage = (e: MessageEvent<BenchRequest>) => {
  const { kind, ms } = e.data;
  const value = kind === "cpu" ? cpu(ms) / 1e6 : memory(ms) / 1e9;
  postMessage({ kind, value } satisfies BenchResult);
};
