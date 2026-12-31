import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useState } from "react";
import type { BenchKind, BenchResult } from "../lib/bench.worker";

const HISTORY_KEY = "desktop-analyser:benchmarks";
const MAX_RUNS = 50;
const TEST_MS = 4000;

const TESTS = [
  { id: "single", label: "Single-core", unit: "M ops/s", note: "everyday responsiveness" },
  { id: "multi", label: "Multi-core", unit: "M ops/s", note: "builds, exports, compression" },
  { id: "memory", label: "Memory bandwidth", unit: "GB/s", note: "64 MB copies, past the caches" },
] as const;
type TestId = (typeof TESTS)[number]["id"];
type Results = Record<TestId, number>;

interface Run {
  at: number;
  results: Results;
  score: number;
}

/** Results that score 1000: measured in this app on an AMD Ryzen 7 250 laptop (8 cores, 16 threads) on AC power. */
const REFERENCE: Results = { single: 85, multi: 1000, memory: 17 };

/** Geometric mean of each test against the reference, so no single test dominates. */
export function scoreOf(r: Results): number {
  const ratios = TESTS.map((t) => r[t.id] / REFERENCE[t.id]);
  return Math.round(1000 * Math.exp(ratios.reduce((sum, x) => sum + Math.log(x), 0) / ratios.length));
}

function loadRuns(): Run[] {
  try {
    return JSON.parse(localStorage.getItem(HISTORY_KEY) ?? "[]") as Run[];
  } catch {
    return [];
  }
}

function runInWorkers(kind: BenchKind, workers: number): Promise<number> {
  return Promise.all(
    Array.from(
      { length: workers },
      () =>
        new Promise<number>((resolve, reject) => {
          const w = new Worker(new URL("../lib/bench.worker.ts", import.meta.url), { type: "module" });
          w.onmessage = (e: MessageEvent<BenchResult>) => {
            w.terminate();
            resolve(e.data.value);
          };
          w.onerror = (e) => {
            w.terminate();
            reject(new Error(e.message || "Benchmark worker failed"));
          };
          w.postMessage({ kind, ms: TEST_MS });
        }),
    ),
  ).then((values) => values.reduce((a, b) => a + b, 0));
}

const fmt = (v: number) => (v >= 100 ? v.toFixed(0) : v.toFixed(1));

export default function Benchmarks() {
  const { language, t: ui } = useLanguage();
  const [runs, setRuns] = useState<Run[]>(loadRuns);
  const [running, setRunning] = useState<TestId | null>(null);
  const [partial, setPartial] = useState<Partial<Results>>({});
  const [error, setError] = useState<string | null>(null);
  const threads = navigator.hardwareConcurrency || 4;
  const best = runs.reduce<Run | null>((b, r) => (!b || r.score > b.score ? r : b), null);
  const latest = runs[0] ?? null;

  async function start() {
    setError(null);
    setPartial({});
    const results = {} as Results;
    try {
      for (const t of TESTS) {
        setRunning(t.id);
        results[t.id] = t.id === "single" ? await runInWorkers("cpu", 1) : t.id === "multi" ? await runInWorkers("cpu", threads) : await runInWorkers("memory", 1);
        setPartial({ ...results });
      }
      const run: Run = { at: Date.now(), results, score: scoreOf(results) };
      const next = [run, ...runs].slice(0, MAX_RUNS);
      setRuns(next);
      try {
        localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
      } catch {
        // History just won't persist.
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(null);
    }
  }

  function clearHistory() {
    setRuns([]);
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      // nothing stored
    }
  }

  const shown: Partial<Results> = running ? partial : (latest?.results ?? {});

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1><Text message="Benchmarks" /></h1>
          <p className="text-base-content/60">
            <Text message="Tests take about {seconds} seconds in total. Close heavy apps and plug in first. Results drop on battery or when the PC is hot." values={{ seconds: Math.round((TESTS.length * TEST_MS) / 1000) }} />
          </p>
        </div>
        <button className="btn btn-primary btn-sm" onClick={start} disabled={running !== null}>
          {running ? ui("Running {test}…", { test: ui(TESTS.find((test) => test.id === running)?.label ?? "Benchmarks") }) : latest ? ui("Run again") : ui("Start benchmark")}
        </button>
      </header>

      {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}

      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <div className="stat">
          <span className="stat-title"><Text message="Score" /></span>
          <span className="stat-value text-2xl">{running ? "…" : latest ? latest.score : "–"}</span>
          <span className="stat-desc">{best ? `best ${best.score} · 1000 = Ryzen 7 250 laptop` : ui("1000 = Ryzen 7 250 laptop")}</span>
        </div>
        {TESTS.map((t) => {
          const v = shown[t.id];
          const bestV = best?.results[t.id];
          return (
            <div key={t.id} className="stat">
              <span className="stat-title">{ui(t.label)}</span>
              <span className="stat-value text-2xl">{running === t.id ? "…" : v === undefined ? "–" : `${fmt(v)} ${t.unit}`}</span>
              <span className="stat-desc">{t.id === "multi" ? `${threads} threads · ${ui(t.note)}` : ui(t.note)}</span>
              {v !== undefined && bestV !== undefined && (
                <progress
                  className="progress progress-primary mt-2 h-1.5 w-full"
                  title={`${Math.round((v / bestV) * 100)}% of your best`}
                  value={Math.min(100, (v / bestV) * 100)}
                  max={100}
                />
              )}
            </div>
          );
        })}
      </div>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="History" /></h2>
          {runs.length > 0 && (
            <button className="link link-primary" onClick={clearHistory} disabled={running !== null}>
              <Text message="Clear history" />
            </button>
          )}
        </div>
        {runs.length === 0 ? (
          <p className="text-base-content/60"><Text message="Benchmark runs will appear here as they complete." /></p>
        ) : (
          <table className="table table-sm">
            <thead>
              <tr>
                <th><Text message="When" /></th>
                <th><Text message="Score" /></th>
                {TESTS.map((t) => (
                  <th key={t.id}>
                    {t.label} <span className="text-base-content/60 text-xs">{t.unit}</span>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => (
                <tr key={r.at}>
                  <td className="text-base-content/60 text-xs whitespace-nowrap">{new Date(r.at).toLocaleString(language)}</td>
                  <td>
                    <strong>{r.score}</strong>
                    {r === best && runs.length > 1 && <span className="badge badge-sm badge-soft badge-success"><Text message="Best" /></span>}
                  </td>
                  {TESTS.map((t) => (
                    <td key={t.id}>{fmt(r.results[t.id])}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="text-base-content/60 text-xs">
          <Text message="The tests run inside EncShield's JavaScript engine, so scores compare this PC over time, or against other PCs running EncShield. They aren't comparable with native benchmarks." />
        </p>
      </section>
    </div>
  );
}
