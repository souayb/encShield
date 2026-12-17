import { useSyncExternalStore } from "react";
import { getSystemSnapshot } from "./tauri";
import { maxSeverity } from "./network";
import { getRecorderState, NetAlert } from "./recorder";
import { errorMessage } from "./format";

// Flight recorder: samples the whole system every 2 s while recording, on any
// tab, so a slowdown or a suspicious burst of traffic can be replayed later.

export const SAMPLE_MS = 2000;
/** Recording stops by itself after an hour (1800 samples) to bound storage. */
const MAX_SAMPLES = 1800;
const TOP_PROCESSES = 8;

export interface FlightSample {
  t: number;
  cpu: number;
  memory: number;
  cores: number[];
  processes: { pid: number; name: string; cpu: number; memory: number }[];
  connections: { app: string; host: string; port: number; severity: string | null }[];
}

export interface Flight {
  id: string;
  start: number;
  end: number;
  hostName: string | null;
  totalMemory: number;
  coreCount: number;
  samples: FlightSample[];
  /** Network alerts raised while recording. */
  alerts: NetAlert[];
}

export type FlightMeta = Omit<Flight, "samples" | "alerts"> & { sampleCount: number; peakCpu: number; alertCount: number };

interface FlightState {
  recording: Flight | null;
  flights: FlightMeta[];
  error: string | null;
}

// ---- IndexedDB: one store, keyed by id. Recordings can be several MB, more than localStorage allows.

const DB_NAME = "desktop-analyser";
const STORE = "flights";

function db(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE, { keyPath: "id" });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx<T>(mode: IDBTransactionMode, work: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const conn = await db();
  return new Promise((resolve, reject) => {
    const req = work(conn.transaction(STORE, mode).objectStore(STORE));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export function metaOf(f: Flight): FlightMeta {
  const { samples, alerts, ...rest } = f;
  return { ...rest, sampleCount: samples.length, peakCpu: Math.max(0, ...samples.map((s) => s.cpu)), alertCount: alerts.length };
}

export const loadFlight = (id: string) => tx<Flight | undefined>("readonly", (s) => s.get(id));

// ---- store

let state: FlightState = { recording: null, flights: [], error: null };
const listeners = new Set<() => void>();
let timer: number | null = null;

function set(patch: Partial<FlightState>) {
  state = { ...state, ...patch };
  listeners.forEach((l) => l());
}

tx<Flight[]>("readonly", (s) => s.getAll())
  .then((all) => set({ flights: all.map(metaOf).sort((a, b) => b.start - a.start) }))
  .catch((e) => set({ error: `Saved recordings are unavailable: ${errorMessage(e)}` }));

let sampling = false;
async function sample() {
  const rec = state.recording;
  if (!rec || sampling) return;
  sampling = true;
  try {
    const snap = await getSystemSnapshot();
    const net = getRecorderState();
    const coreCount = snap.perCoreUsagePercent.length || 1;
    const s: FlightSample = {
      t: Date.now(),
      cpu: snap.cpuUsagePercent,
      memory: snap.usedMemoryBytes,
      cores: snap.perCoreUsagePercent.map((c) => Math.round(c)),
      processes: [...snap.topProcesses]
        .sort((a, b) => b.cpuUsagePercent - a.cpuUsagePercent || b.memoryBytes - a.memoryBytes)
        .slice(0, TOP_PROCESSES)
        .map((p) => ({ pid: p.pid, name: p.name, cpu: p.cpuUsagePercent / coreCount, memory: p.memoryBytes })),
      connections: [...net.flows.values()]
        .filter((f) => f.liveCount > 0 && f.scope === "public")
        .map((f) => ({ app: f.app, host: f.hostLabel, port: f.remotePort, severity: maxSeverity(f.flags.values()) })),
    };
    if (state.recording !== rec) return; // stopped while sampling
    const next = { ...rec, end: s.t, hostName: snap.hostName, totalMemory: snap.totalMemoryBytes, coreCount, samples: [...rec.samples, s] };
    set({ recording: next, error: null });
    if (next.samples.length >= MAX_SAMPLES) await stopRecording();
  } catch (e) {
    set({ error: errorMessage(e) });
  } finally {
    sampling = false;
  }
}

export function startRecording() {
  if (state.recording) return;
  const now = Date.now();
  set({ recording: { id: `flight-${now}`, start: now, end: now, hostName: null, totalMemory: 0, coreCount: 0, samples: [], alerts: [] }, error: null });
  sample();
  timer = window.setInterval(sample, SAMPLE_MS);
}

export async function stopRecording(): Promise<FlightMeta | null> {
  const rec = state.recording;
  if (!rec) return null;
  if (timer !== null) window.clearInterval(timer);
  timer = null;
  set({ recording: null });
  if (rec.samples.length === 0) return null;
  const flight: Flight = { ...rec, alerts: getRecorderState().alerts.filter((a) => a.at >= rec.start && a.at <= rec.end + SAMPLE_MS) };
  try {
    await tx("readwrite", (s) => s.put(flight));
  } catch (e) {
    set({ error: `Could not save the recording: ${errorMessage(e)}` });
  }
  const meta = metaOf(flight);
  set({ flights: [meta, ...state.flights] });
  return meta;
}

export async function deleteFlight(id: string) {
  await tx("readwrite", (s) => s.delete(id));
  set({ flights: state.flights.filter((f) => f.id !== id) });
}

export function useFlightRecorder(): FlightState {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => state,
  );
}
