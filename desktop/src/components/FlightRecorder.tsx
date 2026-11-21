import { sevBadge } from "../lib/ui";
import { useEffect, useState } from "react";
import { confirmAction } from "../lib/tauri";
import { errorMessage, formatBytes, formatClock } from "../lib/format";
import { deleteFlight, Flight, loadFlight, SAMPLE_MS, startRecording, stopRecording, useFlightRecorder } from "../lib/flight";
import LineChart from "./LineChart";

const SPEEDS = [1, 4, 16];

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export default function FlightRecorder() {
  const { recording, flights, error } = useFlightRecorder();
  const [open, setOpen] = useState<Flight | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  async function show(id: string) {
    setLoadError(null);
    try {
      const f = await loadFlight(id);
      if (f) setOpen(f);
      else setLoadError("That recording no longer exists.");
    } catch (e) {
      setLoadError(errorMessage(e));
    }
  }

  async function remove(id: string) {
    if (!(await confirmAction("Delete this recording? It can't be undone.", "Delete recording"))) return;
    await deleteFlight(id);
    if (open?.id === id) setOpen(null);
  }

  async function stop() {
    const meta = await stopRecording();
    if (meta) show(meta.id);
  }

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1>Flight Recorder</h1>
          <p className="text-base-content/60">
            Records CPU, memory, the busiest processes, open internet connections and alerts every {SAMPLE_MS / 1000}s, whichever tab you're on.
            Replay it later to see what happened during a slowdown or a suspicious burst of traffic. Up to an hour per recording; stored only on this PC.
          </p>
        </div>
        {recording ? (
          <button className="btn btn-error btn-sm" onClick={stop}>
            ■ Stop recording
          </button>
        ) : (
          <button className="btn btn-primary btn-sm" onClick={startRecording}>
            ● Start recording
          </button>
        )}
      </header>

      {(error || loadError) && <div className="alert alert-error alert-soft">{error ?? loadError}</div>}
      {recording && (
        <div className="alert alert-info alert-soft">
          <span className="rec-dot" aria-hidden /> Recording for {formatClock(Math.round((recording.end - recording.start) / 1000))} ·{" "}
          {recording.samples.length} samples. You can switch tabs; it keeps recording.
        </div>
      )}

      {open && <Replay flight={open} onClose={() => setOpen(null)} />}

      <section className="card card-border bg-base-100 p-4 gap-3">
        <h2>Recordings</h2>
        {flights.length === 0 ? (
          <p className="text-base-content/60">No recordings yet. Start one before reproducing a problem.</p>
        ) : (
          <table className="table table-sm">
            <thead>
              <tr>
                <th>Started</th>
                <th>Length</th>
                <th>Peak CPU</th>
                <th>Alerts</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {flights.map((f) => (
                <tr key={f.id} className={open?.id === f.id ? "bg-base-200" : ""}>
                  <td>{new Date(f.start).toLocaleString()}</td>
                  <td>{formatClock(Math.round((f.end - f.start) / 1000))}</td>
                  <td>{f.peakCpu.toFixed(0)}%</td>
                  <td>{f.alertCount ? <span className="badge badge-sm badge-soft badge-warning">{f.alertCount}</span> : <span className="text-base-content/60">0</span>}</td>
                  <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                    <button className="link link-primary" onClick={() => show(f.id)}>
                      Replay
                    </button>
                    <button className="link link-primary text-error" onClick={() => remove(f.id)}>
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

function Replay({ flight, onClose }: { flight: Flight; onClose: () => void }) {
  const last = flight.samples.length - 1;
  const [pos, setPos] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(4);

  useEffect(() => {
    setPos(0);
    setPlaying(false);
  }, [flight.id]);

  useEffect(() => {
    if (!playing) return;
    const timer = window.setInterval(() => setPos((p) => (p >= last ? p : p + 1)), SAMPLE_MS / speed);
    return () => window.clearInterval(timer);
  }, [playing, speed, last]);

  useEffect(() => {
    if (pos >= last) setPlaying(false);
  }, [pos, last]);

  const s = flight.samples[pos];
  const alertsSoFar = flight.alerts.filter((a) => a.at <= s.t);

  return (
    <section className="card card-border bg-base-100 p-4 gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2>
          Replay · {new Date(flight.start).toLocaleString()}
          {flight.hostName ? ` · ${flight.hostName}` : ""}
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn btn-sm" onClick={() => download(`${flight.id}.json`, JSON.stringify(flight))}>Export JSON</button>
          <button className="link link-primary" onClick={onClose}>
            Close
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <button className="btn btn-sm" onClick={() => (pos >= last ? (setPos(0), setPlaying(true)) : setPlaying((p) => !p))} aria-label={playing ? "Pause" : "Play"}>
          {playing ? "❚❚ Pause" : "▶ Play"}
        </button>
        <select className="select select-sm w-auto" value={speed} onChange={(e) => setSpeed(Number(e.target.value))} aria-label="Playback speed">
          {SPEEDS.map((x) => (
            <option key={x} value={x}>
              {x}×
            </option>
          ))}
        </select>
        <input className="range range-xs range-primary min-w-48 flex-1"
          type="range"
          min={0}
          max={last}
          value={pos}
          onChange={(e) => {
            setPlaying(false);
            setPos(Number(e.target.value));
          }}
          aria-label="Position in recording"
        />
        <span className="text-base-content/60 text-xs whitespace-nowrap">
          {new Date(s.t).toLocaleTimeString()} · {formatClock(Math.round((s.t - flight.start) / 1000))} / {formatClock(Math.round((flight.end - flight.start) / 1000))}
        </span>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong>CPU {s.cpu.toFixed(0)}%</strong>
          </div>
          <LineChart
            label="CPU over the recording"
            values={flight.samples.map((x) => x.cpu)}
            max={100}
            capacity={Math.max(2, flight.samples.length)}
            intervalMs={SAMPLE_MS}
            format={(v) => `${v.toFixed(1)}%`}
            marker={pos}
            height={100}
          />
        </div>
        <div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong>Memory {formatBytes(s.memory)}</strong>
          </div>
          <LineChart
            label="Memory over the recording"
            values={flight.samples.map((x) => x.memory)}
            max={flight.totalMemory || Math.max(...flight.samples.map((x) => x.memory))}
            capacity={Math.max(2, flight.samples.length)}
            intervalMs={SAMPLE_MS}
            format={formatBytes}
            marker={pos}
            height={100}
            color="#a78bfa"
          />
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div>
          <h3>Busiest processes at this moment</h3>
          <table className="table table-sm">
            <thead>
              <tr>
                <th>Name</th>
                <th>PID</th>
                <th>CPU</th>
                <th>Memory</th>
              </tr>
            </thead>
            <tbody>
              {s.processes.map((p) => (
                <tr key={p.pid}>
                  <td>{p.name}</td>
                  <td className="text-base-content/60">{p.pid}</td>
                  <td>{p.cpu.toFixed(1)}%</td>
                  <td>{formatBytes(p.memory)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div>
          <h3>Open internet connections ({s.connections.length})</h3>
          {s.connections.length === 0 ? (
            <p className="text-base-content/60 text-xs">None open at this moment (or the network recorder hadn't sampled yet).</p>
          ) : (
            <div className="max-h-96 overflow-auto">
              <table className="table table-sm">
                <tbody>
                  {s.connections.map((c, i) => (
                    <tr key={`${c.app}|${c.host}|${c.port}|${i}`}>
                      <td>{c.app}</td>
                      <td className="truncate">{c.host}</td>
                      <td className="text-base-content/60 text-xs">{c.port}</td>
                      <td>{c.severity && c.severity !== "info" && <span className={sevBadge(c.severity)}>{c.severity === "high" ? "High risk" : "Worth a look"}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {alertsSoFar.length > 0 && (
            <>
              <h3>Alerts so far</h3>
              <ul className="list">
                {alertsSoFar.map((a) => (
                  <li key={a.id} className="list-row items-center">
                    <span className={sevBadge(a.severity)}>{a.severity === "high" ? "High risk" : a.severity === "medium" ? "Worth a look" : "New"}</span>
                    <span className="text-base-content/60 text-xs whitespace-nowrap">{new Date(a.at).toLocaleTimeString()}</span>
                    <span className="min-w-0 text-sm">
                      <strong>{a.app}</strong> → {a.host}: {a.message}
                    </span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      </div>
    </section>
  );
}
