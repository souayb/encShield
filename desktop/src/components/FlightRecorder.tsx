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
    <div className="panel">
      <header className="view-header">
        <div>
          <h1>Flight Recorder</h1>
          <p className="muted">
            Records CPU, memory, the busiest processes, open internet connections and alerts every {SAMPLE_MS / 1000}s, whichever tab you're on.
            Replay it later to see what happened during a slowdown or a suspicious burst of traffic. Up to an hour per recording; stored only on this PC.
          </p>
        </div>
        {recording ? (
          <button className="primary danger-button" onClick={stop}>
            ■ Stop recording
          </button>
        ) : (
          <button className="primary" onClick={startRecording}>
            ● Start recording
          </button>
        )}
      </header>

      {(error || loadError) && <div className="error">{error ?? loadError}</div>}
      {recording && (
        <div className="info">
          <span className="rec-dot" aria-hidden /> Recording for {formatClock(Math.round((recording.end - recording.start) / 1000))} ·{" "}
          {recording.samples.length} samples. You can switch tabs; it keeps recording.
        </div>
      )}

      {open && <Replay flight={open} onClose={() => setOpen(null)} />}

      <section className="card">
        <h2>Recordings</h2>
        {flights.length === 0 ? (
          <p className="muted">No recordings yet. Start one before reproducing a problem.</p>
        ) : (
          <table>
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
                <tr key={f.id} className={open?.id === f.id ? "selected" : ""}>
                  <td>{new Date(f.start).toLocaleString()}</td>
                  <td>{formatClock(Math.round((f.end - f.start) / 1000))}</td>
                  <td>{f.peakCpu.toFixed(0)}%</td>
                  <td>{f.alertCount ? <span className="badge sev-medium">{f.alertCount}</span> : <span className="muted">0</span>}</td>
                  <td className="row-actions nowrap">
                    <button className="link" onClick={() => show(f.id)}>
                      Replay
                    </button>
                    <button className="link danger" onClick={() => remove(f.id)}>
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
    <section className="card replay">
      <div className="card-header wrap">
        <h2>
          Replay · {new Date(flight.start).toLocaleString()}
          {flight.hostName ? ` · ${flight.hostName}` : ""}
        </h2>
        <div className="button-row">
          <button onClick={() => download(`${flight.id}.json`, JSON.stringify(flight))}>Export JSON</button>
          <button className="link" onClick={onClose}>
            Close
          </button>
        </div>
      </div>

      <div className="replay-controls">
        <button onClick={() => (pos >= last ? (setPos(0), setPlaying(true)) : setPlaying((p) => !p))} aria-label={playing ? "Pause" : "Play"}>
          {playing ? "❚❚ Pause" : "▶ Play"}
        </button>
        <select value={speed} onChange={(e) => setSpeed(Number(e.target.value))} aria-label="Playback speed">
          {SPEEDS.map((x) => (
            <option key={x} value={x}>
              {x}×
            </option>
          ))}
        </select>
        <input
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
        <span className="muted small nowrap">
          {new Date(s.t).toLocaleTimeString()} · {formatClock(Math.round((s.t - flight.start) / 1000))} / {formatClock(Math.round((flight.end - flight.start) / 1000))}
        </span>
      </div>

      <div className="chart-pair">
        <div>
          <div className="card-header">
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
          <div className="card-header">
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

      <div className="chart-pair">
        <div>
          <h3>Busiest processes at this moment</h3>
          <table>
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
                  <td className="muted">{p.pid}</td>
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
            <p className="muted small">None open at this moment (or the network recorder hadn't sampled yet).</p>
          ) : (
            <div className="table-scroll replay-connections">
              <table>
                <tbody>
                  {s.connections.map((c, i) => (
                    <tr key={`${c.app}|${c.host}|${c.port}|${i}`}>
                      <td>{c.app}</td>
                      <td className="ellipsis">{c.host}</td>
                      <td className="muted small">{c.port}</td>
                      <td>{c.severity && c.severity !== "info" && <span className={`badge sev-${c.severity}`}>{c.severity === "high" ? "High risk" : "Worth a look"}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {alertsSoFar.length > 0 && (
            <>
              <h3>Alerts so far</h3>
              <ul className="alert-list">
                {alertsSoFar.map((a) => (
                  <li key={a.id}>
                    <span className={`badge sev-${a.severity}`}>{a.severity === "high" ? "High risk" : a.severity === "medium" ? "Worth a look" : "New"}</span>
                    <span className="muted small nowrap">{new Date(a.at).toLocaleTimeString()}</span>
                    <span className="alert-text">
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
