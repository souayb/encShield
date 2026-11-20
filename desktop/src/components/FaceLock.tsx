import { useCallback, useEffect, useState } from "react";
import { confirmAction, faceLock, FaceLockEvent, FaceLockQuality, FaceLockStatus, faceLockUpdate, pickFile, pickFolder } from "../lib/tauri";
import { errorMessage, hostOs } from "../lib/format";

const MAC = hostOs === "macos";
const DEVICE = MAC ? "Mac" : "PC";
const DEFAULT_FOLDER = MAC ? "~/FaceLock" : "%USERPROFILE%\\FaceLock";
import LineChart from "./LineChart";

const POLL_MS = 20_000;
const FOLDER_KEY = "facelock.folder";
/** The facelock.py VERSION this page was written for; an older install lacks commands the page uses. */
const NEEDS_VERSION = 3;

const STATE: Record<FaceLockStatus["state"], { label: string; badge: string }> = {
  watching: { label: "Watching", badge: "pass" },
  paused: { label: "Paused", badge: "warn" },
  trusted: { label: "Not locking (you signed in twice)", badge: "warn" },
  locked: { label: `${DEVICE} locked`, badge: "sev-info" },
  stopped: { label: "Not running", badge: "fail" },
};

const pct = (v: number) => `${(v * 100).toFixed(v > 0 && v < 0.1 ? 1 : 0)}%`;

function loadFolder(): string {
  try {
    return localStorage.getItem(FOLDER_KEY) ?? "";
  } catch {
    return "";
  }
}

export default function FaceLock({ active }: { active: boolean }) {
  const [folder, setFolder] = useState(loadFolder);
  const [folderDraft, setFolderDraft] = useState(folder);
  const [status, setStatus] = useState<FaceLockStatus | null>(null);
  const [events, setEvents] = useState<FaceLockEvent[]>([]);
  const [quality, setQuality] = useState<FaceLockQuality[]>([]);
  const [photos, setPhotos] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [newPerson, setNewPerson] = useState("");
  const [modelPath, setModelPath] = useState("");
  const [modelName, setModelName] = useState("");
  const [threshold, setThreshold] = useState("");
  const [renaming, setRenaming] = useState<{ from: string; to: string } | null>(null);
  const [cameras, setCameras] = useState<{ index: number; size: string | null }[] | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [s, e, q] = await Promise.all([
        faceLock<FaceLockStatus>(folder, ["status"]),
        faceLock<{ events: FaceLockEvent[] }>(folder, ["events"]),
        faceLock<{ models: FaceLockQuality[] }>(folder, ["evaluate"]),
      ]);
      setStatus(s);
      setEvents(e.events);
      setQuality(q.models);
      setError(null);
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [folder]);

  useEffect(() => {
    if (!active) return;
    refresh();
    const timer = window.setInterval(refresh, POLL_MS);
    return () => window.clearInterval(timer);
  }, [active, refresh]);

  /** Runs one FaceLock command, then re-reads everything. */
  async function act(label: string, args: string[], done?: string) {
    setBusy(label);
    setNote(null);
    let failure: string | null = null;
    try {
      await faceLock(folder, args);
      if (done) setNote(done);
    } catch (err) {
      failure = errorMessage(err);
    }
    await refresh();
    // After the refresh, which clears the error when it succeeds.
    if (failure) setError(failure);
    setBusy(null);
  }

  function useFolder(next: string) {
    try {
      localStorage.setItem(FOLDER_KEY, next);
    } catch {
      // The folder then only lasts until the app closes.
    }
    setStatus(null);
    setFolder(next);
    setFolderDraft(next);
  }

  /** Copies the bundled FaceLock into the folder and runs its installer (packages, face models, start at sign-in). */
  async function install(ask: boolean) {
    const where = status?.home ?? (folder || `your FaceLock folder (${DEFAULT_FOLDER})`);
    const question = `Install this app's FaceLock into ${where}?\n\nIt installs the Python packages (opencv, numpy), downloads the two face models (about 40 MB) and, once somebody is enrolled, starts FaceLock at sign-in. Enrolled faces and settings are kept; the previous facelock.py is saved as facelock.py.bak.`;
    if (ask && !(await confirmAction(question, "FaceLock"))) return;
    setBusy("Installing FaceLock (Python packages, face models, start at sign-in). This can take a few minutes…");
    setNote(null);
    let failure: string | null = null;
    try {
      const output = await faceLockUpdate(folder);
      // Load the new code. Fails harmlessly while nobody is enrolled: there is no monitor to restart yet.
      await faceLock(folder, ["restart"]).catch(() => undefined);
      setNote(output.split(/\r?\n/).filter(Boolean).pop()?.replace(/^WARNING: /, "") ?? "FaceLock installed.");
    } catch (err) {
      failure = errorMessage(err);
    }
    await refresh();
    if (failure) setError(failure);
    setBusy(null);
  }

  /** Restarts the monitor; if FaceLock isn't set to start at sign-in yet, the installer sets that up and starts it. */
  async function start() {
    setBusy("Starting the monitor…");
    try {
      await faceLock(folder, ["restart"]);
    } catch {
      return install(false);
    }
    await refresh();
    setBusy(null);
  }

  async function findCameras() {
    setBusy("Checking cameras (FaceLock lets go of its camera for a moment)…");
    try {
      setCameras((await faceLock<{ cameras: { index: number; size: string | null }[] }>(folder, ["cameras"])).cameras);
    } catch (err) {
      setError(errorMessage(err));
    }
    setBusy(null);
  }

  async function rename() {
    if (!renaming) return;
    await act("Renaming…", ["person-rename", renaming.from, renaming.to.trim()]);
    setRenaming(null);
  }

  async function showPhoto(id: string) {
    try {
      const r = await faceLock<{ jpeg_base64: string }>(folder, ["photo", id]);
      setPhotos((p) => ({ ...p, [id]: `data:image/jpeg;base64,${r.jpeg_base64}` }));
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  const enroll = (name: string, add: boolean) =>
    act(`A camera window is open: ${name}, look at the camera and slowly turn your head a little (Q cancels)…`, ["enroll", "--person", name, ...(add ? ["--add"] : [])], `Saved ${name}'s face samples.`);

  async function removePerson(name: string) {
    if (await confirmAction(`Remove ${name}? FaceLock will lock the ${DEVICE} when it sees them.`, "FaceLock")) act("Removing…", ["person-remove", name]);
  }

  async function addModel() {
    await act("Loading the model and computing everyone's samples with it…", ["model-add", modelPath.trim(), "--name", modelName.trim()], `Added ${modelName.trim()}.`);
    setModelPath("");
    setModelName("");
  }

  const header = (
    <header className="view-header">
      <div>
        <h1>FaceLock</h1>
        <p className="muted">Locks this {DEVICE} when the webcam sees a face that isn't an allowed person. Faces, photos and models never leave this {DEVICE}.</p>
      </div>
      {status && (
        <div className="button-row">
          <span className={`badge ${STATE[status.state].badge}`}>{STATE[status.state].label}</span>
          {status.running && (
            <button onClick={() => act(status.paused ? "Resuming…" : "Pausing…", [status.paused ? "resume" : "pause"])} disabled={!!busy}>
              {status.paused ? "Resume" : "Pause"}
            </button>
          )}
          <button onClick={start} disabled={!!busy || status.people.length === 0} title={status.people.length === 0 ? "Add yourself under Allowed people first" : undefined}>
            {status.running ? "Restart" : "Start"}
          </button>
        </div>
      )}
    </header>
  );

  const folderCard = (
    <section className="card">
      <div className="card-header wrap">
        <h2>FaceLock folder</h2>
        <button onClick={() => install(true)} disabled={!!busy}>
          {error?.startsWith("MISSING") ? "Install FaceLock here" : "Update FaceLock"}
        </button>
      </div>
      <div className="button-row">
        <input type="text" className="grow" value={folderDraft} onChange={(e) => setFolderDraft(e.target.value)} placeholder={DEFAULT_FOLDER} aria-label="FaceLock folder" />
        <button onClick={async () => setFolderDraft((await pickFolder()) ?? folderDraft)}>Browse…</button>
        <button className="primary" onClick={() => useFolder(folderDraft.trim())} disabled={folderDraft.trim() === folder}>
          Use this folder
        </button>
      </div>
      <p className="muted small">
        {status ? `Using ${status.home}. ` : ""}Installing or updating copies the FaceLock version this page needs and runs its installer: Python packages, the two face models and start at
        sign-in.{" "}
        {MAC ? (
          <>
            It needs Python 3.9 or later (<code>xcode-select --install</code> or <code>brew install python</code>) and sets up its own environment in the folder. The first time
            FaceLock starts, macOS asks whether Python may use the camera. On a Mac, pause it from this page; the Windows pause hotkey isn't available.
          </>
        ) : (
          <>
            It needs Python 3.12 (<code>winget install Python.Python.3.12 --scope user</code>).
          </>
        )}
      </p>
    </section>
  );

  if (!status) {
    return (
      <div className="panel">
        {header}
        {busy && <div className="info">{busy}</div>}
        {note && <div className="info">{note}</div>}
        {error ? <div className="error">{error.replace(/^(MISSING|OUTDATED): /, "")}</div> : <div className="info">Reading FaceLock…</div>}
        {error && folderCard}
      </div>
    );
  }

  const nobody = status.people.length === 0;

  const names = status.people.map((p) => p.name);
  const toReview = events.filter((e) => !e.label);
  const reviewed = events.filter((e) => e.label).slice(0, 10);
  const activeQuality = quality.find((q) => q.id === status.model);

  return (
    <div className="panel">
      {header}
      {busy && <div className="info">{busy}</div>}
      {note && <div className="info">{note}</div>}
      {error && <div className="error">{error}</div>}
      {status.version < NEEDS_VERSION && !busy && (
        <div className="error">
          The FaceLock in this folder is older than this page, so some buttons (cameras, rename) won't work.{" "}
          <button className="link" onClick={() => install(true)}>
            Update FaceLock
          </button>
        </div>
      )}
      {nobody && !busy && <div className="info">Nobody is enrolled yet. Add yourself under Allowed people, then press Start.</div>}

      <div className="stat-grid four">
        <div className={`stat card ${status.locks.false_week > 0 ? "stat-alert" : ""}`}>
          <span className="stat-label">False locks, 7 days</span>
          <span className="stat-value">
            {status.locks.false_week} <span className="muted small">of {status.locks.week} locks</span>
          </span>
          <span className="muted small">an allowed person was locked out (marked by you, or signed back in within 30 s)</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Locks to review</span>
          <span className="stat-value">{status.locks.to_review}</span>
          <span className="muted small">say who it was below: that is how FaceLock improves</span>
        </div>
        <div className="stat card">
          <span className="stat-label">Your typical match</span>
          <span className="stat-value">{status.score.typical?.toFixed(2) ?? "–"}</span>
          <span className="muted small">
            {status.score.checks ? `lowest ${status.score.lowest?.toFixed(2)} in ${status.score.checks.toLocaleString()} checks · ` : "no checks recorded yet · "}
            locks below {status.threshold.toFixed(2)}
          </span>
        </div>
        <div className="stat card">
          <span className="stat-label">Model in use</span>
          <span className="stat-value">{status.model}</span>
          <span className="muted small">
            {status.people.length} allowed {status.people.length === 1 ? "person" : "people"} · {status.models.find((m) => m.active)?.samples ?? 0} face samples
          </span>
        </div>
      </div>

      {status.hours.length > 1 && (
        <section className="card">
          <div className="card-header">
            <h2>Match score of the person in view, per hour</h2>
            <span className="muted small">a face is treated as a stranger below {status.threshold.toFixed(2)}</span>
          </div>
          <LineChart values={status.hours.map((h) => h.average)} max={1} capacity={48} intervalMs={3_600_000} format={(v) => v.toFixed(2)} label="Average match score" />
        </section>
      )}

      <section className="card">
        <div className="card-header wrap">
          <h2>Review locks</h2>
          <span className="muted small">
            {status.keep_lock_photos ? `Photos are deleted after ${status.photo_days} days, or as soon as you answer.` : "Photos are off: you review from the time and score only."}
          </span>
        </div>
        {toReview.length === 0 ? (
          <div className="info">Nothing to review.</div>
        ) : (
          <div className="table-scroll short">
            <table>
              <thead>
                <tr>
                  <th>When</th>
                  <th>Face</th>
                  <th>Why it locked</th>
                  <th>Signed back in</th>
                  <th>Who was it?</th>
                </tr>
              </thead>
              <tbody>
                {toReview.map((e) => (
                  <tr key={e.id}>
                    <td className="nowrap">{new Date(e.time * 1000).toLocaleString()}</td>
                    <td>
                      {photos[e.id] ? (
                        <img className="face-photo" src={photos[e.id]} alt="Face that triggered this lock" />
                      ) : e.has_photo ? (
                        <button className="link" onClick={() => showPhoto(e.id)}>
                          Show photo
                        </button>
                      ) : (
                        <span className="muted small">no photo</span>
                      )}
                    </td>
                    <td>{e.kind === "clear" ? `Match ${e.score?.toFixed(2)} with ${e.model}` : "A face that couldn't be checked (covered or turned away)"}</td>
                    <td className="muted">{e.signin_after === null ? "–" : `after ${e.signin_after.toFixed(0)} s`}</td>
                    <td className="row-actions nowrap">
                      {names.map((n) => (
                        <button key={n} className="link" disabled={!!busy} onClick={() => act("Saving…", ["label", e.id, "--person", n], e.kind === "clear" && e.can_teach ? `Added that face to ${n}'s samples.` : undefined)}>
                          {n}
                        </button>
                      ))}
                      <button className="link danger" disabled={!!busy} onClick={() => act("Saving…", ["label", e.id, "--stranger"])}>
                        A stranger
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {reviewed.length > 0 && (
          <p className="muted small">
            Reviewed: {reviewed.map((e) => `${new Date(e.time * 1000).toLocaleDateString()} ${e.label === "stranger" ? "stranger" : e.label}`).join(" · ")}
          </p>
        )}
      </section>

      <section className="card">
        <div className="card-header">
          <h2>Allowed people</h2>
        </div>
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Face samples ({status.model})</th>
              <th>Kept face crops</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {status.people.map((p) => (
              <tr key={p.name}>
                <td>
                  {renaming?.from === p.name ? (
                    <input type="text" value={renaming.to} onChange={(e) => setRenaming({ from: p.name, to: e.target.value })} aria-label={`New name for ${p.name}`} maxLength={40} autoFocus />
                  ) : (
                    p.name
                  )}
                </td>
                <td>{p.samples[status.model] ?? 0}</td>
                <td className="muted">{p.crops || "none (enrolled before crops were kept)"}</td>
                <td className="row-actions nowrap">
                  {renaming?.from === p.name ? (
                    <>
                      <button className="link" disabled={!!busy || !renaming.to.trim() || renaming.to.trim() === p.name} onClick={rename}>
                        Save name
                      </button>
                      <button className="link" onClick={() => setRenaming(null)}>
                        Cancel
                      </button>
                    </>
                  ) : (
                    <button className="link" disabled={!!busy} onClick={() => setRenaming({ from: p.name, to: p.name })}>
                      Rename
                    </button>
                  )}
                  <button className="link" disabled={!!busy} onClick={() => enroll(p.name, true)}>
                    Add samples
                  </button>
                  <button className="link danger" disabled={!!busy} onClick={() => removePerson(p.name)}>
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="button-row">
          <input type="text" value={newPerson} onChange={(e) => setNewPerson(e.target.value)} placeholder="Name" aria-label="New person's name" maxLength={40} />
          <button className="primary" disabled={!!busy || !newPerson.trim() || names.includes(newPerson.trim())} onClick={() => enroll(newPerson.trim(), false).then(() => setNewPerson(""))}>
            Add person (opens the camera)
          </button>
        </div>
        <p className="muted small">The person sits in front of the webcam for about ten seconds. Kept crops let a model you add later recognise them without doing this again.</p>
      </section>

      <section className="card">
        <div className="card-header wrap">
          <h2>Models</h2>
          <span className="muted small">Quality is measured on the stored samples and on locks you marked as strangers.</span>
        </div>
        <table>
          <thead>
            <tr>
              <th>Model</th>
              <th>Samples</th>
              <th>Locks below</th>
              <th>Allowed people rejected</th>
              <th>Strangers accepted</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {status.models.map((m) => {
              const q = quality.find((x) => x.id === m.id);
              return (
                <tr key={m.id} className={m.active ? "selected" : ""}>
                  <td>
                    {m.id} {m.active && <span className="badge pass">in use</span>} {!m.exists && <span className="badge fail">file missing</span>}
                    <div className="muted small">{m.builtin ? "built in (SFace)" : `${m.path} · ${m.dim} numbers per face`}</div>
                  </td>
                  <td>{m.samples}</td>
                  <td>{m.threshold.toFixed(2)}</td>
                  <td>{q?.you ? `${pct(q.you.rejected)} (typical match ${q.you.median.toFixed(2)})` : "–"}</td>
                  <td>{q?.others ? `${pct(q.others.accepted)} of ${q.strangers}` : <span className="muted small">mark strangers to measure</span>}</td>
                  <td className="row-actions nowrap">
                    {!m.active && (
                      <button className="link" disabled={!!busy} onClick={() => act("Switching model…", ["model-use", m.id], `FaceLock now uses ${m.id}.`)}>
                        Use
                      </button>
                    )}
                    {!m.builtin && !m.active && (
                      <button className="link danger" disabled={!!busy} onClick={() => act("Removing…", ["model-remove", m.id])}>
                        Remove
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <div className="button-row">
          <input type="text" className="grow" value={modelPath} onChange={(e) => setModelPath(e.target.value)} placeholder="Path of your .onnx face model" aria-label="Model file" />
          <button onClick={async () => setModelPath((await pickFile("ONNX model", ["onnx"])) ?? modelPath)}>Browse…</button>
          <input type="text" value={modelName} onChange={(e) => setModelName(e.target.value)} placeholder="Name" aria-label="Model name" maxLength={40} />
          <button className="primary" disabled={!!busy || !modelPath.trim() || !modelName.trim()} onClick={addModel}>
            Add model
          </button>
        </div>
        <p className="muted small">
          Any ONNX face-embedding model that takes a 112×112 aligned face (RGB, scaled to −1…1), such as ArcFace or AdaFace. It runs on this {DEVICE} with OpenCV. A model only becomes usable once allowed people
          have at least 10 samples for it.
        </p>
      </section>

      <section className="card">
        <div className="card-header">
          <h2>Settings</h2>
        </div>
        <div className="button-row">
          <label className="inline-field">
            Lock when the match is below
            <input type="number" min="0.05" max="0.95" step="0.01" value={threshold || status.threshold} onChange={(e) => setThreshold(e.target.value)} />
          </label>
          <button disabled={!!busy || !threshold || Number(threshold) === status.threshold} onClick={() => act("Saving…", ["set", "threshold", threshold]).then(() => setThreshold(""))}>
            Save
          </button>
          {activeQuality?.suggested != null && activeQuality.suggested !== status.threshold && (
            <button className="link" disabled={!!busy} onClick={() => act("Saving…", ["set", "threshold", String(activeQuality.suggested)])}>
              Use the suggested {activeQuality.suggested.toFixed(2)}
            </button>
          )}
        </div>
        <p className="muted small">
          Lower locks you out less but lets look-alikes through more.{" "}
          {activeQuality?.suggested == null ? "A suggestion appears once 5 locks are marked as strangers." : "The suggestion balances both on your own reviewed locks."}
        </p>
        <div className="button-row">
          <label className="check">
            <input type="checkbox" checked={status.keep_lock_photos} disabled={!!busy} onChange={(e) => act("Saving…", ["set", "keep_lock_photos", String(e.target.checked)])} />
            Keep a small photo of the face that triggered each lock
          </label>
          <label className="inline-field">
            for
            <select value={status.photo_days} disabled={!!busy || !status.keep_lock_photos} onChange={(e) => act("Saving…", ["set", "photo_days", e.target.value])}>
              {[...new Set([1, 3, 7, 14, 30, status.photo_days])].sort((a, b) => a - b).map((d) => (
                <option key={d} value={d}>
                  {d} {d === 1 ? "day" : "days"}
                </option>
              ))}
            </select>
          </label>
        </div>
        <p className="muted small">The photo may show someone else. It stays in the FaceLock folder; turning this off deletes the photos kept so far.</p>
        <div className="button-row">
          <label className="inline-field">
            Camera
            <select value={status.camera} disabled={!!busy || !cameras} onChange={(e) => act("Switching camera…", ["set", "camera", e.target.value])}>
              {[...new Set([status.camera, ...(cameras ?? []).map((c) => c.index)])].sort((a, b) => a - b).map((i) => {
                const found = cameras?.find((c) => c.index === i);
                return (
                  <option key={i} value={i}>
                    Camera {i}
                    {found ? (found.size ? ` (${found.size})` : " (no picture)") : cameras ? " (not found)" : ""}
                  </option>
                );
              })}
            </select>
          </label>
          <button onClick={findCameras} disabled={!!busy}>
            Find cameras
          </button>
        </div>
        <p className="muted small">The monitor switches to the chosen camera within a second; enrolling uses it too.</p>
      </section>

      {folderCard}
    </div>
  );
}
