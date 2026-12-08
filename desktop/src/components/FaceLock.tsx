import { useCallback, useEffect, useState } from "react";
import { confirmAction, faceLock, FaceLockEvent, FaceLockQuality, FaceLockStatus, faceLockUpdate, openPrivacyPane, pickFile, pickFolder } from "../lib/tauri";
import { errorMessage, hostOs } from "../lib/format";
import FaceLockRulesEditor from "./FaceLockRulesEditor";

const MAC = hostOs === "macos";
const DEVICE = MAC ? "Mac" : "PC";
const DEFAULT_FOLDER = MAC ? "~/FaceLock" : "%USERPROFILE%\\FaceLock";
import LineChart from "./LineChart";

const POLL_MS = 20_000;
const FOLDER_KEY = "facelock.folder";
/** The facelock.py VERSION this page was written for; an older install lacks commands the page uses. */
const NEEDS_VERSION = 5;

const STATE: Record<FaceLockStatus["state"], { label: string; badge: string }> = {
  watching: { label: "Watching", badge: "badge-success" },
  paused: { label: "Paused", badge: "badge-warning" },
  trusted: { label: "Face checks paused", badge: "badge-warning" },
  locked: { label: `${DEVICE} locked`, badge: "badge-info" },
  inactive: { label: "Waiting for an active session", badge: "badge-info" },
  stopped: { label: "Not running", badge: "badge-error" },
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
    return failure === null;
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
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1>FaceLock</h1>
        <p className="text-base-content/60">Locks this {DEVICE} after an unknown face or camera loss, according to your rules. Faces, photos and models stay on this {DEVICE}.</p>
      </div>
      {status && (
        <div className="flex flex-wrap items-center gap-2">
          <span className={`badge badge-sm badge-soft ${STATE[status.state].badge}`}>{STATE[status.state].label}</span>
          {status.state === "trusted" && status.state_until != null && (
            <span className="text-sm text-base-content/65">
              Resumes at {new Date(status.state_until * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
              {status.detection_rules?.lock_on_camera_loss && " · Camera protection active"}
            </span>
          )}
          {status.running && (
            <button className="btn btn-sm" onClick={() => act(status.paused ? "Resuming…" : "Pausing…", [status.paused ? "resume" : "pause"])} disabled={!!busy}>
              {status.paused ? "Resume" : "Pause"}
            </button>
          )}
          <button className="btn btn-sm" onClick={start} disabled={!!busy || status.people.length === 0} title={status.people.length === 0 ? "Add yourself under Allowed people first" : undefined}>
            {status.running ? "Restart" : "Start"}
          </button>
        </div>
      )}
    </header>
  );

  const folderCard = (
    <section className="card card-border bg-base-100 p-4 gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2>FaceLock folder</h2>
        <button className="btn btn-sm" onClick={() => install(true)} disabled={!!busy}>
          {error?.startsWith("MISSING") ? "Install FaceLock here" : "Update FaceLock"}
        </button>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <input type="text" className="input input-sm grow" value={folderDraft} onChange={(e) => setFolderDraft(e.target.value)} placeholder={DEFAULT_FOLDER} aria-label="FaceLock folder" />
        <button className="btn btn-sm" onClick={async () => setFolderDraft((await pickFolder()) ?? folderDraft)}>Browse…</button>
        <button className="btn btn-primary btn-sm" onClick={() => useFolder(folderDraft.trim())} disabled={folderDraft.trim() === folder}>
          Use this folder
        </button>
      </div>
      <p className="text-base-content/60 text-xs">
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
      <div className="flex flex-col gap-4">
        {header}
        {busy && <div className="alert alert-info alert-soft">{busy}</div>}
        {note && <div className="alert alert-info alert-soft">{note}</div>}
        {error ? <div className="alert alert-error alert-soft">{error.replace(/^(MISSING|OUTDATED): /, "")}</div> : <div className="alert alert-info alert-soft">Reading FaceLock…</div>}
        {error && folderCard}
      </div>
    );
  }

  const nobody = status.people.length === 0;

  const names = status.people.map((p) => p.name);
  const toReview = events.filter((e) => e.kind !== "camera" && !e.label);
  const cameraLocks = events.filter((e) => e.kind === "camera").slice(0, 5);
  const reviewed = events.filter((e) => e.label).slice(0, 10);
  const activeQuality = quality.find((q) => q.id === status.model);

  return (
    <div className="flex flex-col gap-4">
      {header}
      {busy && <div className="alert alert-info alert-soft">{busy}</div>}
      {note && <div className="alert alert-info alert-soft">{note}</div>}
      {error && (
        <div role="alert" className="alert alert-error alert-soft alert-vertical items-start gap-2 sm:alert-horizontal">
          <span>{error}</span>
          {MAC && /Privacy & Security > Camera/.test(error) && (
            <button className="btn btn-sm btn-error" onClick={() => openPrivacyPane("camera").catch(() => undefined)}>
              Open Camera settings
            </button>
          )}
        </div>
      )}
      {status.version < NEEDS_VERSION && !busy && (
        <div className="alert alert-error alert-soft">
          Update FaceLock to edit detection rules.{" "}
          <button className="link link-primary" onClick={() => install(true)}>
            Update FaceLock
          </button>
        </div>
      )}
      {!status.running && (
        <section className="card card-border bg-base-100 p-4 gap-4">
          <h2>Set up FaceLock</h2>
          <ul className="steps steps-vertical lg:steps-horizontal w-full">
            <li className="step step-primary">Installed</li>
            <li className={`step ${nobody ? "" : "step-primary"}`}>Add yourself</li>
            <li className="step">Start</li>
          </ul>
          {nobody ? (
            <div className="flex flex-col gap-2">
              <p className="text-sm">
                Add yourself first: a camera window opens and FaceLock takes about 25 pictures while you slowly turn your head a little.
                {MAC && " The first time, macOS asks whether this app may use the camera: allow it."}
              </p>
              <div className="join w-full max-w-md">
                <input
                  type="text"
                  className="input input-sm join-item grow"
                  value={newPerson}
                  onChange={(e) => setNewPerson(e.target.value)}
                  placeholder="Your name"
                  aria-label="Your name"
                  maxLength={40}
                />
                <button
                  className="btn btn-primary btn-sm join-item"
                  disabled={!!busy || !newPerson.trim()}
                  onClick={() => enroll(newPerson.trim(), false).then(() => setNewPerson(""))}
                >
                  Add me (opens the camera)
                </button>
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <p className="text-sm">
                {status.people.length} allowed {status.people.length === 1 ? "person" : "people"}. Start FaceLock: it runs in the background from now on and at every sign-in.
                {MAC && " macOS may ask whether Python may use the camera: allow it, because the background monitor runs as Python."}
              </p>
              <button className="btn btn-primary btn-sm" onClick={start} disabled={!!busy}>
                Start FaceLock
              </button>
            </div>
          )}
        </section>
      )}
      {status.version >= NEEDS_VERSION && status.detection_rules && (
        <FaceLockRulesEditor
          key={`${folder}:${status.model}`}
          current={status.detection_rules}
          model={status.model}
          suggested={activeQuality?.suggested}
          busy={!!busy}
          onSave={(changes) => act("Saving detection rules…", ["save-rules", JSON.stringify({ model: status.model, ...changes })], "Detection rules saved.")}
        />
      )}

      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <div className={`stat ${status.locks.false_week > 0 ? "bg-error/10" : ""}`}>
          <span className="stat-title">False locks, 7 days</span>
          <span className="stat-value text-2xl">
            {status.locks.false_week} <span className="text-base-content/60 text-xs">of {status.locks.week} locks</span>
          </span>
          <span className="text-base-content/60 text-xs">an allowed person was locked out (marked by you, or signed back in within 30 s)</span>
        </div>
        <div className="stat">
          <span className="stat-title">Locks to review</span>
          <span className="stat-value text-2xl">{status.locks.to_review}</span>
          <span className="stat-desc">say who it was below: that is how FaceLock improves</span>
        </div>
        <div className="stat">
          <span className="stat-title">Your typical match</span>
          <span className="stat-value text-2xl">{status.score.typical?.toFixed(2) ?? "–"}</span>
          <span className="stat-desc">
            {status.score.checks ? `lowest ${status.score.lowest?.toFixed(2)} in ${status.score.checks.toLocaleString()} checks · ` : "no checks recorded yet · "}
            match cutoff {status.threshold.toFixed(3)}
          </span>
        </div>
        <div className="stat">
          <span className="stat-title">Model in use</span>
          <span className="stat-value text-2xl">{status.model}</span>
          <span className="stat-desc">
            {status.people.length} allowed {status.people.length === 1 ? "person" : "people"} · {status.models.find((m) => m.active)?.samples ?? 0} face samples
          </span>
        </div>
      </div>

      {status.hours.length > 1 && (
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2>Match score of the person in view, per hour</h2>
            <span className="text-base-content/60 text-xs">Match cutoff {status.threshold.toFixed(3)}</span>
          </div>
          <LineChart values={status.hours.map((h) => h.average)} max={1} capacity={48} intervalMs={3_600_000} format={(v) => v.toFixed(2)} label="Average match score" />
        </section>
      )}

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>Review locks</h2>
          <span className="text-base-content/60 text-xs">
            {status.keep_lock_photos ? `Photos are deleted after ${status.photo_days} days, or as soon as you answer.` : "Photos are off: you review from the time and score only."}
          </span>
        </div>
        {cameraLocks.length > 0 && (
          <div className="text-sm">
            <h3 className="font-medium">Recent camera-loss locks</h3>
            <ul className="list-disc pl-5 text-base-content/65">
              {cameraLocks.map((event) => (
                <li key={event.id}>{new Date(event.time * 1000).toLocaleString()} · Camera stopped sending usable video</li>
              ))}
            </ul>
          </div>
        )}
        {toReview.length === 0 ? (
          <div className="alert alert-info alert-soft">Nothing to review.</div>
        ) : (
          <div className="overflow-x-auto max-h-72 overflow-y-auto">
            <table className="table table-sm">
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
                    <td className="whitespace-nowrap">{new Date(e.time * 1000).toLocaleString()}</td>
                    <td>
                      {photos[e.id] ? (
                        <img className="size-20 rounded-box object-cover" src={photos[e.id]} alt="Face that triggered this lock" />
                      ) : e.has_photo ? (
                        <button className="link link-primary" onClick={() => showPhoto(e.id)}>
                          Show photo
                        </button>
                      ) : (
                        <span className="text-base-content/60 text-xs">no photo</span>
                      )}
                    </td>
                    <td>{e.kind === "clear" ? `Match ${e.score?.toFixed(2)} with ${e.model}` : "A face that couldn't be checked (covered or turned away)"}</td>
                    <td className="text-base-content/60">{e.signin_after === null ? "–" : `after ${e.signin_after.toFixed(0)} s`}</td>
                    <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                      {names.map((n) => (
                        <button key={n} className="link link-primary" disabled={!!busy} onClick={() => act("Saving…", ["label", e.id, "--person", n], e.kind === "clear" && e.can_teach ? `Added that face to ${n}'s samples.` : undefined)}>
                          {n}
                        </button>
                      ))}
                      <button className="link link-primary text-error" disabled={!!busy} onClick={() => act("Saving…", ["label", e.id, "--stranger"])}>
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
          <p className="text-base-content/60 text-xs">
            Reviewed: {reviewed.map((e) => `${new Date(e.time * 1000).toLocaleDateString()} ${e.label === "stranger" ? "stranger" : e.label}`).join(" · ")}
          </p>
        )}
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>Allowed people</h2>
        </div>
        <table className="table table-sm">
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
                    <input className="input input-sm" type="text" value={renaming.to} onChange={(e) => setRenaming({ from: p.name, to: e.target.value })} aria-label={`New name for ${p.name}`} maxLength={40} autoFocus />
                  ) : (
                    p.name
                  )}
                </td>
                <td>{p.samples[status.model] ?? 0}</td>
                <td className="text-base-content/60">{p.crops || "none (enrolled before crops were kept)"}</td>
                <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                  {renaming?.from === p.name ? (
                    <>
                      <button className="link link-primary" disabled={!!busy || !renaming.to.trim() || renaming.to.trim() === p.name} onClick={rename}>
                        Save name
                      </button>
                      <button className="link link-primary" onClick={() => setRenaming(null)}>
                        Cancel
                      </button>
                    </>
                  ) : (
                    <button className="link link-primary" disabled={!!busy} onClick={() => setRenaming({ from: p.name, to: p.name })}>
                      Rename
                    </button>
                  )}
                  <button className="link link-primary" disabled={!!busy} onClick={() => enroll(p.name, true)}>
                    Add samples
                  </button>
                  <button className="link link-primary text-error" disabled={!!busy} onClick={() => removePerson(p.name)}>
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="flex flex-wrap items-center gap-2">
          <input className="input input-sm" type="text" value={newPerson} onChange={(e) => setNewPerson(e.target.value)} placeholder="Name" aria-label="New person's name" maxLength={40} />
          <button className="btn btn-primary btn-sm" disabled={!!busy || !newPerson.trim() || names.includes(newPerson.trim())} onClick={() => enroll(newPerson.trim(), false).then(() => setNewPerson(""))}>
            Add person (opens the camera)
          </button>
        </div>
        <p className="text-base-content/60 text-xs">The person sits in front of the webcam for about ten seconds. Kept crops let a model you add later recognise them without doing this again.</p>
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>Models</h2>
          <span className="text-base-content/60 text-xs">Quality is measured on the stored samples and on locks you marked as strangers.</span>
        </div>
        <table className="table table-sm">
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
                <tr key={m.id} className={m.active ? "bg-base-200" : ""}>
                  <td>
                    {m.id} {m.active && <span className="badge badge-sm badge-soft badge-success">in use</span>} {!m.exists && <span className="badge badge-sm badge-soft badge-error">file missing</span>}
                    <div className="text-base-content/60 text-xs">{m.builtin ? "built in (SFace)" : `${m.path} · ${m.dim} numbers per face`}</div>
                  </td>
                  <td>{m.samples}</td>
                  <td>{m.threshold.toFixed(2)}</td>
                  <td>{q?.you ? `${pct(q.you.rejected)} (typical match ${q.you.median.toFixed(2)})` : "–"}</td>
                  <td>{q?.others ? `${pct(q.others.accepted)} of ${q.strangers}` : <span className="text-base-content/60 text-xs">mark strangers to measure</span>}</td>
                  <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                    {!m.active && (
                      <button className="link link-primary" disabled={!!busy} onClick={() => act("Switching model…", ["model-use", m.id], `FaceLock now uses ${m.id}.`)}>
                        Use
                      </button>
                    )}
                    {!m.builtin && !m.active && (
                      <button className="link link-primary text-error" disabled={!!busy} onClick={() => act("Removing…", ["model-remove", m.id])}>
                        Remove
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <div className="flex flex-wrap items-center gap-2">
          <input type="text" className="input input-sm grow" value={modelPath} onChange={(e) => setModelPath(e.target.value)} placeholder="Path of your .onnx face model" aria-label="Model file" />
          <button className="btn btn-sm" onClick={async () => setModelPath((await pickFile("ONNX model", ["onnx"])) ?? modelPath)}>Browse…</button>
          <input className="input input-sm" type="text" value={modelName} onChange={(e) => setModelName(e.target.value)} placeholder="Name" aria-label="Model name" maxLength={40} />
          <button className="btn btn-primary btn-sm" disabled={!!busy || !modelPath.trim() || !modelName.trim()} onClick={addModel}>
            Add model
          </button>
        </div>
        <p className="text-base-content/60 text-xs">
          Any ONNX face-embedding model that takes a 112×112 aligned face (RGB, scaled to −1…1), such as ArcFace or AdaFace. It runs on this {DEVICE} with OpenCV. A model only becomes usable once allowed people
          have at least 10 samples for it.
        </p>
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2>Settings</h2>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="label cursor-pointer gap-2 text-sm text-base-content">
            <input className="checkbox checkbox-sm" type="checkbox" checked={status.keep_lock_photos} disabled={!!busy} onChange={(e) => act("Saving…", ["set", "keep_lock_photos", String(e.target.checked)])} />
            Keep a small photo of the face that triggered each lock
          </label>
          <label className="flex items-center gap-2 text-sm text-base-content/60">
            for
            <select className="select select-sm w-auto" value={status.photo_days} disabled={!!busy || !status.keep_lock_photos} onChange={(e) => act("Saving…", ["set", "photo_days", e.target.value])}>
              {[...new Set([1, 3, 7, 14, 30, status.photo_days])].sort((a, b) => a - b).map((d) => (
                <option key={d} value={d}>
                  {d} {d === 1 ? "day" : "days"}
                </option>
              ))}
            </select>
          </label>
        </div>
        <p className="text-base-content/60 text-xs">The photo may show someone else. It stays in the FaceLock folder; turning this off deletes the photos kept so far.</p>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-2 text-sm text-base-content/60">
            Camera
            <select className="select select-sm w-auto" value={status.camera} disabled={!!busy || !cameras} onChange={(e) => act("Switching camera…", ["set", "camera", e.target.value])}>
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
          <button className="btn btn-sm" onClick={findCameras} disabled={!!busy}>
            Find cameras
          </button>
        </div>
        <p className="text-base-content/60 text-xs">The monitor switches to the chosen camera within a second; enrolling uses it too.</p>
      </section>

      {folderCard}
    </div>
  );
}
