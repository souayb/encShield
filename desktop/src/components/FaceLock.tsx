import { translateKnown, type Message } from "../lib/messages";
import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useCallback, useEffect, useState } from "react";
import { confirmAction, faceLock, FaceLockEvent, FaceLockQuality, FaceLockStatus, faceLockUpdate, openPrivacyPane, pickFile, pickFolder } from "../lib/tauri";
import { errorMessage, hostOs } from "../lib/format";
import FaceLockRulesEditor from "./FaceLockRulesEditor";
import FaceLockTraining from "./FaceLockTraining";
import type { FaceLockAngleResult, FaceLockComparison } from "../lib/tauri";

const MAC = hostOs === "macos";
const DEVICE = MAC ? "Mac" : "PC";
const DEFAULT_FOLDER = MAC ? "~/FaceLock" : "%USERPROFILE%\\FaceLock";
import LineChart from "./LineChart";

const POLL_MS = 20_000;
const FOLDER_KEY = "facelock.folder";
/** The facelock.py VERSION this page was written for; an older install lacks commands the page uses. */
const NEEDS_VERSION = 11;
const RULES_VERSION = 8;

const LOCK_REASON: Record<NonNullable<FaceLockEvent["reason"]>, Message> = {
  startup: "The camera did not send its first frame in time.",
  dark: "The image was dark or uniform.",
  offline: "FaceLock could not open or read the camera.",
  frozen: "The camera kept sending the same frame.",
  no_fresh_frame: "No new frame was verified in time.",
  no_face: "No face was detected.",
  unclear: "A face that couldn't be checked (covered or turned away)",
  mismatch: "At least one face did not match an allowed person.",
};

const STATE: Record<FaceLockStatus["state"], { label: Message; badge: string }> = {
  watching: { label: "Watching", badge: "badge-success" },
  paused: { label: "Paused", badge: "badge-warning" },
  trusted: { label: "Face checks paused", badge: "badge-warning" },
  locked: { label: "{device} locked", badge: "badge-info" },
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
  const { language, t: ui } = useLanguage();
  const [folder, setFolder] = useState(loadFolder);
  const [folderDraft, setFolderDraft] = useState(folder);
  const [status, setStatus] = useState<FaceLockStatus | null>(null);
  const [events, setEvents] = useState<FaceLockEvent[]>([]);
  const [quality, setQuality] = useState<FaceLockQuality[]>([]);
  const [photos, setPhotos] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [angleResult, setAngleResult] = useState<FaceLockAngleResult | null>(null);
  const [reviewNote, setReviewNote] = useState<string | null>(null);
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
  async function act<Result = FaceLockComparison>(label: string, args: string[], done?: string, onResult?: (result: Result) => void) {
    setBusy(label);
    setNote(null);
    let failure: string | null = null;
    try {
      const result = await faceLock<Result>(folder, args);
      onResult?.(result);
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

  function markPerson(id: string, name: string) {
    setReviewNote(null);
    return act<{ learned: number }>("Saving…", ["label", id, "--person", name], undefined, ({ learned }) => {
      setReviewNote(learned ? ui("Added one face sample for {name}.", { name })
        : ui("Review saved. No sample was added. Use Add samples under Allowed people for a clearer view."));
    });
  }

  function useFolder(next: string) {
    setReviewNote(null);
    setAngleResult(null);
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
    if (await confirmAction([ui("Remove {name} from FaceLock?", { name }), ui("FaceLock will lock this device when it sees this person.")].join(" "), "FaceLock")) act("Removing…", ["person-remove", name]);
  }

  async function addModel() {
    await act("Loading the model and computing everyone's samples with it…", ["model-add", modelPath.trim(), "--name", modelName.trim()], `Added ${modelName.trim()}.`);
    setModelPath("");
    setModelName("");
  }

  const restartNeeded = !!status?.running && (status.monitor_version ?? 0) < NEEDS_VERSION;
  const allRulesPaused = status?.state === "trusted" && (status.monitor_version ?? 0) >= 7;
  const header = (
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1><Text message="FaceLock" /></h1>
        <p className="text-base-content/60">{ui("FaceLock locks this {device} when it detects an unknown face or loses the camera, according to your rules. Face data, photos, and models stay on this device.", { device: DEVICE })}</p>
      </div>
      {status && (
        <div className="flex flex-wrap items-center gap-2">
          <span className={`badge badge-sm badge-soft ${STATE[status.state].badge}`}>{ui(allRulesPaused ? "All FaceLock rules paused" : STATE[status.state].label, { device: DEVICE })}</span>
          {status.state === "trusted" && status.state_until != null && (
            <span className="text-sm text-base-content/65">
              {ui("Resumes at {time}", { time: new Date(status.state_until * 1000).toLocaleTimeString(language, { hour: "2-digit", minute: "2-digit" }) })}
              {!allRulesPaused && status.detection_rules?.lock_on_camera_loss && " · " + ui("Camera protection active")}
            </span>
          )}
          {status.running && (
            <button className="btn btn-sm" onClick={() => act(status.paused ? "Resuming…" : "Pausing…", [status.paused ? "resume" : "pause"])} disabled={!!busy}>
              {ui(status.paused ? "Resume" : "Pause")}
            </button>
          )}
          <button className="btn btn-sm" onClick={start} disabled={!!busy || status.people.length === 0} title={status.people.length === 0 ? ui("Add yourself under Allowed people first") : undefined}>
            {ui(status.running ? "Restart" : "Start")}
          </button>
        </div>
      )}
    </header>
  );

  const folderCard = (
    <section className="card card-border bg-base-100 p-4 gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2><Text message="FaceLock folder" /></h2>
        <button className="btn btn-sm" onClick={() => install(true)} disabled={!!busy}>
          {error?.startsWith("MISSING") ? ui("Install FaceLock here") : ui("Update FaceLock")}
        </button>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <input type="text" className="input input-sm grow" value={folderDraft} onChange={(e) => setFolderDraft(e.target.value)} placeholder={DEFAULT_FOLDER} aria-label={ui("FaceLock folder")} />
        <button className="btn btn-sm" onClick={async () => setFolderDraft((await pickFolder()) ?? folderDraft)}><Text message="Browse…" /></button>
        <button className="btn btn-primary btn-sm" onClick={() => useFolder(folderDraft.trim())} disabled={folderDraft.trim() === folder}>
          <Text message="Use this folder" />
        </button>
      </div>
      <p className="text-base-content/60 text-xs">
        {status ? ui("Using folder: {path}", { path: status.home }) + " " : ""}<Text message="Installing or updating copies the FaceLock version this page needs and runs its installer: Python packages, the two face models and start at sign-in." />{" "}
        {MAC ? (
          <>
            {ui("FaceLock needs Python 3.9 or later ({xcode} or {brew}) and creates its own environment in the selected folder. On first launch, allow Python to use the camera. Pause FaceLock from this page on a Mac.", { xcode: "xcode-select --install", brew: "brew install python" })}
          </>
        ) : (
          <>
            {ui("FaceLock needs Python 3.12. Install it with {command}.", { command: "winget install Python.Python.3.12 --scope user" })}
          </>
        )}
      </p>
    </section>
  );

  if (!status) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        {busy && <div className="alert alert-info alert-soft">{translateKnown(language, busy)}</div>}
        {note && <div className="alert alert-info alert-soft">{translateKnown(language, note)}</div>}
        {error ? <div className="alert alert-error alert-soft"><ErrorDetails error={error.replace(/^(MISSING|OUTDATED): /, "")} fallback={error.startsWith("MISSING") ? "FaceLock was not found in this folder." : error.startsWith("OUTDATED") ? "This version of FaceLock needs to be updated." : undefined} /></div> : <div className="alert alert-info alert-soft"><Text message="Reading FaceLock…" /></div>}
        {error && folderCard}
      </div>
    );
  }

  const nobody = status.people.length === 0;

  const names = status.people.map((p) => p.name);
  const toReview = events.filter((e) => (e.kind === "clear" || e.kind === "unclear") && !e.label);
  const keyboardLocks = events.filter((e) => e.kind === "keyboard").slice(0, 5);
  const cameraLocks = events.filter((e) => e.kind === "camera").slice(0, 5);
  const reviewed = events.filter((e) => e.label).slice(0, 10);
  const activeQuality = quality.find((q) => q.id === status.model);

  return (
    <div className="flex flex-col gap-4">
      {header}
      {busy && <div className="alert alert-info alert-soft">{translateKnown(language, busy)}</div>}
      {note && <div className="alert alert-info alert-soft">{translateKnown(language, note)}</div>}
      {error && (
        <div role="alert" className="alert alert-error alert-soft alert-vertical items-start gap-2 sm:alert-horizontal">
          <span><ErrorDetails error={error} /></span>
          {MAC && /Privacy & Security > Camera/.test(error) && (
            <button className="btn btn-sm btn-error" onClick={() => openPrivacyPane("camera").catch(() => undefined)}>
              <Text message="Open Camera settings" />
            </button>
          )}
        </div>
      )}
      {status.version < NEEDS_VERSION && !busy && (
        <div className="alert alert-error alert-soft">
          {ui(status.version < RULES_VERSION ? "Update FaceLock to edit detection rules." : "Update FaceLock to train locally.")}{" "}
          <button className="link link-primary" onClick={() => install(true)}>
            <Text message="Update FaceLock" />
          </button>
        </div>
      )}
      {!status.running && (
        <section className="card card-border bg-base-100 p-4 gap-4">
          <h2><Text message="Set up FaceLock" /></h2>
          <ul className="steps steps-vertical lg:steps-horizontal w-full">
            <li className="step step-primary"><Text message="Installed" /></li>
            <li className={`step ${nobody ? "" : "step-primary"}`}><Text message="Add yourself" /></li>
            <li className="step"><Text message="Start" /></li>
          </ul>
          {nobody ? (
            <div className="flex flex-col gap-2">
              <p className="text-sm">
                <Text message="Add yourself first: a camera window opens and FaceLock takes about 25 pictures while you slowly turn your head a little." />
                {MAC && <>{" "}<Text message="If macOS asks for camera access on first use, allow it." /></>}
              </p>
              <div className="join w-full max-w-md">
                <input
                  type="text"
                  className="input input-sm join-item grow"
                  value={newPerson}
                  onChange={(e) => setNewPerson(e.target.value)}
                  placeholder={ui("Your name")}
                  aria-label={ui("Your name")}
                  maxLength={40}
                />
                <button
                  className="btn btn-primary btn-sm join-item"
                  disabled={!!busy || !newPerson.trim()}
                  onClick={() => enroll(newPerson.trim(), false).then(() => setNewPerson(""))}
                >
                  <Text message="Add me (opens the camera)" />
                </button>
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <p className="text-sm">
                {ui("Allowed people: {count}", { count: status.people.length })}{" "}<Text message="Start FaceLock to monitor in the background now and each time you sign in." />
                {MAC && <>{" "}<Text message="If macOS asks for camera access, allow it for Python. FaceLock uses Python to monitor in the background." /></>}
              </p>
              <button className="btn btn-primary btn-sm" onClick={start} disabled={!!busy}>
                <Text message="Start FaceLock" />
              </button>
            </div>
          )}
        </section>
      )}
      {status.version >= NEEDS_VERSION && restartNeeded && (
        <div role="status" className="alert alert-warning alert-soft text-sm">
          <Text message="Restart FaceLock to apply the updated detection rules." />
        </div>
      )}
      {!allRulesPaused && status.keyboard_supported && status.detection_rules?.lock_on_unverified_input &&
        (status.state === "watching" || status.state === "trusted") && (
          <div role="status" className={`alert alert-soft text-sm ${status.keyboard_active ? "alert-success" : "alert-warning"}`}>
            {ui(status.keyboard_active ? "Keyboard verification active" : "Keyboard verification is not active. Refresh or restart FaceLock.")}
          </div>
        )}
      {status.version >= RULES_VERSION && status.detection_rules && (
        <FaceLockRulesEditor
          key={`${folder}:${status.model}`}
          current={status.detection_rules}
          model={status.model}
          suggested={activeQuality?.suggested}
          keyboardSupported={!!status.keyboard_supported}
          restartNeeded={restartNeeded && status.version >= NEEDS_VERSION}
          busy={!!busy}
          onSave={async (changes) => {
            const saved = await act("Saving detection rules…", ["save-rules", JSON.stringify({ model: status.model, ...changes })], "Detection rules saved.");
            if (saved && restartNeeded && status.version >= NEEDS_VERSION) {
              await act("Starting the monitor…", ["restart"]);
            }
            return saved;
          }}
        />
      )}

      {status.training && (
        <FaceLockTraining
          key={JSON.stringify([folder, status.model, status.threshold, status.training])}
          model={status.model} training={status.training} busy={!!busy} restartNeeded={restartNeeded}
          people={status.people.filter(p => p.samples[status.model] > 0).map(p => p.name)}
          paused={status.paused && (!status.running || status.state === "paused")}
          angleResult={angleResult}
          onAngles={(person, save) => {
            setAngleResult(null);
            return act<FaceLockAngleResult>(ui("Follow the prompts in the camera window."), [
              "enroll", "--person", person, "--angles", ...(save ? ["--add"] : []),
            ], undefined, setAngleResult);
          }}
          onCompare={callback => act(ui("Training locally…"), ["train", status.model], undefined, callback)}
          onApply={token => act(ui("Saving…"), ["apply-training", status.model, token])}
          onReset={() => act(ui("Saving…"), ["reset-training"])}
        />
      )}
      <div className="stats stats-vertical lg:stats-horizontal w-full border border-base-300 bg-base-100">
        <div className={`stat ${status.locks.false_week > 0 ? "bg-error/10" : ""}`}>
          <span className="stat-title"><Text message="False locks, 7 days" /></span>
          <span className="stat-value text-2xl">
            {ui("{count} of {total} locks", { count: status.locks.false_week, total: status.locks.week })}
          </span>
          <span className="text-base-content/60 text-xs"><Text message="an allowed person was locked out (marked by you, or signed back in within 30 s)" /></span>
        </div>
        <div className="stat">
          <span className="stat-title"><Text message="Locks to review" /></span>
          <span className="stat-value text-2xl">{status.locks.to_review}</span>
          <span className="stat-desc"><Text message="Only clear faces can add samples." /></span>
        </div>
        <div className="stat">
          <span className="stat-title"><Text message="Your typical match" /></span>
          <span className="stat-value text-2xl">{status.score.typical?.toFixed(2) ?? "–"}</span>
          <span className="stat-desc">
            {status.score.checks && status.score.lowest != null ? ui("Lowest: {score} across {count} checks", { score: status.score.lowest.toLocaleString(language, { maximumFractionDigits: 2 }), count: status.score.checks }) : ui("No checks recorded yet.")}
            {" · "}{ui("Match cutoff: {score}", { score: status.threshold.toLocaleString(language, { maximumFractionDigits: 3 }) })}
          </span>
        </div>
        <div className="stat">
          <span className="stat-title"><Text message="Model in use" /></span>
          <span className="stat-value text-2xl">{status.model}</span>
          <span className="stat-desc">
            {ui("Allowed people: {count}", { count: status.people.length })} · {status.models.find((m) => m.active)?.samples ?? 0} <Text message="face samples" />
          </span>
        </div>
      </div>

      {status.hours.length > 1 && (
        <section className="card card-border bg-base-100 p-4 gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2><Text message="Match score of the person in view, per hour" /></h2>
            <span className="text-base-content/60 text-xs"><Text message="Match cutoff" /> {status.threshold.toFixed(3)}</span>
          </div>
          <LineChart values={status.hours.map((h) => h.average)} max={1} capacity={48} intervalMs={3_600_000} format={(v) => v.toFixed(2)} label={ui("Average match score")} />
        </section>
      )}

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="Review locks" /></h2>
          <span className="text-base-content/60 text-xs">
            {status.keep_lock_photos ? ui("Photos are deleted after {days} days, or as soon as you answer.", { days: status.photo_days }) : ui("Photos are off: you review from the time and score only.")}
          </span>
        </div>
        {keyboardLocks.length > 0 && (
          <div className="text-sm">
            <h3 className="font-medium"><Text message="Recent keyboard verification locks" /></h3>
            <ul className="list-disc pl-5 text-base-content/65">
              {keyboardLocks.map((event) => (
                <li key={event.id}>
                  {new Date(event.time * 1000).toLocaleString(language)}
                  {event.reason && LOCK_REASON[event.reason] && <> · {ui(LOCK_REASON[event.reason])}</>}
                </li>
              ))}
            </ul>
          </div>
        )}
        {cameraLocks.length > 0 && (
          <div className="text-sm">
            <h3 className="font-medium"><Text message="Recent camera-loss locks" /></h3>
            <ul className="list-disc pl-5 text-base-content/65">
              {cameraLocks.map((event) => (
                <li key={event.id}>
                  {new Date(event.time * 1000).toLocaleString(language)}{" "}
                  {event.reason && LOCK_REASON[event.reason] ? <>· {ui(LOCK_REASON[event.reason])}</> : <Text message="· Camera stopped sending usable video" />}
                </li>
              ))}
            </ul>
          </div>
        )}
        {reviewNote && <div role="status" className="alert alert-info alert-soft text-sm">{reviewNote}</div>}
        {toReview.length === 0 ? (
          <div className="alert alert-info alert-soft"><Text message="Nothing to review." /></div>
        ) : (
          <div className="overflow-x-auto max-h-72 overflow-y-auto">
            <table className="table table-sm">
              <thead>
                <tr>
                  <th><Text message="When" /></th>
                  <th><Text message="Face" /></th>
                  <th><Text message="Why it locked" /></th>
                  <th><Text message="Signed back in" /></th>
                  <th><Text message="Who was it?" /></th>
                </tr>
              </thead>
              <tbody>
                {toReview.map((e) => (
                  <tr key={e.id}>
                    <td className="whitespace-nowrap">{new Date(e.time * 1000).toLocaleString(language)}</td>
                    <td>
                      {photos[e.id] ? (
                        <img className="size-20 rounded-box object-cover" src={photos[e.id]} alt={ui("Face that triggered this lock")} />
                      ) : e.has_photo ? (
                        <button className="link link-primary" onClick={() => showPhoto(e.id)}>
                          <Text message="Show photo" />
                        </button>
                      ) : (
                        <span className="text-base-content/60 text-xs"><Text message="no photo" /></span>
                      )}
                    </td>
                    <td>
                      {e.kind === "clear" ? ui("Match {score} with {model}", { score: e.score?.toLocaleString(language, { minimumFractionDigits: 2, maximumFractionDigits: 2 }) ?? "–", model: e.model ?? "–" }) : ui("A face that couldn't be checked (covered or turned away)")}
                      {(e.kind !== "clear" || !e.can_teach) && (
                        <p className="text-xs text-base-content/70"><Text message="Review only. This image cannot add a face sample." /></p>
                      )}
                    </td>
                    <td className="text-base-content/60">{e.signin_after === null ? "–" : ui("After {seconds} s", { seconds: Math.round(e.signin_after) })}</td>
                    <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                      {names.map((n) => (
                        <button key={n} className="link link-primary" disabled={!!busy} onClick={() => markPerson(e.id, n)}>
                          {n}
                        </button>
                      ))}
                      <button className="link link-primary text-error" disabled={!!busy} onClick={() => { setReviewNote(null); void act("Saving…", ["label", e.id, "--stranger"]); }}>
                        <Text message="A stranger" />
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
            {ui("Reviewed: {items}", { items: reviewed.map((e) => `${new Date(e.time * 1000).toLocaleDateString(language)} ${e.label === "stranger" ? ui("A stranger") : e.label}`).join(" · ") })}
          </p>
        )}
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="Allowed people" /></h2>
        </div>
        <table className="table table-sm">
          <thead>
            <tr>
              <th><Text message="Name" /></th>
              <th>{ui("Face samples ({count})", { count: status.model })}</th>
              <th><Text message="Kept face crops" /></th>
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
                <td className="text-base-content/60">{p.crops || ui("No stored face crops")}</td>
                <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                  {renaming?.from === p.name ? (
                    <>
                      <button className="link link-primary" disabled={!!busy || !renaming.to.trim() || renaming.to.trim() === p.name} onClick={rename}>
                        <Text message="Save name" />
                      </button>
                      <button className="link link-primary" onClick={() => setRenaming(null)}>
                        <Text message="Cancel" />
                      </button>
                    </>
                  ) : (
                    <button className="link link-primary" disabled={!!busy} onClick={() => setRenaming({ from: p.name, to: p.name })}>
                      <Text message="Rename" />
                    </button>
                  )}
                  <button className="link link-primary" disabled={!!busy} onClick={() => enroll(p.name, true)}>
                    <Text message="Add samples" />
                  </button>
                  <button className="link link-primary text-error" disabled={!!busy} onClick={() => removePerson(p.name)}>
                    <Text message="Remove" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="flex flex-wrap items-center gap-2">
          <input className="input input-sm" type="text" value={newPerson} onChange={(e) => setNewPerson(e.target.value)} placeholder={ui("Name")} aria-label={ui("New person's name")} maxLength={40} />
          <button className="btn btn-primary btn-sm" disabled={!!busy || !newPerson.trim() || names.includes(newPerson.trim())} onClick={() => enroll(newPerson.trim(), false).then(() => setNewPerson(""))}>
            <Text message="Add person (opens the camera)" />
          </button>
        </div>
        <p className="text-base-content/60 text-xs"><Text message="The person sits in front of the webcam for about ten seconds. Kept crops let a model you add later recognise them without doing this again." /></p>
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="Models" /></h2>
          <span className="text-base-content/60 text-xs"><Text message="Quality is measured on the stored samples and on locks you marked as strangers." /></span>
        </div>
        <table className="table table-sm">
          <thead>
            <tr>
              <th><Text message="Model" /></th>
              <th><Text message="Samples" /></th>
              <th><Text message="Locks below" /></th>
              <th><Text message="Allowed people rejected" /></th>
              <th><Text message="Strangers accepted" /></th>
              <th />
            </tr>
          </thead>
          <tbody>
            {status.models.map((m) => {
              const q = quality.find((x) => x.id === m.id);
              return (
                <tr key={m.id} className={m.active ? "bg-base-200" : ""}>
                  <td>
                    {m.id} {m.active && <span className="badge badge-sm badge-soft badge-success"><Text message="in use" /></span>} {!m.exists && <span className="badge badge-sm badge-soft badge-error"><Text message="file missing" /></span>}
                    <div className="text-base-content/60 text-xs">{m.builtin ? ui("Built in (SFace)") : `${m.path} · ${m.dim} numbers per face`}</div>
                  </td>
                  <td>{m.samples}</td>
                  <td>{m.threshold.toFixed(2)}</td>
                  <td>{q?.you ? `${pct(q.you.rejected)} (typical match ${q.you.median.toFixed(2)})` : "–"}</td>
                  <td>{q?.others ? `${pct(q.others.accepted)} of ${q.strangers}` : <span className="text-base-content/60 text-xs"><Text message="mark strangers to measure" /></span>}</td>
                  <td className="flex flex-wrap items-center justify-end gap-1 whitespace-nowrap">
                    {!m.active && (
                      <button className="link link-primary" disabled={!!busy} onClick={() => act("Switching model…", ["model-use", m.id], `FaceLock now uses ${m.id}.`)}>
                        <Text message="Use" />
                      </button>
                    )}
                    {!m.builtin && !m.active && (
                      <button className="link link-primary text-error" disabled={!!busy} onClick={() => act("Removing…", ["model-remove", m.id])}>
                        <Text message="Remove" />
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <div className="flex flex-wrap items-center gap-2">
          <input type="text" className="input input-sm grow" value={modelPath} onChange={(e) => setModelPath(e.target.value)} placeholder={ui("Path of your .onnx face model")} aria-label={ui("Model file")} />
          <button className="btn btn-sm" onClick={async () => setModelPath((await pickFile(ui("ONNX model"), ["onnx"])) ?? modelPath)}><Text message="Browse…" /></button>
          <input className="input input-sm" type="text" value={modelName} onChange={(e) => setModelName(e.target.value)} placeholder={ui("Name")} aria-label={ui("Model name")} maxLength={40} />
          <button className="btn btn-primary btn-sm" disabled={!!busy || !modelPath.trim() || !modelName.trim()} onClick={addModel}>
            <Text message="Add model" />
          </button>
        </div>
        <p className="text-base-content/60 text-xs">
          <Text message="Use an ONNX face-embedding model for aligned 112×112 faces (RGB, scaled to −1…1), such as ArcFace or AdaFace. It runs locally with OpenCV. Each allowed person needs at least 10 samples for the model." />
        </p>
      </section>

      <section className="card card-border bg-base-100 p-4 gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2><Text message="Settings" /></h2>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="label cursor-pointer gap-2 text-sm text-base-content">
            <input className="checkbox checkbox-sm" type="checkbox" checked={status.keep_lock_photos} disabled={!!busy} onChange={(e) => act("Saving…", ["set", "keep_lock_photos", String(e.target.checked)])} />
            <Text message="Keep a small photo of the face that triggered each lock" />
          </label>
          <label className="flex items-center gap-2 text-sm text-base-content/60"><Text message="Photo retention" />
            <select className="select select-sm w-auto" value={status.photo_days} disabled={!!busy || !status.keep_lock_photos} onChange={(e) => act("Saving…", ["set", "photo_days", e.target.value])}>
              {[...new Set([1, 3, 7, 14, 30, status.photo_days])].sort((a, b) => a - b).map((d) => (
                <option key={d} value={d}>
                  {ui("{count} days", { count: d })}
                </option>
              ))}
            </select>
          </label>
        </div>
        <p className="text-base-content/60 text-xs"><Text message="The photo may show someone else. It stays in the FaceLock folder; turning this off deletes the photos kept so far." /></p>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-2 text-sm text-base-content/60">
            <Text message="Camera" />
            <select className="select select-sm w-auto" value={status.camera} disabled={!!busy || !cameras} onChange={(e) => act("Switching camera…", ["set", "camera", e.target.value])}>
              {[...new Set([status.camera, ...(cameras ?? []).map((c) => c.index)])].sort((a, b) => a - b).map((i) => {
                const found = cameras?.find((c) => c.index === i);
                return (
                  <option key={i} value={i}>{ui("Camera")}{i}
                    {found ? (found.size ? ` (${found.size})` : " (no picture)") : cameras ? " (not found)" : ""}
                  </option>
                );
              })}
            </select>
          </label>
          <button className="btn btn-sm" onClick={findCameras} disabled={!!busy}>
            <Text message="Find cameras" />
          </button>
        </div>
        <p className="text-base-content/60 text-xs"><Text message="The monitor switches to the chosen camera within a second; enrolling uses it too." /></p>
      </section>

      {folderCard}
    </div>
  );
}
