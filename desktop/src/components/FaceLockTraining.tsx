import { useState } from "react";
import { useLanguage } from "../lib/i18n";
import type { FaceLockAngleResult, FaceLockComparison, FaceLockTrainingStatus } from "../lib/tauri";

interface Props {
  model: string;
  training: FaceLockTrainingStatus;
  busy: boolean;
  restartNeeded: boolean;
  people: string[];
  paused: boolean;
  angleResult: FaceLockAngleResult | null;
  onAngles: (person: string, save: boolean) => Promise<boolean>;
  onCompare: (done: (comparison: FaceLockComparison) => void) => Promise<boolean>;
  onApply: (token: string) => Promise<boolean>;
  onReset: () => Promise<boolean>;
}

export default function FaceLockTraining({
  model, training, busy, restartNeeded, people, paused, angleResult, onAngles, onCompare, onApply, onReset,
}: Props) {
  const [selected, setSelected] = useState("");
  const person = people.includes(selected) ? selected : people[0];
  const { t, language } = useLanguage();
  const [result, setResult] = useState<FaceLockComparison | null>(null);
  const ready = training.smallest_group >= training.min_person && training.strangers >= training.min_strangers;
  const number = (value: number) => value.toLocaleString(language, { maximumFractionDigits: 4 });
  return (
    <section className="card card-border bg-base-100 p-4 gap-3" aria-labelledby="training-title">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <h2 id="training-title">{t("Local training")}</h2>
        <span className={`badge badge-sm badge-soft ${training.active ? "badge-success" : "badge-neutral"}`}>
          {training.active ? t("Trained weights enabled") : t("Original model")} · {model}
        </span>
      </div>
      <p className="text-sm">{t("Triplet loss adjusts how FaceLock compares faces using your saved samples and reviewed strangers. Training stays on this device.")}</p>
      <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm text-base-content/75">
        <span>{t("Fewest samples per person")}: <b>{training.smallest_group} / {training.min_person}</b></span>
        <span>{t("Reviewed stranger samples")}: <b>{training.strangers} / {training.min_strangers}</b></span>
      </div>
      <p className="text-sm text-base-content/70">
        {t("Use Add samples in different lighting and poses. Only mark a clear face as a stranger if you are sure. Camera failures cannot be used for training.")}
      </p>
      {training.angles != null && person && (
        <div className="rounded-box border border-base-300 p-3 space-y-2 text-sm" data-angle-training>
          <div className="flex items-center justify-between flex-wrap gap-2">
            <h3 className="font-medium">{t("Head angles")}</h3>
            <span>{t("Training samples at an angle")}: {training.angles}</span>
          </div>
          <p>{t("Test without saving, or add verified angles for local training. Only numerical samples are saved. The camera closes after 28 seconds.")}</p>
          <p className="text-xs text-base-content/70">{t("Moderate turns require a match of at least {score}. Extreme angles stay unverified.", { score: number(training.angle_cutoff ?? 0.55) })}</p>
          {!paused && <p className="text-warning">{t("Pause FaceLock before testing head angles.")}</p>}
          <div className="flex flex-wrap gap-2 items-center">
            <select className="select select-sm w-auto" aria-label={t("Allowed people")} value={person} disabled={busy}
              onChange={event => setSelected(event.target.value)}>
              {people.map(p => <option key={p}>{p}</option>)}
            </select>
            <button type="button" className="btn btn-sm btn-outline" disabled={!paused || busy || restartNeeded}
              onClick={() => void onAngles(person, false)}>{t("Test angles")}</button>
            <button type="button" className="btn btn-sm btn-outline btn-primary" disabled={!paused || busy || restartNeeded || training.active}
              onClick={() => { setResult(null); void onAngles(person, true); }}>{t("Add angles for training")}</button>
          </div>
          {angleResult && <div role="status" className="space-y-1">
            <p>{t("Matched {matched} of {total} frames, including {angles} angled views. Added {added} training samples.", {
              matched: angleResult.matched, total: angleResult.frames, angles: angleResult.angles, added: angleResult.added,
            })}</p>
            <p>{t("Typing timeouts in simulation · Front only {before} · With angles {after}", { before: angleResult.timeouts[0], after: angleResult.timeouts[1] })}</p>
          </div>}
        </div>
      )}
      {training.saved && !training.active && (
        <p className="text-sm text-warning">{t("The saved weights no longer match the model, cutoff or samples. FaceLock is using the original model.")}</p>
      )}
      {result && (
        <div className="flex flex-col gap-2" aria-live="polite">
          <p className="text-sm font-medium">{t("Held-out results at cutoff {value}", { value: number(result.cutoff) })}</p>
          <table className="table table-sm">
            <thead><tr><th>{t("Model")}</th><th>{t("Allowed people rejected")}</th>{!!result.angles && <th>{t("Angled views rejected")}</th>}<th>{t("Strangers accepted")}</th><th>{t("Score gap")}</th></tr></thead>
            <tbody>
              {(["before", "after"] as const).map(key => (
                <tr key={key} className={key === "after" ? "bg-base-200" : ""}>
                  <th>{key === "before" ? t("Original model") : t("Trained model")}</th>
                  <td>{result[key].rejected} / {result.allowed}</td>
                  {!!result.angles && <td>{result[key].angle_rejected} / {result.angles}</td>}
                  <td>{result[key].accepted} / {result.strangers}</td>
                  <td>{number(result[key].gap)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="text-xs text-base-content/70">{t("The gap is the lowest allowed score minus the highest stranger score. Larger is better. A small sample cannot predict real-world accuracy.")}</p>
          {result.before.rejected === result.after.rejected && result.before.accepted === result.after.accepted &&
            result.before.angle_rejected === result.after.angle_rejected &&
            <p className="text-sm">{t("Training did not change the error counts.")}</p>}
          {!result.eligible && <p className="text-sm text-warning">{t("This result did not pass validation. Add more varied samples before trying again.")}</p>}
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        {!training.active && (
          <button type="button" className="btn btn-sm btn-primary" data-train-facelock disabled={busy || !ready}
            onClick={() => { setResult(null); void onCompare(setResult); }}>
            {t("Train and compare")}
          </button>
        )}
        {result?.eligible && !training.active && (
          <button type="button" className="btn btn-sm btn-outline" disabled={busy || restartNeeded}
            onClick={async () => { if (!await onApply(result.token)) setResult(null); }}>
            {t("Apply trained weights")}
          </button>
        )}
        {training.saved && (
          <button type="button" className="btn btn-sm btn-outline" disabled={busy} onClick={onReset}>
            {training.active ? t("Restore original model") : t("Remove saved weights")}
          </button>
        )}
      </div>
    </section>
  );
}
