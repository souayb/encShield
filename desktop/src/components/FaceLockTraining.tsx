import { useState } from "react";
import { useLanguage } from "../lib/i18n";
import type { FaceLockComparison, FaceLockTrainingStatus } from "../lib/tauri";

interface Props {
  model: string;
  training: FaceLockTrainingStatus;
  busy: boolean;
  restartNeeded: boolean;
  onCompare: (done: (comparison: FaceLockComparison) => void) => Promise<boolean>;
  onApply: (token: string) => Promise<boolean>;
  onReset: () => Promise<boolean>;
}

export default function FaceLockTraining({ model, training, busy, restartNeeded, onCompare, onApply, onReset }: Props) {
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
      {training.saved && !training.active && (
        <p className="text-sm text-warning">{t("The saved weights no longer match the model, cutoff or samples. FaceLock is using the original model.")}</p>
      )}
      {result && (
        <div className="flex flex-col gap-2" aria-live="polite">
          <p className="text-sm font-medium">{t("Held-out results at cutoff {value}", { value: number(result.cutoff) })}</p>
          <table className="table table-sm">
            <thead><tr><th>{t("Model")}</th><th>{t("Allowed people rejected")}</th><th>{t("Strangers accepted")}</th><th>{t("Score gap")}</th></tr></thead>
            <tbody>
              {(["before", "after"] as const).map(key => (
                <tr key={key} className={key === "after" ? "bg-base-200" : ""}>
                  <th>{key === "before" ? t("Original model") : t("Trained model")}</th>
                  <td>{result[key].rejected} / {result.allowed}</td>
                  <td>{result[key].accepted} / {result.strangers}</td>
                  <td>{number(result[key].gap)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="text-xs text-base-content/70">{t("The gap is the lowest allowed score minus the highest stranger score. Larger is better. A small sample cannot predict real-world accuracy.")}</p>
          {result.before.rejected === result.after.rejected && result.before.accepted === result.after.accepted &&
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
