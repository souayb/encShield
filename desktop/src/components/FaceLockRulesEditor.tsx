import { Text, useLanguage } from "../lib/i18n";
import { useState, type FormEvent } from "react";
import type { FaceLockRules } from "../lib/tauri";

type RuleChanges = { previous: FaceLockRules; rules: FaceLockRules };

const triggers = [
  {
    title: "Clear unknown face",
    description: "Locks when a nearby face scores below the match cutoff in consecutive checks.",
    enabled: "lock_on_clear_face",
    count: "strikes_to_lock",
  },
  {
    title: "Unverified face stays in view",
    description: "Counts consecutive checks with a nearby face that still hasn’t been recognized. This includes turned or partly covered faces.",
    enabled: "lock_on_unverified_face",
    count: "unclear_strikes_to_lock",
  },
] as const;

const detectionInputs = [
  { key: "threshold", label: "Match cutoff", min: 0.05, max: 0.95, step: 0.001 },
  { key: "min_face_width", label: "Minimum face width (px)", min: 1, max: 1920, step: 1 },
  { key: "check_interval_sec", label: "Check interval (seconds)", min: 0.1, max: 5, step: 0.01 },
] as const;

const trustInputs = [
  { key: "trust_after_signins", label: "Successful unlocks", min: 2, max: 10 },
  { key: "trust_window_min", label: "Count unlocks within (min)", min: 1, max: 60 },
  { key: "trust_minutes", label: "Pause duration (min)", min: 1, max: 60 },
] as const;

export default function FaceLockRulesEditor({ current, model, suggested, busy, keyboardSupported, restartNeeded, onSave }: {
  current: FaceLockRules;
  model: string;
  suggested?: number | null;
  busy: boolean;
  keyboardSupported: boolean;
  restartNeeded: boolean;
  onSave: (changes: RuleChanges) => Promise<boolean>;
}) {
  const { t: ui } = useLanguage();
  const [edit, setEdit] = useState<RuleChanges | null>(null);
  const rules = edit?.rules ?? current;
  const changed = edit !== null && Object.keys(current).some((key) => rules[key as keyof FaceLockRules] !== current[key as keyof FaceLockRules]);

  function change(patch: Partial<FaceLockRules>) {
    setEdit((draft) => ({ previous: draft?.previous ?? current, rules: { ...(draft?.rules ?? current), ...patch } }));
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (edit && changed && !busy && await onSave(edit)) setEdit(null);
  }

  return (
    <form onSubmit={save} aria-labelledby="detection-rules-title" className="card card-border bg-base-100 p-4 gap-3">
      <h2 id="detection-rules-title"><Text message="Detection rules" /></h2>
      <fieldset disabled={busy} className="grid gap-3">
        {keyboardSupported && (
          <div className="rounded-box border border-base-300 p-3 flex flex-col gap-2">
            <label className="flex items-center justify-between gap-3 font-medium">
              <Text message="Require allowed faces when typing" />
              <input type="checkbox" name="lock_on_unverified_input" className="toggle toggle-sm toggle-primary" checked={rules.lock_on_unverified_input}
                onChange={(event) => change({ lock_on_unverified_input: event.target.checked })} />
            </label>
            <p className="text-sm text-base-content/75">
              <Text message="After keyboard activity, FaceLock locks the PC unless a fresh frame within one second shows at least one face and every detected face is allowed. A covered camera, no face or an unknown face can trigger a lock." />
            </p>
            <p className="text-xs text-base-content/65">
              <Text message="Includes distant faces. FaceLock records no keystrokes and skips this check while paused." />
            </p>
          </div>
        )}
        <div className="grid gap-3 md:grid-cols-2">
          <div className="rounded-box border border-base-300 p-3 flex flex-col gap-2">
            <label className="flex items-center justify-between gap-3 font-medium">
              <Text message="Lock if the camera goes offline" />
              <input type="checkbox" className="toggle toggle-sm toggle-primary" checked={rules.lock_on_camera_loss}
                onChange={(event) => change({ lock_on_camera_loss: event.target.checked })} />
            </label>
            <p className="text-sm text-base-content/65">
              <Text message="While FaceLock is watching, a disconnected camera or a frozen or nearly black image can trigger a lock." />
              {" "}<Text message="FaceLock allows at least 8 seconds for the first frame. A dark frame or camera error ends this allowance. Typing checks still take one second." />
            </p>
            <label className="flex flex-wrap items-center gap-2 text-sm mt-auto">
              <Text message="Time without a usable frame (sec)" />
              <input className="input input-sm w-20" type="number" min={3} max={30} step={1} required
                value={Number.isFinite(rules.camera_loss_sec) ? rules.camera_loss_sec : ""}
                onChange={(event) => change({ camera_loss_sec: event.target.valueAsNumber })} />
            </label>
          </div>
          <div className="rounded-box border border-base-300 p-3 flex flex-col gap-2">
            <label className="flex items-center justify-between gap-3 font-medium">
              <Text message="Pause all FaceLock rules after repeated unlocks" />
              <input type="checkbox" name="trust_enabled" className="toggle toggle-sm toggle-primary" checked={rules.trust_enabled}
                onChange={(event) => change({ trust_enabled: event.target.checked })} />
            </label>
            <p className="text-sm text-base-content/65">
              <Text message="Only successful unlocks after FaceLock locks the device count. Password, PIN and biometric unlocks all count. The pause includes camera and typing checks." />
            </p>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              {trustInputs.map(({ key, label, min, max }) => (
                <label key={key} className="flex flex-col gap-1 text-sm">
                  {ui(label)}
                  <input className="input input-sm w-full" name={key} type="number" min={min} max={max} step={1} required
                    value={Number.isFinite(rules[key]) ? rules[key] : ""}
                    onChange={(event) => change({ [key]: event.target.valueAsNumber })} />
                </label>
              ))}
            </div>
          </div>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          {triggers.map(({ title, description, enabled, count }) => (
            <div key={enabled} className="rounded-box border border-base-300 p-3 flex flex-col gap-2">
              <label className="flex items-center justify-between gap-3 font-medium">
                {ui(title)}
                <input type="checkbox" className="toggle toggle-sm toggle-primary" checked={rules[enabled]}
                  onChange={(event) => change({ [enabled]: event.target.checked })} />
              </label>
              <p className="text-sm text-base-content/65">{ui(description)}</p>
              <label className="flex flex-wrap items-center gap-2 text-sm mt-auto">
                <Text message="Consecutive checks" />
                <input className="input input-sm w-20" type="number" min={1} max={60} step={1} required
                  aria-label={ui("{title}: consecutive checks", { title: ui(title) })}
                  value={Number.isFinite(rules[count]) ? rules[count] : ""}
                  onChange={(event) => change({ [count]: event.target.valueAsNumber })} />
              </label>
            </div>
          ))}
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          {detectionInputs.map(({ key, label, min, max, step }) => (
            <label key={key} className="flex flex-col gap-1 text-sm">
              <span>{ui(label)}</span>
              <input className="input input-sm w-full" type="number" min={min} max={max} step={step} required
                value={Number.isFinite(rules[key]) ? rules[key] : ""}
                onChange={(event) => change({ [key]: event.target.valueAsNumber })} />
            </label>
          ))}
        </div>
        <p className="text-sm text-base-content/65">
          {ui("Lowering the cutoff for {model} can reduce mistaken locks. Increasing the minimum face width helps ignore people farther away.", { model })}
          {suggested != null && suggested !== rules.threshold && (
            <>{" "}<button type="button" className="link link-primary" onClick={() => change({ threshold: suggested })}>{ui("Use suggested cutoff ({value})", { value: suggested.toFixed(3) })}</button></>
          )}
        </p>
        {!rules.lock_on_clear_face && !rules.lock_on_unverified_face && !rules.lock_on_camera_loss && !rules.lock_on_unverified_input && (
          <p className="alert alert-warning alert-soft text-sm"><Text message="All automatic lock rules are off." /></p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <button type="submit" className="btn btn-primary btn-sm" disabled={!changed}>
            {ui(restartNeeded ? "Save and restart FaceLock" : "Save detection rules")}
          </button>
          {edit && <button type="button" className="btn btn-ghost btn-sm" onClick={() => setEdit(null)}><Text message="Discard edits" /></button>}
        </div>
      </fieldset>
    </form>
  );
}
