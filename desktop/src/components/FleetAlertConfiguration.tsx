import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useCallback, useState, type FormEvent } from "react";
import { loadFleetAlertConfiguration, savedFleetPort, saveFleetAlertConfiguration, type FleetAlertRules, type FleetThreshold } from "../lib/fleet";
import { errorMessage } from "../lib/format";
import { useFleetReading } from "../lib/useFleetReading";
import FleetFeedback from "./FleetFeedback";

const rules = [
  { key: "cpu", label: "High CPU usage" },
  { key: "memory", label: "High memory usage" },
  { key: "disk", label: "Root disk almost full" },
] as const;

export default function FleetAlertConfiguration({ active }: { active: boolean }) {
  const port = savedFleetPort();
  const [refresh, setRefresh] = useState(0);
  const load = useCallback(() => loadFleetAlertConfiguration(port), [port]);
  const reading = useFleetReading(load, active, refresh, 0);

  return <div className="fleet-page flex flex-col gap-4">
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1><Text message="Alert Configuration" /></h1>
        <p className="text-base-content/60"><Text message="Set when Fleet Monitor raises CPU, memory, and root disk alerts for your servers." /></p>
      </div>
      <button className="btn btn-sm" onClick={() => setRefresh((value) => value + 1)}><Text message="Reload rules" /></button>
    </header>
    <FleetFeedback reading={reading} />
    {reading.data?.editable === false && <div className="alert alert-info alert-soft">
      <Text message="This hub uses Prometheus rule files. Enable app-managed alert rules on the Fleet hub to edit them here." />
    </div>}
    {reading.data?.editable && !reading.error && <RuleEditor
      key={`${port}:${refresh}:${reading.data.configuration.revision}`}
      initial={reading.data.configuration}
      port={port}
    />}
  </div>;
}

function RuleEditor({ initial, port }: { initial: FleetAlertRules; port: number }) {
  const { t: ui } = useLanguage();
  const [saved, setSaved] = useState(initial);
  const [draft, setDraft] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [didSave, setDidSave] = useState(false);
  const changed = JSON.stringify(saved) !== JSON.stringify(draft);

  function edit(rule: typeof rules[number]["key"], changes: Partial<FleetThreshold>) {
    setDraft((value) => ({ ...value, [rule]: { ...value[rule], ...changes } }));
    setDidSave(false);
    setSaveError("");
  }

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!changed || busy) return;
    setBusy(true);
    setSaveError("");
    try {
      const updated = await saveFleetAlertConfiguration(port, draft);
      setDraft(updated);
      setSaved(updated);
      setDidSave(true);
    } catch (error) {
      setSaveError(errorMessage(error));
    } finally {
      setBusy(false);
    }
  }

  return <form onSubmit={save} aria-label={ui("Fleet alert rules")} className="flex flex-col gap-3">
    {rules.map(({ key, label }) => {
      const rule = draft[key];
      return <fieldset key={key} aria-labelledby={`fleet-alert-${key}`} disabled={busy} className="card card-border bg-base-100 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id={`fleet-alert-${key}`}>{ui(label)}</h2>
          <label className="label">
            <input type="checkbox" className="toggle toggle-sm toggle-primary" checked={rule.enabled} onChange={(event) => edit(key, { enabled: event.target.checked })} />
            <Text message="Enabled" />
          </label>
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          <label className="fieldset">
            <span className="fieldset-legend"><Text message="Threshold (%)" /></span>
            <input className="input input-sm w-full" type="number" min={1} max={100} step={1} required
              value={Number.isFinite(rule.thresholdPercent) ? rule.thresholdPercent : ""}
              onChange={(event) => edit(key, { thresholdPercent: event.target.valueAsNumber })} />
          </label>
          <label className="fieldset">
            <span className="fieldset-legend"><Text message="Hold time (minutes)" /></span>
            <input className="input input-sm w-full" type="number" min={0} max={1440} step={1} required
              value={Number.isFinite(rule.forMinutes) ? rule.forMinutes : ""}
              onChange={(event) => edit(key, { forMinutes: event.target.valueAsNumber })} />
          </label>
          <label className="fieldset">
            <span className="fieldset-legend"><Text message="Severity" /></span>
            <select className="select select-sm w-full" value={rule.severity}
              onChange={(event) => edit(key, { severity: event.target.value as FleetThreshold["severity"] })}>
              <option value="info">{ui("Info")}</option>
              <option value="warning">{ui("Warning")}</option>
              <option value="critical">{ui("Critical")}</option>
            </select>
          </label>
        </div>
      </fieldset>;
    })}
    <p className="text-sm text-base-content/60"><Text message="An enabled rule fires after usage stays above its threshold for the hold time. A hold time of zero fires on the next evaluation." /></p>
    <div className="flex flex-wrap items-center gap-3">
      <button className="btn btn-primary btn-sm" type="submit" disabled={busy || !changed}>{busy ? ui("Saving…") : ui("Save rules")}</button>
      {didSave && <span role="status" className="text-success">{ui("Rules saved. Prometheus applies the changes on its next reload.")}</span>}
      {saveError && <span role="alert" className="text-error"><ErrorDetails error={saveError} /></span>}
    </div>
  </form>;
}
