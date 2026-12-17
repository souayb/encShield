import { translateKnown, translations } from "../lib/messages";
import ErrorDetails, { TechnicalDetails } from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useState, type FormEvent } from "react";
import { setupFleetServer, type FleetServer, type FleetSource, type ServerSetupAction, type ServerSetupResult } from "../lib/fleet";
import { errorMessage, hostOs } from "../lib/format";
import { isDesktop, pickFolder } from "../lib/tauri";

const folderKey = "desktop-analyser:fleet-registration-folder";
const checkLabels = { passed: "Passed", warning: "Attention", failed: "Failed" } as const;

function savedFolder() {
  try { return localStorage.getItem(folderKey) ?? ""; }
  catch { return ""; }
}

export default function FleetSetup({ source, existing, wazuhEnabled, onRegistered, onClose }: {
  source: FleetSource;
  existing?: FleetServer;
  wazuhEnabled: boolean;
  onRegistered: (id: string) => void;
  onClose: () => void;
}) {
  const { language, t: ui } = useLanguage();
  const [name, setName] = useState(existing?.name ?? "");
  const [id, setId] = useState(existing?.id ?? "");
  const [registeredId, setRegisteredId] = useState(existing?.id);
  const [target, setTarget] = useState(existing?.ssh_host ?? "");
  const [directory, setDirectory] = useState(savedFolder);
  const [folderOpen, setFolderOpen] = useState(false);
  const [wazuh, setWazuh] = useState(false);
  const [busy, setBusy] = useState<ServerSetupAction>();
  const [result, setResult] = useState<ServerSetupResult>();
  const [error, setError] = useState("");
  const [copyStatus, setCopyStatus] = useState("");
  const canEdit = hostOs === "windows";
  const effectiveId = registeredId || id || name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);
  const checks = result?.checks ?? [];
  const failed = result?.checks
    ? checks.some(check => check.status !== "passed")
    : !result?.reporting || result.wazuh === "failed";
  const report = result && [
    `Server ${result.id || effectiveId}`, result.message,
    ...checks.map(check => `[${checkLabels[check.status]}] ${check.step} · ${check.message}${check.detail ? "\n" + check.detail : ""}`),
  ].join("\n\n");

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const submitted = (event.nativeEvent as SubmitEvent).submitter?.getAttribute("value");
    const action = !canEdit ? "install" : submitted === "diagnose" || submitted === "install" ? submitted : "save";
    setBusy(action);
    setError("");
    setResult(undefined);
    setCopyStatus("");
    try {
      const response = await setupFleetServer(source, {
        action, id: effectiveId, name, sshHost: target, installWazuh: wazuh,
        existingServer: !!registeredId, registrationDirectory: canEdit ? directory.trim() || undefined : undefined,
      });
      setResult(response);
      const folderCheck = response.checks?.find(check => check.step === "Registration folder");
      if (folderCheck?.status === "failed") setFolderOpen(true);
      if (folderCheck?.status === "passed") {
        try { localStorage.setItem(folderKey, directory.trim()); } catch { /* Session-only setting. */ }
      }
      if (response.registered) {
        setRegisteredId(response.id);
        onRegistered(response.id);
      }
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(undefined);
    }
  }

  async function browse() {
    try {
      const selected = await pickFolder();
      if (selected) setDirectory(selected);
    } catch (failure) { setError(errorMessage(failure)); }
  }

  async function copyReport() {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(report);
      setCopyStatus("Report copied.");
    } catch { setCopyStatus("Select the report text to copy it."); }
  }

  return <section className="panel fleet-server-setup" aria-label={ui("Server setup")}>
    <div className="fleet-heading-row">
      <h2>{registeredId ? (canEdit ? ui("Edit server") : ui("Set up agents")) : ui("Add a server")}</h2>
      <button onClick={onClose} disabled={!!busy}><Text message="Close" /></button>
    </div>
    <p className="muted">{canEdit
      ? ui("Save server records the details in the local Fleet hub. Test connection and agent installation use the SSH destination you enter.")
      : ui("Setup connects to a Debian or Ubuntu server using this computer’s SSH key. The server must already have a trusted host key and allow non-interactive sudo.")}</p>
    <form onSubmit={submit}>
      <div className="fleet-toolbar">
        <label><Text message="Name" /> <input required maxLength={80} value={name} readOnly={!!busy || (!canEdit && !!registeredId)} onChange={(event) => setName(event.target.value)} /></label>
        <label><Text message="Server ID" /> <input pattern={"[a-z0-9][a-z0-9\\-]{0,62}"} maxLength={63} placeholder={effectiveId || ui("Generated from name")}
          value={registeredId ?? id} readOnly={!!registeredId || !!busy} onChange={(event) => setId(event.target.value)} /></label>
        <label><Text message="SSH destination" /> <input required maxLength={285} placeholder="user@server" value={target} readOnly={!!busy}
          onChange={(event) => setTarget(event.target.value)} /></label>
      </div>
      {canEdit && <details open={folderOpen} onToggle={event => setFolderOpen(event.currentTarget.open)}>
        <summary><Text message="Registration folder" /></summary>
        <p className="muted small">{ui("Choose the Windows directory mounted at {path} in the Fleet hub. Leave empty to use the configured default.", { path: "/app/registered-servers" })}</p>
        <div className="fleet-toolbar">
          <input aria-label={ui("Windows registration folder")} value={directory} maxLength={1000} readOnly={!!busy} onChange={event => setDirectory(event.target.value)} />
          {isDesktop && <button type="button" onClick={() => void browse()} disabled={!!busy}><Text message="Browse…" /></button>}
        </div>
      </details>}
      <div className="fleet-toolbar">
        {canEdit && <>
          <button type="submit" value="save" className="fleet-primary" disabled={!!busy || !effectiveId}>{registeredId ? ui("Save changes") : ui("Save server")}</button>
          <button type="submit" value="diagnose" disabled={!!busy || !effectiveId}><Text message="Verify connection and agents" /></button>
        </>}
        <button type="submit" value="install" className={canEdit ? undefined : "fleet-primary"} disabled={!!busy || !effectiveId}>
          {canEdit ? ui("Save and install agents") : registeredId ? ui("Set up agents") : ui("Register and install Alloy")}
        </button>
        {wazuhEnabled && <label><input type="checkbox" checked={wazuh} disabled={!!busy} onChange={(event) => setWazuh(event.target.checked)} /> <Text message="Also install Wazuh" /></label>}
      </div>
    </form>
    {busy && <p role="status" className="muted">{busy === "save" ? ui("Saving server details…") : busy === "diagnose" ? ui("Checking the hub, SSH, and agent status…") : ui("Saving the server and setting up agents…")}</p>}
    {error && <p role="alert" className="error"><ErrorDetails error={error} /></p>}
    {result && <div className="fleet-server-report">
      <p role="status" className={failed ? "fleet-warn" : "fleet-good"}>{failed ? <ErrorDetails error={result.message} /> : <><Text message="Server setup completed." /><TechnicalDetails detail={result.message} /></>}</p>
      {result.registered && <p className="muted"><Text message="Server registered" />{result.alloy !== "pending" ? ` · Alloy ${result.alloy}` : ""}{result.wazuh !== "skipped" ? ` · Wazuh ${result.wazuh}` : ""}</p>}
      {checks.length > 0 && <ul aria-label={ui("Connection checks")}>
        {checks.map((check, index) => <li key={check.step}>
          <strong>{Object.hasOwn(translations, check.step) ? translateKnown(language, check.step) : ui("Check {count}", { count: index + 1 })}</strong> <span className={check.status === "passed" ? "fleet-good" : "fleet-warn"}>{ui(checkLabels[check.status])}</span>
          <TechnicalDetails detail={[check.step, check.message, check.detail].filter(Boolean).join("\n")} />
        </li>)}
      </ul>}
      {report && <details>
        <summary><Text message="Technical details" /></summary>
        <textarea aria-label={ui("Diagnostic report")} readOnly rows={6} value={report} />
        <button type="button" onClick={() => void copyReport()}><Text message="Copy report" /></button>
        {copyStatus && <span role="status" className="muted"> {translateKnown(language, copyStatus)}</span>}
      </details>}
    </div>}
  </section>;
}
