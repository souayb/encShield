import { useState, type FormEvent } from "react";
import { setupFleetServer, type FleetServer, type FleetSource, type ServerSetupResult } from "../lib/fleet";
import { errorMessage } from "../lib/format";

export default function FleetSetup({ source, existing, wazuhEnabled, onRegistered, onClose }: {
  source: FleetSource;
  existing?: FleetServer;
  wazuhEnabled: boolean;
  onRegistered: (id: string) => void;
  onClose: () => void;
}) {
  const [name, setName] = useState(existing?.name ?? "");
  const [id, setId] = useState(existing?.id ?? "");
  const [target, setTarget] = useState(existing?.ssh_host ?? "");
  const [wazuh, setWazuh] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ServerSetupResult>();
  const [error, setError] = useState("");
  const effectiveId = id || name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    setResult(undefined);
    try {
      const response = await setupFleetServer(source, { id: effectiveId, name, sshHost: target, installWazuh: wazuh, existingServer: !!existing });
      setResult(response);
      if (response.registered) onRegistered(response.id);
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel" aria-label="Server setup">
    <div className="fleet-heading-row">
      <h2>{existing ? `Set up ${existing.name}` : "Add a server"}</h2>
      <button onClick={onClose} disabled={busy}>Close</button>
    </div>
    <p className="muted">Use an existing Debian or Ubuntu server reachable from this hub over SSH. Setup uses this computer’s SSH key and an already trusted host key, and requires non-interactive sudo.</p>
    <form className="fleet-toolbar" onSubmit={submit}>
      <label>Name <input required maxLength={80} value={name} readOnly={!!existing || busy} onChange={(event) => setName(event.target.value)} /></label>
      <label>Server ID <input pattern="[a-z0-9][a-z0-9\-]{0,62}" maxLength={63} placeholder={effectiveId || "Generated from name"}
        value={id} readOnly={!!existing || busy} onChange={(event) => setId(event.target.value)} /></label>
      <label>SSH destination <input required maxLength={285} placeholder="user@server" value={target} readOnly={busy}
        onChange={(event) => setTarget(event.target.value)} /></label>
      {wazuhEnabled && <label><input type="checkbox" checked={wazuh} disabled={busy} onChange={(event) => setWazuh(event.target.checked)} /> Also install Wazuh</label>}
      <button type="submit" className="fleet-primary" disabled={busy || !effectiveId}>
        {busy ? "Setting up agents…" : existing ? "Set up agents" : "Register and install Alloy"}
      </button>
    </form>
    {busy && <p role="status" className="muted">Checking SSH, configuring the agents, and waiting for the first live sample.</p>}
    {error && <p role="alert" className="error">{error}</p>}
    {result && <div role="status" className={result.reporting && result.wazuh !== "failed" ? "fleet-good" : "fleet-warn"}>
      {result.registered && <p>Server registered · Alloy {result.alloy}{result.wazuh !== "skipped" ? ` · Wazuh ${result.wazuh}` : ""}</p>}
      <p className="fleet-answer">{result.message}</p>
    </div>}
  </section>;
}
