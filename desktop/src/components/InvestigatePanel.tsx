import { ReactNode, useEffect, useState } from "react";
import {
  blockProgramNetwork,
  confirmAction,
  defenderScan,
  disableProgramTask,
  Investigation,
  investigateProgram,
  openExternal,
  quarantineProgram,
  revealInFileManager,
  setStartupEntryEnabled,
  stopProgram,
} from "../lib/tauri";
import { errorMessage, fileManagerName, formatBytes, hostOs } from "../lib/format";
import { QUARANTINE_CHANGED } from "./QuarantineCard";

type Busy = null | "stop" | "scan" | "block" | "quarantine" | string;

/** Side panel to trace where a program came from and neutralize it. */
export default function InvestigatePanel({ path, onClose, onChanged }: { path: string; onClose: () => void; onChanged?: () => void }) {
  const [data, setData] = useState<Investigation | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<Busy>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: "info" | "warn"; text: string } | null>(null);
  const [showFullUrls, setShowFullUrls] = useState(false);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      setData(await investigateProgram(path));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, [path]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const name = path.split(/[\\/]/).pop() ?? path;

  async function run(kind: Busy, confirmText: string | null, action: () => Promise<string | null>, reload = true) {
    if (confirmText && !(await confirmAction(confirmText, name))) return;
    setBusy(kind);
    setError(null);
    setNotice(null);
    try {
      const text = await action();
      if (text) setNotice({ tone: "info", text });
      onChanged?.();
      window.dispatchEvent(new Event(QUARANTINE_CHANGED));
      if (reload) await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  }

  const file = data?.file;
  const blocked = Boolean(data?.protectedReason);
  const verdict = data ? assess(data) : null;

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()} role="dialog" aria-label={`Investigate ${name}`}>
        <header className="drawer-header">
          <div className="ellipsis">
            <h1 className="ellipsis">{name}</h1>
            <p className="muted small mono ellipsis" title={path}>
              {path}
            </p>
          </div>
          <button className="link" onClick={onClose} aria-label="Close">
            ✕
          </button>
        </header>

        <div className="drawer-body">
          {loading && !data && <div className="card">Tracing where this program came from…</div>}
          {error && <div className="error">{error}</div>}
          {notice && <div className={notice.tone === "warn" ? "error" : "info"}>{notice.text}</div>}

          {data && file && (
            <>
              {verdict && (
                <div className={`verdict ${verdict.tone}`}>
                  <strong>{verdict.title}</strong>
                  <span>{verdict.detail}</span>
                </div>
              )}

              <section className="card">
                <h2>Actions</h2>
                {data.protectedReason && <p className="muted small">{data.protectedReason}</p>}
                <div className="action-grid">
                  <ActionButton
                    label="Stop it"
                    hint={data.instances.length ? `${data.instances.length} running` : "not running"}
                    disabled={blocked || data.instances.length === 0 || busy !== null}
                    busy={busy === "stop"}
                    onClick={() =>
                      run("stop", `End every running copy of ${name}? Unsaved work in it will be lost.`, async () => {
                        const n = await stopProgram(path);
                        return `Stopped ${n} running instance(s).`;
                      })
                    }
                  />
                  {hostOs === "windows" && (
                    <>
                      <ActionButton
                        label="Scan with Defender"
                        hint="removes it if it's known malware"
                        disabled={!file.exists || busy !== null}
                        busy={busy === "scan"}
                        onClick={() =>
                          run("scan", null, async () => {
                            const result = await defenderScan(path);
                            if (!result.threatFound) return result.message;
                            setNotice({ tone: "warn", text: result.message });
                            return null;
                          })
                        }
                      />
                      <ActionButton
                        label="Block internet access"
                        hint={data.isAdmin ? "firewall rule, in and out" : "needs administrator"}
                        disabled={blocked || busy !== null}
                        busy={busy === "block"}
                        onClick={() =>
                          run(
                            "block",
                            `Add Windows Firewall rules that block all network traffic for ${name}?`,
                            async () => {
                              await blockProgramNetwork(path);
                              return `${name} can no longer reach the network. Remove the "Desktop Analyser block" rules in Windows Defender Firewall to undo.`;
                            },
                            false,
                          )
                        }
                      />
                    </>
                  )}
                  <ActionButton
                    label="Quarantine"
                    hint="stop, then move into a locked folder (restorable)"
                    danger
                    disabled={blocked || !file.exists || busy !== null}
                    busy={busy === "quarantine"}
                    onClick={() =>
                      run(
                        "quarantine",
                        `Quarantine ${name}?\n\nIt will be stopped and moved out of\n${path}\ninto Desktop Analyser's quarantine. You can restore or permanently delete it later from the Security tab.` +
                          (autostarts(data) ? "\n\nTip: also disable its startup entries and scheduled tasks below so nothing tries to relaunch it." : ""),
                        async () => {
                          await quarantineProgram(path);
                          return `${name} was stopped and moved to quarantine. Restore or delete it from Security > Quarantine.`;
                        },
                      )
                    }
                  />
                </div>
              </section>

              <section className="card">
                <div className="card-header">
                  <h2>Where it came from</h2>
                  {(file.hostUrl || file.referrerUrl) && (
                    <label className="check small">
                      <input type="checkbox" checked={showFullUrls} onChange={(e) => setShowFullUrls(e.target.checked)} /> Show full URLs
                    </label>
                  )}
                </div>
                <ul className="lead-list">
                  {data.originSummary.map((lead) => (
                    <li key={lead}>{lead}</li>
                  ))}
                </ul>
                <dl className="facts">
                  {file.hostUrl && <Fact label="Download URL">{showFullUrls ? file.hostUrl : redact(file.hostUrl)}</Fact>}
                  {file.referrerUrl && <Fact label="From page">{showFullUrls ? file.referrerUrl : redact(file.referrerUrl)}</Fact>}
                  {file.zoneId !== null && <Fact label={hostOs === "windows" ? "Windows zone" : "Quarantine flag"}>{hostOs === "windows" ? zoneName(file.zoneId) : "Downloaded from the internet (checked by Gatekeeper)"}</Fact>}
                  {file.downloadAgent && <Fact label="Downloaded by">{file.downloadAgent}</Fact>}
                  {file.createdUtc && <Fact label="Arrived on disk">{new Date(file.createdUtc).toLocaleString()}</Fact>}
                  {data.instances.map((i) => (
                    <Fact key={i.pid} label={`Running (PID ${i.pid})`}>
                      since {new Date(i.startedAtMs).toLocaleString()}
                      {i.parentName && (
                        <>
                          , launched by <strong title={i.parentExe ?? undefined}>{i.parentName}</strong>
                          {i.parentPid !== null && ` (PID ${i.parentPid})`}
                        </>
                      )}
                      <div className="mono small muted">{i.commandLine}</div>
                    </Fact>
                  ))}
                </dl>
                {showFullUrls && <p className="muted small">Full URLs can contain access tokens. Don't paste them anywhere public.</p>}
              </section>

              <section className="card">
                <h2>How it starts automatically</h2>
                {!autostarts(data) && <p className="muted">No startup entries, scheduled tasks or services launch this program.</p>}
                <ul className="persist-list">
                  {data.startupEntries.map((entry) => (
                    <li key={entry.id}>
                      <div>
                        <strong>Startup entry</strong> {entry.name} <span className="muted small">({entry.location})</span>
                        <div className="mono small muted ellipsis">{entry.command}</div>
                      </div>
                      <button
                        disabled={!entry.enabled || !entry.canToggle || busy !== null}
                        title={entry.canToggle ? undefined : "Requires administrator"}
                        onClick={() =>
                          run(entry.id, null, async () => {
                            await setStartupEntryEnabled(entry.id, false);
                            return `Startup entry "${entry.name}" disabled.`;
                          })
                        }
                      >
                        {entry.enabled ? "Disable" : "Disabled"}
                      </button>
                    </li>
                  ))}
                  {file.scheduledTasks.map((task) => (
                    <li key={task.path + task.name}>
                      <div>
                        <strong>Scheduled task</strong> {task.path}
                        {task.name} <span className="muted small">({task.state})</span>
                        <div className="mono small muted ellipsis">{task.command}</div>
                      </div>
                      <button
                        disabled={task.state === "Disabled" || blocked || busy !== null}
                        onClick={() =>
                          run(`task:${task.name}`, null, async () => {
                            await disableProgramTask(path, task.path, task.name);
                            return `Scheduled task "${task.name}" disabled.`;
                          })
                        }
                      >
                        {task.state === "Disabled" ? "Disabled" : "Disable"}
                      </button>
                    </li>
                  ))}
                  {file.services.map((service) => (
                    <li key={service.name}>
                      <div>
                        <strong>Service</strong> {service.displayName}{" "}
                        <span className="muted small">
                          ({service.state}, {service.startMode})
                        </span>
                        <div className="mono small muted ellipsis">{service.pathName}</div>
                      </div>
                      <span className="muted small">Stop it in services.msc (admin)</span>
                    </li>
                  ))}
                </ul>
              </section>

              <section className="card">
                <h2>File</h2>
                <dl className="facts">
                  <Fact label="Publisher">
                    {file.signatureStatus === "Valid" ? (
                      <>
                        {file.signer} <span className="badge pass">verified</span>
                      </>
                    ) : (
                      <span className="text-fail">{file.signatureStatus === "NotSigned" ? "Not signed" : (file.signatureStatus ?? "Unknown")}</span>
                    )}
                  </Fact>
                  {(file.productName || file.companyName) && (
                    <Fact label="Claims to be">{[file.productName, file.companyName && `by ${file.companyName}`].filter(Boolean).join(" ")}</Fact>
                  )}
                  {file.installedProgram && <Fact label="Installed program">{file.installedProgram.name}</Fact>}
                  <Fact label="Size">{file.exists ? formatBytes(file.sizeBytes) : "file no longer exists"}</Fact>
                  {file.sha256 && (
                    <Fact label="SHA-256">
                      <span className="mono small">{file.sha256}</span>
                    </Fact>
                  )}
                </dl>
                <div className="button-row">
                  {file.sha256 && (
                    <button
                      onClick={() => openExternal(`https://www.virustotal.com/gui/file/${file.sha256}`)}
                      title="Sends only the file's hash (not the file) to VirusTotal"
                    >
                      Look up hash on VirusTotal ↗
                    </button>
                  )}
                  {file.exists && <button onClick={() => revealInFileManager(path).catch((e) => setError(errorMessage(e)))}>Show in {fileManagerName}</button>}
                </div>
              </section>
            </>
          )}
        </div>
      </aside>
    </div>
  );
}

function ActionButton(props: { label: string; hint: string; onClick: () => void; disabled: boolean; busy: boolean; danger?: boolean }) {
  return (
    <button className={`action-button ${props.danger ? "danger" : ""}`} onClick={props.onClick} disabled={props.disabled}>
      <span>{props.busy ? "Working…" : props.label}</span>
      <span className="muted small">{props.hint}</span>
    </button>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </>
  );
}

function autostarts(d: Investigation) {
  return d.startupEntries.length + d.file.scheduledTasks.length + d.file.services.length > 0;
}

/** Same rule as threat::redact_url: drop query and fragment, which may hold tokens. */
function redact(url: string) {
  const cut = url.search(/[?#]/);
  return cut === -1 ? url : `${url.slice(0, cut)}?…`;
}

function zoneName(zone: number) {
  return ({ 0: "This computer", 1: "Local intranet", 2: "Trusted sites", 3: "Internet", 4: "Restricted sites" } as Record<number, string>)[zone] ?? `Zone ${zone}`;
}

function assess(d: Investigation): { tone: "fail" | "warn" | "pass"; title: string; detail: string } {
  const f = d.file;
  const lower = d.path.toLowerCase();
  const fromWritable = ["\\downloads\\", "\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\"].some((p) => lower.includes(p));
  const unsigned = f.signatureStatus !== null && f.signatureStatus !== "Valid";
  if (unsigned && (fromWritable || f.zoneId === 3)) {
    return {
      tone: "fail",
      title: "Looks suspicious",
      detail: "Unsigned and downloaded from the internet or running from a user folder. Scan it with Defender, then quarantine it if you don't recognize it.",
    };
  }
  if (unsigned || fromWritable) {
    return { tone: "warn", title: "Worth checking", detail: "Its publisher can't be verified, or it runs from an unusual folder. Check the leads below before deciding." };
  }
  return { tone: "pass", title: "Looks legitimate", detail: `Signed by ${f.signer ?? "a verified publisher"}. Removing it is probably not necessary.` };
}
