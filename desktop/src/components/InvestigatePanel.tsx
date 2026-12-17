import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { statusAlert } from "../lib/ui";
import { ReactNode, useEffect, useState } from "react";
import {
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

type Busy = null | "stop" | "scan" | "quarantine" | string;

/** Side panel to trace where a program came from and neutralize it. */
export default function InvestigatePanel({ path, onClose, onChanged, readOnly }: { path: string; onClose: () => void; onChanged?: () => void; readOnly?: boolean }) {
  const { language, t: ui } = useLanguage();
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
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50" onClick={onClose}>
      <aside className="flex h-full w-full max-w-2xl flex-col bg-base-200 shadow-2xl" onClick={(e) => e.stopPropagation()} role="dialog" aria-label={`Investigate ${name}`}>
        <header className="flex items-start justify-between gap-3 border-b border-base-300 bg-base-100 p-4">
          <div className="min-w-0">
            <h1 className="truncate">{name}</h1>
            <p className="text-base-content/60 text-xs font-mono truncate" title={path}>
              {path}
            </p>
          </div>
          <button className="btn btn-circle btn-ghost btn-sm" onClick={onClose} aria-label={ui("Close")}>
            ✕
          </button>
        </header>

        <div className="flex flex-1 flex-col gap-4 overflow-y-auto p-4">
          {loading && !data && (
            <div className="card card-border bg-base-100 flex-row items-center gap-3 p-4">
              <span className="loading loading-spinner loading-sm" /> <Text message="Tracing where this program came from…" />
            </div>
          )}
          {error && <div className="alert alert-error alert-soft"><ErrorDetails error={error} /></div>}
          {notice && (
            <div role="alert" className={notice.tone === "warn" ? "alert alert-warning alert-soft" : "alert alert-info alert-soft"}>
              {notice.text}
            </div>
          )}

          {data && file && (
            <>
              {verdict && (
                <div role="status" className={`${statusAlert(verdict.tone)} alert-vertical items-start gap-1`}>
                  <strong>{verdict.title}</strong>
                  <span className="text-sm">{verdict.detail}</span>
                </div>
              )}

              {!readOnly && <section className="card card-border bg-base-100 p-4 gap-3">
                <h2><Text message="Actions" /></h2>
                {data.protectedReason && <p className="text-base-content/60 text-xs">{data.protectedReason}</p>}
                <div className="grid gap-2 sm:grid-cols-2">
                  <ActionButton
                    label={ui("Stop it")}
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
                        label={ui("Scan with Defender")}
                        hint={ui("removes it if it's known malware")}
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
                    </>
                  )}
                  <ActionButton
                    label={ui("Quarantine")}
                    hint={ui("stop, then move into a locked folder (restorable)")}
                    danger
                    disabled={blocked || !file.exists || busy !== null}
                    busy={busy === "quarantine"}
                    onClick={() =>
                      run(
                        "quarantine",
                        `Quarantine ${name}?\n\nIt will be stopped and moved out of\n${path}\ninto the EncShield quarantine. You can restore or permanently delete it later from the Security tab.` +
                          (autostarts(data) ? "\n\nTip: also disable its startup entries and scheduled tasks below so nothing tries to relaunch it." : ""),
                        async () => {
                          await quarantineProgram(path);
                          return `${name} was stopped and moved to quarantine. Restore or delete it from Security > Quarantine.`;
                        },
                      )
                    }
                  />
                </div>
              </section>}

              <section className="card card-border bg-base-100 p-4 gap-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2><Text message="Where it came from" /></h2>
                  {(file.hostUrl || file.referrerUrl) && (
                    <label className="label cursor-pointer gap-2 text-sm text-base-content text-xs">
                      <input className="checkbox checkbox-sm" type="checkbox" checked={showFullUrls} onChange={(e) => setShowFullUrls(e.target.checked)} /> <Text message="Show full URLs" />
                    </label>
                  )}
                </div>
                <ul className="list-disc space-y-1 pl-5">
                  {data.originSummary.map((lead) => (
                    <li key={lead}>{lead}</li>
                  ))}
                </ul>
                <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2">
                  {file.hostUrl && <Fact label={ui("Download URL")}>{showFullUrls ? file.hostUrl : redact(file.hostUrl)}</Fact>}
                  {file.referrerUrl && <Fact label={ui("From page")}>{showFullUrls ? file.referrerUrl : redact(file.referrerUrl)}</Fact>}
                  {file.zoneId !== null && <Fact label={hostOs === "windows" ? ui("Windows zone") : ui("Quarantine flag")}>{hostOs === "windows" ? zoneName(file.zoneId) : ui("Downloaded from the internet (checked by Gatekeeper)")}</Fact>}
                  {file.downloadAgent && <Fact label={ui("Downloaded by")}>{file.downloadAgent}</Fact>}
                  {file.createdUtc && <Fact label={ui("Arrived on disk")}>{new Date(file.createdUtc).toLocaleString(language)}</Fact>}
                  {data.instances.map((i) => (
                    <Fact key={i.pid} label={`Running (PID ${i.pid})`}>
                      since {new Date(i.startedAtMs).toLocaleString(language)}
                      {i.parentName && (
                        <>
                          , launched by <strong title={i.parentExe ?? undefined}>{i.parentName}</strong>
                          {i.parentPid !== null && ` (PID ${i.parentPid})`}
                        </>
                      )}
                      <div className="font-mono text-xs text-base-content/60">{i.commandLine}</div>
                    </Fact>
                  ))}
                </dl>
                {showFullUrls && <p className="text-base-content/60 text-xs"><Text message="Full URLs can contain access tokens. Don't paste them anywhere public." /></p>}
              </section>

              <section className="card card-border bg-base-100 p-4 gap-3">
                <h2><Text message="How it starts automatically" /></h2>
                {!autostarts(data) && <p className="text-base-content/60"><Text message="No startup entries, scheduled tasks or services launch this program." /></p>}
                <ul className="list -mx-4 -mb-4">
                  {data.startupEntries.map((entry) => (
                    <li className="list-row items-center" key={entry.id}>
                      <div className="min-w-0">
                        <strong><Text message="Startup entry" /></strong> {entry.name} <span className="text-base-content/60 text-xs">({entry.location})</span>
                        <div className="font-mono text-xs text-base-content/60 truncate">{entry.command}</div>
                      </div>
                      <button className="btn btn-sm"
                        disabled={readOnly || !entry.enabled || !entry.canToggle || busy !== null}
                        title={entry.canToggle ? undefined : ui("Requires administrator")}
                        onClick={() =>
                          run(entry.id, null, async () => {
                            await setStartupEntryEnabled(entry.id, false);
                            return `Startup entry "${entry.name}" disabled.`;
                          })
                        }
                      >
                        {entry.enabled ? "Disable" : ui("Disabled")}
                      </button>
                    </li>
                  ))}
                  {file.scheduledTasks.map((task) => (
                    <li className="list-row items-center" key={task.path + task.name}>
                      <div className="min-w-0">
                        <strong><Text message="Scheduled task" /></strong> {task.path}
                        {task.name} <span className="text-base-content/60 text-xs">({task.state})</span>
                        <div className="font-mono text-xs text-base-content/60 truncate">{task.command}</div>
                      </div>
                      <button className="btn btn-sm"
                        disabled={readOnly || task.state === "Disabled" || blocked || busy !== null}
                        onClick={() =>
                          run(`task:${task.name}`, null, async () => {
                            await disableProgramTask(path, task.path, task.name);
                            return `Scheduled task "${task.name}" disabled.`;
                          })
                        }
                      >
                        {task.state === "Disabled" ? ui("Disabled") : "Disable"}
                      </button>
                    </li>
                  ))}
                  {file.services.map((service) => (
                    <li className="list-row items-center" key={service.name}>
                      <div className="min-w-0">
                        <strong><Text message="Service" /></strong> {service.displayName}{" "}
                        <span className="text-base-content/60 text-xs">
                          ({service.state}, {service.startMode})
                        </span>
                        <div className="font-mono text-xs text-base-content/60 truncate">{service.pathName}</div>
                      </div>
                      <span className="text-base-content/60 text-xs"><Text message="Stop it in services.msc (admin)" /></span>
                    </li>
                  ))}
                </ul>
              </section>

              <section className="card card-border bg-base-100 p-4 gap-3">
                <h2><Text message="File" /></h2>
                <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2">
                  <Fact label={ui("Publisher")}>
                    {file.signatureStatus === "Valid" ? (
                      <>
                        {file.signer} <span className="badge badge-sm badge-soft badge-success"><Text message="verified" /></span>
                      </>
                    ) : (
                      <span className="text-error">{file.signatureStatus === "NotSigned" ? ui("Not signed") : (file.signatureStatus ?? "Unknown")}</span>
                    )}
                  </Fact>
                  {(file.productName || file.companyName) && (
                    <Fact label={ui("Claims to be")}>{[file.productName, file.companyName && `by ${file.companyName}`].filter(Boolean).join(" ")}</Fact>
                  )}
                  {file.installedProgram && <Fact label={ui("Installed program")}>{file.installedProgram.name}</Fact>}
                  <Fact label={ui("Size")}>{file.exists ? formatBytes(file.sizeBytes) : "file no longer exists"}</Fact>
                  {file.sha256 && (
                    <Fact label="SHA-256">
                      <span className="font-mono text-xs">{file.sha256}</span>
                    </Fact>
                  )}
                </dl>
                <div className="flex flex-wrap items-center gap-2">
                  {file.sha256 && (
                    <button className="btn btn-sm"
                      onClick={() => openExternal(`https://www.virustotal.com/gui/file/${file.sha256}`)}
                      title={ui("Sends only the file's hash (not the file) to VirusTotal")}
                    >
                      <Text message="Look up hash on VirusTotal ↗" />
                    </button>
                  )}
                  {file.exists && <button className="btn btn-sm" onClick={() => revealInFileManager(path).catch((e) => setError(errorMessage(e)))}><Text message="Show in {manager}" values={{ manager: fileManagerName }} /></button>}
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
  const { t: ui } = useLanguage();
  return (
    <button className={`btn h-auto flex-col items-start gap-0.5 py-2 text-left ${props.danger ? "btn-error btn-outline" : ""}`} onClick={props.onClick} disabled={props.disabled}>
      <span className="flex items-center gap-2">
        {props.busy && <span className="loading loading-spinner loading-xs" />}
        {props.busy ? ui("Working…") : props.label}
      </span>
      <span className="text-xs font-normal opacity-70">{props.hint}</span>
    </button>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-base-content/60">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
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
  const writable = hostOs === "windows" ? ["\\downloads\\", "\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\"] : ["/downloads/", "/tmp/", "/private/var/tmp/", "/users/shared/", "/.trash/"];
  const fromWritable = writable.some((p) => lower.includes(p));
  const unsigned = f.signatureStatus !== null && f.signatureStatus !== "Valid";
  if (unsigned && (fromWritable || f.zoneId === 3)) {
    return {
      tone: "fail",
      title: "Looks suspicious",
      detail:
        hostOs === "windows"
          ? "Unsigned and downloaded from the internet or running from a user folder. Scan it with Defender, then quarantine it if you don't recognize it."
          : "Unsigned and downloaded from the internet or running from a user folder. Quarantine it if you don't recognize it.",
    };
  }
  if (unsigned || fromWritable) {
    return { tone: "warn", title: "Worth checking", detail: "Its publisher can't be verified, or it runs from an unusual folder. Check the leads below before deciding." };
  }
  return { tone: "pass", title: "Looks legitimate", detail: `Signed by ${f.signer ?? "a verified publisher"}. Removing it is probably not necessary.` };
}
