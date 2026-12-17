import { useState } from "react";
import { useLanguage } from "../lib/i18n";
import { refreshLiveWatch } from "../lib/liveWatch";
import { allowCommand, reviewCommand, revokeCommand, setCommandMode, type CommandStatus, type CommandMode } from "../lib/tauri";
import ErrorDetails from "./ErrorDetails";

const modes = { warning: "Warning", lock: "Lock", off: "Off" } as const;

export function CommandProtection({ status }: { status: CommandStatus }) {
  const { t, language } = useLanguage();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function change(mode: CommandMode) {
    setBusy(true);
    setError("");
    try {
      await setCommandMode(mode);
      await refreshLiveWatch();
    } catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  }
  return (
    <section className="card card-border bg-base-100 p-4 gap-3" data-command-mode={status.mode}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2>{t("Command protection")}</h2>
        <div className="join" role="group" aria-label={t("Command protection")}>
          {(Object.keys(modes) as CommandMode[]).map(mode => (
            <button key={mode} className={`btn btn-sm join-item ${status.mode === mode ? "btn-primary" : ""}`}
              data-mode={mode} aria-pressed={status.mode === mode} disabled={busy || status.mode === mode}
              onClick={() => void change(mode)}>{t(modes[mode])}</button>
          ))}
        </div>
      </div>
      <p className="text-sm">{status.mode === "lock"
        ? t("Lock stops matching shells after launch. A command may already have run.")
        : status.mode === "warning"
          ? t("Warning lets matching commands run and flags them for review.")
          : t("Command checks and blocking are off. Other monitors are unchanged.")}</p>
      {status.mode !== "off" && !status.ready && !status.error && <p role="status">{t("Loading…")}</p>}
      <p className="text-xs text-base-content/65">{t("Applies to new shells in your Windows session. Short commands can finish between checks. Changing modes clears approvals.")}</p>
      {!status.native && <p className="text-xs text-warning">{t("Native detection is unavailable. Only the Windows command watcher is available.")}</p>}
      {(error || status.error) && <div role="alert" className="alert alert-error alert-soft"><ErrorDetails error={error || status.error} /></div>}
      {status.approvals.map(entry => (
        <div className="flex items-center gap-3 text-xs" key={entry.id}>
          <span>{t("One retry allowed until {time}", { time: new Date(entry.until).toLocaleTimeString(language) })}</span>
          <button className="link" onClick={async () => {
            try { await revokeCommand(entry.id); await refreshLiveWatch(); }
            catch (e) { setError(String(e)); }
          }}>{t("Revoke")}</button>
        </div>
      ))}
    </section>
  );
}

export function CommandReview({ id }: { id: string }) {
  const { t } = useLanguage();
  const [details, setDetails] = useState<Awaited<ReturnType<typeof reviewCommand>>>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function review() {
    setBusy(true);
    setError("");
    try {
      if (!details) setDetails(await reviewCommand(id));
      else {
        await allowCommand(id);
        setDetails(undefined);
        await refreshLiveWatch();
      }
    } catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  }
  return (
    <div className="flex flex-col items-start gap-2 text-sm">
      {details && (
        <div className="w-full rounded-box bg-base-200 p-3 break-all">
          <div className="text-xs text-base-content/70">{t("Parent program")}</div>
          <code>{details.parent}</code>
          <div className="mt-2 text-xs text-base-content/70">{t("Command line")}</div>
          <code className="block">{details.executable}</code>
          <pre dir="ltr" className="mt-1 max-h-52 overflow-auto whitespace-pre-wrap">{details.command}</pre>
          <p className="mt-2">{t("Allow one identical retry from this parent process within five minutes. Run it yourself when ready.")}</p>
        </div>
      )}
      <div className="flex gap-2">
        <button className="btn btn-sm btn-outline" disabled={busy} onClick={() => void review()}>
          {details ? t("Allow one retry") : t("Review command")}
        </button>
        {details && <button className="btn btn-sm" onClick={() => setDetails(undefined)}>{t("Close")}</button>}
      </div>
      {error && <ErrorDetails error={error} />}
    </div>
  );
}
