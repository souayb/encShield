import { useEffect, useMemo, useState } from "react";
import {
  addFirewallRule,
  confirmAction,
  FirewallReport,
  fixFirewallSetting,
  FwLevel,
  FwRule,
  getFirewallReport,
  NewFirewallRule,
  pickAnyFile,
  removeFirewallRule,
} from "../lib/tauri";
import { errorMessage } from "../lib/format";
import Icon from "./Icon";

type View = "attention" | "allowIn" | "added" | "all";

const LEVEL_ORDER: Record<FwLevel, number> = { risk: 0, warn: 1, info: 2 };
const LEVEL_BADGE: Record<FwLevel, string> = { risk: "badge-error", warn: "badge-warning", info: "badge-info" };
const LEVEL_TEXT: Record<FwLevel, string> = { risk: "text-error", warn: "text-warning", info: "text-info" };
const LEVEL_LABEL: Record<FwLevel, string> = { risk: "Risk", warn: "Check", info: "Note" };
const PAGE = 100;

function worst(r: FwRule): FwLevel | null {
  return r.findings.reduce<FwLevel | null>((w, f) => (w === null || LEVEL_ORDER[f.level] < LEVEL_ORDER[w] ? f.level : w), null);
}

export default function Firewall() {
  const [report, setReport] = useState<FirewallReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [view, setView] = useState<View>("attention");
  const [query, setQuery] = useState("");
  const [showDisabled, setShowDisabled] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  const [adding, setAdding] = useState(false);
  const [elevated, setElevated] = useState(false);

  async function load(withAdmin = elevated) {
    setLoading(true);
    setError(null);
    try {
      setReport(await getFirewallReport(withAdmin));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load(false);
  }, []);

  async function act(key: string, work: () => Promise<void>, message: string) {
    setBusy(key);
    setError(null);
    setDone(null);
    try {
      await work();
      setDone(message);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  }

  async function remove(r: FwRule) {
    const system = r.origin === "system";
    const ok = await confirmAction(
      `Remove the firewall rule "${r.name}"?${system ? "\n\nThis rule came with the system or an installed app. Removing it can stop a feature from working; it can't be restored from here." : ""}`,
      "Remove firewall rule",
    );
    if (ok) await act(`rm:${r.id}`, () => removeFirewallRule(r.id), `Removed "${r.name}".`);
  }

  const rules = report?.rules ?? [];
  const attention = useMemo(() => rules.filter((r) => r.findings.some((f) => f.level !== "info")), [rules]);
  const counts = {
    attention: attention.length,
    allowIn: rules.filter((r) => r.enabled && r.direction === "in" && r.action === "allow").length,
    added: rules.filter((r) => r.origin !== "system").length,
    all: rules.length,
  };

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rules
      .filter((r) => {
        if (view === "attention" && !r.findings.some((f) => f.level !== "info")) return false;
        if (view === "allowIn" && !(r.direction === "in" && r.action === "allow")) return false;
        if (view === "added" && r.origin === "system") return false;
        if (!showDisabled && !r.enabled && view !== "attention") return false;
        if (!q) return true;
        return [r.name, r.program, r.ports, r.remote, r.protocol].some((v) => v?.toLowerCase().includes(q));
      })
      .sort((a, b) => {
        const wa = worst(a), wb = worst(b);
        const la = wa ? LEVEL_ORDER[wa] : 9, lb = wb ? LEVEL_ORDER[wb] : 9;
        return la - lb || Number(b.enabled) - Number(a.enabled) || a.name.localeCompare(b.name);
      });
  }, [rules, view, query, showDisabled]);

  useEffect(() => setLimit(PAGE), [view, query, showDisabled]);
  useEffect(() => {
    if (report?.rulesLoaded && view === "attention" && counts.attention === 0 && rules.length > 0) setView(report.os === "windows" ? "added" : "all");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [report]);

  const settingIssues = report?.settings.filter((s) => s.level === "risk" || s.level === "warn").length ?? 0;

  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1>Firewall Rules</h1>
          <p className="text-base-content/60 mt-1 max-w-3xl">
            See what your firewall lets in and out, with each rule checked: leftovers for programs that are gone, programs in download or temporary folders,
            and services opened to everyone. Add or remove rules here; your system asks for an administrator password first.
          </p>
        </div>
        <div className="flex gap-2">
          {report?.canEdit && report.rulesLoaded && (
            <button className="btn btn-sm btn-primary" onClick={() => setAdding(true)}>
              Add rule
            </button>
          )}
          <button className="btn btn-sm" onClick={() => load()} disabled={loading}>
            {loading ? <span className="loading loading-spinner loading-xs" /> : <Icon name="refresh" />} Check again
          </button>
        </div>
      </header>

      {error && <div className="alert alert-soft alert-error text-sm whitespace-pre-wrap">{error}</div>}
      {done && <div className="alert alert-soft alert-success text-sm">{done}</div>}
      {report?.error && <div className="alert alert-soft alert-error text-sm">{report.error}</div>}

      {loading && !report && (
        <div className="card card-border bg-base-100 p-4 gap-3 flex-row items-center">
          <span className="loading loading-spinner loading-sm" />
          Reading the firewall's settings and rules…
        </div>
      )}

      {report && (
        <>
          <section className="stats stats-vertical lg:stats-horizontal card-border bg-base-100">
            <div className="stat">
              <div className="stat-title">{report.backend || "Firewall"}</div>
              <div className={`stat-value text-2xl ${report.enabled ? "text-success" : report.enabled === false ? "text-error" : ""}`}>
                {report.enabled ? "On" : report.enabled === false ? "Off" : report.available ? "Unknown" : "Unavailable"}
              </div>
              <div className="stat-desc">{settingIssues ? `${settingIssues} setting${settingIssues > 1 ? "s" : ""} to look at` : "settings look fine"}</div>
            </div>
            <div className="stat">
              <div className="stat-title">Rules</div>
              <div className="stat-value text-2xl">{report.rulesLoaded ? rules.length.toLocaleString() : "–"}</div>
              <div className="stat-desc">{report.rulesLoaded ? `${counts.allowIn} let connections in` : "not loaded yet"}</div>
            </div>
            <div className={`stat ${attention.some((r) => worst(r) === "risk") ? "bg-error/10" : ""}`}>
              <div className="stat-title">Need attention</div>
              <div className="stat-value text-2xl">{report.rulesLoaded ? attention.length : "–"}</div>
              <div className="stat-desc">rules that weaken the firewall</div>
            </div>
          </section>

          {report.settings.length > 0 && (
            <section className="card card-border bg-base-100">
              <ul className="divide-base-200 divide-y">
                {report.settings.map((s) => (
                  <li key={s.id} className="flex flex-wrap items-center justify-between gap-3 p-3 px-4">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-medium">{s.label}</span>
                        <span className={`badge badge-sm badge-soft ${s.level ? LEVEL_BADGE[s.level] : "badge-success"}`}>{s.value}</span>
                      </div>
                      {s.hint && <p className={`mt-0.5 text-sm ${s.level === "risk" ? "text-error" : "text-base-content/60"}`}>{s.hint}</p>}
                    </div>
                    {s.fixable && (
                      <button className="btn btn-sm" disabled={busy !== null} onClick={() => act(`fix:${s.id}`, () => fixFirewallSetting(s.id), `${s.label} turned on.`)}>
                        {busy === `fix:${s.id}` && <span className="loading loading-spinner loading-xs" />}
                        Turn on
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}

          {report.available && !report.rulesLoaded && report.readNeedsAdmin && (
            <div className="card card-border bg-base-100 p-6 text-center">
              <Icon name="key" className="mx-auto size-8 text-base-content/50" />
              <div className="mt-2 font-medium">Load the rules</div>
              <p className="text-base-content/60 mt-1 text-sm">{report.note}</p>
              <button
                className="btn btn-sm btn-primary mt-3 self-center"
                disabled={loading}
                onClick={() => {
                  setElevated(true);
                  load(true);
                }}
              >
                Load rules (asks for your password)
              </button>
            </div>
          )}

          {!report.available && report.note && <div className="alert alert-soft alert-info text-sm">{report.note}</div>}

          {report.rulesLoaded && (
            <section className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div role="tablist" className="tabs tabs-box tabs-sm">
                  {(
                    [
                      ["attention", "Needs attention"],
                      ["allowIn", "Let in"],
                      ["added", report.os === "windows" ? "Not built-in" : "Added by you"],
                      ["all", "All"],
                    ] as [View, string][]
                  ).map(([id, label]) => (
                    <button key={id} role="tab" className={`tab ${view === id ? "tab-active" : ""}`} onClick={() => setView(id)}>
                      {label} <span className="text-base-content/50 ms-1">{counts[id]}</span>
                    </button>
                  ))}
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  {rules.some((r) => !r.enabled) && (
                    <label className="flex cursor-pointer items-center gap-2 text-sm">
                      <input type="checkbox" className="toggle toggle-xs" checked={showDisabled} onChange={(e) => setShowDisabled(e.target.checked)} />
                      Show disabled
                    </label>
                  )}
                  <input className="input input-sm w-56" placeholder="Search name, program, port…" value={query} onChange={(e) => setQuery(e.target.value)} />
                </div>
              </div>

              {shown.length === 0 ? (
                <div className="card card-border bg-base-100 p-6 text-center">
                  <Icon name="shield" className="mx-auto size-8 text-success" />
                  <div className="mt-2 font-medium">{view === "attention" ? "No rule weakens the firewall" : "No rules here"}</div>
                  <p className="text-base-content/60 mt-1 text-sm">{rules.length === 0 ? "The firewall has no rules of its own yet." : "Try another tab or clear the search."}</p>
                </div>
              ) : (
                <div className="card card-border bg-base-100 overflow-hidden">
                  <ul className="divide-base-200 divide-y">
                    {shown.slice(0, limit).map((r) => (
                      <RuleRow key={r.id} rule={r} canEdit={report.canEdit} busy={busy === `rm:${r.id}`} disabled={busy !== null} onRemove={() => remove(r)} />
                    ))}
                  </ul>
                  {shown.length > limit && (
                    <button className="btn btn-ghost btn-sm m-2" onClick={() => setLimit((l) => l + PAGE)}>
                      Show more ({shown.length - limit} left)
                    </button>
                  )}
                </div>
              )}
              {report.note && <p className="text-base-content/50 text-xs">{report.note}</p>}
            </section>
          )}
        </>
      )}

      {adding && report && (
        <AddRuleDialog
          report={report}
          onClose={() => setAdding(false)}
          onAdd={async (rule) => {
            await addFirewallRule(rule);
            setAdding(false);
            setDone(`Added "${rule.name}".`);
            await load();
          }}
        />
      )}
    </div>
  );
}

function RuleRow({ rule: r, canEdit, busy, disabled, onRemove }: { rule: FwRule; canEdit: boolean; busy: boolean; disabled: boolean; onRemove: () => void }) {
  const allow = r.action === "allow";
  const details = [
    r.protocol && r.protocol.toUpperCase(),
    r.ports && `port ${r.ports}`,
    r.remote && `${r.direction === "in" ? "from" : "to"} ${r.remote}`,
    r.profiles && r.profiles !== "Any" && `${r.profiles} networks`,
  ].filter(Boolean);
  return (
    <li className={`flex flex-wrap items-start justify-between gap-3 p-3 px-4 ${r.enabled ? "" : "opacity-60"}`}>
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className={`badge badge-sm ${allow ? "badge-success" : "badge-error"} badge-soft`}>{allow ? "Allow" : "Block"}</span>
          <span className="badge badge-sm badge-ghost">{r.direction === "in" ? "Incoming" : "Outgoing"}</span>
          <span className="font-medium break-all">{r.name}</span>
          {!r.enabled && <span className="badge badge-sm badge-ghost">disabled</span>}
          {r.origin === "encshield" && <span className="badge badge-sm badge-primary badge-soft">added here</span>}
          {r.origin === "system" && <span className="badge badge-sm badge-ghost">built-in</span>}
        </div>
        {r.program && (
          <code className="text-base-content/70 block truncate text-xs" title={r.program}>
            {r.program}
          </code>
        )}
        <div className="text-base-content/60 text-xs">{details.length ? details.join(" · ") : r.program ? "any port, anywhere" : "all traffic"}</div>
        {r.findings.map((f, i) => (
          <div key={i} className={`flex items-start gap-1.5 text-xs ${LEVEL_TEXT[f.level]}`}>
            <span className={`badge badge-xs ${LEVEL_BADGE[f.level]} badge-soft mt-px`}>{LEVEL_LABEL[f.level]}</span>
            <span>{f.message}</span>
          </div>
        ))}
      </div>
      {canEdit && (
        <button className="btn btn-ghost btn-sm" disabled={disabled} onClick={onRemove}>
          {busy && <span className="loading loading-spinner loading-xs" />}
          Remove
        </button>
      )}
    </li>
  );
}

function AddRuleDialog({ report, onClose, onAdd }: { report: FirewallReport; onClose: () => void; onAdd: (rule: NewFirewallRule) => Promise<void> }) {
  const cap = report.capabilities;
  const [rule, setRule] = useState<NewFirewallRule>({ name: "", direction: "in", action: "block", program: "", protocol: cap.byPort ? "tcp" : null, port: "", remote: "" });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const set = (patch: Partial<NewFirewallRule>) => setRule((r) => ({ ...r, ...patch }));

  async function choose() {
    const path = await pickAnyFile();
    if (!path) return;
    const base = path.split(/[\\/]/).filter(Boolean).pop()?.replace(/\.(app|exe)$/i, "") ?? "";
    set({ program: path, name: rule.name || base });
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await onAdd({
        ...rule,
        name: rule.name.trim(),
        program: rule.program?.trim() || null,
        port: rule.port?.trim() || null,
        remote: rule.remote?.trim() || null,
        protocol: cap.byPort ? rule.protocol : null,
      });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  const needsSomething = !cap.programRequired && !rule.program?.trim() && !rule.port?.trim() && !rule.remote?.trim();
  const invalid = !rule.name.trim() || (cap.programRequired && !rule.program?.trim()) || needsSomething;

  return (
    <dialog className="modal modal-open" onClose={onClose}>
      <form className="modal-box flex max-w-lg flex-col gap-3" onSubmit={submit}>
        <h3 className="text-lg font-semibold">Add a firewall rule</h3>
        <p className="text-base-content/60 text-sm">
          {cap.programRequired
            ? "On macOS a rule is for one program: allow or block the connections other machines start to it."
            : "Match a program, a port, an address, or a mix. Rules that match everything aren't allowed."}
        </p>

        <div className="grid grid-cols-2 gap-3">
          <label className="flex flex-col gap-1 text-sm">
            Action
            <select className="select select-sm" value={rule.action} onChange={(e) => set({ action: e.target.value as "allow" | "block" })}>
              <option value="block">Block</option>
              <option value="allow">Allow</option>
            </select>
          </label>
          <label className="flex flex-col gap-1 text-sm">
            Direction
            <select className="select select-sm" value={rule.direction} disabled={!cap.outbound} onChange={(e) => set({ direction: e.target.value as "in" | "out" })}>
              <option value="in">Incoming</option>
              {cap.outbound && <option value="out">Outgoing</option>}
            </select>
          </label>
        </div>

        {cap.byProgram && (
          <label className="flex flex-col gap-1 text-sm">
            Program{cap.programRequired ? "" : " (optional)"}
            <div className="join">
              <input className="input input-sm join-item flex-1" placeholder={report.os === "windows" ? "C:\\Program Files\\App\\app.exe" : "/Applications/App.app"} value={rule.program ?? ""} onChange={(e) => set({ program: e.target.value })} />
              <button type="button" className="btn btn-sm join-item" onClick={choose}>
                Browse…
              </button>
            </div>
          </label>
        )}

        {cap.byPort && (
          <div className="grid grid-cols-[7rem_1fr] gap-3">
            <label className="flex flex-col gap-1 text-sm">
              Protocol
              <select className="select select-sm" value={rule.protocol ?? "any"} onChange={(e) => set({ protocol: e.target.value as "tcp" | "udp" | "any" })}>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="any">Any</option>
              </select>
            </label>
            <label className="flex flex-col gap-1 text-sm">
              {rule.direction === "in" ? "Port on this computer" : "Port on the other side"} (optional)
              <input className="input input-sm" placeholder="22, 443 or 8000-8080" value={rule.port ?? ""} onChange={(e) => set({ port: e.target.value })} />
            </label>
          </div>
        )}

        {cap.remote && (
          <label className="flex flex-col gap-1 text-sm">
            {rule.direction === "in" ? "From address" : "To address"} (optional)
            <input className="input input-sm" placeholder="Anywhere, or 192.168.1.0/24, 203.0.113.7" value={rule.remote ?? ""} onChange={(e) => set({ remote: e.target.value })} />
          </label>
        )}

        <label className="flex flex-col gap-1 text-sm">
          Name
          <input className="input input-sm" maxLength={80} placeholder="What this rule is for" value={rule.name} onChange={(e) => set({ name: e.target.value })} />
        </label>

        {needsSomething && rule.name.trim() && <p className="text-warning text-xs">Give a program, a port or an address.</p>}
        {error && <div className="alert alert-soft alert-error text-sm whitespace-pre-wrap">{error}</div>}

        <div className="modal-action mt-1">
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClose} disabled={saving}>
            Cancel
          </button>
          <button type="submit" className="btn btn-sm btn-primary" disabled={invalid || saving}>
            {saving && <span className="loading loading-spinner loading-xs" />}
            Add rule
          </button>
        </div>
      </form>
      <button type="button" className="modal-backdrop" aria-label="Close" onClick={onClose} />
    </dialog>
  );
}
