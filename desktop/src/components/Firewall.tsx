import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { lazy, Suspense, useEffect, useRef, useState, type FormEvent } from "react";
import { queryFleet, savedFleetPort, type FleetServer } from "../lib/fleet";
import { firewallRuleDescription, serverFirewall, type ServerFirewallChange, type ServerFirewallReport, type ServerFirewallRule } from "../lib/fleetFirewall";
import { errorMessage } from "../lib/format";
import { confirmAction, electronDesktop } from "../lib/tauri";

type Change = Exclude<ServerFirewallChange, { action: "list" }>;
const initialRule: ServerFirewallRule = { action: "deny", direction: "in", protocol: "tcp", port: 0, peer: "" };
const FirewallAssistant = lazy(() => import("./FirewallAssistant"));

export default function Firewall({ active, initialServerId, onAiSettings }: {
  active: boolean; initialServerId: string; onAiSettings: () => void;
}) {
  const { t: ui } = useLanguage();
  const [inventory, setInventory] = useState<FleetServer[]>([]);
  const [serverId, setServerId] = useState(initialServerId);
  const [port, setPort] = useState(savedFleetPort);
  const [reload, setReload] = useState(0);
  const [loadingServers, setLoadingServers] = useState(true);
  const [report, setReport] = useState<ServerFirewallReport | null>(null);
  const [rule, setRule] = useState(initialRule);
  const [aiRuleIndex, setAiRuleIndex] = useState<number | null>(null);
  const assistant = useRef<HTMLDivElement>(null);
  const ruleEditor = useRef<HTMLFormElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState<{ adding: boolean; server: string; enabled?: boolean }>();
  const server = inventory.find(item => item.id === serverId);

  useEffect(() => {
    if (!active || !electronDesktop) return;
    let activeRequest = true;
    const port = savedFleetPort();
    setPort(port);
    setLoadingServers(true);
    setReport(null);
    setAiRuleIndex(null);
    setError("");
    setNotice(undefined);
    queryFleet({ demo: false, port }, { kind: "servers" }).then(servers => {
      if (!activeRequest) return;
      setInventory(servers);
      setServerId(id => servers.some(server => server.id === id && server.ssh_host) ? id : "");
    }).catch(error => {
      if (!activeRequest) return;
      setInventory([]);
      setError(errorMessage(error));
    }).finally(() => { if (activeRequest) setLoadingServers(false); });
    return () => { activeRequest = false; };
  }, [active, reload]);

  async function loadRules() {
    if (!server?.ssh_host) return;
    setBusy(true);
    setReport(null);
    setAiRuleIndex(null);
    setError("");
    setNotice(undefined);
    try { setReport(await serverFirewall(port, server, { action: "list" })); }
    catch (error) { setError(errorMessage(error)); }
    finally { setBusy(false); }
  }

  async function changeRules(change: Change) {
    if (!server?.ssh_host) return;
    const details = firewallRuleDescription(change.rule);
    const destination = `${server.name} (${server.ssh_host})`;
    setBusy(true);
    setError("");
    setNotice(undefined);
    try {
      const adding = change.action === "add";
      const effect = report?.enabled
        ? ui("New rules are placed above existing UFW user rules.")
        : ui("UFW was inactive at the last check. This rule takes effect once UFW is active.");
      if (!(await confirmAction(
        `${ui(adding ? "Add this rule on {server}?" : "Remove this rule from {server}?", { server: destination })}\n\n${details}${adding ? `\n\n${effect}` : ""}`,
        ui(adding ? "Add server firewall rule" : "Remove server firewall rule"),
      ))) return;
      await serverFirewall(port, server, change);
      setNotice({ adding, server: destination });
      setReport(null);
      setAiRuleIndex(null);
      const updated = await serverFirewall(port, server, { action: "list" });
      setReport(updated);
      if (adding) setNotice({ adding, server: destination, enabled: updated.enabled });
    } catch (error) { setError(errorMessage(error)); }
    finally { setBusy(false); }
  }

  function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void changeRules({ action: "add", rule });
  }

  function reviewDraft(draft: ServerFirewallRule) {
    setRule({ ...draft, peer: draft.peer === "any" ? "" : draft.peer });
    ruleEditor.current?.focus();
    ruleEditor.current?.scrollIntoView({ block: "nearest" });
  }

  return (
    <div className="flex flex-col gap-4">
      <header>
        <h1><Text message="Server Firewall" /></h1>
        <p className="mt-1 text-base-content/65"><Text message="View UFW rules and manage EncShield rules on a registered Linux server over SSH." /></p>
      </header>
      {!electronDesktop ? (
        <p className="alert alert-info alert-soft"><Text message="Open EncShield with Electron to manage server firewalls." /></p>
      ) : (
        <>
          <div className="flex flex-wrap items-end gap-2">
            <label className="flex flex-col gap-1 text-sm">
              <Text message="Server" />
              <select className="select select-sm min-w-56" value={serverId} disabled={loadingServers || busy}
                onChange={event => {
                  setServerId(event.target.value);
                  setReport(null);
                  setAiRuleIndex(null);
                  setError("");
                  setNotice(undefined);
                  setRule(initialRule);
                }}>
                <option value="">{loadingServers ? ui("Loading servers…") : ui("Select a server")}</option>
                {inventory.map(item => (
                  <option key={item.id} value={item.id} disabled={!item.ssh_host}>
                    {item.name} · {item.ssh_host || ui("SSH setup required")}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" className="btn btn-sm btn-primary" onClick={loadRules} disabled={!server?.ssh_host || loadingServers || busy}>
              {busy && <span className="loading loading-spinner loading-xs" />}
              {report ? ui("Refresh rules") : ui("Load rules")}
            </button>
            <button type="button" className="btn btn-sm" disabled={busy || loadingServers} onClick={() => {
              setReport(null);
              setNotice(undefined);
              setReload(count => count + 1);
            }}><Text message="Reload servers" /></button>
          </div>
          {!loadingServers && !error && !inventory.some(item => item.ssh_host) && (
            <p className="text-sm text-base-content/65"><Text message="Add a server with an SSH destination in Server Monitoring." /></p>
          )}
          {error && <div role="alert" className="alert alert-error alert-soft text-sm whitespace-pre-wrap"><ErrorDetails error={error} /></div>}
          {notice && <div role="status" className="alert alert-success alert-soft text-sm">{ui(notice.adding ? "Rule added on {server}." : "Rule removed from {server}.", { server: notice.server })}{notice.enabled !== undefined && " " + ui(notice.enabled ? "UFW is active." : "UFW is inactive.")}</div>}
          {report && server && (
            <section className="card card-border bg-base-100 gap-3 p-4">
              <div className="flex flex-wrap items-center gap-2">
                <h2>{server.name}</h2>
                <span className="text-sm text-base-content/65">{server.ssh_host}</span>
                <span className={`badge badge-soft ${report.enabled ? "badge-success" : "badge-warning"}`}>{ui(report.enabled ? "UFW is active." : "UFW is inactive.")}</span>
              </div>
              {report.defaults && <p className="text-sm text-base-content/65">{ui("Default policy")} · {report.defaults}</p>}
              {!report.enabled && <p className="text-sm"><Text message="Configured rules take effect when UFW is enabled on the server." /></p>}
              {report.rules.length ? (
                <ul className="divide-y divide-base-300">
                  {report.rules.map((entry, index) => (
                    <li key={entry.managed?.id ?? `${index}:${entry.text}`} className="flex flex-wrap items-center justify-between gap-2 py-2">
                      <code className="text-xs break-all">{entry.text}</code>
                      <div className="flex flex-wrap gap-1">
                        <button type="button" className="btn btn-xs btn-ghost text-primary" disabled={busy}
                          aria-label={`Explain rule ${index + 1} with AI`} onClick={() => {
                            setAiRuleIndex(index);
                            assistant.current?.focus();
                            assistant.current?.scrollIntoView({ block: "nearest" });
                          }}><Text message="Explain with AI" /></button>
                        {entry.managed && (
                          <button type="button" className="btn btn-xs btn-ghost text-error" disabled={busy} onClick={() => {
                            if (entry.managed) void changeRules({ action: "remove", rule: entry.managed });
                          }}><Text message="Remove" /></button>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              ) : <p className="text-sm text-base-content/65"><Text message="This server has no configured UFW rules." /></p>}
            </section>
          )}
          {active && server?.ssh_host && <div ref={assistant} tabIndex={-1}>
            <Suspense fallback={<p role="status" className="text-sm text-base-content/65">Loading firewall assistant…</p>}>
              <FirewallAssistant key={`${server.id}:${server.ssh_host}:${report ? aiRuleIndex ?? "policy" : "setup"}`}
                report={report} selectedRule={aiRuleIndex} disabled={busy || loadingServers}
                onClearRule={() => setAiRuleIndex(null)} onAiSettings={onAiSettings} onReview={reviewDraft} />
            </Suspense>
          </div>}
          {report && server && (
            <form ref={ruleEditor} tabIndex={-1} aria-labelledby="firewall-editor-title" className="card card-border bg-base-100 gap-3 p-4" onSubmit={add}>
              <h2 id="firewall-editor-title"><Text message="Add rule" /></h2>
              <fieldset className="flex flex-wrap items-end gap-3" disabled={busy}>
                <label className="flex flex-col gap-1 text-sm"><Text message="Action" />
                  <select className="select select-sm" value={rule.action} onChange={event => setRule({ ...rule, action: event.target.value === "allow" ? "allow" : "deny" })}>
                    <option value="deny">{ui("Deny")}</option><option value="allow">{ui("Allow")}</option>
                  </select>
                </label>
                <label className="flex flex-col gap-1 text-sm"><Text message="Direction" />
                  <select className="select select-sm" value={rule.direction} onChange={event => setRule({ ...rule, direction: event.target.value === "out" ? "out" : "in" })}>
                    <option value="in">{ui("Incoming")}</option><option value="out">{ui("Outgoing")}</option>
                  </select>
                </label>
                <label className="flex flex-col gap-1 text-sm"><Text message="Protocol" />
                  <select className="select select-sm" value={rule.protocol} onChange={event => setRule({ ...rule, protocol: event.target.value === "udp" ? "udp" : "tcp" })}>
                    <option value="tcp">TCP</option><option value="udp">UDP</option>
                  </select>
                </label>
                <label className="flex flex-col gap-1 text-sm"><Text message="Port" />
                  <input className="input input-sm w-24" type="number" min={1} max={65535} step={1} required value={rule.port || ""}
                    onChange={event => setRule({ ...rule, port: event.target.valueAsNumber })} />
                </label>
                <label className="flex flex-col gap-1 text-sm">{rule.direction === "in" ? ui("Source") : ui("Destination")} <Text message="IP or network" />
                  <input className="input input-sm" placeholder={ui("Anywhere")} maxLength={49} value={rule.peer}
                    onChange={event => setRule({ ...rule, peer: event.target.value })} />
                </label>
                <button type="submit" className="btn btn-sm btn-primary"><Text message="Review rule" /></button>
              </fieldset>
              <p className="text-sm text-base-content/65"><Text message="EncShield protects the active SSH port. Manage SSH access from the server console." /></p>
            </form>
          )}
        </>
      )}
    </div>
  );
}
