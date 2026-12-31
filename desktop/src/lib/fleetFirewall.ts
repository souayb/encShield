import { electronDesktop } from "./tauri";
import type { FleetServer } from "./fleet";

export interface ServerFirewallRule {
  action: "allow" | "deny";
  direction: "in" | "out";
  protocol: "tcp" | "udp";
  port: number;
  peer: string;
}

export interface ManagedFirewallRule extends ServerFirewallRule {
  id: string;
}

export interface ServerFirewallReport {
  enabled: boolean;
  defaults: string | null;
  rules: Array<{ text: string; managed: ManagedFirewallRule | null }>;
}

export type ServerFirewallChange = { action: "list" }
  | { action: "add"; rule: ServerFirewallRule }
  | { action: "remove"; rule: ManagedFirewallRule };

export function firewallRuleDescription({ action, direction, protocol, port, peer }: ServerFirewallRule) {
  const address = peer.trim();
  const incoming = direction === "in";
  return `${action === "allow" ? "Allow" : "Deny"} ${incoming ? "incoming" : "outgoing"} ${protocol.toUpperCase()} on port ${port} ${incoming ? "from" : "to"} ${address && address !== "any" ? address : "any address"}`;
}

export function firewallAiContext(report: ServerFirewallReport | null, selectedRule: number | null) {
  // Comments and managed IDs can contain details the model doesn't need to see.
  const ruleText = ({ text }: ServerFirewallReport["rules"][number]) =>
    text.replace(/\s+comment\s.*$/i, "").slice(0, 400);
  const rules = report?.rules ?? [];
  const selected = selectedRule === null ? undefined : rules[selectedRule];
  return {
    ufwActive: report?.enabled ?? null,
    defaultPolicy: report?.defaults?.slice(0, 240) ?? null,
    selectedRule: selected ? ruleText(selected) : null,
    rules: rules.slice(0, 40).map(ruleText),
    omittedRuleCount: Math.max(0, rules.length - 40),
  };
}

export function validateFirewallDraft(rule: ServerFirewallRule): Promise<ServerFirewallRule> {
  if (!electronDesktop) throw new Error("Open EncShield in Electron to review the suggested rule.");
  return electronDesktop.invoke("fleet_firewall_validate_rule", { rule });
}

export function serverFirewall(port: number, server: FleetServer, change: { action: "list" }): Promise<ServerFirewallReport>;
export function serverFirewall(port: number, server: FleetServer, change: Exclude<ServerFirewallChange, { action: "list" }>): Promise<null>;
export async function serverFirewall(port: number, server: FleetServer, change: ServerFirewallChange) {
  if (!electronDesktop) throw new Error("Open EncShield in Electron to manage the selected server’s firewall.");
  return electronDesktop.invoke("fleet_firewall", {
    port, serverId: server.id, expectedSshHost: server.ssh_host, ...change,
  });
}
