import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { lookup } from "node:dns/promises";
import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import { hostname, networkInterfaces } from "node:os";
import { join } from "node:path";
import type { ManagedFirewallRule, ServerFirewallChange, ServerFirewallReport, ServerFirewallRule } from "../src/lib/fleetFirewall";

const serverId = /^[a-z0-9][a-z0-9-]{0,62}$/;
const sshDestination = /^[a-z0-9_][a-z0-9_.-]{0,31}@[a-z0-9][a-z0-9.-]{0,252}$/i;
const ruleId = /^[a-f0-9]{32}$/;
const managedPrefix = "encshield-v1:";
const reportSeparator = "\n=== ENCSHIELD UFW RULES ===\n";

export function validateFirewallRule(input: unknown): ServerFirewallRule {
  if (!input || typeof input !== "object") throw new Error("Enter a firewall rule.");
  const { action, direction, protocol, port, peer } = input as Record<string, unknown>;
  if ((action !== "allow" && action !== "deny") || (direction !== "in" && direction !== "out") ||
      (protocol !== "tcp" && protocol !== "udp") || typeof port !== "number" ||
      !Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Choose a direction, TCP or UDP, and a port from 1 to 65535.");
  if (typeof peer !== "string" || peer.length > 49) throw new Error("Enter one IP address or CIDR network.");
  const address = peer.trim().toLowerCase() || "any";
  if (address !== "any") {
    const [ip, prefix, extra] = address.split("/");
    const family = /^[0-9a-f.:]+$/.test(ip) ? isIP(ip) : 0;
    if (!family || extra !== undefined || (prefix !== undefined &&
      (!/^\d{1,3}$/.test(prefix) || Number(prefix) > (family === 4 ? 32 : 128)))) {
      throw new Error("Enter one IPv4 or IPv6 address, a CIDR network, or leave the address blank for Anywhere.");
    }
  }
  return { action, direction, protocol, port, peer: address };
}

export function firewallChange(args: Record<string, unknown>): ServerFirewallChange {
  if (args.action === "list") return { action: "list" };
  if (args.action === "add") return { action: "add", rule: validateFirewallRule(args.rule) };
  if (args.action === "remove") {
    const rule = validateFirewallRule(args.rule);
    const id = (args.rule as Record<string, unknown>).id;
    if (typeof id !== "string" || !ruleId.test(id)) throw new Error("Select an EncShield rule to remove.");
    return { action: "remove", rule: { ...rule, id } };
  }
  throw new Error("Unknown server firewall action.");
}

function comment(rule: ManagedFirewallRule) {
  return `${managedPrefix}${rule.id}:${rule.action}:${rule.direction}:${rule.protocol}:${rule.port}:${rule.peer}`;
}

function managedRule(line: string): ManagedFirewallRule | null {
  const match = /\scomment\s+['"]?encshield-v1:([a-f0-9]{32}):(allow|deny):(in|out):(tcp|udp):(\d{1,5}):([a-z0-9:./]+)['"]?\s*$/.exec(line);
  if (!match) return null;
  const [, id, action, direction, protocol, port, peer] = match;
  try { return { id, ...validateFirewallRule({ action, direction, protocol, port: Number(port), peer }) }; }
  catch { return null; }
}

export function parseFirewallReport(output: string): ServerFirewallReport {
  const [status, added, extra] = output.replaceAll("\r", "").split(reportSeparator);
  const enabled = /^Status: (active|inactive)$/m.exec(status);
  if (!enabled || added === undefined || extra !== undefined || !/^Added user rules\b/m.test(added)) {
    throw new Error("The server returned an unexpected UFW report.");
  }
  return {
    enabled: enabled[1] === "active",
    defaults: /^Default:\s*(.+)$/m.exec(status)?.[1] ?? null,
    rules: added.split("\n").map(line => line.trim()).filter(line => /^ufw\s/.test(line)).map(line => {
      const managed = managedRule(line);
      return { text: managed ? line.replace(/\scomment\s+['"]?encshield-v1:.*$/, "") : line, managed };
    }),
  };
}

export function registeredSshHost(args: Record<string, unknown>, inventory: unknown): string {
  if (typeof args.serverId !== "string" || !serverId.test(args.serverId)) throw new Error("Select a registered server.");
  if (!Array.isArray(inventory)) throw new Error("The local Fleet hub did not return its server inventory.");
  const current = inventory.find(row => row?.id === args.serverId)?.ssh_host;
  if (typeof current !== "string" || !sshDestination.test(current)) throw new Error("Save a valid SSH destination for this server first.");
  if (current !== args.expectedSshHost) throw new Error("The server’s SSH destination changed. Reload the server list before continuing.");
  return current;
}

function addressKey(address: string) {
  const ip = address.toLowerCase().split("%")[0];
  if (isIP(ip) !== 6) return ip;
  const canonical = new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(canonical);
  if (!mapped) return canonical;
  return mapped.slice(1).flatMap(word => {
    const value = Number.parseInt(word, 16);
    return [value >> 8, value & 255];
  }).join(".");
}

export function remoteAddress(address: string, local: string[]): boolean {
  const key = addressKey(address);
  return !/^(?:127\.|0\.|::1$|::$)/.test(key) && !local.some(entry => addressKey(entry) === key);
}

async function sshAddress(target: string) {
  const host = target.split("@")[1];
  if (/^(?:localhost|localhost\..*|.*\.localhost)\.?$/i.test(host) || host.toLowerCase() === hostname().toLowerCase()) {
    throw new Error("Choose a remote server as the SSH destination.");
  }
  const addresses = await lookup(host, { all: true }).catch(() => { throw new Error(`Could not resolve the server address ${host}.`); });
  const local = Object.values(networkInterfaces()).flatMap(entries => entries?.map(entry => entry.address) ?? []);
  if (!addresses.length || addresses.some(entry => !remoteAddress(entry.address, local))) {
    throw new Error("This SSH destination resolves to the local computer. Choose a remote server.");
  }
  return addresses[0].address;
}

function sshError(detail: string) {
  if (/host key verification failed|identification has changed|host key is known/i.test(detail)) {
    return "SSH host key verification failed. Verify the server’s fingerprint before updating known_hosts.";
  }
  if (/sudo:.*(?:password is required|not allowed|sudoers)/i.test(detail)) {
    return "The SSH account needs administrator permission to run UFW on the server without an interactive password.";
  }
  if (/permission denied|authentication failed/i.test(detail)) return "The server rejected the SSH login. Check the saved username and authorized SSH key.";
  return detail || "The server did not respond over SSH. Check its address and connection.";
}

export async function runServerFirewall(root: string, target: string, change: ServerFirewallChange) {
  const ip = await sshAddress(target);
  const script = (await readFile(join(root, "monitoring", "server-firewall.sh"), "utf8")).replaceAll("\r\n", "\n");
  const args = ["sh", "-s", "--", change.action];
  if (change.action !== "list") {
    const rule = { ...change.rule, id: change.action === "remove" ? change.rule.id : randomUUID().replaceAll("-", "") };
    args.push(rule.action, rule.direction, rule.protocol, String(rule.port), rule.peer, comment(rule));
  }
  const ssh = process.platform === "win32" ? "ssh.exe" : "ssh";
  const output = await new Promise<string>((resolve, reject) => {
    const child = spawn(ssh, [
      "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=7",
      "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-o", "ClearAllForwardings=yes",
      "-o", "ForwardAgent=no", "-o", "PermitLocalCommand=no", "-o", "ProxyCommand=none",
      "-o", "ControlPath=none", "-o", `HostName=${ip}`, "-o", `HostKeyAlias=${target.split("@")[1]}`,
      "--", target, args.join(" "),
    ], { windowsHide: true, timeout: 22_000 });
    let response = "";
    let errors = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
      response += chunk;
      if (response.length > 512 * 1024) {
        child.kill();
        reject(new Error("The server firewall report exceeds 512 KiB."));
      }
    });
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => { errors = (errors + chunk).slice(-2000); });
    child.on("error", (error: NodeJS.ErrnoException) => {
      reject(error.code === "ENOENT" ? new Error("Install the OpenSSH client on the desktop to connect to the server.") : error);
    });
    child.stdin.on("error", () => { /* Close reports the SSH result. */ });
    child.on("close", (code, signal) => {
      const detail = errors.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "").trim();
      if (code === 0) resolve(response);
      else if (signal && change.action !== "list") reject(new Error("The SSH session ended during the change. Reload the rules to verify the server’s state."));
      else reject(new Error(signal ? "The server firewall request timed out." : sshError(detail)));
    });
    child.stdin.end(script);
  });
  return change.action === "list" ? parseFirewallReport(output) : null;
}
