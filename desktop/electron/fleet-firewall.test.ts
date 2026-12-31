import assert from "node:assert/strict";
import test from "node:test";
import { firewallChange, parseFirewallReport, registeredSshHost, remoteAddress } from "./fleet-firewall";

const rule = { action: "allow", direction: "in", protocol: "tcp", port: 443, peer: "192.0.2.0/24" };
const id = "46b2cc38136c4ecea3be830f051823b3";

test("resolves only the selected server’s current SSH destination", () => {
  const inventory = [{ id: "web", ssh_host: "admin@192.0.2.8" }, { id: "worker", ssh_host: "admin@192.0.2.9" }];
  const request = { serverId: "web", expectedSshHost: "admin@192.0.2.8" };
  assert.equal(registeredSshHost(request, inventory), "admin@192.0.2.8");
  assert.throws(() => registeredSshHost({ ...request, serverId: "worker" }, inventory), /changed/);
  assert.throws(() => registeredSshHost(request, [{ id: "web", ssh_host: "admin@host;command" }]), /valid SSH destination/);
  assert.throws(() => registeredSshHost({ ...request, serverId: "unknown" }, inventory), /valid SSH destination/);
});

test("rejects local and loopback addresses", () => {
  assert.equal(remoteAddress("127.20.1.1", []), false);
  assert.equal(remoteAddress("::ffff:127.0.0.1", []), false);
  assert.equal(remoteAddress("::ffff:7f00:1", []), false);
  assert.equal(remoteAddress("::1", []), false);
  assert.equal(remoteAddress("192.0.2.8", ["192.0.2.8"]), false);
  assert.equal(remoteAddress("2001:0db8::1", ["2001:db8::1"]), false);
  assert.equal(remoteAddress("::ffff:c000:208", ["192.0.2.8"]), false);
  assert.equal(remoteAddress("192.0.2.9", ["192.0.2.8"]), true);
});

test("accepts only structured actions and addresses before SSH is started", () => {
  assert.deepEqual(firewallChange({ action: "add", rule }), { action: "add", rule });
  assert.deepEqual(firewallChange({ action: "remove", rule: { ...rule, id } }), { action: "remove", rule: { ...rule, id } });
  assert.throws(() => firewallChange({ action: "add", rule: { ...rule, peer: "192.0.2.8;command" } }), /IP/);
  assert.throws(() => firewallChange({ action: "add", rule: { ...rule, peer: "192.0.2.8/33" } }), /IP/);
  assert.throws(() => firewallChange({ action: "add", rule: { ...rule, port: 65536 } }), /port/);
  assert.throws(() => firewallChange({ action: "remove", rule }), /EncShield rule/);
  assert.throws(() => firewallChange({ action: "reset" }), /Unknown/);
});

test("shows all configured remote rules and identifies only managed rules for removal", () => {
  const report = parseFirewallReport([
    "Status: active", "Default: deny (incoming), allow (outgoing)", "=== ENCSHIELD UFW RULES ===",
    "Added user rules (see 'ufw status' for running firewall):",
    "ufw allow 22/tcp comment 'SSH'",
    `ufw allow from 192.0.2.0/24 to any port 443 proto tcp comment 'encshield-v1:${id}:allow:in:tcp:443:192.0.2.0/24'`,
  ].join("\r\n"));
  assert.equal(report.enabled, true);
  assert.equal(report.defaults, "deny (incoming), allow (outgoing)");
  assert.equal(report.rules[0].managed, null);
  assert.deepEqual(report.rules[1].managed, { ...rule, id });
  assert.throws(() => parseFirewallReport("Status: active"), /unexpected/);
});
