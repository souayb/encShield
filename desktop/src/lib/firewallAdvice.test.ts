import assert from "node:assert/strict";
import test, { mock } from "node:test";
import { validateFirewallRule } from "../../electron/fleet-firewall";
import type { AiSettings } from "./aiAnalyst";
import type { ServerFirewallReport } from "./fleetFirewall";
import type { ProxyRequest } from "./tauri";

const rule = { action: "allow", direction: "in", protocol: "tcp", port: 443, peer: "192.0.2.0/24" } as const;
const settings: AiSettings = { provider: "openai", secret: "", oauth: false, baseURL: "http://127.0.0.1:11434/v1", model: "fixture" };
const report: ServerFirewallReport = {
  enabled: true,
  defaults: "deny (incoming), allow (outgoing)",
  rules: Array.from({ length: 42 }, (_, index) => ({
    text: `ufw allow ${2000 + index}/tcp comment 'internal-only remark'`,
    managed: null,
  })),
};
let modelAnswer: unknown;
const invoke = mock.fn(async (command: string, args: Record<string, unknown>) => {
  if (command === "ai_http") {
    return { status: 200, headers: [], body: JSON.stringify({ choices: [{ message: { content: JSON.stringify(modelAnswer) } }] }) };
  }
  if (command === "fleet_firewall_validate_rule") return validateFirewallRule(args.rule);
  throw new Error(`Unexpected desktop command ${command}`);
});

Object.defineProperty(globalThis, "window", { value: { encShieldDesktop: { invoke } }, configurable: true });
const { askFirewall, explainMonitoring } = await import("./aiAnalyst");
const { firewallAiContext, validateFirewallDraft } = await import("./fleetFirewall");

test("sends a bounded, comment-free firewall snapshot and keeps explanations read-only", async () => {
  modelAnswer = { answer: "Allow HTTPS from the specified network.", rule };
  invoke.mock.resetCalls();
  const context = firewallAiContext(report, 41);
  assert.equal(context.rules.length, 40);
  assert.equal(context.omittedRuleCount, 2);
  assert.equal(context.selectedRule, "ufw allow 2041/tcp");
  assert.equal((await askFirewall(settings, context, "What does this rule do?", "explain")).rule, null);
  const [command, args] = invoke.mock.calls[0].arguments;
  assert.equal(command, "ai_http");
  const sent = JSON.parse((args.request as ProxyRequest).body ?? "");
  const payload = JSON.parse(sent.messages[1].content);
  assert.equal(payload.question, "What does this rule do?");
  assert.deepEqual(payload.context, context);
  assert.doesNotMatch(JSON.stringify(payload), /internal-only remark/);
  assert.equal(invoke.mock.callCount(), 1);
});

test("a draft can reach validation without calling the firewall mutation command", async () => {
  modelAnswer = { answer: "Allow HTTPS from the specified network.", rule };
  invoke.mock.resetCalls();
  const context = firewallAiContext(report, null);
  const result = await askFirewall(settings, context, "Allow inbound TCP port 443 from 192.0.2.0/24", "draft");
  assert.ok(result.rule);
  assert.deepEqual(await validateFirewallDraft(result.rule), rule);
  assert.deepEqual(invoke.mock.calls.map(call => call.arguments[0]), ["ai_http", "fleet_firewall_validate_rule"]);

  modelAnswer = { answer: "Untrusted fields.", rule: { ...rule, command: "ufw enable" } };
  await assert.rejects(askFirewall(settings, context, "Draft a rule", "draft"), /expected format/);
  modelAnswer = { answer: "Invalid peer.", rule: { ...rule, peer: "192.0.2.1;command" } };
  const invalid = await askFirewall(settings, context, "Draft a rule", "draft");
  assert.ok(invalid.rule);
  await assert.rejects(validateFirewallDraft(invalid.rule), /IPv4 or IPv6 address/);
  assert.ok(invoke.mock.calls.every(call => call.arguments[0] !== "fleet_firewall"));
});

test("the shared AI request still supports monitoring explanations", async () => {
  modelAnswer = { answer: "Memory usage is steady." };
  assert.equal(await explainMonitoring(settings, { memory: 28 }, "What does this mean?"), "Memory usage is steady.");
});

test("setup help without a live rule report cannot produce a draft", async () => {
  modelAnswer = { answer: "Check UFW on the server first.", rule };
  const context = firewallAiContext(null, null);
  assert.equal(context.ufwActive, null);
  assert.equal((await askFirewall(settings, context, "How do I set up UFW?", "draft")).rule, null);
});
