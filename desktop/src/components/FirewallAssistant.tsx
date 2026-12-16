import ErrorDetails from "./ErrorDetails";
import { Text, useLanguage } from "../lib/i18n";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { askFirewall, describeError, isConfigured, loadSettings } from "../lib/aiAnalyst";
import {
  firewallAiContext, firewallRuleDescription, validateFirewallDraft,
  type ServerFirewallReport, type ServerFirewallRule,
} from "../lib/fleetFirewall";
import Icon from "./Icon";

const providerName = {
  "claude-code": "Claude Code",
  codex: "Codex",
  api: "your Anthropic API endpoint",
  openai: "your OpenAI-compatible endpoint",
};

export default function FirewallAssistant({ report, selectedRule, disabled, onClearRule, onAiSettings, onReview }: {
  report: ServerFirewallReport | null;
  selectedRule: number | null;
  disabled: boolean;
  onClearRule: () => void;
  onAiSettings: () => void;
  onReview: (rule: ServerFirewallRule) => void;
}) {
  const { language, t: ui } = useLanguage();
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState<{ text: string; rule: ServerFirewallRule | null }>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController>();
  const context = firewallAiContext(report, selectedRule);
  const settings = loadSettings();
  const configured = isConfigured(settings);

  useEffect(() => () => request.current?.abort(), []);

  async function ask(intent: "explain" | "draft") {
    if (request.current || disabled || !configured || (intent === "draft" && (!report || !question.trim()))) return;
    const controller = new AbortController();
    request.current = controller;
    setAnswer(undefined);
    setError("");
    setBusy(true);
    let prompt = question.trim();
    if (!prompt) {
      if (!report) prompt = "What do I need to check to set up UFW safely on a Linux server?";
      else if (context.selectedRule) prompt = "Explain the selected rule in everyday language. Who can connect, and on what port?";
      else prompt = "Explain what my firewall allows and blocks, including the default policy.";
    }
    try {
      const response = await askFirewall(settings, context, prompt, intent, controller.signal, language);
      if (controller.signal.aborted) return;
      setAnswer({ text: response.answer, rule: null });
      if (response.rule) {
        const draft = await validateFirewallDraft(response.rule);
        if (!controller.signal.aborted) setAnswer({ text: response.answer, rule: draft });
      }
    } catch (failure) {
      if (controller.signal.aborted) return;
      const message = describeError(failure, settings.secret);
      setError(settings.secret ? message.replaceAll(settings.secret, "[redacted]") : message);
    } finally {
      if (request.current === controller) {
        request.current = undefined;
        setBusy(false);
      }
    }
  }

  function explain(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void ask("explain");
  }

  return (
    <section className="card card-border bg-base-100 gap-3 p-4" aria-labelledby="firewall-ai-title">
      <header className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 id="firewall-ai-title" className="flex items-center gap-2">
            <Icon name="sparkle" className="size-4 text-primary" />
            <Text message="Firewall AI assistant" />
          </h2>
          <p className="mt-1 text-sm text-base-content/65"><Text message="Understand who can connect or describe the traffic you want to allow or block." /></p>
        </div>
        <button type="button" className="link link-primary text-sm" disabled={disabled} onClick={onAiSettings}><Text message="AI Analyst settings" /></button>
      </header>
      {context.selectedRule && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-box bg-base-200 px-3 py-2">
          <code className="break-all text-xs">{context.selectedRule}</code>
          <button type="button" className="btn btn-ghost btn-xs" onClick={onClearRule}><Text message="Clear selection" /></button>
        </div>
      )}
      {!configured ? (
        <p className="text-sm text-base-content/65"><Text message="Choose a model and save its connection in AI Analyst to use the firewall assistant." /></p>
      ) : (
        <form className="flex flex-col gap-2" onSubmit={explain}>
          {!report && <p className="text-sm text-base-content/65"><Text message="Ask for help setting up UFW. Load rules to draft a change for this server." /></p>}
          <label htmlFor="firewall-ai-question" className="text-sm font-medium"><Text message="Question or rule request" /></label>
          <textarea id="firewall-ai-question" className="textarea w-full" rows={2} maxLength={600}
            placeholder={ui("Allow inbound TCP port 443 from 192.0.2.0/24.")}
            value={question} disabled={busy || disabled} onChange={event => setQuestion(event.target.value)} />
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-base-content/65">{report ? ui("Sends your question and a summary of these rules to {provider}.", { provider: providerName[settings.provider] }) : ui("Sends your question to {provider}.", { provider: providerName[settings.provider] })}</p>
            <div className="flex flex-wrap gap-2">
              {busy ? (
                <button type="button" className="btn btn-sm" onClick={() => {
                  request.current?.abort();
                  request.current = undefined;
                  setBusy(false);
                }}><Text message="Stop waiting" /></button>
              ) : (
                <>
                  <button type="submit" className="btn btn-sm" disabled={disabled}>{report ? ui("Explain") : ui("Get setup help")}</button>
                  {report && <button type="button" className="btn btn-sm btn-primary" disabled={disabled || !question.trim()}
                    onClick={() => void ask("draft")}><Text message="Draft rule" /></button>}
                </>
              )}
            </div>
          </div>
          {report && <details className="text-xs text-base-content/65">
            <summary className="cursor-pointer"><Text message="Preview firewall data sent to AI" /></summary>
            <pre className="mt-2 max-h-56 overflow-auto rounded-box bg-base-200 p-3 whitespace-pre-wrap break-all">{JSON.stringify(context, null, 2)}</pre>
          </details>}
        </form>
      )}
      {busy && <p role="status" className="text-sm text-base-content/65"><Text message="Waiting for the AI provider…" /></p>}
      {error && <p role="alert" className="alert alert-error alert-soft text-sm"><ErrorDetails error={error} /></p>}
      <div aria-live="polite">
        {answer && (
          <div className="rounded-box bg-base-200 p-3 text-sm">
            <p className="whitespace-pre-wrap break-words">{answer.text}</p>
            {answer.rule && (
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-base-300 pt-3">
                <p className="font-medium">{firewallRuleDescription(answer.rule)}</p>
                <button type="button" className="btn btn-sm btn-primary" disabled={disabled} onClick={() => {
                  if (answer.rule) onReview(answer.rule);
                }}><Text message="Review draft in rule editor" /></button>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
