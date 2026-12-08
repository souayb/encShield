import { type FormEvent, useEffect, useRef, useState } from "react";
import { isDesktop } from "../lib/tauri";

export interface FleetExplanation {
  title: string;
  description: string;
  observation?: string;
  readings: object;
}

export default function FleetExplain({ explanation, onAiSettings }: {
  explanation: FleetExplanation;
  onAiSettings: () => void;
}) {
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState<{ text: string; at: number }>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const aiAvailable = isDesktop || import.meta.env.DEV;
  const request = useRef<AbortController>();
  useEffect(() => () => request.current?.abort(), []);

  async function ask(event: FormEvent) {
    event.preventDefault();
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setAnswer(undefined);
    setError("");
    setBusy(true);
    const at = Date.now();
    const context = {
      section: explanation.title,
      meaning: explanation.description,
      ...explanation.readings,
    };
    try {
      const ai = await import("../lib/aiAnalyst");
      if (controller.signal.aborted) return;
      const settings = ai.loadSettings();
      try {
        const text = await ai.explainMonitoring(settings, context, question.trim() || "What should I take away from this view?", controller.signal);
        if (!controller.signal.aborted) setAnswer({ text, at });
      } catch (failure) {
        if (!controller.signal.aborted) setError(ai.describeError(failure, settings.secret));
      }
    } catch {
      if (!controller.signal.aborted) setError("Could not load the AI explainer.");
    } finally {
      if (!controller.signal.aborted) {
        request.current = undefined;
        setBusy(false);
      }
    }
  }

  return <aside className="fleet-explain" aria-label={`Explain ${explanation.title}`}>
    <div className="fleet-plain">
      <h3>Understanding {explanation.title === "CPU" ? explanation.title : explanation.title.toLowerCase()}</h3>
      <p>{explanation.description}</p>
      {explanation.observation && <p className="fleet-observation">{explanation.observation}</p>}
    </div>
    {aiAvailable ? <form className="fleet-ai" onSubmit={ask}>
      <div className="fleet-heading-row">
        <h3>Ask AI about this view</h3>
        <button className="link" type="button" onClick={onAiSettings}>AI settings</button>
      </div>
      <label>
        <span className="fleet-sr-only">Question about {explanation.title}</span>
        <input value={question} onChange={(event) => setQuestion(event.target.value)} maxLength={400}
          placeholder="What should I pay attention to?" />
      </label>
      <div className="fleet-heading-row">
        <span className="muted small">Sends this view’s summary to your AI provider.</span>
        <button className="fleet-primary" type="submit" disabled={busy}>{busy ? "Explaining…" : "Explain"}</button>
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      <div aria-live="polite">
        {answer && <div className="fleet-answer">
          <p className="muted small">AI explanation · {new Date(answer.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</p>
          <p>{answer.text}</p>
        </div>}
      </div>
    </form> : <div className="fleet-ai">
      <h3>Ask AI about this view</h3>
      <p className="muted">The AI explainer is available in the desktop app.</p>
    </div>}
  </aside>;
}
