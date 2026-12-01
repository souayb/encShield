// Node counterpart of core/src/codex_cli.rs: runs the AI Analyst's review with the OpenAI
// Codex CLI installed on this PC (`codex exec`), signed in with the user's ChatGPT plan.
// Read-only sandbox, an empty temporary working folder, no saved session.

import { spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { ClaudeCodeResult as CliResult } from "./claudeCode";

export interface CodexRequest {
  /** Empty: Codex's configured default model. */
  model: string;
  /** Instructions and data together: Codex has no separate system prompt option. Sent on stdin. */
  prompt: string;
  /** JSON Schema for the final answer (OpenAI structured outputs: every property required, no extras). */
  jsonSchema: string;
  /** Optional ChatGPT workspace credential for this invocation. */
  accessToken?: string;
}

const TIMEOUT_MS = 600_000;
const MODEL = /^[A-Za-z0-9._:-]*$/;
const AUTH_ENV = new Set([
  "CODEX_ACCESS_TOKEN", "CODEX_API_KEY", "OPENAI_API_KEY", "OPENAI_FEDERATION_RULE_ID", "OPENAI_IDENTITY_TOKEN_FILE",
]);

export function codexArgs(model: string, schemaFile: string, outFile: string, workDir: string): string[] {
  if (!MODEL.test(model)) throw new Error("Invalid model name");
  return [
    "exec",
    "--ephemeral",
    "--skip-git-repo-check",
    "--sandbox", "read-only",
    "--cd", workDir,
    "--output-schema", schemaFile,
    "--output-last-message", outFile,
    "--json",
    "--color", "never",
    ...(model ? ["--model", model] : []),
    "-",
  ];
}

/** Token usage and the first error from `codex exec --json` events (JSON lines). */
export function parseCodexEvents(stdout: string): { inputTokens: number; outputTokens: number; error: string | null } {
  let inputTokens = 0;
  let outputTokens = 0;
  let error: string | null = null;
  for (const line of stdout.split("\n")) {
    let e: { type?: string; usage?: { input_tokens?: number; output_tokens?: number }; error?: { message?: string }; message?: string };
    try {
      e = JSON.parse(line);
    } catch {
      continue;
    }
    if (e.type === "turn.completed" && e.usage) {
      inputTokens += e.usage.input_tokens ?? 0;
      outputTokens += e.usage.output_tokens ?? 0;
    }
    if ((e.type === "turn.failed" || e.type === "error") && !error) error = e.error?.message ?? e.message ?? "Codex reported an error";
  }
  return { inputTokens, outputTokens, error };
}

export async function runCodex(r: CodexRequest): Promise<CliResult> {
  const token = r.accessToken?.trim();
  if (token && /[\s\u0000-\u001f\u007f-\u009f]/u.test(token)) throw new Error("Enter a single Codex access token.");
  const redact = (value: string) => token ? value.replaceAll(token, "[redacted]") : value;
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "desktop-analyser-codex-"));
  const schemaFile = path.join(dir, "schema.json");
  const outFile = path.join(dir, "answer.json");
  const workDir = path.join(dir, "work");
  try {
    await fs.mkdir(workDir);
    await fs.writeFile(schemaFile, r.jsonSchema);
    const args = codexArgs(r.model, schemaFile, outFile, workDir);
    let env: NodeJS.ProcessEnv | undefined;
    if (token) {
      env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !AUTH_ENV.has(name.toUpperCase())));
      env.CODEX_ACCESS_TOKEN = token;
      args.unshift("-c", "shell_environment_policy.inherit=none");
    }
    const { code, stdout, stderr } = await new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
      const child = spawn("codex", args, { env, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => {
        child.kill();
        reject(new Error(`Codex didn't finish within ${TIMEOUT_MS / 60_000} minutes`));
      }, TIMEOUT_MS);
      child.stdout.on("data", (d) => (stdout += d));
      child.stderr.on("data", (d) => (stderr += d));
      child.on("error", (e: NodeJS.ErrnoException) => {
        clearTimeout(timer);
        reject(new Error(e.code === "ENOENT" ? "Codex CLI isn't installed or isn't on PATH (https://developers.openai.com/codex/cli)" : `Couldn't start Codex: ${e.message}`));
      });
      child.on("close", (code) => {
        clearTimeout(timer);
        resolve({ code, stdout, stderr });
      });
      // An early exit can close stdin before the prompt is written. Report the CLI's error instead.
      child.stdin.on("error", () => undefined);
      child.stdin.end(r.prompt);
    });
    const events = parseCodexEvents(stdout);
    let answer: string | null = null;
    try {
      answer = await fs.readFile(outFile, "utf8");
    } catch {
      // No final message: the run failed; report why below.
    }
    if (!answer?.trim()) {
      const why = redact(events.error ?? stderr.trim().split("\n").slice(-3).join(" "));
      return { structuredOutput: null, isError: true, result: why || `Codex exited with code ${code} without an answer`, inputTokens: events.inputTokens, outputTokens: events.outputTokens, model: r.model };
    }
    let structuredOutput: unknown = null;
    try {
      structuredOutput = JSON.parse(redact(answer));
    } catch {
      return { structuredOutput: null, isError: true, result: "Codex's answer wasn't valid JSON", inputTokens: events.inputTokens, outputTokens: events.outputTokens, model: r.model };
    }
    return { structuredOutput, isError: false, result: "", inputTokens: events.inputTokens, outputTokens: events.outputTokens, model: r.model || "codex default" };
  } finally {
    await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  }
}
