// Node counterpart of core/src/claude_code.rs: runs the AI Analyst's review with the
// Claude Code CLI installed on this PC, in its non-interactive mode (`claude -p`). Claude
// Code is then the client, signed in with the user's own Claude plan. Same flags and limits
// as the Rust side.

import { spawn } from "node:child_process";

export interface ClaudeCodeRequest {
  model: string;
  systemPrompt: string;
  /** JSON Schema the answer must match (Claude Code validates it). */
  jsonSchema: string;
  /** The user message; sent on stdin because the traffic data is too long for a command line. */
  prompt: string;
  /** A token from `claude setup-token` (sk-ant-oat...); without one, Claude Code's own sign-in on this PC is used. */
  oauthToken?: string | null;
}

export interface ClaudeCodeResult {
  structuredOutput: unknown;
  isError: boolean;
  /** Claude Code's text result, or its error message when isError. */
  result: string;
  inputTokens: number;
  outputTokens: number;
  model: string;
}

const TIMEOUT_MS = 600_000;
const MODEL = /^claude-[a-z0-9-]+$/;

export function claudeCodeArgs(r: ClaudeCodeRequest): string[] {
  if (!MODEL.test(r.model)) throw new Error("Invalid model name");
  return [
    "-p",
    "--output-format", "json",
    "--json-schema", r.jsonSchema,
    "--system-prompt", r.systemPrompt,
    "--model", r.model,
    // Answer from the data given only: no file, shell or web tools, no MCP servers, no saved session.
    "--tools", "",
    "--strict-mcp-config",
    "--no-session-persistence",
  ];
}

/** Parses `claude -p --output-format json` output into the fields the page needs. */
export function parseClaudeCodeOutput(stdout: string): ClaudeCodeResult {
  const j = JSON.parse(stdout) as {
    is_error?: boolean;
    result?: string;
    structured_output?: unknown;
    usage?: { input_tokens?: number; output_tokens?: number; cache_read_input_tokens?: number; cache_creation_input_tokens?: number };
    modelUsage?: Record<string, unknown>;
  };
  const u = j.usage ?? {};
  return {
    structuredOutput: j.structured_output ?? null,
    isError: Boolean(j.is_error),
    result: j.result ?? "",
    inputTokens: (u.input_tokens ?? 0) + (u.cache_read_input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0),
    outputTokens: u.output_tokens ?? 0,
    model: Object.keys(j.modelUsage ?? {})[0] ?? "",
  };
}

/**
 * The plan's credential only: an API key or auth token in the environment would win over the
 * subscription in Claude Code and quietly bill the API instead.
 */
export function claudeCodeEnv(base: NodeJS.ProcessEnv, oauthToken?: string | null): NodeJS.ProcessEnv {
  const env = { ...base };
  delete env.ANTHROPIC_API_KEY;
  delete env.ANTHROPIC_AUTH_TOKEN;
  const token = oauthToken?.trim();
  if (token) {
    if (!token.startsWith("sk-ant-oat")) throw new Error("That isn't a Claude subscription token (from `claude setup-token`, starting sk-ant-oat)");
    env.CLAUDE_CODE_OAUTH_TOKEN = token;
  }
  return env;
}

export function runClaudeCode(r: ClaudeCodeRequest): Promise<ClaudeCodeResult> {
  const args = claudeCodeArgs(r);
  const env = claudeCodeEnv(process.env, r.oauthToken);
  return new Promise((resolve, reject) => {
    const child = spawn("claude", args, { windowsHide: true, stdio: ["pipe", "pipe", "pipe"], env });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`Claude Code didn't finish within ${TIMEOUT_MS / 60_000} minutes`));
    }, TIMEOUT_MS);
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", (e: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      reject(new Error(e.code === "ENOENT" ? "Claude Code isn't installed or isn't on PATH (https://claude.com/claude-code)" : `Couldn't start Claude Code: ${e.message}`));
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      try {
        resolve(parseClaudeCodeOutput(stdout));
      } catch {
        reject(new Error(`Claude Code exited with code ${code}: ${(stderr || stdout).trim().slice(0, 400) || "no output"}`));
      }
    });
    child.stdin.end(r.prompt);
  });
}
