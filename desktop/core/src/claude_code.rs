//! Runs the AI Analyst's review with the Claude Code CLI installed on this PC, in its
//! non-interactive mode (`claude -p`). Claude Code is then the client, signed in with the
//! user's own Claude plan. The browser preview's counterpart is live/claudeCode.ts, with
//! the same flags.

use std::io::{Read, Write};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeCodeRequest {
    pub model: String,
    pub system_prompt: String,
    /// JSON Schema the answer must match (Claude Code validates it).
    pub json_schema: String,
    /// The user message; sent on stdin because the traffic data is too long for a command line.
    pub prompt: String,
    /// A token from `claude setup-token` (sk-ant-oat...); without one, Claude Code's own sign-in is used.
    #[serde(default)]
    pub oauth_token: Option<String>,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeCodeResult {
    pub structured_output: Value,
    pub is_error: bool,
    /// Claude Code's text result, or its error message when `is_error`.
    pub result: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub model: String,
}

const TIMEOUT: Duration = Duration::from_secs(600);

pub fn args(req: &ClaudeCodeRequest) -> Result<Vec<String>, String> {
    let valid = req.model.starts_with("claude-")
        && req
            .model
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !valid {
        return Err("Invalid model name".into());
    }
    Ok([
        "-p",
        "--output-format",
        "json",
        "--json-schema",
        req.json_schema.as_str(),
        "--system-prompt",
        req.system_prompt.as_str(),
        "--model",
        req.model.as_str(),
        // Answer from the data given only: no file, shell or web tools, no MCP servers, no saved session.
        "--tools",
        "",
        "--strict-mcp-config",
        "--no-session-persistence",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect())
}

/// Parses `claude -p --output-format json` output.
pub fn parse_output(stdout: &str) -> Result<ClaudeCodeResult, String> {
    let j: Value = serde_json::from_str(stdout.trim())
        .map_err(|e| format!("Unexpected output from Claude Code: {e}"))?;
    let usage = &j["usage"];
    let n = |k: &str| usage[k].as_u64().unwrap_or(0);
    Ok(ClaudeCodeResult {
        structured_output: j["structured_output"].clone(),
        is_error: j["is_error"].as_bool().unwrap_or(false),
        result: j["result"].as_str().unwrap_or("").to_string(),
        input_tokens: n("input_tokens")
            + n("cache_read_input_tokens")
            + n("cache_creation_input_tokens"),
        output_tokens: n("output_tokens"),
        model: j["modelUsage"]
            .as_object()
            .and_then(|m| m.keys().next().cloned())
            .unwrap_or_default(),
    })
}

/// Blocking: call from a worker thread (the Tauri command uses `spawn_blocking`).
pub fn run(req: ClaudeCodeRequest) -> Result<ClaudeCodeResult, String> {
    let args = args(&req)?;
    let mut command = crate::cli::command("claude");
    command
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The plan's credential only: a key in the environment would win in Claude Code and bill the API instead.
    command
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN");
    if let Some(token) = req
        .oauth_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        if !token.starts_with("sk-ant-oat") {
            return Err("That isn't a Claude subscription token (from `claude setup-token`, starting sk-ant-oat)".into());
        }
        command.env("CLAUDE_CODE_OAUTH_TOKEN", token);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No console window flashing up for the CLI.
        command.creation_flags(0x0800_0000);
    }
    let mut child = command.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "Claude Code isn't installed or isn't on PATH (https://claude.com/claude-code)"
                .to_string()
        } else {
            format!("Couldn't start Claude Code: {e}")
        }
    })?;

    // Write the prompt on a thread so a full stdout pipe can't deadlock us.
    let mut stdin = child
        .stdin
        .take()
        .ok_or("Couldn't open Claude Code's input")?;
    let prompt = req.prompt;
    let writer = std::thread::spawn(move || stdin.write_all(prompt.as_bytes()));
    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or("Couldn't read Claude Code's output")?;
    let reader = std::thread::spawn(move || {
        let mut out = String::new();
        stdout_pipe.read_to_string(&mut out).map(|_| out)
    });
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or("Couldn't read Claude Code's errors")?;
    let err_reader = std::thread::spawn(move || {
        let mut err = String::new();
        let _ = stderr_pipe.read_to_string(&mut err);
        err
    });

    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if started.elapsed() > TIMEOUT {
            let _ = child.kill();
            return Err("Claude Code didn't finish within 10 minutes".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let _ = writer.join();
    let stdout = reader
        .join()
        .map_err(|_| "Output reader failed")?
        .map_err(|e| e.to_string())?;
    let stderr = err_reader.join().unwrap_or_default();
    parse_output(&stdout).map_err(|_| {
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        format!(
            "Claude Code exited with {status}: {}",
            detail.chars().take(400).collect::<String>()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(model: &str) -> ClaudeCodeRequest {
        ClaudeCodeRequest {
            model: model.into(),
            system_prompt: "s".into(),
            json_schema: "{}".into(),
            prompt: "p".into(),
            oauth_token: None,
        }
    }

    #[test]
    fn runs_without_tools_or_sessions_and_checks_the_model() {
        let a = args(&req("claude-opus-5-5")).unwrap();
        assert_eq!(a[0], "-p");
        let tools = a.iter().position(|x| x == "--tools").unwrap();
        assert_eq!(a[tools + 1], "");
        assert!(a.contains(&"--no-session-persistence".to_string()));
        assert!(a.contains(&"--strict-mcp-config".to_string()));
        assert!(args(&req("claude-opus-5-5; rm -rf /")).is_err());
        assert!(args(&req("gpt-5")).is_err());
    }

    #[test]
    fn parses_print_mode_json() {
        let out = r#"{"type":"result","is_error":false,"result":"","structured_output":{"overall_risk":"low"},
            "usage":{"input_tokens":10,"cache_read_input_tokens":5,"output_tokens":7},"modelUsage":{"claude-haiku-5-5":{}}}"#;
        let r = parse_output(out).unwrap();
        assert_eq!(r.structured_output["overall_risk"], "low");
        assert_eq!((r.input_tokens, r.output_tokens), (15, 7));
        assert_eq!(r.model, "claude-haiku-5-5");
        assert!(parse_output("not json").is_err());
    }
}
