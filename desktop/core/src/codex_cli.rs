//! Runs the AI Analyst's review with the OpenAI Codex CLI installed on this PC
//! (`codex exec`), signed in with the user's ChatGPT plan. Read-only sandbox, an empty
//! temporary working folder, no saved session. The browser preview's counterpart is
//! live/codexCli.ts, with the same flags.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::Value;

use crate::claude_code::ClaudeCodeResult as CliResult;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodexRequest {
    /// Empty: Codex's configured default model.
    pub model: String,
    /// Instructions and data together (Codex has no separate system prompt option). Sent on stdin.
    pub prompt: String,
    /// JSON Schema for the final answer.
    pub json_schema: String,
}

const TIMEOUT: Duration = Duration::from_secs(600);

pub fn args(model: &str, schema_file: &Path, out_file: &Path, work_dir: &Path) -> Result<Vec<String>, String> {
    if !model.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c)) {
        return Err("Invalid model name".into());
    }
    let mut a: Vec<String> = vec![
        "exec".into(),
        "--ephemeral".into(),
        "--skip-git-repo-check".into(),
        "--sandbox".into(),
        "read-only".into(),
        "--cd".into(),
        work_dir.display().to_string(),
        "--output-schema".into(),
        schema_file.display().to_string(),
        "--output-last-message".into(),
        out_file.display().to_string(),
        "--json".into(),
        "--color".into(),
        "never".into(),
    ];
    if !model.is_empty() {
        a.push("--model".into());
        a.push(model.into());
    }
    a.push("-".into());
    Ok(a)
}

/// Token usage and the first error from `codex exec --json` events (JSON lines).
pub fn parse_events(stdout: &str) -> (u64, u64, Option<String>) {
    let (mut input, mut output, mut error) = (0u64, 0u64, None);
    for line in stdout.lines() {
        let Ok(e) = serde_json::from_str::<Value>(line) else { continue };
        match e["type"].as_str() {
            Some("turn.completed") => {
                input += e["usage"]["input_tokens"].as_u64().unwrap_or(0);
                output += e["usage"]["output_tokens"].as_u64().unwrap_or(0);
            }
            Some("turn.failed") | Some("error") if error.is_none() => {
                error = Some(
                    e["error"]["message"].as_str().or(e["message"].as_str()).unwrap_or("Codex reported an error").to_string(),
                );
            }
            _ => {}
        }
    }
    (input, output, error)
}

/// Blocking: call from a worker thread (the Tauri command uses `spawn_blocking`).
pub fn run(req: CodexRequest) -> Result<CliResult, String> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("desktop-analyser-codex-{}-{stamp}", std::process::id()));
    let work_dir = dir.join("work");
    std::fs::create_dir_all(&work_dir).map_err(|e| format!("Couldn't create a working folder: {e}"))?;
    let result = run_in(&req, &dir, &work_dir);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn run_in(req: &CodexRequest, dir: &Path, work_dir: &Path) -> Result<CliResult, String> {
    let schema_file = dir.join("schema.json");
    let out_file = dir.join("answer.json");
    std::fs::write(&schema_file, &req.json_schema).map_err(|e| format!("Couldn't write the schema: {e}"))?;
    let args = args(&req.model, &schema_file, &out_file, work_dir)?;

    let mut command = Command::new("codex");
    command.args(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // no console window
    }
    let mut child = command.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "Codex CLI isn't installed or isn't on PATH (https://developers.openai.com/codex/cli)".to_string()
        } else {
            format!("Couldn't start Codex: {e}")
        }
    })?;
    let mut stdin = child.stdin.take().ok_or("Couldn't open Codex's input")?;
    let prompt = req.prompt.clone();
    let writer = std::thread::spawn(move || stdin.write_all(prompt.as_bytes()));
    let mut stdout_pipe = child.stdout.take().ok_or("Couldn't read Codex's output")?;
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout_pipe.read_to_string(&mut s);
        s
    });
    let mut stderr_pipe = child.stderr.take().ok_or("Couldn't read Codex's errors")?;
    let err_reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr_pipe.read_to_string(&mut s);
        s
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if started.elapsed() > TIMEOUT {
            let _ = child.kill();
            return Err("Codex didn't finish within 10 minutes".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let _ = writer.join();
    let stdout = reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    let (input_tokens, output_tokens, error) = parse_events(&stdout);
    let model = if req.model.is_empty() { "codex default".to_string() } else { req.model.clone() };

    let answer = std::fs::read_to_string(&out_file).unwrap_or_default();
    if answer.trim().is_empty() {
        let why = error.unwrap_or_else(|| {
            let tail: Vec<&str> = stderr.trim().lines().rev().take(3).collect();
            if tail.is_empty() { format!("Codex exited with {status} without an answer") } else { tail.into_iter().rev().collect::<Vec<_>>().join(" ") }
        });
        return Ok(CliResult { structured_output: Value::Null, is_error: true, result: why, input_tokens, output_tokens, model });
    }
    match serde_json::from_str::<Value>(answer.trim()) {
        Ok(v) => Ok(CliResult { structured_output: v, is_error: false, result: String::new(), input_tokens, output_tokens, model }),
        Err(_) => Ok(CliResult {
            structured_output: Value::Null,
            is_error: true,
            result: "Codex's answer wasn't valid JSON".into(),
            input_tokens,
            output_tokens,
            model,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_ephemeral_and_checks_the_model() {
        let p = Path::new("x");
        let a = args("gpt-5.5-codex", p, p, p).unwrap();
        let sandbox = a.iter().position(|x| x == "--sandbox").unwrap();
        assert_eq!(a[sandbox + 1], "read-only");
        assert!(a.contains(&"--ephemeral".to_string()));
        assert_eq!(a.last().unwrap(), "-");
        assert!(!args("", p, p, p).unwrap().contains(&"--model".to_string()));
        assert!(args("gpt; rm -rf /", p, p, p).is_err());
    }

    #[test]
    fn reads_usage_and_errors_from_events() {
        let out = "{\"type\":\"thread.started\"}\n{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":120,\"output_tokens\":30}}\nnot json\n";
        assert_eq!(parse_events(out), (120, 30, None));
        let failed = "{\"type\":\"turn.failed\",\"error\":{\"message\":\"usage limit reached\"}}";
        assert_eq!(parse_events(failed).2.as_deref(), Some("usage limit reached"));
    }
}
