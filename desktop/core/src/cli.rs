//! Starting a user-installed command-line tool (the `claude` and `codex` CLIs).
//!
//! On macOS an app opened from Finder or the Dock gets a bare PATH
//! (`/usr/bin:/bin:/usr/sbin:/sbin`), not the shell's, so tools installed in
//! ~/.local/bin, Homebrew or npm's folders aren't found by name. npm-installed
//! CLIs are also Node scripts (`#!/usr/bin/env node`) that need `node` on PATH.
//! So on macOS and Linux the command gets PATH plus the usual install folders,
//! and the tool is looked up there first.

use std::path::{Path, PathBuf};
use std::process::Command;

fn extra_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = dirs::home_dir() {
        for d in [
            ".local/bin",
            ".claude/local",
            ".npm-global/bin",
            ".bun/bin",
            ".volta/bin",
            ".cargo/bin",
            "Library/pnpm",
            ".deno/bin",
        ] {
            dirs.push(home.join(d));
        }
        // nvm: every installed Node version's bin, newest first.
        if let Ok(entries) = std::fs::read_dir(home.join(".nvm/versions/node")) {
            let mut versions: Vec<PathBuf> =
                entries.flatten().map(|e| e.path().join("bin")).collect();
            versions.sort();
            dirs.extend(versions.into_iter().rev());
        }
    }
    dirs.extend(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
    dirs
}

/// PATH entries to search: the process's own first, then the usual install folders.
pub fn search_path() -> Vec<PathBuf> {
    let mut path: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for dir in extra_dirs() {
        if !path.contains(&dir) {
            path.push(dir);
        }
    }
    path
}

pub fn find_in(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter().map(|d| d.join(name)).find(|p| is_executable(p))
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// A `Command` for a user-installed CLI. On Windows this is just `Command::new(name)`
/// (PATH there comes from the user's environment, and `.cmd` shims resolve normally).
pub fn command(name: &str) -> Command {
    if cfg!(windows) {
        return Command::new(name);
    }
    let path = search_path();
    let program = find_in(&path, name).unwrap_or_else(|| PathBuf::from(name));
    let mut command = Command::new(program);
    if let Ok(joined) = std::env::join_paths(&path) {
        command.env("PATH", joined);
    }
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_tools_in_extra_folders_and_keeps_the_existing_path_first() {
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("mytool");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let dirs = vec![PathBuf::from("/nonexistent"), dir.path().to_path_buf()];
        assert_eq!(find_in(&dirs, "mytool"), Some(tool));
        assert_eq!(find_in(&dirs, "missing"), None);

        let path = search_path();
        if let Some(first) = std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).next())
        {
            assert_eq!(path.first(), Some(&first));
        }
        if !cfg!(windows) {
            assert!(path.contains(&PathBuf::from("/opt/homebrew/bin")));
        }
    }
}
