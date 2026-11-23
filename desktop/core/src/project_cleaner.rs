use serde::Serialize;
use std::{
    collections::{HashSet, VecDeque},
    fs::{self, Metadata},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    cleaner::CleanResult,
    fs_utils::{dir_size_until, is_indirection},
};

const DISCOVERY_BUDGET: Duration = Duration::from_secs(10);
const SIZE_BUDGET: Duration = Duration::from_secs(15);
const MAX_CANDIDATES: usize = 750;
static NEXT_SCAN_ID: AtomicU64 = AtomicU64::new(1);

struct Recipe {
    label: &'static str,
    markers: &'static [&'static str],
    directories: &'static [&'static str],
}

// Each marker belongs to the directory that owns the generated paths.
const RECIPES: &[Recipe] = &[
    Recipe {
        label: "Rust",
        markers: &["Cargo.toml"],
        directories: &["target", ".xwin-cache"],
    },
    Recipe {
        label: "Node.js",
        markers: &["package.json"],
        directories: &["node_modules", ".angular/cache", ".next/cache"],
    },
    Recipe {
        label: "React Native",
        markers: &["package.json"],
        directories: &[
            "android/build",
            "android/app/build",
            "android/.gradle",
            "ios/build",
            "ios/DerivedData",
            "ios/Pods",
            ".expo",
            ".metro",
        ],
    },
    Recipe {
        label: "Unity",
        markers: &["ProjectSettings/ProjectVersion.txt"],
        directories: &["Library", "Temp", "Obj", "Logs"],
    },
    Recipe {
        label: "Unreal Engine",
        markers: &["*.uproject"],
        directories: &["Binaries", "DerivedDataCache", "Intermediate", "Saved/Logs"],
    },
    Recipe {
        label: "Godot",
        markers: &["project.godot"],
        directories: &[".godot"],
    },
    Recipe {
        label: "Gradle",
        markers: &[
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
        ],
        directories: &["build", ".gradle"],
    },
    Recipe {
        label: "Maven",
        markers: &["pom.xml"],
        directories: &["target"],
    },
    Recipe {
        label: "CMake",
        markers: &["CMakeLists.txt"],
        directories: &["build", "cmake-build-debug", "cmake-build-release"],
    },
    Recipe {
        label: "SBT",
        markers: &["build.sbt"],
        directories: &["target", "project/target"],
    },
    Recipe {
        label: "Stack",
        markers: &["stack.yaml"],
        directories: &[".stack-work"],
    },
    Recipe {
        label: "Cabal",
        markers: &["cabal.project", "*.cabal"],
        directories: &["dist-newstyle"],
    },
    Recipe {
        label: "Jupyter",
        markers: &["*.ipynb"],
        directories: &[".ipynb_checkpoints"],
    },
    Recipe {
        label: "Python",
        markers: &[
            "pyproject.toml",
            "requirements.txt",
            "Pipfile",
            "setup.py",
            "*.py",
        ],
        directories: &[
            "__pycache__",
            "__pypackages__",
            ".mypy_cache",
            ".nox",
            ".pytest_cache",
            ".ruff_cache",
            ".tox",
            ".venv",
            "venv",
        ],
    },
    Recipe {
        label: "Pixi",
        markers: &["pixi.toml", "pixi.lock"],
        directories: &[".pixi"],
    },
    Recipe {
        label: "Composer",
        markers: &["composer.json"],
        directories: &["vendor"],
    },
    Recipe {
        label: "Dart / Flutter",
        markers: &["pubspec.yaml"],
        directories: &[
            "build",
            ".dart_tool",
            "linux/flutter/ephemeral",
            "windows/flutter/ephemeral",
        ],
    },
    Recipe {
        label: "Elixir",
        markers: &["mix.exs"],
        directories: &["_build", ".elixir-tools", ".elixir_ls", ".lexical"],
    },
    Recipe {
        label: "Swift",
        markers: &["Package.swift"],
        directories: &[".build"],
    },
    Recipe {
        label: "Zig",
        markers: &["build.zig"],
        directories: &["zig-cache", ".zig-cache", "zig-out"],
    },
    Recipe {
        label: ".NET",
        markers: &["*.csproj", "*.fsproj", "*.vbproj"],
        directories: &["bin", "obj"],
    },
    Recipe {
        label: "Turborepo",
        markers: &["turbo.json"],
        directories: &[".turbo"],
    },
    Recipe {
        label: "Terraform",
        markers: &[".terraform.lock.hcl", "*.tf"],
        directories: &[".terraform"],
    },
    Recipe {
        label: "CocoaPods",
        markers: &["Podfile"],
        directories: &["Pods"],
    },
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectArtifact {
    pub id: usize,
    pub project: String,
    pub kind: &'static str,
    pub folder: String,
    pub size_bytes: u64,
    pub size_complete: bool,
    pub modified_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectScan {
    pub scan_id: u64,
    pub root: String,
    pub discovery_complete: bool,
    pub items: Vec<ProjectArtifact>,
}

pub struct ProjectScanPlan {
    pub report: ProjectScan,
    root: PathBuf,
    targets: Vec<Option<Target>>,
}

struct Target {
    project: PathBuf,
    path: PathBuf,
    recipe: &'static Recipe,
    directory: &'static str,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
}

fn file_at(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && !is_indirection(&metadata))
}

fn same_volume(root: &Metadata, item: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        root.dev() == item.dev()
    }
    #[cfg(not(unix))]
    {
        // Windows volume mount points and junctions are excluded as reparse points.
        let _ = (root, item);
        true
    }
}

fn plain_dir(path: &Path, root: &Metadata) -> Option<Metadata> {
    let metadata = fs::symlink_metadata(path).ok()?;
    (metadata.is_dir() && !is_indirection(&metadata) && same_volume(root, &metadata))
        .then_some(metadata)
}

fn project_matches(recipe: &Recipe, project: &Path, files: &HashSet<String>) -> bool {
    let matches = recipe
        .markers
        .iter()
        .any(|marker| match marker.strip_prefix('*') {
            Some(suffix) => files.iter().any(|name| name.ends_with(suffix)),
            None if marker.contains('/') => fs::canonicalize(project.join(marker))
                .is_ok_and(|path| path.starts_with(project) && file_at(&project.join(marker))),
            None => {
                files.contains(*marker)
                    || (cfg!(windows) && files.iter().any(|name| name.eq_ignore_ascii_case(marker)))
            }
        });
    if !matches || recipe.label != "React Native" {
        return matches;
    }
    let Ok(manifest) = fs::File::open(project.join("package.json")) else {
        return false;
    };
    use std::io::Read;
    let Ok(package) = serde_json::from_reader::<_, serde_json::Value>(manifest.take(1_048_576))
    else {
        return false;
    };
    ["dependencies", "devDependencies", "peerDependencies"]
        .iter()
        .any(|key| package[key].get("react-native").is_some() || package[key].get("expo").is_some())
}

fn plain_descendant(project: &Path, path: &Path, root: &Metadata) -> Option<Metadata> {
    let relative = path.strip_prefix(project).ok()?;
    let mut current = project.to_path_buf();
    let mut metadata = plain_dir(project, root)?;
    for component in relative.components() {
        current.push(component);
        metadata = plain_dir(&current, root)?;
    }
    Some(metadata)
}

fn artifact_metadata(
    recipe: &Recipe,
    project: &Path,
    directory: &str,
    root: &Metadata,
) -> Option<Metadata> {
    let path = project.join(directory);
    let metadata = plain_descendant(project, &path, root)?;
    let proof = match (recipe.label, directory) {
        ("CMake", _) => Some("CMakeCache.txt"),
        ("Python", ".venv" | "venv") => Some("pyvenv.cfg"),
        ("React Native", "ios/Pods") => {
            return file_at(&project.join("ios/Podfile")).then_some(metadata)
        }
        _ => None,
    };
    if proof.is_some_and(|file| !file_at(&path.join(file))) {
        return None;
    }
    Some(metadata)
}

fn display(path: &Path) -> String {
    #[cfg(windows)]
    {
        let text = path.to_string_lossy();
        if let Some(network) = text.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{network}");
        }
        return text.trim_start_matches(r"\\?\").to_owned();
    }
    #[cfg(not(windows))]
    path.to_string_lossy().into_owned()
}

pub fn scan(root: &Path) -> Result<ProjectScanPlan, String> {
    if !root.is_absolute() {
        return Err("Choose an absolute project folder.".into());
    }
    let picked = fs::symlink_metadata(root)
        .map_err(|e| format!("Could not read the selected folder: {e}"))?;
    if !picked.is_dir() || is_indirection(&picked) {
        return Err("Choose a real directory.".into());
    }
    let root = fs::canonicalize(root).map_err(|e| e.to_string())?;
    let root_metadata = fs::symlink_metadata(&root).map_err(|e| e.to_string())?;
    fs::read_dir(&root).map_err(|e| format!("Could not list the selected folder: {e}"))?;
    let deadline = Instant::now() + DISCOVERY_BUDGET;
    let mut pending = VecDeque::from([root.clone()]);
    let mut known_artifacts = HashSet::new();
    let mut targets = Vec::new();
    let mut complete = true;

    'scan: while let Some(project) = pending.pop_front() {
        if Instant::now() >= deadline || targets.len() >= MAX_CANDIDATES {
            complete = false;
            break;
        }
        if plain_descendant(&root, &project, &root_metadata).is_none() {
            continue;
        }
        let Ok(project) = fs::canonicalize(&project) else {
            complete = false;
            continue;
        };
        if known_artifacts.contains(&project) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&project) else {
            complete = false;
            continue;
        };
        let mut files = HashSet::new();
        let mut children = Vec::new();
        for entry in entries {
            if Instant::now() >= deadline {
                complete = false;
                break 'scan;
            }
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            let name = entry.file_name();
            let path = entry.path();
            if let Ok(kind) = entry.file_type() {
                if kind.is_file() && file_at(&path) {
                    files.insert(name.to_string_lossy().into_owned());
                } else if kind.is_dir()
                    && !matches!(
                        name.to_str(),
                        Some(
                            ".git"
                                | ".hg"
                                | ".svn"
                                | "node_modules"
                                | "__pycache__"
                                | ".venv"
                                | ".terraform"
                        )
                    )
                {
                    children.push(path);
                }
            }
        }
        for recipe in RECIPES {
            if !project_matches(recipe, &project, &files) {
                continue;
            }
            for directory in recipe.directories {
                let path = project.join(directory);
                if let Some(metadata) =
                    artifact_metadata(recipe, &project, directory, &root_metadata)
                {
                    let Ok(resolved) = fs::canonicalize(&path) else {
                        complete = false;
                        continue;
                    };
                    if !resolved.starts_with(&root) || !known_artifacts.insert(resolved) {
                        continue;
                    }
                    targets.push(Target {
                        project: project.clone(),
                        path,
                        recipe,
                        directory,
                        modified: metadata.modified().ok(),
                        created: metadata.created().ok(),
                    });
                    if targets.len() >= MAX_CANDIDATES {
                        complete = false;
                        break 'scan;
                    }
                }
            }
        }
        pending.extend(children);
    }

    let deadline = Instant::now() + SIZE_BUDGET;
    let mut items: Vec<_> = targets
        .iter()
        .enumerate()
        .map(|(id, target)| {
            let (size_bytes, size_complete) = dir_size_until(&target.path, deadline);
            ProjectArtifact {
                id,
                kind: target.recipe.label,
                project: display(&target.project),
                folder: display(&target.path),
                size_bytes,
                size_complete,
                modified_ms: target
                    .modified
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .map(|age| age.as_millis() as u64),
            }
        })
        .collect();
    items.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.folder.cmp(&b.folder))
    });
    let report = ProjectScan {
        scan_id: NEXT_SCAN_ID.fetch_add(1, Ordering::Relaxed),
        root: display(&root),
        discovery_complete: complete,
        items,
    };
    Ok(ProjectScanPlan {
        report,
        root,
        targets: targets.into_iter().map(Some).collect(),
    })
}

impl ProjectScanPlan {
    pub fn clean(&mut self, scan_id: u64, ids: &[usize]) -> Result<Vec<CleanResult>, String> {
        if self.report.scan_id != scan_id {
            return Err("The scan changed. Review the current results before cleaning.".into());
        }
        if ids.len() > MAX_CANDIDATES {
            return Err("Too many items selected.".into());
        }
        let root_metadata = fs::symlink_metadata(&self.root)
            .map_err(|_| "The scan folder is no longer available.")?;
        if !root_metadata.is_dir()
            || is_indirection(&root_metadata)
            || fs::canonicalize(&self.root).ok().as_ref() != Some(&self.root)
        {
            return Err("The scan folder moved or changed. Scan again.".into());
        }
        let mut seen = HashSet::new();
        Ok(ids
            .iter()
            .copied()
            .filter(|id| seen.insert(*id))
            .map(|id| {
                let Some(slot) = self.targets.get_mut(id) else {
                    return CleanResult {
                        path: String::new(),
                        success: false,
                        error: Some("Unknown scan item.".into()),
                    };
                };
                let Some(target) = slot.as_ref() else {
                    return CleanResult {
                        path: String::new(),
                        success: false,
                        error: Some("This scan item was already moved.".into()),
                    };
                };
                let path = display(&target.path);
                let outcome = verify_target(&self.root, &root_metadata, target)
                    .and_then(|()| trash::delete(&target.path).map_err(|e| e.to_string()));
                if outcome.is_ok() {
                    *slot = None;
                }
                CleanResult {
                    path,
                    success: outcome.is_ok(),
                    error: outcome.err(),
                }
            })
            .collect())
    }
}

fn verify_target(root: &Path, root_metadata: &Metadata, target: &Target) -> Result<(), String> {
    let changed = "The project or artifact changed after scanning. Scan again.";
    plain_descendant(root, &target.project, root_metadata).ok_or(changed)?;
    let files: HashSet<_> = fs::read_dir(&target.project)
        .map_err(|_| changed)?
        .flatten()
        .filter(|entry| file_at(&entry.path()))
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    if !project_matches(target.recipe, &target.project, &files) {
        return Err(changed.into());
    }
    let metadata = artifact_metadata(
        target.recipe,
        &target.project,
        target.directory,
        root_metadata,
    )
    .ok_or(changed)?;
    if metadata.modified().ok() != target.modified || metadata.created().ok() != target.created {
        return Err(changed.into());
    }
    ensure_untracked(&target.path)?;
    // Inspect the tree before moving it, including folders skipped by the scan.
    let deadline = Instant::now() + SIZE_BUDGET;
    let mut pending = vec![target.path.clone()];
    while let Some(folder) = pending.pop() {
        if Instant::now() >= deadline {
            return Err("Could not finish verifying this artifact's contents.".into());
        }
        for item in fs::read_dir(folder).map_err(|e| e.to_string())? {
            if Instant::now() >= deadline {
                return Err("Could not finish verifying this artifact's contents.".into());
            }
            let entry = item.map_err(|e| e.to_string())?;
            if matches!(entry.file_name().to_str(), Some(".git" | ".hg" | ".svn")) {
                return Err("This folder contains a source-control checkout.".into());
            }
            let entry_metadata = fs::symlink_metadata(entry.path()).map_err(|e| e.to_string())?;
            if !same_volume(root_metadata, &entry_metadata) {
                return Err("This folder contains a mount on another volume.".into());
            }
            if entry_metadata.is_dir() && !is_indirection(&entry_metadata) {
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

fn ensure_untracked(path: &Path) -> Result<(), String> {
    let Some(repo) = path
        .ancestors()
        .skip(1)
        .find(|dir| fs::symlink_metadata(dir.join(".git")).is_ok())
    else {
        return Ok(());
    };
    let relative = path
        .strip_prefix(repo)
        .map_err(|_| "Could not verify the repository path.")?;
    let mut command = crate::cli::command("git");
    command
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let status = command
        .arg("-C")
        .arg(repo)
        .args(["--literal-pathspecs", "ls-files", "--error-unmatch", "--"])
        .arg(relative)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    match status.ok().and_then(|status| status.code()) {
        Some(1) => Ok(()),
        Some(0) => Err("This folder contains Git-tracked files.".into()),
        _ => Err("Could not verify that this folder is untracked by Git.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn create_project(root: &Path, name: &str, manifest: &str, output: &str) -> PathBuf {
        let project = root.join(name);
        fs::create_dir_all(project.join(output)).unwrap();
        fs::write(project.join(manifest), "{}").unwrap();
        fs::write(project.join(output).join("artifact"), b"rebuildable").unwrap();
        project
    }

    #[test]
    fn reports_nested_artifacts_and_preserves_source_folders() {
        let dir = tempdir().unwrap();
        create_project(dir.path(), "rust/app", "Cargo.toml", "target");
        create_project(dir.path(), "js", "package.json", "node_modules");
        create_project(dir.path(), "cmake-source", "CMakeLists.txt", "build");
        let build = create_project(dir.path(), "cmake-output", "CMakeLists.txt", "build");
        fs::write(build.join("build/CMakeCache.txt"), "CMake output").unwrap();
        let scan = scan(dir.path()).unwrap();
        let found: HashSet<_> = scan.report.items.iter().map(|item| item.kind).collect();
        assert_eq!(found, HashSet::from(["Rust", "Node.js", "CMake"]));
        assert_eq!(scan.report.items.len(), 3);
        assert!(scan
            .report
            .items
            .iter()
            .all(|item| item.size_complete && item.size_bytes > 0));
    }

    #[test]
    fn rejects_unknown_ids_stale_scans_and_changed_project() {
        let dir = tempdir().unwrap();
        let project = create_project(dir.path(), "rust", "Cargo.toml", "target");
        let mut plan = scan(dir.path()).unwrap();
        assert!(plan.clean(plan.report.scan_id + 1, &[0]).is_err());
        assert!(!plan.clean(plan.report.scan_id, &[99]).unwrap()[0].success);
        fs::remove_file(project.join("Cargo.toml")).unwrap();
        assert!(!plan.clean(plan.report.scan_id, &[0]).unwrap()[0].success);
        assert!(project.join("target/artifact").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn skips_a_symlink_and_rejects_an_artifact_replaced_by_a_link() {
        use std::os::unix::fs::symlink;
        let dir = tempdir().unwrap();
        let external = tempdir().unwrap();
        let project = create_project(dir.path(), "node", "package.json", "node_modules");
        let mut plan = scan(dir.path()).unwrap();
        fs::rename(
            project.join("node_modules"),
            external.path().join("artifacts"),
        )
        .unwrap();
        symlink(
            external.path().join("artifacts"),
            project.join("node_modules"),
        )
        .unwrap();
        assert!(!plan.clean(plan.report.scan_id, &[0]).unwrap()[0].success);
        assert!(scan(dir.path()).unwrap().report.items.is_empty());
        assert!(external.path().join("artifacts/artifact").is_file());
    }

    #[test]
    fn a_git_tracked_artifact_is_never_moved() {
        let dir = tempdir().unwrap();
        let project = create_project(dir.path(), "node", "package.json", "node_modules");
        let run_git = |args: &[&str]| {
            let status = crate::cli::command("git")
                .arg("-C")
                .arg(&project)
                .args(args)
                .output()
                .unwrap();
            assert!(
                status.status.success(),
                "{}",
                String::from_utf8_lossy(&status.stderr)
            );
        };
        run_git(&["init", "-q"]);
        run_git(&["add", "--", "node_modules/artifact"]);
        let mut plan = scan(dir.path()).unwrap();
        let result = plan.clean(plan.report.scan_id, &[0]).unwrap().remove(0);
        assert!(!result.success);
        assert_eq!(
            result.error.as_deref(),
            Some("This folder contains Git-tracked files.")
        );
        assert!(project.join("node_modules/artifact").is_file());
    }

    #[test]
    fn refuses_to_move_artifacts_containing_nested_checkouts() {
        let dir = tempdir().unwrap();
        let project = create_project(dir.path(), "node", "package.json", "node_modules");
        let checkout = project.join("node_modules/vendor/checkout");
        fs::create_dir_all(&checkout).unwrap();
        fs::write(checkout.join(".git"), "gitdir: elsewhere").unwrap();
        let mut plan = scan(dir.path()).unwrap();
        let [item] = plan.report.items.as_slice() else {
            panic!("expected exactly one project artifact");
        };
        let id = item.id;
        let results = plan.clean(plan.report.scan_id, &[id, id]).unwrap();
        assert_eq!(results.len(), 1);
        assert!(!results[0].success);
        assert_eq!(
            results[0].error.as_deref(),
            Some("This folder contains a source-control checkout.")
        );
        assert!(checkout.join(".git").is_file());
    }
}
