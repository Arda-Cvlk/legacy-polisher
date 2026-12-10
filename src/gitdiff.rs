// SPDX-License-Identifier: MPL-2.0

//! Git diff filtering for pull-request scans.
//!
//! Findings are kept only when they overlap lines changed since a revision. The
//! implementation shells out to `git` rather than linking libgit2, so the build
//! stays free of extra native dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

/// First non-empty line of Git output, for compact error messages.
fn first_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim().to_string())
        .unwrap_or_else(|| "unknown Git error".to_string())
}

/// Git command with a fixed locale so diagnostics stay in English.
fn git() -> Command {
    let mut command = Command::new("git");
    command.env("LC_ALL", "C");
    command
}

/// Keeps findings that touch lines changed since a Git revision.
#[derive(Debug)]
pub struct DiffFilter {
    /// Finding path to repository-relative key. `None` means outside the repo.
    keys: BTreeMap<PathBuf, Option<String>>,
    /// Repository-relative path to inclusive changed line ranges.
    changed: BTreeMap<String, Vec<(usize, usize)>>,
    /// Files that are not tracked yet; every line counts as changed.
    untracked: BTreeSet<String>,
}

impl DiffFilter {
    /// Build a filter for `revision`, covering the given finding paths.
    pub fn new(root: &Path, revision: &str, files: &[PathBuf]) -> Result<Self> {
        let repo_root = repository_root(root)?;

        let cwd = std::env::current_dir().context("failed to read the current directory")?;
        let cwd = std::fs::canonicalize(&cwd).unwrap_or(cwd);

        let mut keys: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
        let mut requested: BTreeSet<String> = BTreeSet::new();

        for path in files {
            if keys.contains_key(path) {
                continue;
            }

            let key = relative_key(path, &cwd, &repo_root);
            if let Some(key) = &key {
                requested.insert(key.clone());
            }
            keys.insert(path.clone(), key);
        }

        if requested.is_empty() {
            return Ok(Self {
                keys,
                changed: BTreeMap::new(),
                untracked: BTreeSet::new(),
            });
        }

        let paths: Vec<&str> = requested.iter().map(String::as_str).collect();
        let diff = run_git(
            &repo_root,
            &[
                "diff",
                "--unified=0",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                revision,
                "--",
            ],
            &paths,
        )?;

        let untracked = list_untracked(&repo_root, &paths)?;

        Ok(Self {
            keys,
            changed: parse_diff(&String::from_utf8_lossy(&diff)),
            untracked,
        })
    }

    /// Report whether `[start, end]` overlaps a changed line in `path`.
    pub fn includes(&self, path: &Path, start: usize, end: usize) -> bool {
        let Some(Some(key)) = self.keys.get(path) else {
            return false;
        };

        if self.untracked.contains(key) {
            return true;
        }

        self.changed.get(key).is_some_and(|ranges| {
            ranges
                .iter()
                .any(|&(low, high)| start <= high && end >= low)
        })
    }
}

fn repository_root(root: &Path) -> Result<PathBuf> {
    let output = git()
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("failed to run git; --diff requires Git on PATH")?;

    if !output.status.success() {
        bail!(
            "--diff requires a Git repository ({}): {}",
            root.display(),
            first_line(&output.stderr)
        );
    }

    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if path.is_empty() {
        bail!(
            "git did not report a repository root for {}",
            root.display()
        );
    }

    let path = PathBuf::from(path);
    Ok(std::fs::canonicalize(&path).unwrap_or(path))
}

/// Resolve a finding path to a repository-relative key with forward slashes.
fn relative_key(path: &Path, cwd: &Path, repo_root: &Path) -> Option<String> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let absolute = std::fs::canonicalize(&absolute).unwrap_or(absolute);
    let relative = absolute.strip_prefix(repo_root).ok()?;
    let text = relative.to_string_lossy().replace('\\', "/");

    (!text.is_empty()).then_some(text)
}

fn run_git(repo_root: &Path, args: &[&str], paths: &[&str]) -> Result<Vec<u8>> {
    let output = git()
        .arg("--literal-pathspecs")
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .args(paths)
        .output()
        .context("failed to run git; --diff requires Git on PATH")?;

    if !output.status.success() {
        bail!("git diff failed: {}", first_line(&output.stderr));
    }

    Ok(output.stdout)
}

fn list_untracked(repo_root: &Path, paths: &[&str]) -> Result<BTreeSet<String>> {
    let output = git()
        .arg("--literal-pathspecs")
        .arg("-C")
        .arg(repo_root)
        .args(["ls-files", "--others", "--exclude-standard", "-z", "--"])
        .args(paths)
        .output()
        .context("failed to run git; --diff requires Git on PATH")?;

    if !output.status.success() {
        bail!("git ls-files failed: {}", first_line(&output.stderr));
    }

    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text
        .split('\0')
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.replace('\\', "/"))
        .collect())
}

/// Extract new-file line ranges from a unified diff.
fn parse_diff(text: &str) -> BTreeMap<String, Vec<(usize, usize)>> {
    let mut changed: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let mut current: Option<String> = None;

    for line in text.lines() {
        if let Some(raw) = line.strip_prefix("+++ ") {
            current = diff_path(raw);
        } else if let Some(header) = line.strip_prefix("@@ ") {
            let Some(path) = &current else {
                continue;
            };

            if let Some((start, count)) = parse_new_range(header) {
                if count > 0 {
                    changed
                        .entry(path.clone())
                        .or_default()
                        .push((start, start + count - 1));
                }
            }
        }
    }

    changed
}

fn diff_path(raw: &str) -> Option<String> {
    if raw == "/dev/null" {
        return None;
    }

    let unquoted = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        unescape(&raw[1..raw.len() - 1])
    } else {
        raw.to_string()
    };

    Some(match unquoted.strip_prefix("b/") {
        Some(path) => path.to_string(),
        None => unquoted,
    })
}

/// Parse the `+start,count` part of a hunk header.
fn parse_new_range(header: &str) -> Option<(usize, usize)> {
    let start_of_new = header.find('+')?;
    let spec = header[start_of_new + 1..]
        .split([' ', '@'])
        .next()
        .filter(|spec| !spec.is_empty())?;

    match spec.split_once(',') {
        Some((start, count)) => Some((start.parse().ok()?, count.parse().ok()?)),
        None => Some((spec.parse().ok()?, 1)),
    }
}

fn unescape(raw: &str) -> String {
    let mut text = String::with_capacity(raw.len());
    let mut characters = raw.chars();

    while let Some(character) = characters.next() {
        if character != '\\' {
            text.push(character);
            continue;
        }

        match characters.next() {
            Some('n') => text.push('\n'),
            Some('t') => text.push('\t'),
            Some('r') => text.push('\r'),
            Some('"') => text.push('"'),
            Some('\\') => text.push('\\'),
            Some(other) => text.push(other),
            None => break,
        }
    }

    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(changed: &[(&str, usize, usize)], keys: &[(&str, &str)]) -> DiffFilter {
        DiffFilter {
            keys: keys
                .iter()
                .map(|(path, key)| (PathBuf::from(path), Some((*key).to_string())))
                .collect(),
            changed: changed
                .iter()
                .fold(BTreeMap::new(), |mut map, &(path, low, high)| {
                    map.entry(path.to_string())
                        .or_insert_with(Vec::new)
                        .push((low, high));
                    map
                }),
            untracked: BTreeSet::new(),
        }
    }

    #[test]
    fn parses_additions_and_modifications() {
        let diff = "\
diff --git a/src/demo.c b/src/demo.c
index 1111111..2222222 100644
--- a/src/demo.c
+++ b/src/demo.c
@@ -10,0 +11,2 @@ void f(void)
+    strcpy(a, b);
+    strcat(a, b);
@@ -40 +42 @@ void g(void)
-    old();
+    gets(name);
";
        let changed = parse_diff(diff);

        assert_eq!(changed.get("src/demo.c"), Some(&vec![(11, 12), (42, 42)]));
    }

    #[test]
    fn ignores_deletions_and_removed_files() {
        let diff = "\
diff --git a/gone.c b/gone.c
deleted file mode 100644
--- a/gone.c
+++ /dev/null
@@ -1,3 +0,0 @@
-a
-b
-c
";
        assert!(parse_diff(diff).is_empty());
    }

    #[test]
    fn ignores_hunks_that_only_delete_lines() {
        let diff = "\
--- a/src/demo.c
+++ b/src/demo.c
@@ -5,3 +5,0 @@
-a
-b
-c
";
        let changed = parse_diff(diff);
        assert!(changed.get("src/demo.c").is_none_or(Vec::is_empty));
    }

    #[test]
    fn parses_quoted_paths() {
        let diff = "\
--- \"a/with space.c\"
+++ \"b/with space.c\"
@@ -1 +1 @@
-x
+y
";
        let changed = parse_diff(diff);
        assert_eq!(changed.get("with space.c"), Some(&vec![(1, 1)]));
    }

    #[test]
    fn matches_overlapping_ranges() {
        let filter = filter(&[("src/demo.c", 10, 12)], &[("src/demo.c", "src/demo.c")]);

        assert!(filter.includes(Path::new("src/demo.c"), 11, 11));
        assert!(filter.includes(Path::new("src/demo.c"), 1, 10));
        assert!(filter.includes(Path::new("src/demo.c"), 12, 20));
        assert!(!filter.includes(Path::new("src/demo.c"), 1, 9));
        assert!(!filter.includes(Path::new("src/demo.c"), 13, 20));
    }

    #[test]
    fn excludes_files_outside_the_repository() {
        let filter = DiffFilter {
            keys: BTreeMap::from([(PathBuf::from("/tmp/other.c"), None)]),
            changed: BTreeMap::new(),
            untracked: BTreeSet::new(),
        };

        assert!(!filter.includes(Path::new("/tmp/other.c"), 1, 1));
    }

    #[test]
    fn keeps_every_line_of_untracked_files() {
        let mut filter = filter(&[], &[("src/new.c", "src/new.c")]);
        filter.untracked.insert("src/new.c".to_string());

        assert!(filter.includes(Path::new("src/new.c"), 1, 1));
        assert!(filter.includes(Path::new("src/new.c"), 900, 900));
    }

    #[test]
    fn parses_hunk_headers_without_counts() {
        assert_eq!(parse_new_range("-1 +7 @@ ctx"), Some((7, 1)));
        assert_eq!(parse_new_range("-1,2 +7,0 @@ ctx"), Some((7, 0)));
        assert_eq!(parse_new_range("-1,2 +0,0 @@ ctx"), Some((0, 0)));
        assert_eq!(parse_new_range("garbage"), None);
    }
}
