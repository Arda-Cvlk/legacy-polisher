// SPDX-License-Identifier: MPL-2.0

//! Project configuration loaded from `.legacy-polisher.toml`.
//!
//! The configuration file is optional. Command-line flags win over config
//! values, and config values win over the built-in defaults.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::analyzer::{recompute_stats, AnalysisReport, Severity, RULES};

pub const CONFIG_FILE_NAMES: &[&str] = &[".legacy-polisher.toml", "legacy-polisher.toml"];

#[derive(Debug, Clone)]
pub struct Config {
    pub path: Option<PathBuf>,
    pub min_severity: Option<Severity>,
    pub fail_on: Option<String>,
    pub context_aware: bool,
    pub excludes: Vec<String>,
    pub disabled_rules: Vec<String>,
    pub severity_overrides: BTreeMap<String, Severity>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            path: None,
            min_severity: None,
            fail_on: None,
            context_aware: true,
            excludes: Vec::new(),
            disabled_rules: Vec::new(),
            severity_overrides: BTreeMap::new(),
        }
    }
}

impl Config {
    /// Load an explicit configuration file, or discover one next to the scan
    /// root / in the current directory. Returns the defaults when none exists.
    pub fn resolve(explicit: Option<&Path>, root: &Path) -> Result<Self> {
        if let Some(path) = explicit {
            return Self::load(path)
                .with_context(|| format!("failed to load config {}", path.display()));
        }

        match discover(root) {
            Some(path) => Self::load(&path),
            None => Ok(Self::default()),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let mut config = Self::from_toml(&text)?;
        config.path = Some(path.to_path_buf());
        Ok(config)
    }

    fn from_toml(text: &str) -> Result<Self> {
        let raw: RawConfig = toml::from_str(text).context("invalid TOML configuration")?;

        let min_severity = match raw.min_severity {
            Some(value) => Some(Severity::parse(&value).with_context(|| {
                format!("invalid min_severity '{value}'; expected low, medium, high, or critical")
            })?),
            None => None,
        };

        let fail_on = match raw.fail_on {
            Some(value) => {
                let normalized = value.trim().to_ascii_lowercase();
                if !matches!(
                    normalized.as_str(),
                    "none" | "low" | "medium" | "high" | "critical"
                ) {
                    bail!(
                        "invalid fail_on '{value}'; expected none, low, medium, high, or critical"
                    );
                }
                Some(normalized)
            }
            None => None,
        };

        let known_rules: BTreeSet<&str> = RULES.iter().map(|rule| rule.id).collect();

        for rule in &raw.rules.disable {
            if !known_rules.contains(rule.as_str()) {
                bail!("unknown rule id '{rule}' in [rules].disable");
            }
        }

        let mut severity_overrides = BTreeMap::new();
        for (rule, value) in &raw.rules.severity {
            if !known_rules.contains(rule.as_str()) {
                bail!("unknown rule id '{rule}' in [rules.severity]");
            }
            let severity = Severity::parse(value).with_context(|| {
                format!(
                    "invalid severity '{value}' for rule '{rule}'; expected low, medium, high, or critical"
                )
            })?;
            severity_overrides.insert(rule.clone(), severity);
        }

        let excludes = raw
            .exclude
            .into_iter()
            .map(|pattern| pattern.trim().to_string())
            .filter(|pattern| !pattern.is_empty())
            .collect();

        Ok(Self {
            path: None,
            min_severity,
            fail_on,
            context_aware: raw.context_aware.unwrap_or(true),
            excludes,
            disabled_rules: raw.rules.disable,
            severity_overrides,
        })
    }

    /// Apply rule disabling, path excludes, and severity overrides.
    /// Returns the number of findings removed by configuration.
    pub fn apply(&self, report: &mut AnalysisReport) -> usize {
        let before = report.findings.len();

        report.findings.retain(|finding| {
            !self
                .disabled_rules
                .iter()
                .any(|rule| rule == &finding.rule_id)
                && !self
                    .excludes
                    .iter()
                    .any(|pattern| path_matches(&finding.path, pattern))
        });

        for finding in &mut report.findings {
            if let Some(severity) = self.severity_overrides.get(&finding.rule_id) {
                finding.severity = *severity;
            }
        }

        let removed = before - report.findings.len();
        report.suppressed_config += removed;
        recompute_stats(report);
        removed
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    min_severity: Option<String>,
    fail_on: Option<String>,
    context_aware: Option<bool>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    rules: RawRules,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawRules {
    #[serde(default)]
    disable: Vec<String>,
    #[serde(default)]
    severity: BTreeMap<String, String>,
}

fn discover(root: &Path) -> Option<PathBuf> {
    let base = if root.is_dir() {
        root
    } else {
        root.parent().unwrap_or_else(|| Path::new("."))
    };

    let mut directories = vec![base.to_path_buf()];
    if let Ok(current) = std::env::current_dir() {
        if current != base {
            directories.push(current);
        }
    }

    for directory in directories {
        for name in CONFIG_FILE_NAMES {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Match a finding path against a config exclude pattern.
///
/// Patterns without a slash match a single path component (like `vendor`).
/// Patterns with a slash are matched against the whole path and against every
/// suffix that starts at a component boundary, so `vendor/*` also matches
/// `src/vendor/lib.c`.
fn path_matches(path: &Path, pattern: &str) -> bool {
    let pattern = pattern.trim().replace('\\', "/");
    if pattern.is_empty() {
        return false;
    }

    let path = path.to_string_lossy().replace('\\', "/");
    let path = path.trim_start_matches("./");

    if !pattern.contains('/') {
        return path
            .split('/')
            .any(|component| wildcard_match(pattern.as_bytes(), component.as_bytes()));
    }

    if wildcard_match(pattern.as_bytes(), path.as_bytes()) {
        return true;
    }

    for (index, character) in path.char_indices() {
        if character == '/' && wildcard_match(pattern.as_bytes(), &path.as_bytes()[index + 1..]) {
            return true;
        }
    }

    false
}

/// Iterative wildcard matcher supporting `*` (any sequence) and `?` (one byte).
fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pattern_index, mut text_index) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_text = 0usize;

    while text_index < text.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == text[text_index] || pattern[pattern_index] == b'?')
        {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
            star = Some(pattern_index);
            pattern_index += 1;
            star_text = text_index;
        } else if let Some(star_index) = star {
            pattern_index = star_index + 1;
            star_text += 1;
            text_index = star_text;
        } else {
            return false;
        }
    }

    while pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
        pattern_index += 1;
    }

    pattern_index == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_full_config() {
        let config = Config::from_toml(
            r#"
min_severity = "medium"
fail_on = "critical"
context_aware = false
exclude = ["vendor/*", "generated.c"]

[rules]
disable = ["weak-rand"]

[rules.severity]
"unsafe-memcpy" = "medium"
"#,
        )
        .expect("valid config");

        assert_eq!(config.min_severity, Some(Severity::Medium));
        assert_eq!(config.fail_on.as_deref(), Some("critical"));
        assert!(!config.context_aware);
        assert_eq!(config.excludes, vec!["vendor/*", "generated.c"]);
        assert_eq!(config.disabled_rules, vec!["weak-rand"]);
        assert_eq!(
            config.severity_overrides.get("unsafe-memcpy"),
            Some(&Severity::Medium)
        );
    }

    #[test]
    fn rejects_unknown_rules() {
        let error = Config::from_toml("[rules]\ndisable = [\"not-a-rule\"]\n")
            .expect_err("unknown rule must fail");
        assert!(error.to_string().contains("unknown rule id"));
    }

    #[test]
    fn matches_path_patterns() {
        assert!(path_matches(Path::new("vendor/lib.c"), "vendor/*"));
        assert!(path_matches(Path::new("src/vendor/lib.c"), "vendor/*"));
        assert!(path_matches(Path::new("src/generated.c"), "generated.c"));
        assert!(!path_matches(Path::new("src/main.c"), "vendor/*"));
        assert!(wildcard_match(b"*.c", b"main.c"));
        assert!(!wildcard_match(b"*.c", b"main.h"));
    }
}
