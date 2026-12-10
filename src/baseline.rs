// SPDX-License-Identifier: MPL-2.0

//! Baseline support: record accepted findings and only report new ones.
//!
//! Fingerprints are based on the finding's path, rule id, and normalized call
//! text, so they survive line shifts and unrelated edits.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::analyzer::{recompute_stats, AnalysisReport, Finding};

#[derive(Debug, Serialize, Deserialize)]
pub struct BaselineFile {
    pub tool: String,
    pub version: String,
    pub entries: Vec<BaselineEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub path: String,
    pub rule_id: String,
    pub fingerprint: String,
}

pub fn build(findings: &[Finding], root: &Path) -> BaselineFile {
    let mut entries: Vec<BaselineEntry> = findings
        .iter()
        .map(|finding| entry_for(finding, root))
        .collect();
    entries.sort();
    entries.dedup();

    BaselineFile {
        tool: "legacy-polisher".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        entries,
    }
}

pub fn save(path: &Path, baseline: &BaselineFile) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create baseline directory: {}", parent.display())
            })?;
        }
    }

    let mut content =
        serde_json::to_string_pretty(baseline).context("failed to serialize baseline")?;
    content.push('\n');
    fs::write(path, content).with_context(|| format!("failed to write baseline {}", path.display()))
}

pub fn load(path: &Path) -> Result<BaselineFile> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read baseline {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("failed to parse baseline {}", path.display()))
}

/// Remove findings already present in the baseline and return the count.
pub fn suppress(report: &mut AnalysisReport, baseline: &BaselineFile) -> usize {
    let entries: HashSet<&BaselineEntry> = baseline.entries.iter().collect();
    let root = report.root.clone();
    let before = report.findings.len();

    report
        .findings
        .retain(|finding| !entries.contains(&entry_for(finding, &root)));

    let removed = before - report.findings.len();
    report.suppressed_baseline += removed;
    recompute_stats(report);
    removed
}

fn entry_for(finding: &Finding, root: &Path) -> BaselineEntry {
    BaselineEntry {
        path: relative_path(&finding.path, root),
        rule_id: finding.rule_id.clone(),
        fingerprint: fingerprint(finding),
    }
}

/// Stable fingerprint of the normalized call text.
///
/// Whitespace is ignored so reformatting does not invalidate a baseline.
pub fn fingerprint(finding: &Finding) -> String {
    let normalized: String = finding
        .call
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();

    hash_text(&normalized)
}

/// 64-bit FNV-1a hash rendered as lowercase hexadecimal.
pub fn hash_text(text: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }

    format!("{hash:016x}")
}

/// Path relative to the scan root, with forward slashes for portable reports.
pub fn relative_path(path: &Path, root: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or_else(|_| {
        let base = root.parent().unwrap_or_else(|| Path::new("."));
        path.strip_prefix(base).unwrap_or(path)
    });

    let text = relative.to_string_lossy().replace('\\', "/");
    let text = text.trim_start_matches("./");

    if text.is_empty() {
        path.file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default()
    } else {
        text.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{Finding, Severity};
    use std::path::PathBuf;

    fn finding(call: &str) -> Finding {
        Finding {
            path: PathBuf::from("src/demo.c"),
            line: 10,
            column: 5,
            end_line: 10,
            end_column: 24,
            start_byte: 100,
            end_byte: 120,
            function: "strcpy".to_string(),
            rule_id: "unsafe-strcpy".to_string(),
            severity: Severity::Critical,
            cwe: "CWE-120".to_string(),
            message: "message".to_string(),
            suggestion: "suggestion".to_string(),
            replacement: "snprintf".to_string(),
            shim: Some("lp_strcpy".to_string()),
            snippet: "strcpy(dst, src);".to_string(),
            call: call.to_string(),
        }
    }

    #[test]
    fn fingerprints_ignore_whitespace_changes() {
        assert_eq!(
            fingerprint(&finding("strcpy(dst, src)")),
            fingerprint(&finding("strcpy(  dst,\n  src )"))
        );
    }

    #[test]
    fn relative_paths_use_forward_slashes() {
        let root = Path::new("project");
        let path = root.join("src").join("demo.c");
        assert_eq!(relative_path(&path, root), "src/demo.c");
    }

    #[test]
    fn baseline_round_trips() {
        let baseline = build(&[finding("strcpy(dst, src)")], Path::new("."));
        let encoded = serde_json::to_string(&baseline).expect("serialize");
        let decoded: BaselineFile = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded.entries.len(), 1);
        assert_eq!(decoded.entries[0].rule_id, "unsafe-strcpy");
    }
}
