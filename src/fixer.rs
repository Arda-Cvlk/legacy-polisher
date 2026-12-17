// SPDX-License-Identifier: MPL-2.0

//! Planning and application of safe in-place source fixes.
//!
//! The analyzer attaches a mechanical rewrite to findings it can prove safe.
//! This module filters those candidates, resolves overlapping edits, validates
//! every resulting file in memory, and only then writes changed files.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};

use crate::analyzer::{AutoFix, Finding, Severity};

/// A planned rewrite shown by `--fix --dry-run`.
#[derive(Debug, Clone)]
pub struct FixPreview {
    pub path: PathBuf,
    pub line: usize,
    pub rule_id: String,
    pub before: String,
    pub after: String,
}

/// Result of planning (and, unless dry-run, applying) automatic fixes.
#[derive(Debug, Clone, Default)]
pub struct FixOutcome {
    /// Findings selected for rewriting.
    pub planned: usize,
    /// Findings actually written to disk; zero in dry-run mode.
    pub applied: usize,
    /// Files that contain selected rewrites.
    pub files: usize,
    /// Overlapping candidates skipped in favor of a nearer call.
    pub skipped_overlaps: usize,
    pub previews: Vec<FixPreview>,
}

struct Candidate<'a> {
    finding: &'a Finding,
    fix: &'a AutoFix,
}

/// Apply safe rewrites for reported findings at or above `min_severity`.
pub fn apply(findings: &[Finding], min_severity: Severity, dry_run: bool) -> Result<FixOutcome> {
    let mut by_path: BTreeMap<PathBuf, Vec<Candidate<'_>>> = BTreeMap::new();
    for finding in findings {
        if finding.severity < min_severity {
            continue;
        }
        let Some(fix) = finding.auto_fix.as_ref() else {
            continue;
        };
        by_path
            .entry(finding.path.clone())
            .or_default()
            .push(Candidate { finding, fix });
    }

    if by_path.is_empty() {
        return Ok(FixOutcome::default());
    }

    let mut skipped_overlaps = 0usize;
    let mut planned = 0usize;
    let mut previews = Vec::new();
    // Build every edited file in memory first so a validation error writes none.
    let mut outputs: Vec<(PathBuf, Vec<u8>)> = Vec::new();

    for (path, mut candidates) in by_path {
        // Prefer the innermost call when ranges overlap.
        candidates.sort_by(|left, right| {
            let left_length = left.fix.end_byte.saturating_sub(left.fix.start_byte);
            let right_length = right.fix.end_byte.saturating_sub(right.fix.start_byte);
            left_length
                .cmp(&right_length)
                .then_with(|| left.fix.start_byte.cmp(&right.fix.start_byte))
        });

        let mut selected: Vec<&Candidate<'_>> = Vec::new();
        for candidate in &candidates {
            let overlaps = selected.iter().any(|chosen| {
                candidate.fix.start_byte < chosen.fix.end_byte
                    && chosen.fix.start_byte < candidate.fix.end_byte
            });
            if overlaps {
                skipped_overlaps += 1;
            } else {
                selected.push(candidate);
            }
        }

        if selected.is_empty() {
            continue;
        }

        let bytes = fs::read(&path)
            .with_context(|| format!("failed to read {} for fixing", path.display()))?;

        for chosen in &selected {
            let fix = chosen.fix;
            if fix.start_byte > fix.end_byte || fix.end_byte > bytes.len() {
                bail!(
                    "invalid fix range {}..{} in {}",
                    fix.start_byte,
                    fix.end_byte,
                    path.display()
                );
            }
        }

        let mut source_order: Vec<&Candidate<'_>> = selected.clone();
        source_order.sort_by_key(|chosen| chosen.fix.start_byte);
        for chosen in &source_order {
            let fix = chosen.fix;
            previews.push(FixPreview {
                path: path.clone(),
                line: chosen.finding.line,
                rule_id: chosen.finding.rule_id.clone(),
                before: one_line(&String::from_utf8_lossy(
                    &bytes[fix.start_byte..fix.end_byte],
                )),
                after: one_line(&fix.replacement),
            });
        }
        planned += selected.len();

        // Apply right-to-left so earlier byte offsets stay valid.
        let mut edited = bytes.clone();
        selected.sort_by_key(|chosen| Reverse(chosen.fix.start_byte));
        for chosen in selected {
            let fix = chosen.fix;
            edited.splice(fix.start_byte..fix.end_byte, fix.replacement.bytes());
        }

        if std::str::from_utf8(&edited).is_err() {
            bail!("fixing {} would produce invalid UTF-8", path.display());
        }
        outputs.push((path, edited));
    }

    let files = outputs.len();
    if !dry_run {
        for (path, bytes) in &outputs {
            fs::write(path, bytes)
                .with_context(|| format!("failed to write {}", path.display()))?;
        }
    }

    Ok(FixOutcome {
        planned,
        applied: if dry_run { 0 } else { planned },
        files,
        skipped_overlaps,
        previews,
    })
}

fn one_line(text: &str) -> String {
    let flattened: String = text
        .chars()
        .map(|character| match character {
            '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .collect();
    let trimmed = flattened.trim();
    let mut shown: String = trimmed.chars().take(200).collect();
    if trimmed.chars().count() > 200 {
        shown.push_str("...");
    }
    shown
}
