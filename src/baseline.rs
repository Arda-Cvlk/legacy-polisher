// SPDX-License-Identifier: MPL-2.0

//! Baseline support: record accepted findings and only report new ones.
//!
//! Fingerprints are based on the finding's path, rule id, and normalized call
//! text, so they survive line shifts and unrelated edits.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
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
    /// Person or team that accepted this finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Why the finding is accepted for now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// ISO date (YYYY-MM-DD) after which the entry stops suppressing findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

/// Optional audit metadata copied into every entry of a new baseline.
#[derive(Debug, Clone, Default)]
pub struct BaselineMetadata {
    pub owner: Option<String>,
    pub reason: Option<String>,
    pub expires: Option<String>,
}

impl BaselineMetadata {
    fn owner(&self) -> Option<String> {
        clean(&self.owner)
    }

    fn reason(&self) -> Option<String> {
        clean(&self.reason)
    }

    fn expires(&self) -> Option<String> {
        clean(&self.expires)
    }
}

fn clean(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// Counts produced when a baseline is applied to a report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SuppressOutcome {
    pub suppressed: usize,
    pub expired: usize,
}

pub fn build(findings: &[Finding], root: &Path, metadata: &BaselineMetadata) -> BaselineFile {
    let mut entries: Vec<BaselineEntry> = findings
        .iter()
        .map(|finding| entry_for(finding, root, metadata))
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
    let baseline: BaselineFile = serde_json::from_str(&text)
        .with_context(|| format!("failed to parse baseline {}", path.display()))?;

    for entry in &baseline.entries {
        if let Some(expires) = &entry.expires {
            validate_date(expires).with_context(|| {
                format!(
                    "invalid expires date in baseline entry {} ({})",
                    entry.path, entry.rule_id
                )
            })?;
        }
    }

    Ok(baseline)
}

/// Remove findings already present in the baseline and return the counts.
///
/// Entries whose `expires` date is before today are ignored, so accepted
/// findings come back for review instead of silently staying hidden.
pub fn suppress(report: &mut AnalysisReport, baseline: &BaselineFile) -> SuppressOutcome {
    suppress_on(report, baseline, &today_utc())
}

fn suppress_on(
    report: &mut AnalysisReport,
    baseline: &BaselineFile,
    today: &str,
) -> SuppressOutcome {
    let mut entries: HashSet<(String, String, String)> = HashSet::new();
    let mut expired = 0;

    for entry in &baseline.entries {
        if entry.expires.as_deref().is_some_and(|date| date < today) {
            expired += 1;
            continue;
        }
        entries.insert((
            entry.path.clone(),
            entry.rule_id.clone(),
            entry.fingerprint.clone(),
        ));
    }

    let root = report.root.clone();
    let before = report.findings.len();

    report.findings.retain(|finding| {
        let key = (
            relative_path(&finding.path, &root),
            finding.rule_id.clone(),
            fingerprint(finding),
        );
        !entries.contains(&key)
    });

    let suppressed = before - report.findings.len();
    report.suppressed_baseline += suppressed;
    recompute_stats(report);

    SuppressOutcome {
        suppressed,
        expired,
    }
}

fn entry_for(finding: &Finding, root: &Path, metadata: &BaselineMetadata) -> BaselineEntry {
    BaselineEntry {
        path: relative_path(&finding.path, root),
        rule_id: finding.rule_id.clone(),
        fingerprint: fingerprint(finding),
        owner: metadata.owner(),
        reason: metadata.reason(),
        expires: metadata.expires(),
    }
}

/// Validate an ISO date used by baseline entries.
pub fn validate_date(value: &str) -> Result<()> {
    if parse_date(value).is_none() {
        bail!("invalid date '{value}'; expected YYYY-MM-DD");
    }
    Ok(())
}

fn parse_date(value: &str) -> Option<(i32, u32, u32)> {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    if bytes
        .iter()
        .enumerate()
        .any(|(index, byte)| index != 4 && index != 7 && !byte.is_ascii_digit())
    {
        return None;
    }

    let year: i32 = value[0..4].parse().ok()?;
    let month: u32 = value[5..7].parse().ok()?;
    let day: u32 = value[8..10].parse().ok()?;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => return None,
    };

    if year >= 1 && day >= 1 && day <= max_day {
        Some((year, month, day))
    } else {
        None
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Current UTC date as YYYY-MM-DD.
pub fn today_utc() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let (year, month, day) = civil_from_days((seconds / 86_400) as i64);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Convert days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;

    (if month <= 2 { year + 1 } else { year }, month, day)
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
    use crate::analyzer::{AnalysisReport, Finding, Severity, Stats};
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
            auto_fix: None,
        }
    }

    fn report(findings: Vec<Finding>) -> AnalysisReport {
        AnalysisReport {
            root: PathBuf::from("."),
            generated_at_unix: 0,
            duration_ms: 0,
            files: Vec::new(),
            findings,
            diagnostics: Vec::new(),
            skipped: Vec::new(),
            stats: Stats {
                files_scanned: 1,
                ..Stats::default()
            },
            suppressed_inline: 0,
            suppressed_context: 0,
            suppressed_config: 0,
            suppressed_baseline: 0,
            suppressed_context_findings: Vec::new(),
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
        let baseline = build(
            &[finding("strcpy(dst, src)")],
            Path::new("."),
            &BaselineMetadata::default(),
        );
        let encoded = serde_json::to_string(&baseline).expect("serialize");
        let decoded: BaselineFile = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded.entries.len(), 1);
        assert_eq!(decoded.entries[0].rule_id, "unsafe-strcpy");
        assert_eq!(decoded.entries[0].owner, None);
    }

    #[test]
    fn baseline_records_audit_metadata() {
        let metadata = BaselineMetadata {
            owner: Some("security-team".to_string()),
            reason: Some("tracked in JIRA-42".to_string()),
            expires: Some("2027-01-31".to_string()),
        };
        let baseline = build(&[finding("strcpy(dst, src)")], Path::new("."), &metadata);
        let entry = &baseline.entries[0];
        assert_eq!(entry.owner.as_deref(), Some("security-team"));
        assert_eq!(entry.reason.as_deref(), Some("tracked in JIRA-42"));
        assert_eq!(entry.expires.as_deref(), Some("2027-01-31"));

        let encoded = serde_json::to_string(&baseline).expect("serialize");
        assert!(encoded.contains("\"owner\":\"security-team\""));
    }

    #[test]
    fn older_baselines_without_metadata_still_load() {
        let json = r#"{
            "tool": "legacy-polisher",
            "version": "0.4.1",
            "entries": [
                {"path": "src/demo.c", "rule_id": "unsafe-strcpy", "fingerprint": "abc"}
            ]
        }"#;
        let decoded: BaselineFile = serde_json::from_str(json).expect("deserialize");
        assert_eq!(decoded.entries[0].owner, None);
        assert_eq!(decoded.entries[0].reason, None);
        assert_eq!(decoded.entries[0].expires, None);
    }

    #[test]
    fn active_baseline_entries_suppress_findings() {
        let finding = finding("strcpy(dst, src)");
        let metadata = BaselineMetadata {
            owner: Some("team".to_string()),
            reason: Some("accepted".to_string()),
            expires: Some("2026-12-12".to_string()),
        };
        let baseline = build(std::slice::from_ref(&finding), Path::new("."), &metadata);
        let mut report = report(vec![finding]);

        let outcome = suppress_on(&mut report, &baseline, "2026-12-12");
        assert_eq!(outcome.suppressed, 1);
        assert_eq!(outcome.expired, 0);
        assert!(report.findings.is_empty());
        assert_eq!(report.suppressed_baseline, 1);
    }

    #[test]
    fn expired_baseline_entries_stop_suppressing() {
        let finding = finding("strcpy(dst, src)");
        let baseline = build(
            std::slice::from_ref(&finding),
            Path::new("."),
            &BaselineMetadata {
                expires: Some("2026-12-11".to_string()),
                ..BaselineMetadata::default()
            },
        );
        let mut report = report(vec![finding]);

        let outcome = suppress_on(&mut report, &baseline, "2026-12-12");
        assert_eq!(outcome.suppressed, 0);
        assert_eq!(outcome.expired, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.suppressed_baseline, 0);
    }

    #[test]
    fn dates_are_validated() {
        assert!(parse_date("2024-02-29").is_some());
        assert!(parse_date("2023-02-29").is_none());
        assert!(parse_date("2024-13-01").is_none());
        assert!(parse_date("2024-04-31").is_none());
        assert!(validate_date("2024-1-01").is_err());
        assert!(validate_date("not-a-date").is_err());
    }

    #[test]
    fn civil_dates_round_trip() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(20_000), (2024, 10, 4));
    }
}
