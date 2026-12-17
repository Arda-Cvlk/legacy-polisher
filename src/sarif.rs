// SPDX-License-Identifier: MPL-2.0

//! SARIF 2.1.0 output for code-scanning integrations.
//!
//! The document follows the subset used by GitHub code scanning: one run per
//! invocation, a rule descriptor for every reported rule, and one result per
//! finding. Columns are counted in Unicode code points, which is what the
//! `columnKind` field advertises.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::analyzer::{AnalysisReport, Diagnostic, Finding, Severity};
use crate::baseline::{hash_text, relative_path};

const SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI: &str = "https://github.com/Arda-Cvlk/legacy-polisher";
const FINGERPRINT_KEY: &str = "legacyPolisher/v1";

#[derive(Debug, Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<Run>,
}

#[derive(Debug, Serialize)]
struct Run {
    tool: Tool,
    results: Vec<ResultEntry>,
    #[serde(rename = "columnKind")]
    column_kind: &'static str,
    invocations: Vec<Invocation>,
}

#[derive(Debug, Serialize)]
struct Tool {
    driver: Driver,
}

#[derive(Debug, Serialize)]
struct Driver {
    name: &'static str,
    #[serde(rename = "informationUri")]
    information_uri: &'static str,
    version: &'static str,
    #[serde(rename = "semanticVersion")]
    semantic_version: &'static str,
    rules: Vec<RuleDescriptor>,
}

#[derive(Debug, Serialize)]
struct RuleDescriptor {
    id: String,
    name: String,
    #[serde(rename = "shortDescription")]
    short_description: Message,
    #[serde(rename = "fullDescription")]
    full_description: Message,
    help: Help,
    #[serde(rename = "helpUri", skip_serializing_if = "Option::is_none")]
    help_uri: Option<String>,
    #[serde(rename = "defaultConfiguration")]
    default_configuration: Configuration,
    properties: RuleProperties,
}

#[derive(Debug, Serialize)]
struct Message {
    text: String,
}

#[derive(Debug, Serialize)]
struct Help {
    text: String,
    markdown: String,
}

#[derive(Debug, Serialize)]
struct Configuration {
    level: &'static str,
}

#[derive(Debug, Serialize)]
struct RuleProperties {
    tags: Vec<String>,
    precision: &'static str,
    #[serde(rename = "security-severity")]
    security_severity: String,
    #[serde(rename = "problem.severity")]
    problem_severity: &'static str,
}

#[derive(Debug, Serialize)]
struct ResultEntry {
    #[serde(rename = "ruleId")]
    rule_id: String,
    #[serde(rename = "ruleIndex")]
    rule_index: usize,
    level: &'static str,
    message: Message,
    locations: Vec<Location>,
    #[serde(rename = "partialFingerprints")]
    partial_fingerprints: BTreeMap<String, String>,
    properties: ResultProperties,
}

#[derive(Debug, Serialize)]
struct ResultProperties {
    cwe: String,
    replacement: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    shim: Option<String>,
    #[serde(rename = "security-severity")]
    security_severity: String,
}

#[derive(Debug, Serialize)]
struct Location {
    #[serde(rename = "physicalLocation")]
    physical_location: PhysicalLocation,
}

#[derive(Debug, Serialize)]
struct PhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: ArtifactLocation,
    region: Region,
}

#[derive(Debug, Serialize)]
struct ArtifactLocation {
    uri: String,
}

#[derive(Debug, Serialize)]
struct Region {
    #[serde(rename = "startLine")]
    start_line: usize,
    #[serde(rename = "startColumn")]
    start_column: usize,
    #[serde(rename = "endLine", skip_serializing_if = "Option::is_none")]
    end_line: Option<usize>,
    #[serde(rename = "endColumn", skip_serializing_if = "Option::is_none")]
    end_column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snippet: Option<Snippet>,
}

#[derive(Debug, Serialize)]
struct Snippet {
    text: String,
}

#[derive(Debug, Serialize)]
struct Invocation {
    #[serde(rename = "executionSuccessful")]
    execution_successful: bool,
    #[serde(
        rename = "toolExecutionNotifications",
        skip_serializing_if = "Vec::is_empty"
    )]
    notifications: Vec<Notification>,
}

#[derive(Debug, Serialize)]
struct Notification {
    level: &'static str,
    message: Message,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<Location>,
}

/// Render the visible findings as a SARIF 2.1.0 document.
pub fn render(report: &AnalysisReport, visible: &[&Finding]) -> Result<String> {
    let mut index: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rules: Vec<RuleDescriptor> = Vec::new();

    for finding in visible {
        index.entry(finding.rule_id.as_str()).or_insert_with(|| {
            rules.push(rule_descriptor(finding));
            rules.len() - 1
        });
    }

    let results = visible
        .iter()
        .map(|finding| {
            let rule_index = index
                .get(finding.rule_id.as_str())
                .copied()
                .unwrap_or_default();
            result_entry(finding, rule_index, &report.root)
        })
        .collect();

    let notifications = report
        .diagnostics
        .iter()
        .map(|diagnostic| notification(diagnostic, &report.root))
        .collect();

    let log = SarifLog {
        schema: SCHEMA_URL,
        version: "2.1.0",
        runs: vec![Run {
            tool: Tool {
                driver: Driver {
                    name: "Legacy Polisher",
                    information_uri: INFORMATION_URI,
                    version: env!("CARGO_PKG_VERSION"),
                    semantic_version: env!("CARGO_PKG_VERSION"),
                    rules,
                },
            },
            results,
            column_kind: "unicodeCodePoints",
            invocations: vec![Invocation {
                execution_successful: true,
                notifications,
            }],
        }],
    };

    let mut output = serde_json::to_string_pretty(&log).context("failed to serialize SARIF log")?;
    output.push('\n');
    Ok(output)
}

fn rule_descriptor(finding: &Finding) -> RuleDescriptor {
    let level = level(finding.severity);

    RuleDescriptor {
        id: finding.rule_id.clone(),
        name: pascal_case(&finding.rule_id),
        short_description: Message {
            text: finding.message.clone(),
        },
        full_description: Message {
            text: format!("{} {}", finding.message, finding.suggestion),
        },
        help: Help {
            text: format!(
                "{}\n\nSuggested fix: {}",
                finding.message, finding.suggestion
            ),
            markdown: format!(
                "{}\n\n**Suggested fix:** {}\n\n**Replacement:** `{}`",
                finding.message, finding.suggestion, finding.replacement
            ),
        },
        help_uri: cwe_uri(&finding.cwe),
        default_configuration: Configuration { level },
        properties: RuleProperties {
            tags: vec!["security".to_string(), finding.cwe.clone()],
            precision: "medium",
            security_severity: security_severity(finding.severity),
            problem_severity: level,
        },
    }
}

fn result_entry(finding: &Finding, rule_index: usize, root: &Path) -> ResultEntry {
    let mut fingerprints = BTreeMap::new();
    fingerprints.insert(
        FINGERPRINT_KEY.to_string(),
        partial_fingerprint(finding, root),
    );

    ResultEntry {
        rule_id: finding.rule_id.clone(),
        rule_index,
        level: level(finding.severity),
        message: Message {
            text: format!("{} {}", finding.message, finding.suggestion),
        },
        locations: vec![Location {
            physical_location: PhysicalLocation {
                artifact_location: ArtifactLocation {
                    uri: artifact_uri(&finding.path, root),
                },
                region: Region {
                    start_line: finding.line,
                    start_column: finding.column,
                    end_line: Some(finding.end_line),
                    end_column: Some(finding.end_column),
                    snippet: snippet(finding),
                },
            },
        }],
        partial_fingerprints: fingerprints,
        properties: ResultProperties {
            cwe: finding.cwe.clone(),
            replacement: finding.replacement.clone(),
            shim: finding.shim.clone(),
            security_severity: security_severity(finding.severity),
        },
    }
}

fn snippet(finding: &Finding) -> Option<Snippet> {
    let text = if finding.call.is_empty() {
        &finding.snippet
    } else {
        &finding.call
    };

    (!text.is_empty()).then(|| Snippet { text: text.clone() })
}

fn notification(diagnostic: &Diagnostic, root: &Path) -> Notification {
    let locations = diagnostic.line.map_or_else(Vec::new, |line| {
        vec![Location {
            physical_location: PhysicalLocation {
                artifact_location: ArtifactLocation {
                    uri: artifact_uri(&diagnostic.path, root),
                },
                region: Region {
                    start_line: line,
                    start_column: diagnostic.column.unwrap_or(1),
                    end_line: None,
                    end_column: None,
                    snippet: None,
                },
            },
        }]
    });

    Notification {
        level: "warning",
        message: Message {
            text: diagnostic.message.clone(),
        },
        locations,
    }
}

/// Artifact URI relative to the current directory when possible.
///
/// GitHub treats relative URIs as repository paths, which is what a CI run from
/// the repository root needs. A relative input path is already anchored at the
/// current directory, so it is used as-is instead of being shortened to the
/// scan root.
fn artifact_uri(path: &Path, root: &Path) -> String {
    let relative = if path.is_absolute() {
        let cwd = std::env::current_dir().ok();
        cwd.as_deref()
            .and_then(|cwd| path.strip_prefix(cwd).ok())
            .or_else(|| path.strip_prefix(root).ok())
            .filter(|candidate| !candidate.as_os_str().is_empty())
            .map_or_else(|| path.to_path_buf(), Path::to_path_buf)
    } else {
        path.to_path_buf()
    };

    let text = relative
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();

    if text.is_empty() {
        encode_uri(&relative_path(path, root))
    } else {
        encode_uri(&text)
    }
}

/// Percent-encode a path so it is a valid URI reference.
fn encode_uri(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());

    for &byte in text.as_bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'/'
            | b':'
            | b'@'
            | b'+'
            | b'$'
            | b','
            | b';'
            | b'='
            | b'!'
            | b'*'
            | b'\''
            | b'('
            | b')' => encoded.push(char::from(byte)),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }

    encoded
}

/// Identity that survives unrelated edits: rule, path, and normalized call text.
fn partial_fingerprint(finding: &Finding, root: &Path) -> String {
    let normalized: String = finding
        .call
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();

    hash_text(&format!(
        "{}\u{0}{}\u{0}{}",
        finding.rule_id,
        relative_path(&finding.path, root),
        normalized
    ))
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// GitHub sorts alerts by this score, so it mirrors the severity ladder.
fn security_severity(severity: Severity) -> String {
    let score = match severity {
        Severity::Critical => 9.0,
        Severity::High => 8.0,
        Severity::Medium => 5.5,
        Severity::Low => 3.0,
    };

    format!("{score:.1}")
}

fn cwe_uri(cwe: &str) -> Option<String> {
    let number = cwe.strip_prefix("CWE-")?;
    let numeric = !number.is_empty() && number.chars().all(|value| value.is_ascii_digit());

    numeric.then(|| format!("https://cwe.mitre.org/data/definitions/{number}.html"))
}

fn pascal_case(id: &str) -> String {
    let mut name = String::with_capacity(id.len());

    for part in id.split(['-', '_']).filter(|part| !part.is_empty()) {
        let mut characters = part.chars();
        if let Some(first) = characters.next() {
            name.extend(first.to_uppercase());
            name.push_str(characters.as_str());
        }
    }

    if name.is_empty() {
        id.to_string()
    } else {
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::Finding;
    use serde_json::Value;
    use std::path::PathBuf;

    fn finding() -> Finding {
        Finding {
            path: PathBuf::from("./src/demo.c"),
            line: 12,
            column: 5,
            end_line: 12,
            end_column: 18,
            start_byte: 120,
            end_byte: 133,
            function: "strcpy".to_string(),
            rule_id: "unsafe-strcpy".to_string(),
            severity: Severity::Critical,
            cwe: "CWE-120".to_string(),
            message: "strcpy() cannot bound the destination size.".to_string(),
            suggestion: "Use snprintf or memcpy with a checked length.".to_string(),
            replacement: "snprintf".to_string(),
            shim: Some("lp_strcpy".to_string()),
            snippet: "strcpy(dst, src);".to_string(),
            call: "strcpy(dst, src)".to_string(),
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
            stats: crate::analyzer::Stats::default(),
            suppressed_inline: 0,
            suppressed_context: 0,
            suppressed_config: 0,
            suppressed_baseline: 0,
            suppressed_context_findings: Vec::new(),
        }
    }

    #[test]
    fn renders_a_complete_result() {
        let sample = finding();
        let report = report(vec![sample.clone()]);
        let visible: Vec<&Finding> = report.findings.iter().collect();

        let text = render(&report, &visible).expect("render");
        let value: Value = serde_json::from_str(&text).expect("valid json");

        assert_eq!(value["version"], "2.1.0");
        assert_eq!(value["runs"][0]["columnKind"], "unicodeCodePoints");

        let result = &value["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "unsafe-strcpy");
        assert_eq!(result["ruleIndex"], 0);
        assert_eq!(result["level"], "error");
        assert_eq!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/demo.c"
        );
        assert_eq!(
            result["locations"][0]["physicalLocation"]["region"]["startLine"],
            12
        );
        assert!(result["partialFingerprints"][FINGERPRINT_KEY]
            .as_str()
            .is_some_and(|value| value.len() == 16));

        let rule = &value["runs"][0]["tool"]["driver"]["rules"][0];
        assert_eq!(rule["id"], "unsafe-strcpy");
        assert_eq!(rule["name"], "UnsafeStrcpy");
        assert_eq!(
            rule["helpUri"],
            "https://cwe.mitre.org/data/definitions/120.html"
        );
        assert_eq!(rule["defaultConfiguration"]["level"], "error");
    }

    #[test]
    fn reuses_rule_descriptors_per_rule() {
        let mut second = finding();
        second.line = 40;
        let report = report(vec![finding(), second]);
        let visible: Vec<&Finding> = report.findings.iter().collect();

        let text = render(&report, &visible).expect("render");
        let value: Value = serde_json::from_str(&text).expect("valid json");

        assert_eq!(
            value["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .expect("rules")
                .len(),
            1
        );
        assert_eq!(
            value["runs"][0]["results"]
                .as_array()
                .expect("results")
                .len(),
            2
        );
    }

    #[test]
    fn keeps_paths_anchored_at_the_current_directory() {
        assert_eq!(
            artifact_uri(
                Path::new("examples/vulnerable/demo.c"),
                Path::new("examples/vulnerable")
            ),
            "examples/vulnerable/demo.c"
        );
        assert_eq!(
            artifact_uri(Path::new("./src/main.c"), Path::new(".")),
            "src/main.c"
        );
    }

    #[test]
    fn escapes_uri_characters() {
        let mut sample = finding();
        sample.path = PathBuf::from("./src/my file#1.c");
        let report = report(vec![sample]);
        let visible: Vec<&Finding> = report.findings.iter().collect();

        let text = render(&report, &visible).expect("render");
        let value: Value = serde_json::from_str(&text).expect("valid json");

        assert_eq!(
            value["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "src/my%20file%231.c"
        );
    }

    #[test]
    fn maps_severities_to_levels() {
        assert_eq!(level(Severity::Critical), "error");
        assert_eq!(level(Severity::High), "error");
        assert_eq!(level(Severity::Medium), "warning");
        assert_eq!(level(Severity::Low), "note");
    }

    #[test]
    fn converts_rule_ids_to_names() {
        assert_eq!(pascal_case("unsafe-strcpy"), "UnsafeStrcpy");
        assert_eq!(pascal_case("unsafe_gets"), "UnsafeGets");
        assert_eq!(pascal_case("simple"), "Simple");
    }

    #[test]
    fn ignores_non_numeric_cwe_references() {
        assert_eq!(
            cwe_uri("CWE-120").as_deref(),
            Some("https://cwe.mitre.org/data/definitions/120.html")
        );
        assert_eq!(cwe_uri("CWE-"), None);
        assert_eq!(cwe_uri("unknown"), None);
    }
}
