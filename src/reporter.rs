// SPDX-License-Identifier: MPL-2.0

//! Human-readable and machine-readable report rendering.
//!
//! Rendering is kept separate from analysis so the same report can be emitted
//! as terminal text, JSON, or Markdown without changing the analyzer.

use std::env;
use std::path::Path;

use anyhow::{Context, Result};
use colored::{Color, Colorize};
use serde::Serialize;

use crate::analyzer::{AnalysisReport, Diagnostic, Finding, Rule, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Text,
    Json,
    Markdown,
    Sarif,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl SeverityCounts {
    fn from_findings(findings: &[&Finding]) -> Self {
        let mut counts = Self::default();
        for finding in findings {
            match finding.severity {
                Severity::Critical => counts.critical += 1,
                Severity::High => counts.high += 1,
                Severity::Medium => counts.medium += 1,
                Severity::Low => counts.low += 1,
            }
        }
        counts
    }
}

#[derive(Serialize)]
struct JsonReport<'a> {
    tool: &'static str,
    version: &'static str,
    root: &'a Path,
    generated_at_unix: u64,
    duration_ms: u64,
    min_severity: Severity,
    files_scanned: usize,
    files_skipped: usize,
    bytes_scanned: u64,
    total_findings: usize,
    shown_findings: usize,
    hidden_findings: usize,
    suppressed_inline: usize,
    suppressed_context: usize,
    suppressed_config: usize,
    suppressed_baseline: usize,
    severity_counts: SeverityCounts,
    files: &'a [crate::analyzer::FileReport],
    findings: Vec<&'a Finding>,
    diagnostics: &'a [Diagnostic],
    skipped: &'a [crate::scanner::SkippedFile],
}

pub fn render(
    report: &AnalysisReport,
    format: ReportFormat,
    min_severity: Severity,
    color: bool,
) -> Result<String> {
    colored::control::set_override(color);

    let visible: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.severity >= min_severity)
        .collect();

    match format {
        ReportFormat::Text => Ok(render_text(report, &visible, min_severity, color)),
        ReportFormat::Json => render_json(report, &visible, min_severity),
        ReportFormat::Markdown => Ok(render_markdown(report, &visible, min_severity)),
        ReportFormat::Sarif => crate::sarif::render(report, &visible),
    }
}

/// Render findings hidden by context-aware analysis as a plain-text list.
///
/// This is printed to stderr so it never disturbs the primary report on stdout.
pub fn render_suppressed_context(report: &AnalysisReport) -> String {
    let mut output = String::new();
    output.push_str(&format!(
        "Context-suppressed findings ({}):\n",
        report.suppressed_context_findings.len()
    ));

    for suppression in &report.suppressed_context_findings {
        let finding = &suppression.finding;
        output.push_str(&format!(
            "  {}:{}:{}  {} - {}\n",
            display_path(&finding.path),
            finding.line,
            finding.column,
            finding.function,
            suppression.reason
        ));
        if !finding.call.is_empty() {
            output.push_str(&format!("      {}\n", finding.call));
        }
    }

    output
}

fn render_json(
    report: &AnalysisReport,
    visible: &[&Finding],
    min_severity: Severity,
) -> Result<String> {
    let hidden = report.findings.len().saturating_sub(visible.len());
    let json_report = JsonReport {
        tool: "legacy-polisher",
        version: env!("CARGO_PKG_VERSION"),
        root: &report.root,
        generated_at_unix: report.generated_at_unix,
        duration_ms: report.duration_ms,
        min_severity,
        files_scanned: report.stats.files_scanned,
        files_skipped: report.stats.files_skipped,
        bytes_scanned: report.stats.bytes_scanned,
        total_findings: report.findings.len(),
        shown_findings: visible.len(),
        hidden_findings: hidden,
        suppressed_inline: report.suppressed_inline,
        suppressed_context: report.suppressed_context,
        suppressed_config: report.suppressed_config,
        suppressed_baseline: report.suppressed_baseline,
        severity_counts: SeverityCounts::from_findings(visible),
        files: &report.files,
        findings: visible.to_vec(),
        diagnostics: &report.diagnostics,
        skipped: &report.skipped,
    };

    let mut output =
        serde_json::to_string_pretty(&json_report).context("failed to serialize JSON report")?;
    output.push('\n');
    Ok(output)
}

fn render_text(
    report: &AnalysisReport,
    visible: &[&Finding],
    min_severity: Severity,
    color: bool,
) -> String {
    let mut output = String::new();
    let hidden = report.findings.len().saturating_sub(visible.len());

    output.push_str(&format!(
        "{} {}\n",
        style("Legacy Polisher", Color::Cyan, true, color),
        style(env!("CARGO_PKG_VERSION"), Color::BrightBlack, false, color)
    ));
    output.push_str(&format!(
        "Target: {}\n",
        style(&display_path(&report.root), Color::White, true, color)
    ));
    output.push_str(&format!(
        "Scanned {} file(s) ({}) in {} ms",
        report.stats.files_scanned,
        human_bytes(report.stats.bytes_scanned),
        report.duration_ms
    ));
    if report.stats.files_skipped > 0 {
        output.push_str(&format!(", {} skipped", report.stats.files_skipped));
    }
    output.push_str(".\n");
    output.push_str(&format!("Findings: {} total", report.findings.len()));
    if hidden > 0 {
        output.push_str(&format!(
            " ({} shown, {} hidden below {})",
            visible.len(),
            hidden,
            min_severity.label()
        ));
    }
    output.push_str(".\n");

    if report.total_suppressed() > 0 {
        output.push_str(&format!(
            "Suppressed: {} (inline {}, context {}, config {}, baseline {}).\n",
            report.total_suppressed(),
            report.suppressed_inline,
            report.suppressed_context,
            report.suppressed_config,
            report.suppressed_baseline
        ));
    }

    if visible.is_empty() {
        let message = if report.findings.is_empty() {
            "No unsafe API calls were detected.".to_string()
        } else {
            format!("No findings at or above {}.", min_severity.label())
        };
        output.push_str(&format!(
            "\n{}\n",
            style(&message, Color::Green, true, color)
        ));
    }

    let mut current_path: Option<String> = None;
    for finding in visible {
        let path = display_path(&finding.path);
        if current_path.as_deref() != Some(path.as_str()) {
            output.push_str(&format!("\n{}\n", style(&path, Color::Cyan, true, color)));
            current_path = Some(path);
        }

        let badge = style(
            &format!("{:<8}", finding.severity.label().to_uppercase()),
            severity_color(finding.severity),
            true,
            color,
        );
        output.push_str(&format!(
            "  {:>4}:{:<3}  {}  {}  {}\n",
            finding.line,
            finding.column,
            badge,
            style(&finding.function, Color::White, true, color),
            style(&finding.cwe, Color::BrightBlack, false, color)
        ));
        output.push_str(&format!("        {}\n", finding.message));

        if !finding.snippet.is_empty() {
            output.push_str(&format!(
                "        {}\n",
                style(
                    &format!("> {}", finding.snippet),
                    Color::BrightBlack,
                    false,
                    color
                )
            ));
        }

        output.push_str(&format!(
            "        {} {}\n",
            style("Fix:", Color::Green, true, color),
            finding.suggestion
        ));

        if let Some(shim) = &finding.shim {
            output.push_str(&format!(
                "        {} {shim}()\n",
                style("Shim:", Color::Magenta, true, color)
            ));
        }

        output.push('\n');
    }

    if !report.diagnostics.is_empty() {
        output.push_str(&format!(
            "\n{}\n",
            style("Diagnostics", Color::Yellow, true, color)
        ));
        for diagnostic in report.diagnostics.iter().take(20) {
            output.push_str(&format!(
                "  {} {}\n",
                style(&format_location(diagnostic), Color::Yellow, false, color),
                diagnostic.message
            ));
        }
        if report.diagnostics.len() > 20 {
            output.push_str(&format!(
                "  ... {} more diagnostic(s)\n",
                report.diagnostics.len() - 20
            ));
        }
    }

    let counts = SeverityCounts::from_findings(visible);
    output.push_str(&format!(
        "\n{}\n",
        style("Summary", Color::White, true, color)
    ));
    output.push_str(&format!("  Critical: {}\n", counts.critical));
    output.push_str(&format!("  High:     {}\n", counts.high));
    output.push_str(&format!("  Medium:   {}\n", counts.medium));
    output.push_str(&format!("  Low:      {}\n", counts.low));

    if hidden > 0 {
        output.push_str(&format!(
            "\n{} {} finding(s) are below the {} threshold.\n",
            style("Note:", Color::Yellow, true, color),
            hidden,
            min_severity.label()
        ));
    }

    if !visible.is_empty() {
        output.push_str(&format!(
            "\n{}\n",
            style("Next step", Color::White, true, color)
        ));
        output.push_str(&format!(
            "  Generate checked wrappers with:\n    legacy-polisher scan {} --shim\n",
            display_path(&report.root)
        ));
    }

    output
}

fn render_markdown(
    report: &AnalysisReport,
    visible: &[&Finding],
    min_severity: Severity,
) -> String {
    let mut output = String::new();
    let hidden = report.findings.len().saturating_sub(visible.len());
    let counts = SeverityCounts::from_findings(visible);

    output.push_str("# Legacy Polisher Report\n\n");
    output.push_str(&format!("- **Target:** `{}`\n", display_path(&report.root)));
    output.push_str(&format!(
        "- **Generated:** Unix timestamp {}\n",
        report.generated_at_unix
    ));
    output.push_str(&format!(
        "- **Files scanned:** {} ({} skipped)\n",
        report.stats.files_scanned, report.stats.files_skipped
    ));
    output.push_str(&format!(
        "- **Size:** {}\n",
        human_bytes(report.stats.bytes_scanned)
    ));
    output.push_str(&format!("- **Duration:** {} ms\n", report.duration_ms));
    output.push_str(&format!(
        "- **Minimum severity:** {}\n",
        min_severity.label()
    ));
    if report.total_suppressed() > 0 {
        output.push_str(&format!(
            "- **Suppressed:** {} (inline {}, context {}, config {}, baseline {})\n",
            report.total_suppressed(),
            report.suppressed_inline,
            report.suppressed_context,
            report.suppressed_config,
            report.suppressed_baseline
        ));
    }

    output.push_str("\n## Summary\n\n");
    output.push_str("| Severity | Count |\n| --- | ---: |\n");
    output.push_str(&format!("| Critical | {} |\n", counts.critical));
    output.push_str(&format!("| High | {} |\n", counts.high));
    output.push_str(&format!("| Medium | {} |\n", counts.medium));
    output.push_str(&format!("| Low | {} |\n", counts.low));

    if hidden > 0 {
        output.push_str(&format!(
            "\n> {} finding(s) below the minimum severity were hidden.\n",
            hidden
        ));
    }

    if visible.is_empty() {
        let message = if report.findings.is_empty() {
            "No unsafe API calls were detected."
        } else {
            "No findings at or above the minimum severity."
        };
        output.push_str(&format!("\n{}\n", message));
    } else {
        output.push_str("\n## Findings\n");
        let mut current_path: Option<String> = None;

        for finding in visible {
            let path = display_path(&finding.path);
            if current_path.as_deref() != Some(path.as_str()) {
                output.push_str(&format!("\n### `{path}`\n"));
                current_path = Some(path);
            }

            output.push_str(&format!(
                "\n#### {} - `{}` ({})\n\n",
                finding.severity.label().to_uppercase(),
                finding.function,
                finding.cwe
            ));
            output.push_str(&format!(
                "- **Location:** `{}:{}:{}`\n",
                display_path(&finding.path),
                finding.line,
                finding.column
            ));
            output.push_str(&format!("- **Message:** {}\n", finding.message));
            output.push_str(&format!("- **Suggested fix:** {}\n", finding.suggestion));
            if let Some(shim) = &finding.shim {
                output.push_str(&format!("- **Shim wrapper:** `{shim}()`\n"));
            }

            if !finding.snippet.is_empty() {
                output.push_str("\n```c\n");
                output.push_str(&finding.snippet);
                output.push_str("\n```\n");
            }
        }
    }

    if !report.diagnostics.is_empty() {
        output.push_str("\n## Diagnostics\n\n");
        for diagnostic in &report.diagnostics {
            output.push_str(&format!(
                "- `{}`: {}\n",
                format_location(diagnostic),
                diagnostic.message
            ));
        }
    }

    if !report.skipped.is_empty() {
        output.push_str("\n## Skipped files\n\n");
        for skipped in &report.skipped {
            output.push_str(&format!(
                "- `{}`: {}\n",
                display_path(&skipped.path),
                skipped.reason
            ));
        }
    }

    output.push_str(&format!(
        "\n---\nGenerated by Legacy Polisher {}.\n",
        env!("CARGO_PKG_VERSION")
    ));
    output
}

pub fn render_rules(rules: &[Rule], as_json: bool, color: bool) -> Result<String> {
    colored::control::set_override(color);

    if as_json {
        let mut output =
            serde_json::to_string_pretty(rules).context("failed to serialize rule set")?;
        output.push('\n');
        return Ok(output);
    }

    let mut output = String::new();
    output.push_str(&format!(
        "{} ({} rules)\n\n",
        style("Legacy Polisher rule set", Color::Cyan, true, color),
        rules.len()
    ));
    output.push_str(&format!(
        "{:<10} {:<16} {:<14} {:<10} {}\n",
        style("SEVERITY", Color::BrightBlack, true, color),
        style("FUNCTION", Color::BrightBlack, true, color),
        style("REPLACEMENT", Color::BrightBlack, true, color),
        style("CWE", Color::BrightBlack, true, color),
        style("SHIM", Color::BrightBlack, true, color)
    ));

    for rule in rules {
        output.push_str(&format!(
            "{:<10} {:<16} {:<14} {:<10} {}\n",
            style(
                &format!("{:<10}", rule.severity.label().to_uppercase()),
                severity_color(rule.severity),
                true,
                color
            ),
            rule.function,
            rule.replacement,
            rule.cwe,
            rule.shim.unwrap_or("-")
        ));
    }

    output.push_str(
        "\nRun `legacy-polisher rules --format json` for messages and suggested fixes.\n",
    );
    Ok(output)
}

fn style(text: &str, color: Color, bold: bool, enabled: bool) -> String {
    if !enabled {
        return text.to_string();
    }

    if bold {
        text.color(color).bold().to_string()
    } else {
        text.color(color).to_string()
    }
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Critical => Color::Red,
        Severity::High => Color::Yellow,
        Severity::Medium => Color::Cyan,
        Severity::Low => Color::Blue,
    }
}

fn display_path(path: &Path) -> String {
    if let Ok(stripped) = path.strip_prefix(".") {
        if !stripped.as_os_str().is_empty() {
            return stripped.display().to_string();
        }
    }

    path.display().to_string()
}

fn format_location(diagnostic: &Diagnostic) -> String {
    match (diagnostic.line, diagnostic.column) {
        (Some(line), Some(column)) => {
            format!("{}:{}:{}", display_path(&diagnostic.path), line, column)
        }
        (Some(line), None) => format!("{}:{}", display_path(&diagnostic.path), line),
        _ => display_path(&diagnostic.path),
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;

    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_small_and_large_sizes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024), "3.0 MiB");
    }

    #[test]
    fn strips_current_directory_prefix_portably() {
        let path = Path::new(".").join("src").join("main.c");
        let expected = Path::new("src").join("main.c").display().to_string();
        assert_eq!(display_path(&path), expected);
    }
}
