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

/// Field used to group findings in text and Markdown reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    File,
    Rule,
    Severity,
    Directory,
    Cwe,
}

#[derive(Debug, Clone, Copy)]
pub struct RenderOptions {
    pub format: ReportFormat,
    pub min_severity: Severity,
    pub color: bool,
    pub group_by: GroupBy,
    pub stats: bool,
    pub explain: bool,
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

#[derive(Debug, Clone, Serialize)]
pub struct RuleCount {
    pub rule_id: String,
    pub function: String,
    pub severity: Severity,
    pub findings: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileCount {
    pub path: String,
    pub findings: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Statistics {
    pub files_with_findings: usize,
    pub by_rule: Vec<RuleCount>,
    /// The files with the most findings, capped at ten.
    pub top_files: Vec<FileCount>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleExplanation {
    pub rule_id: String,
    pub function: String,
    pub severity: Severity,
    pub cwe: String,
    pub findings: usize,
    pub message: String,
    pub suggestion: String,
    pub replacement: String,
    pub shim: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    statistics: Option<Statistics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_explanations: Option<Vec<RuleExplanation>>,
    files: &'a [crate::analyzer::FileReport],
    findings: Vec<&'a Finding>,
    diagnostics: &'a [Diagnostic],
    skipped: &'a [crate::scanner::SkippedFile],
}

pub fn render(report: &AnalysisReport, options: RenderOptions) -> Result<String> {
    colored::control::set_override(options.color);

    let visible: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.severity >= options.min_severity)
        .collect();

    match options.format {
        ReportFormat::Text => Ok(render_text(report, &visible, options)),
        ReportFormat::Json => render_json(report, &visible, options),
        ReportFormat::Markdown => Ok(render_markdown(report, &visible, options)),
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
    options: RenderOptions,
) -> Result<String> {
    let hidden = report.findings.len().saturating_sub(visible.len());
    let json_report = JsonReport {
        tool: "legacy-polisher",
        version: env!("CARGO_PKG_VERSION"),
        root: &report.root,
        generated_at_unix: report.generated_at_unix,
        duration_ms: report.duration_ms,
        min_severity: options.min_severity,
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
        statistics: options
            .stats
            .then(|| compute_statistics(visible, &report.root)),
        rule_explanations: options.explain.then(|| explain_rules(visible)),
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

fn render_text(report: &AnalysisReport, visible: &[&Finding], options: RenderOptions) -> String {
    let color = options.color;
    let min_severity = options.min_severity;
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

    if !visible.is_empty() {
        render_text_findings(&mut output, report, visible, options);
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

    if options.explain && !visible.is_empty() {
        render_text_explanations(&mut output, visible, options);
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

    if options.stats {
        render_text_statistics(&mut output, report, visible);
    }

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

fn render_text_findings(
    output: &mut String,
    report: &AnalysisReport,
    visible: &[&Finding],
    options: RenderOptions,
) {
    for group in group_findings(visible, options.group_by, &report.root) {
        output.push_str(&format!(
            "\n{}\n",
            style(&group.label, Color::Cyan, true, options.color)
        ));
        for finding in &group.findings {
            render_text_finding(output, finding, options);
        }
    }
}

fn render_text_finding(output: &mut String, finding: &Finding, options: RenderOptions) {
    let color = options.color;
    let badge = style(
        &format!("{:<8}", finding.severity.label().to_uppercase()),
        severity_color(finding.severity),
        true,
        color,
    );
    let location = if options.group_by == GroupBy::File {
        format!("{:>4}:{:<3}", finding.line, finding.column)
    } else {
        format!(
            "{}:{}:{}",
            display_path(&finding.path),
            finding.line,
            finding.column
        )
    };

    output.push_str(&format!(
        "  {}  {}  {}  {}\n",
        location,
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

fn render_text_statistics(output: &mut String, report: &AnalysisReport, visible: &[&Finding]) {
    let stats = compute_statistics(visible, &report.root);
    output.push_str(&format!(
        "\n  Files with findings: {}\n",
        stats.files_with_findings
    ));

    if !stats.by_rule.is_empty() {
        output.push_str("  By rule:\n");
        for rule in &stats.by_rule {
            output.push_str(&format!(
                "    {:<30} {:<9} {:>5}\n",
                format!("{} ({})", rule.function, rule.rule_id),
                rule.severity.label(),
                rule.findings
            ));
        }
    }

    if !stats.top_files.is_empty() {
        output.push_str("  Top files:\n");
        for file in &stats.top_files {
            output.push_str(&format!("    {:<48} {:>5}\n", file.path, file.findings));
        }
        if stats.files_with_findings > stats.top_files.len() {
            output.push_str(&format!(
                "    ... {} more file(s)\n",
                stats.files_with_findings - stats.top_files.len()
            ));
        }
    }
}

fn render_text_explanations(output: &mut String, visible: &[&Finding], options: RenderOptions) {
    let color = options.color;
    output.push_str(&format!(
        "\n{}\n",
        style("Rule explanations", Color::White, true, color)
    ));

    for rule in explain_rules(visible) {
        output.push_str(&format!(
            "  {} ({}) - {}, {}, {} finding(s)\n",
            style(&rule.rule_id, Color::White, true, color),
            rule.function,
            rule.severity.label(),
            rule.cwe,
            rule.findings
        ));
        output.push_str(&format!("    {}\n", rule.message));
        output.push_str(&format!(
            "    {} {}\n",
            style("Fix:", Color::Green, true, color),
            rule.suggestion
        ));
        output.push_str(&format!("    Replacement: {}\n", rule.replacement));
        if let Some(shim) = &rule.shim {
            output.push_str(&format!(
                "    {} {shim}()\n",
                style("Shim:", Color::Magenta, true, color)
            ));
        }
    }
}

struct FindingGroup<'a> {
    key: String,
    label: String,
    rank: usize,
    findings: Vec<&'a Finding>,
}

fn group_findings<'a>(
    visible: &[&'a Finding],
    group_by: GroupBy,
    root: &Path,
) -> Vec<FindingGroup<'a>> {
    let mut groups: Vec<FindingGroup<'a>> = Vec::new();

    for finding in visible {
        let (key, label, rank) = match group_by {
            GroupBy::File => {
                let path = display_path(&finding.path);
                (path.clone(), path, 0)
            }
            GroupBy::Rule => (
                finding.rule_id.clone(),
                format!("{} ({})", finding.function, finding.rule_id),
                0,
            ),
            GroupBy::Severity => {
                let label = finding.severity.label().to_uppercase();
                (label.clone(), label, severity_rank(finding.severity))
            }
            GroupBy::Directory => {
                let directory = directory_label(&finding.path, root);
                (directory.clone(), directory, 0)
            }
            GroupBy::Cwe => (finding.cwe.clone(), finding.cwe.clone(), 0),
        };

        if let Some(group) = groups.iter_mut().find(|group| group.key == key) {
            group.findings.push(finding);
        } else {
            groups.push(FindingGroup {
                key,
                label,
                rank,
                findings: vec![finding],
            });
        }
    }

    match group_by {
        GroupBy::File => {}
        GroupBy::Severity => groups.sort_by_key(|group| group.rank),
        GroupBy::Rule | GroupBy::Directory | GroupBy::Cwe => groups.sort_by(|left, right| {
            right
                .findings
                .len()
                .cmp(&left.findings.len())
                .then_with(|| left.label.cmp(&right.label))
        }),
    }

    groups
}

fn directory_label(path: &Path, root: &Path) -> String {
    let relative = crate::baseline::relative_path(path, root);
    let parent = Path::new(&relative)
        .parent()
        .map(|parent| parent.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();

    if parent.is_empty() {
        ".".to_string()
    } else {
        parent
    }
}

fn severity_rank(severity: Severity) -> usize {
    match severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
    }
}

fn compute_statistics(visible: &[&Finding], root: &Path) -> Statistics {
    use std::collections::BTreeMap;

    let mut rules: BTreeMap<String, RuleCount> = BTreeMap::new();
    let mut files: BTreeMap<String, usize> = BTreeMap::new();

    for finding in visible {
        let rule = rules
            .entry(finding.rule_id.clone())
            .or_insert_with(|| RuleCount {
                rule_id: finding.rule_id.clone(),
                function: finding.function.clone(),
                severity: finding.severity,
                findings: 0,
            });
        rule.findings += 1;

        *files
            .entry(crate::baseline::relative_path(&finding.path, root))
            .or_default() += 1;
    }

    let files_with_findings = files.len();
    let mut by_rule: Vec<RuleCount> = rules.into_values().collect();
    by_rule.sort_by(|left, right| {
        right
            .findings
            .cmp(&left.findings)
            .then_with(|| left.rule_id.cmp(&right.rule_id))
    });

    let mut top_files: Vec<FileCount> = files
        .into_iter()
        .map(|(path, findings)| FileCount { path, findings })
        .collect();
    top_files.sort_by(|left, right| {
        right
            .findings
            .cmp(&left.findings)
            .then_with(|| left.path.cmp(&right.path))
    });
    top_files.truncate(10);

    Statistics {
        files_with_findings,
        by_rule,
        top_files,
    }
}

fn explain_rules(visible: &[&Finding]) -> Vec<RuleExplanation> {
    use std::collections::BTreeMap;

    let mut rules: BTreeMap<String, RuleExplanation> = BTreeMap::new();

    for finding in visible {
        let rule = rules
            .entry(finding.rule_id.clone())
            .or_insert_with(|| RuleExplanation {
                rule_id: finding.rule_id.clone(),
                function: finding.function.clone(),
                severity: finding.severity,
                cwe: finding.cwe.clone(),
                findings: 0,
                message: finding.message.clone(),
                suggestion: finding.suggestion.clone(),
                replacement: finding.replacement.clone(),
                shim: finding.shim.clone(),
            });
        rule.findings += 1;
    }

    rules.into_values().collect()
}

fn render_markdown_findings(
    output: &mut String,
    report: &AnalysisReport,
    visible: &[&Finding],
    options: RenderOptions,
) {
    for group in group_findings(visible, options.group_by, &report.root) {
        let heading = match options.group_by {
            GroupBy::File => format!("### `{}`", group.label),
            GroupBy::Rule => format!("### `{}` - {} finding(s)", group.key, group.findings.len()),
            GroupBy::Severity => {
                format!("### {} - {} finding(s)", group.label, group.findings.len())
            }
            GroupBy::Directory => format!(
                "### `{}` - {} finding(s)",
                group.label,
                group.findings.len()
            ),
            GroupBy::Cwe => format!("### {} - {} finding(s)", group.label, group.findings.len()),
        };
        output.push_str(&format!("\n{heading}\n"));

        for finding in &group.findings {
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
}

fn render_markdown_statistics(output: &mut String, report: &AnalysisReport, visible: &[&Finding]) {
    let stats = compute_statistics(visible, &report.root);

    output.push_str("\n### Findings by rule\n\n");
    output.push_str("| Rule | Function | Severity | Findings |\n");
    output.push_str("| --- | --- | --- | ---: |\n");
    for rule in &stats.by_rule {
        output.push_str(&format!(
            "| `{}` | `{}` | {} | {} |\n",
            rule.rule_id,
            rule.function,
            rule.severity.label(),
            rule.findings
        ));
    }

    output.push_str("\n### Top files\n\n");
    output.push_str("| File | Findings |\n| --- | ---: |\n");
    for file in &stats.top_files {
        output.push_str(&format!("| `{}` | {} |\n", file.path, file.findings));
    }
    if stats.files_with_findings > stats.top_files.len() {
        output.push_str(&format!(
            "\n_{} more file(s) with findings._\n",
            stats.files_with_findings - stats.top_files.len()
        ));
    }
}

fn render_markdown_explanations(output: &mut String, visible: &[&Finding]) {
    output.push_str("\n## Rule explanations\n");

    for rule in explain_rules(visible) {
        output.push_str(&format!(
            "\n### `{}` - `{}`\n\n",
            rule.rule_id, rule.function
        ));
        output.push_str(&format!("- **Severity:** {}\n", rule.severity.label()));
        output.push_str(&format!("- **CWE:** {}\n", rule.cwe));
        output.push_str(&format!("- **Findings:** {}\n", rule.findings));
        output.push_str(&format!("- **Why:** {}\n", rule.message));
        output.push_str(&format!("- **Suggested fix:** {}\n", rule.suggestion));
        output.push_str(&format!("- **Replacement:** `{}`\n", rule.replacement));
        if let Some(shim) = &rule.shim {
            output.push_str(&format!("- **Shim wrapper:** `{shim}()`\n"));
        }
    }
}

fn render_markdown(
    report: &AnalysisReport,
    visible: &[&Finding],
    options: RenderOptions,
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
        options.min_severity.label()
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

    if options.stats {
        render_markdown_statistics(&mut output, report, visible);
    }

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
        render_markdown_findings(&mut output, report, visible, options);
    }

    if options.explain && !visible.is_empty() {
        render_markdown_explanations(&mut output, visible);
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
    use crate::analyzer::{AnalysisReport, Finding, Stats};
    use std::path::PathBuf;

    fn sample_report() -> AnalysisReport {
        AnalysisReport {
            root: PathBuf::from("."),
            generated_at_unix: 0,
            duration_ms: 0,
            files: Vec::new(),
            findings: vec![
                finding(
                    "src/a.c",
                    1,
                    "unsafe-strcat",
                    "strcat",
                    Severity::Critical,
                    "CWE-120",
                ),
                finding(
                    "src/a.c",
                    5,
                    "unsafe-strcat",
                    "strcat",
                    Severity::Critical,
                    "CWE-120",
                ),
                finding(
                    "src/b.c",
                    2,
                    "unsafe-strcpy",
                    "strcpy",
                    Severity::Critical,
                    "CWE-120",
                ),
                finding(
                    "src/b.c",
                    3,
                    "unsafe-atoi",
                    "atoi",
                    Severity::Medium,
                    "CWE-20",
                ),
            ],
            diagnostics: Vec::new(),
            skipped: Vec::new(),
            stats: Stats::default(),
            suppressed_inline: 0,
            suppressed_context: 0,
            suppressed_config: 0,
            suppressed_baseline: 0,
            suppressed_context_findings: Vec::new(),
        }
    }

    fn finding(
        path: &str,
        line: usize,
        rule_id: &str,
        function: &str,
        severity: Severity,
        cwe: &str,
    ) -> Finding {
        Finding {
            path: PathBuf::from(path),
            line,
            column: 1,
            end_line: line,
            end_column: 2,
            start_byte: 0,
            end_byte: 1,
            function: function.to_string(),
            rule_id: rule_id.to_string(),
            severity,
            cwe: cwe.to_string(),
            message: format!("{function} message"),
            suggestion: "use the safe API".to_string(),
            replacement: "safe_api".to_string(),
            shim: None,
            snippet: format!("{function}(a, b);"),
            call: format!("{function}(a, b)"),
            auto_fix: None,
        }
    }

    fn options(format: ReportFormat, group_by: GroupBy) -> RenderOptions {
        RenderOptions {
            format,
            min_severity: Severity::Low,
            color: false,
            group_by,
            stats: false,
            explain: false,
        }
    }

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

    #[test]
    fn groups_findings_by_rule_with_counts() {
        let report = sample_report();
        let output =
            render(&report, options(ReportFormat::Text, GroupBy::Rule)).expect("render text");

        let strcat = output.find("strcat (unsafe-strcat)").expect("strcat group");
        let strcpy = output.find("strcpy (unsafe-strcpy)").expect("strcpy group");
        assert!(strcat < strcpy, "groups are ordered by finding count");
        assert!(output.contains("src/a.c:1:1"), "locations keep the path");
    }

    #[test]
    fn stats_adds_a_breakdown_to_json() {
        let report = sample_report();
        let mut with_stats = options(ReportFormat::Json, GroupBy::File);
        with_stats.stats = true;
        let output = render(&report, with_stats).expect("render json");
        let value: serde_json::Value = serde_json::from_str(&output).expect("parse json");

        assert_eq!(value["statistics"]["files_with_findings"], 2);
        assert_eq!(
            value["statistics"]["by_rule"][0]["rule_id"],
            "unsafe-strcat"
        );
        assert_eq!(value["statistics"]["by_rule"][0]["findings"], 2);
        assert_eq!(value["statistics"]["top_files"][0]["path"], "src/a.c");

        let plain =
            render(&report, options(ReportFormat::Json, GroupBy::File)).expect("render json");
        let plain: serde_json::Value = serde_json::from_str(&plain).expect("parse json");
        assert!(plain.get("statistics").is_none());
        assert!(plain.get("rule_explanations").is_none());
    }

    #[test]
    fn explain_lists_each_rule_once() {
        let report = sample_report();
        let mut options = options(ReportFormat::Text, GroupBy::File);
        options.explain = true;
        let output = render(&report, options).expect("render text");

        assert_eq!(output.matches("unsafe-strcat (strcat)").count(), 1);
        assert!(output.contains("2 finding(s)"));
        assert!(output.contains("Replacement: safe_api"));
    }

    #[test]
    fn stats_are_included_in_markdown() {
        let report = sample_report();
        let mut options = options(ReportFormat::Markdown, GroupBy::Directory);
        options.stats = true;
        let output = render(&report, options).expect("render markdown");

        assert!(output.contains("### `src` - 4 finding(s)"));
        assert!(output.contains("### Findings by rule"));
        assert!(output.contains("| `unsafe-strcat` | `strcat` | Critical | 2 |"));
    }
}
