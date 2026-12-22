// SPDX-License-Identifier: MPL-2.0

//! Legacy Polisher CLI.
//!
//! Scans legacy C/C++ code for unsafe APIs, proposes modern replacements, and
//! generates a checked compatibility shim for older software.

mod analyzer;
mod baseline;
mod cache;
mod config;
mod fixer;
mod gitdiff;
mod reporter;
mod sarif;
mod scanner;
mod shim_generator;

use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use colored::Colorize;

use analyzer::Severity;

#[derive(Debug, Parser)]
#[command(
    name = "legacy-polisher",
    version,
    about = "Audit legacy C/C++ code, suggest modern fixes, and generate compatibility shims.",
    long_about = "Legacy Polisher scans C and C++ projects with tree-sitter, reports unsafe APIs such as strcpy and sprintf, suggests safer replacements, and can generate a checked compatibility shim for old software running on modern systems."
)]
struct Cli {
    /// Control ANSI colors in terminal output.
    #[arg(
        long,
        global = true,
        value_enum,
        default_value = "auto",
        value_name = "WHEN"
    )]
    color: ColorMode,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a C/C++ project, report unsafe APIs, and optionally generate a shim.
    Scan(Box<ScanArgs>),
    /// List the built-in unsafe API rules.
    Rules(RulesArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ReportFormatArg {
    Text,
    Json,
    Markdown,
    Sarif,
}

impl From<ReportFormatArg> for reporter::ReportFormat {
    fn from(value: ReportFormatArg) -> Self {
        match value {
            ReportFormatArg::Text => reporter::ReportFormat::Text,
            ReportFormatArg::Json => reporter::ReportFormat::Json,
            ReportFormatArg::Markdown => reporter::ReportFormat::Markdown,
            ReportFormatArg::Sarif => reporter::ReportFormat::Sarif,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum GroupByArg {
    File,
    Rule,
    Severity,
    Directory,
    Cwe,
}

impl From<GroupByArg> for reporter::GroupBy {
    fn from(value: GroupByArg) -> Self {
        match value {
            GroupByArg::File => reporter::GroupBy::File,
            GroupByArg::Rule => reporter::GroupBy::Rule,
            GroupByArg::Severity => reporter::GroupBy::Severity,
            GroupByArg::Directory => reporter::GroupBy::Directory,
            GroupByArg::Cwe => reporter::GroupBy::Cwe,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SeverityFilter {
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityFilter> for Severity {
    fn from(value: SeverityFilter) -> Self {
        match value {
            SeverityFilter::Low => Severity::Low,
            SeverityFilter::Medium => Severity::Medium,
            SeverityFilter::High => Severity::High,
            SeverityFilter::Critical => Severity::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl FailOn {
    fn threshold(self) -> Option<Severity> {
        match self {
            FailOn::None => None,
            FailOn::Low => Some(Severity::Low),
            FailOn::Medium => Some(Severity::Medium),
            FailOn::High => Some(Severity::High),
            FailOn::Critical => Some(Severity::Critical),
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" => Some(FailOn::None),
            "low" => Some(FailOn::Low),
            "medium" => Some(FailOn::Medium),
            "high" => Some(FailOn::High),
            "critical" => Some(FailOn::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RulesFormat {
    Text,
    Json,
}

#[derive(Debug, Args, Clone)]
struct DiscoveryArgs {
    /// Comma-separated source extensions (with or without dots). Defaults to common C/C++ extensions.
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "EXT",
        help_heading = "Discovery options (advanced)"
    )]
    extensions: Vec<String>,

    /// Comma-separated file or directory names to skip. A trailing * acts as a prefix match.
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "NAME",
        help_heading = "Discovery options (advanced)"
    )]
    exclude: Vec<String>,

    /// Do not skip common build and version-control directories.
    #[arg(long, help_heading = "Discovery options (advanced)")]
    no_default_excludes: bool,

    /// Include hidden files and directories.
    #[arg(long, help_heading = "Discovery options (advanced)")]
    include_hidden: bool,

    /// Follow symbolic links while walking directories.
    #[arg(long, help_heading = "Discovery options (advanced)")]
    follow_links: bool,

    /// Maximum source file size in bytes.
    #[arg(
        long,
        default_value_t = 2097152,
        value_name = "BYTES",
        help_heading = "Discovery options (advanced)"
    )]
    max_file_size: u64,

    /// Maximum directory depth.
    #[arg(long, value_name = "N", help_heading = "Discovery options (advanced)")]
    max_depth: Option<usize>,
}

impl DiscoveryArgs {
    fn to_scan_options(&self, path: PathBuf) -> scanner::ScanOptions {
        scanner::ScanOptions {
            root: path,
            extensions: scanner::normalize_extensions(&self.extensions),
            excludes: self
                .exclude
                .iter()
                .map(|name| name.trim().to_string())
                .filter(|name| !name.is_empty())
                .collect(),
            use_default_excludes: !self.no_default_excludes,
            include_hidden: self.include_hidden,
            follow_links: self.follow_links,
            max_file_size: self.max_file_size,
            max_depth: self.max_depth,
        }
    }
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// File or directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,

    #[command(flatten)]
    discovery: DiscoveryArgs,

    /// Load settings from FILE instead of discovering .legacy-polisher.toml.
    #[arg(long, value_name = "FILE", help_heading = "Report options")]
    config: Option<PathBuf>,

    /// Report format.
    #[arg(
        long,
        value_enum,
        default_value = "text",
        value_name = "FORMAT",
        help_heading = "Report options"
    )]
    format: ReportFormatArg,

    /// Write the report to a file instead of stdout.
    #[arg(long, value_name = "FILE", help_heading = "Report options")]
    output: Option<PathBuf>,

    /// Hide findings below this severity. Default: low (or config).
    #[arg(
        long,
        value_enum,
        value_name = "LEVEL",
        help_heading = "Report options"
    )]
    min_severity: Option<SeverityFilter>,

    /// Exit with status 1 at or above this severity. Default: high (or config).
    #[arg(
        long,
        value_enum,
        value_name = "LEVEL",
        help_heading = "Report options"
    )]
    fail_on: Option<FailOn>,

    /// Apply safe automatic fixes to reported findings in place.
    #[arg(long, help_heading = "Fix options")]
    fix: bool,

    /// Only report findings on lines changed since REV (requires Git).
    #[arg(long, value_name = "REV", help_heading = "Report options")]
    diff: Option<String>,

    /// List findings hidden by context-aware analysis and why.
    #[arg(long, help_heading = "Report options")]
    show_suppressed_context: bool,

    /// Group findings by field in text and Markdown reports.
    #[arg(
        long,
        value_enum,
        default_value = "file",
        value_name = "FIELD",
        help_heading = "Report options"
    )]
    group_by: GroupByArg,

    /// Add a breakdown by rule and top files to the report.
    #[arg(long, help_heading = "Report options")]
    stats: bool,

    /// Explain the rules behind the reported findings.
    #[arg(long, help_heading = "Report options")]
    explain: bool,

    /// Number of worker threads. Defaults to the available parallelism.
    #[arg(long, value_name = "N", help_heading = "Performance options")]
    jobs: Option<usize>,

    /// Cache per-file analysis results between scans.
    #[arg(long, help_heading = "Performance options")]
    cache: bool,

    /// Store the analysis cache in DIR (implies --cache).
    #[arg(long, value_name = "DIR", help_heading = "Performance options")]
    cache_dir: Option<PathBuf>,

    /// Suppress progress messages on stderr.
    #[arg(long, help_heading = "Report options")]
    quiet: bool,

    /// Hide findings already accepted in FILE.
    #[arg(long, value_name = "FILE", help_heading = "Baseline options")]
    baseline: Option<PathBuf>,

    /// Write the current findings to FILE as a new baseline.
    #[arg(long, value_name = "FILE", help_heading = "Baseline options")]
    write_baseline: Option<PathBuf>,

    /// Owner recorded in every entry of a new baseline.
    #[arg(
        long,
        value_name = "NAME",
        requires = "write_baseline",
        help_heading = "Baseline options"
    )]
    baseline_owner: Option<String>,

    /// Reason recorded in every entry of a new baseline.
    #[arg(
        long,
        value_name = "TEXT",
        requires = "write_baseline",
        help_heading = "Baseline options"
    )]
    baseline_reason: Option<String>,

    /// Expiry date (YYYY-MM-DD) recorded in every entry of a new baseline.
    #[arg(
        long,
        value_name = "DATE",
        requires = "write_baseline",
        help_heading = "Baseline options"
    )]
    baseline_expires: Option<String>,

    /// Generate a compatibility shim in legacy-shim/.
    #[arg(long, help_heading = "Shim options")]
    shim: bool,

    /// Write shim files to DIR (implies --shim).
    #[arg(long, value_name = "DIR", help_heading = "Shim options")]
    shim_dir: Option<PathBuf>,

    /// Prefix for generated shim symbols.
    #[arg(
        long,
        alias = "shim-prefix",
        default_value = "lp",
        value_name = "PREFIX",
        help_heading = "Shim options"
    )]
    prefix: String,

    /// Omit legacy compatibility helpers from the shim.
    #[arg(long, help_heading = "Shim options")]
    no_compat: bool,

    /// Overwrite existing shim files.
    #[arg(long, help_heading = "Shim options")]
    force: bool,

    /// Print planned shim files or source fixes without writing them.
    #[arg(long, help_heading = "Shim options")]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct RulesArgs {
    /// Rule listing format.
    #[arg(long, value_enum, default_value = "text", value_name = "FORMAT")]
    format: RulesFormat,
}

fn main() {
    let code = match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            2
        }
    };

    std::process::exit(code);
}

fn run() -> Result<i32> {
    let cli = Cli::parse();
    let stdout_is_tty = io::stdout().is_terminal();
    let color_enabled = resolve_color(cli.color, stdout_is_tty);
    colored::control::set_override(color_enabled);

    match cli.command {
        Command::Scan(args) => run_scan(*args, cli.color),
        Command::Rules(args) => run_rules(args, cli.color),
    }
}

fn run_scan(args: ScanArgs, color_mode: ColorMode) -> Result<i32> {
    validate_discovery(&args.discovery)?;

    if args.dry_run && !args.fix && !args.shim && args.shim_dir.is_none() {
        bail!("--dry-run requires --fix, --shim, or --shim-dir");
    }

    if let Some(0) = args.jobs {
        bail!("--jobs must be at least 1");
    }

    if let Some(date) = &args.baseline_expires {
        baseline::validate_date(date)?;
    }

    let config = config::Config::resolve(args.config.as_deref(), &args.path)?;
    if !args.quiet {
        if let Some(path) = &config.path {
            eprintln!("{} {}", "Config".cyan().bold(), path.display());
        }
        eprintln!("{} {}", "Scanning".cyan().bold(), args.path.display());
    }

    let min_severity = args
        .min_severity
        .map(Severity::from)
        .or(config.min_severity)
        .unwrap_or(Severity::Low);
    let fail_on = args
        .fail_on
        .or_else(|| config.fail_on.as_deref().and_then(FailOn::parse))
        .unwrap_or(FailOn::High);

    let cache_enabled = args.cache || args.cache_dir.is_some();
    let mut cache = cache_enabled.then(|| cache::Cache::load(&resolve_cache_dir(&args)));

    let scan_options = args.discovery.to_scan_options(args.path.clone());
    let mut pass = execute_pass(&args, &config, &scan_options, true, cache.as_mut())?;

    if args.fix {
        let outcome = fixer::apply(&pass.report.findings, min_severity, args.dry_run)?;
        print_fix_outcome(&outcome, args.dry_run, args.quiet);
        if !args.dry_run && outcome.applied > 0 {
            if !args.quiet {
                eprintln!("{}", "Re-scanning after fixes...".cyan().bold());
            }
            pass = execute_pass(&args, &config, &scan_options, false, cache.as_mut())?;
        }
    }

    if !args.quiet {
        if let (Some(path), Some(entries)) = (&args.write_baseline, pass.baseline_entries) {
            eprintln!(
                "{} {} finding(s) to {}",
                "Baseline written:".green().bold(),
                entries,
                path.display()
            );
        }
        if let Some(path) = &args.baseline {
            eprintln!(
                "{} {} finding(s) via {}",
                "Baseline suppressed:".yellow().bold(),
                pass.baseline_suppressed,
                path.display()
            );
            if pass.baseline_expired > 0 {
                eprintln!(
                    "{} {} expired entr{} ignored; refresh the baseline to review them.",
                    "Baseline expired:".yellow().bold(),
                    pass.baseline_expired,
                    if pass.baseline_expired == 1 {
                        "y"
                    } else {
                        "ies"
                    }
                );
            }
        }
        if let Some(removed) = pass.diff_removed {
            eprintln!(
                "{} {} finding(s) outside changed lines",
                "Diff filtered:".yellow().bold(),
                removed
            );
        }
    }

    let report = pass.report;
    let report_color = if args.output.is_some() {
        false
    } else {
        resolve_color(color_mode, io::stdout().is_terminal())
    };

    let render_options = reporter::RenderOptions {
        format: args.format.into(),
        min_severity,
        color: report_color,
        group_by: args.group_by.into(),
        stats: args.stats,
        explain: args.explain,
    };
    let rendered = reporter::render(&report, render_options)?;
    emit(&rendered, args.output.as_deref())?;

    if args.show_suppressed_context && !report.suppressed_context_findings.is_empty() {
        eprint!("{}", reporter::render_suppressed_context(&report));
    }

    if args.shim || args.shim_dir.is_some() {
        let output_dir = args
            .shim_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("legacy-shim"));
        let shim_options = shim_generator::ShimOptions {
            output_dir,
            prefix: args.prefix,
            include_compat: !args.no_compat,
            force: args.force,
            dry_run: args.dry_run,
        };
        let artifacts = shim_generator::generate(&report.findings, &shim_options)?;

        if !args.quiet {
            let title = if args.dry_run {
                "Planned shim files".yellow().bold()
            } else {
                "Generated shim files".green().bold()
            };
            eprintln!("{title}:");
            for file in &artifacts.files {
                eprintln!("  {}", file.display());
            }

            if artifacts.detected.is_empty() {
                eprintln!(
                    "No shim-backed legacy APIs were detected; the full wrapper set was generated."
                );
            } else {
                eprintln!("Detected APIs: {}", artifacts.detected.join(", "));
            }
        }
    }

    if let Some(threshold) = fail_on.threshold() {
        let failed = report
            .findings
            .iter()
            .any(|finding| finding.severity >= threshold);

        if failed {
            if !args.quiet {
                eprintln!(
                    "{} finding(s) at or above {}.",
                    "Failure:".red().bold(),
                    threshold.label()
                );
            }
            return Ok(1);
        }
    }

    Ok(0)
}

struct PassResult {
    report: analyzer::AnalysisReport,
    baseline_entries: Option<usize>,
    baseline_suppressed: usize,
    baseline_expired: usize,
    diff_removed: Option<usize>,
}

/// Scan, analyze, and apply all report filters once without printing progress.
fn execute_pass(
    args: &ScanArgs,
    config: &config::Config,
    scan_options: &scanner::ScanOptions,
    announce_parsing: bool,
    mut cache: Option<&mut cache::Cache>,
) -> Result<PassResult> {
    let scan_result = scanner::scan(scan_options)?;
    if announce_parsing && !args.quiet {
        eprintln!(
            "Parsing {} source file(s) with tree-sitter...",
            scan_result.files.len()
        );
    }

    let cache_enabled = cache.is_some();
    let analysis = analyzer::analyze_with_cache(
        scan_result,
        analyzer::AnalyzeOptions {
            context_aware: config.context_aware,
            keep_suppressed_context: args.show_suppressed_context,
            jobs: args.jobs.unwrap_or(0),
        },
        cache.as_deref_mut(),
    )?;
    if cache_enabled && !args.quiet {
        eprintln!(
            "{} {} hit(s), {} miss(es)",
            "Cache:".cyan().bold(),
            analysis.cache_hits,
            analysis.cache_misses
        );
    }
    if let Some(cache) = cache.as_deref() {
        if let Err(error) = cache.save() {
            if !args.quiet {
                eprintln!("{} {error:#}", "Cache warning:".yellow().bold());
            }
        }
    }

    let mut report = analysis.report;
    config.apply(&mut report);

    let mut baseline_entries = None;
    if let Some(path) = &args.write_baseline {
        let metadata = baseline::BaselineMetadata {
            owner: args.baseline_owner.clone(),
            reason: args.baseline_reason.clone(),
            expires: args.baseline_expires.clone(),
        };
        let snapshot = baseline::build(&report.findings, &report.root, &metadata);
        baseline::save(path, &snapshot)?;
        baseline_entries = Some(snapshot.entries.len());
    }

    let mut baseline_suppressed = 0;
    let mut baseline_expired = 0;
    if let Some(path) = &args.baseline {
        let snapshot = baseline::load(path)?;
        let outcome = baseline::suppress(&mut report, &snapshot);
        baseline_suppressed = outcome.suppressed;
        baseline_expired = outcome.expired;
    }

    let mut diff_removed = None;
    if let Some(revision) = &args.diff {
        if !report.findings.is_empty() {
            let paths: Vec<PathBuf> = report
                .findings
                .iter()
                .map(|finding| finding.path.clone())
                .collect();
            let filter = gitdiff::DiffFilter::new(&args.path, revision, &paths)?;

            let before = report.findings.len();
            report
                .findings
                .retain(|finding| filter.includes(&finding.path, finding.line, finding.end_line));
            let removed = before - report.findings.len();
            analyzer::recompute_stats(&mut report);
            diff_removed = Some(removed);
        }
    }

    Ok(PassResult {
        report,
        baseline_entries,
        baseline_suppressed,
        baseline_expired,
        diff_removed,
    })
}

fn print_fix_outcome(outcome: &fixer::FixOutcome, dry_run: bool, quiet: bool) {
    if quiet {
        return;
    }

    if dry_run {
        if outcome.planned == 0 {
            eprintln!(
                "{} no safe automatic fixes are available.",
                "Fix preview:".yellow().bold()
            );
            return;
        }
        eprintln!(
            "{} {} finding(s) in {} file(s):",
            "Fix preview:".yellow().bold(),
            outcome.planned,
            outcome.files
        );
        for preview in &outcome.previews {
            eprintln!(
                "  {}:{}  {}  {} -> {}",
                preview.path.display(),
                preview.line,
                preview.rule_id,
                preview.before,
                preview.after
            );
        }
        if outcome.skipped_overlaps > 0 {
            eprintln!(
                "  {} overlapping call(s) will be left for a later run",
                outcome.skipped_overlaps
            );
        }
        return;
    }

    if outcome.applied == 0 {
        eprintln!(
            "{} no safe automatic fixes were applied.",
            "Fix:".cyan().bold()
        );
        return;
    }

    eprintln!(
        "{} {} finding(s) in {} file(s).",
        "Fixed:".green().bold(),
        outcome.applied,
        outcome.files
    );
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for preview in &outcome.previews {
        *counts.entry(preview.rule_id.as_str()).or_insert(0) += 1;
    }
    for (rule, count) in counts {
        eprintln!("  {rule}: {count}");
    }
    if outcome.skipped_overlaps > 0 {
        eprintln!(
            "  {} overlapping call(s) were left for a later run",
            outcome.skipped_overlaps
        );
    }
}

fn run_rules(args: RulesArgs, color_mode: ColorMode) -> Result<i32> {
    let output = reporter::render_rules(
        analyzer::rules(),
        matches!(args.format, RulesFormat::Json),
        resolve_color(color_mode, io::stdout().is_terminal()),
    )?;
    emit(&output, None)?;
    Ok(0)
}

fn validate_discovery(discovery: &DiscoveryArgs) -> Result<()> {
    if discovery.max_file_size == 0 {
        bail!("--max-file-size must be greater than zero");
    }

    if !discovery.extensions.is_empty()
        && scanner::normalize_extensions(&discovery.extensions).is_empty()
    {
        bail!("--extensions must contain at least one extension");
    }

    for extension in scanner::normalize_extensions(&discovery.extensions) {
        if scanner::Language::from_extension(&extension).is_none() {
            bail!(
                "unsupported extension '{}'; supported extensions: {}",
                extension,
                scanner::DEFAULT_EXTENSIONS.join(", ")
            );
        }
    }

    Ok(())
}

fn resolve_cache_dir(args: &ScanArgs) -> PathBuf {
    args.cache_dir.clone().unwrap_or_else(default_cache_dir)
}

fn default_cache_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(base) = env::var_os("LOCALAPPDATA").filter(|value| !value.is_empty()) {
            return PathBuf::from(base).join("legacy-polisher").join("cache");
        }
        return env::temp_dir().join("legacy-polisher-cache");
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = env::var_os("HOME").filter(|value| !value.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Caches")
                .join("legacy-polisher");
        }
        return env::temp_dir().join("legacy-polisher-cache");
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(base) = env::var_os("XDG_CACHE_HOME").filter(|value| !value.is_empty()) {
            return PathBuf::from(base).join("legacy-polisher");
        }
        if let Some(home) = env::var_os("HOME").filter(|value| !value.is_empty()) {
            return PathBuf::from(home).join(".cache").join("legacy-polisher");
        }
        env::temp_dir().join("legacy-polisher-cache")
    }
}

fn resolve_color(mode: ColorMode, is_terminal: bool) -> bool {
    match mode {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => {
            is_terminal
                && env::var_os("NO_COLOR").is_none()
                && env::var("TERM").map(|term| term != "dumb").unwrap_or(true)
        }
    }
}

fn emit(content: &str, output: Option<&Path>) -> Result<()> {
    if let Some(path) = output {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create report directory: {}", parent.display())
                })?;
            }
        }

        fs::write(path, content)
            .with_context(|| format!("failed to write report to {}", path.display()))?;
        return Ok(());
    }

    let mut stdout = io::stdout().lock();
    stdout
        .write_all(content.as_bytes())
        .context("failed to write report to stdout")?;
    stdout.flush().context("failed to flush stdout")?;
    Ok(())
}
