// SPDX-License-Identifier: MPL-2.0

//! Tree-sitter based analyzer for legacy C and C++ APIs.
//!
//! The analyzer parses each source file, walks call expressions, and matches
//! callee names against a small rule database. Every finding contains a
//! severity, CWE reference, a suggested replacement, and an optional shim
//! wrapper.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser};

use crate::cache::Cache;
use crate::scanner::{Language, ScanResult, SkippedFile, SourceFile};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Rule {
    pub id: &'static str,
    pub function: &'static str,
    pub severity: Severity,
    pub cwe: &'static str,
    pub message: &'static str,
    pub suggestion: &'static str,
    pub replacement: &'static str,
    pub shim: Option<&'static str>,
}

pub const RULES: &[Rule] = &[
    Rule {
        id: "unsafe-gets",
        function: "gets",
        severity: Severity::Critical,
        cwe: "CWE-242",
        message: "gets() cannot bound the input size and was removed from C11/C++14.",
        suggestion: "Read with fgets(buffer, sizeof buffer, stdin) and strip the trailing newline.",
        replacement: "fgets",
        shim: Some("lp_gets"),
    },
    Rule {
        id: "unsafe-strcpy",
        function: "strcpy",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "Unbounded string copy can overflow the destination buffer.",
        suggestion: "Use snprintf(dst, sizeof dst, \"%s\", src) or the checked lp_strcpy() shim.",
        replacement: "snprintf",
        shim: Some("lp_strcpy"),
    },
    Rule {
        id: "unsafe-strcat",
        function: "strcat",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "Unbounded string concatenation can overflow the destination buffer.",
        suggestion: "Use snprintf at the end of the buffer or the checked lp_strcat() shim.",
        replacement: "snprintf",
        shim: Some("lp_strcat"),
    },
    Rule {
        id: "unsafe-sprintf",
        function: "sprintf",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "sprintf() has no destination size limit.",
        suggestion: "Use snprintf(dst, sizeof dst, format, ...).",
        replacement: "snprintf",
        shim: Some("lp_sprintf"),
    },
    Rule {
        id: "unsafe-vsprintf",
        function: "vsprintf",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "vsprintf() has no destination size limit.",
        suggestion: "Use vsnprintf(dst, sizeof dst, format, args).",
        replacement: "vsnprintf",
        shim: Some("lp_vsprintf"),
    },
    Rule {
        id: "unsafe-stpcpy",
        function: "stpcpy",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "stpcpy() performs an unbounded string copy.",
        suggestion: "Use snprintf() and inspect the returned length, or the checked lp_strcpy() shim.",
        replacement: "snprintf",
        shim: Some("lp_strcpy"),
    },
    Rule {
        id: "unsafe-wcscpy",
        function: "wcscpy",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "Unbounded wide-string copy can overflow the destination buffer.",
        suggestion: "Use a checked wide-string copy such as wcsncpy_s or wcslcpy where available.",
        replacement: "wcsncpy_s",
        shim: None,
    },
    Rule {
        id: "unsafe-wcscat",
        function: "wcscat",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "Unbounded wide-string concatenation can overflow the destination buffer.",
        suggestion: "Use a checked wide-string helper such as wcsncat_s or wcslcat where available.",
        replacement: "wcsncat_s",
        shim: None,
    },
    Rule {
        id: "unsafe-lstrcpy",
        function: "lstrcpy",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "lstrcpy() copies an unbounded string and can overflow the destination buffer.",
        suggestion: "Use StringCchCopyA/W or strcpy_s with an explicit destination size.",
        replacement: "StringCchCopy",
        shim: None,
    },
    Rule {
        id: "unsafe-lstrcat",
        function: "lstrcat",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "lstrcat() concatenates without a destination size limit.",
        suggestion: "Use StringCchCatA/W or strcat_s with an explicit destination size.",
        replacement: "StringCchCat",
        shim: None,
    },
    Rule {
        id: "unsafe-wsprintf",
        function: "wsprintf",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "wsprintf() has no destination size limit.",
        suggestion: "Use StringCchPrintfA/W or swprintf_s with an explicit destination size.",
        replacement: "StringCchPrintf",
        shim: None,
    },
    Rule {
        id: "unsafe-wvsprintf",
        function: "wvsprintf",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "wvsprintf() has no destination size limit.",
        suggestion: "Use StringCchVPrintfA/W or vswprintf_s with an explicit destination size.",
        replacement: "StringCchVPrintf",
        shim: None,
    },
    Rule {
        id: "unsafe-tcscpy",
        function: "_tcscpy",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "_tcscpy() expands to an unbounded string copy.",
        suggestion: "Use _tcscpy_s or StringCchCopy with an explicit destination size.",
        replacement: "_tcscpy_s",
        shim: None,
    },
    Rule {
        id: "unsafe-tcscat",
        function: "_tcscat",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "_tcscat() expands to an unbounded string concatenation.",
        suggestion: "Use _tcscat_s or StringCchCat with an explicit destination size.",
        replacement: "_tcscat_s",
        shim: None,
    },
    Rule {
        id: "unsafe-stprintf",
        function: "_stprintf",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "_stprintf() expands to an unbounded formatted write.",
        suggestion: "Use _stprintf_s or StringCchPrintf with an explicit destination size.",
        replacement: "_stprintf_s",
        shim: None,
    },
    Rule {
        id: "unsafe-vstprintf",
        function: "_vstprintf",
        severity: Severity::Critical,
        cwe: "CWE-120",
        message: "_vstprintf() expands to an unbounded formatted write from a va_list.",
        suggestion: "Use _vstprintf_s or StringCchVPrintf with an explicit destination size.",
        replacement: "_vstprintf_s",
        shim: None,
    },
    Rule {
        id: "unsafe-strncpy",
        function: "strncpy",
        severity: Severity::High,
        cwe: "CWE-170",
        message: "strncpy() may leave the destination unterminated and silently pads with NUL bytes.",
        suggestion: "Use snprintf() or the checked lp_strncpy() shim, which always terminates.",
        replacement: "snprintf",
        shim: Some("lp_strncpy"),
    },
    Rule {
        id: "unsafe-strncat",
        function: "strncat",
        severity: Severity::High,
        cwe: "CWE-120",
        message: "strncat() is easy to misuse because its size argument is not the destination capacity.",
        suggestion: "Use snprintf() at the end of the buffer or the checked lp_strcat() shim.",
        replacement: "snprintf",
        shim: Some("lp_strcat"),
    },
    Rule {
        id: "unsafe-scanf",
        function: "scanf",
        severity: Severity::High,
        cwe: "CWE-20",
        message: "scanf() performs unchecked conversions and %s can overrun a fixed buffer.",
        suggestion: "Read with fgets() and parse with strtol()/strtod(), checking errors.",
        replacement: "fgets",
        shim: None,
    },
    Rule {
        id: "unsafe-fscanf",
        function: "fscanf",
        severity: Severity::High,
        cwe: "CWE-20",
        message: "fscanf() performs unchecked conversions and %s can overrun a fixed buffer.",
        suggestion: "Read with fgets() and parse with strtol()/strtod(), checking errors.",
        replacement: "fgets",
        shim: None,
    },
    Rule {
        id: "unsafe-sscanf",
        function: "sscanf",
        severity: Severity::High,
        cwe: "CWE-20",
        message: "sscanf() conversions are unchecked and %s can overrun a fixed buffer.",
        suggestion: "Parse with strtol()/strtod() and validate the end pointer and range.",
        replacement: "strtol",
        shim: None,
    },
    Rule {
        id: "unsafe-vscanf",
        function: "vscanf",
        severity: Severity::High,
        cwe: "CWE-20",
        message: "vscanf() performs unchecked conversions from a va_list.",
        suggestion: "Read with fgets() and parse with strtol()/strtod(), checking errors.",
        replacement: "fgets",
        shim: None,
    },
    Rule {
        id: "unsafe-vfscanf",
        function: "vfscanf",
        severity: Severity::High,
        cwe: "CWE-20",
        message: "vfscanf() performs unchecked conversions from a va_list.",
        suggestion: "Read with fgets() and parse with strtol()/strtod(), checking errors.",
        replacement: "fgets",
        shim: None,
    },
    Rule {
        id: "unsafe-vsscanf",
        function: "vsscanf",
        severity: Severity::High,
        cwe: "CWE-20",
        message: "vsscanf() conversions are unchecked and %s can overrun a fixed buffer.",
        suggestion: "Parse with strtol()/strtod() and validate the end pointer and range.",
        replacement: "strtol",
        shim: None,
    },
    Rule {
        id: "unsafe-memcpy",
        function: "memcpy",
        severity: Severity::High,
        cwe: "CWE-787",
        message: "memcpy() trusts the destination capacity; an incorrect size can overflow it.",
        suggestion: "Validate count against the destination size or use the checked lp_memcpy() shim.",
        replacement: "checked copy",
        shim: Some("lp_memcpy"),
    },
    Rule {
        id: "unsafe-alloca",
        function: "alloca",
        severity: Severity::High,
        cwe: "CWE-770",
        message: "alloca() can exhaust the stack and has no failure path.",
        suggestion: "Use malloc()/free() with a checked allocation size.",
        replacement: "malloc",
        shim: None,
    },
    Rule {
        id: "unsafe-tmpnam",
        function: "tmpnam",
        severity: Severity::High,
        cwe: "CWE-377",
        message: "tmpnam() creates predictable temporary file names.",
        suggestion: "Use mkstemp() and keep the returned file descriptor.",
        replacement: "mkstemp",
        shim: None,
    },
    Rule {
        id: "unsafe-mktemp",
        function: "mktemp",
        severity: Severity::High,
        cwe: "CWE-377",
        message: "mktemp() has a race between name generation and file creation.",
        suggestion: "Use mkstemp(), which creates the file atomically.",
        replacement: "mkstemp",
        shim: None,
    },
    Rule {
        id: "unsafe-tempnam",
        function: "tempnam",
        severity: Severity::High,
        cwe: "CWE-377",
        message: "tempnam() may fall back to predictable temporary paths.",
        suggestion: "Use mkstemp() inside a private directory.",
        replacement: "mkstemp",
        shim: None,
    },
    Rule {
        id: "unsafe-system",
        function: "system",
        severity: Severity::High,
        cwe: "CWE-78",
        message: "system() passes a command through the shell and enables command injection.",
        suggestion: "Use posix_spawn() or execve() with a fixed argument vector.",
        replacement: "posix_spawn",
        shim: None,
    },
    Rule {
        id: "unsafe-popen",
        function: "popen",
        severity: Severity::High,
        cwe: "CWE-78",
        message: "popen() invokes a shell and enables command injection.",
        suggestion: "Use posix_spawn() or execve() and manage the pipe descriptors explicitly.",
        replacement: "posix_spawn",
        shim: None,
    },
    Rule {
        id: "unsafe-atoi",
        function: "atoi",
        severity: Severity::Medium,
        cwe: "CWE-20",
        message: "atoi() cannot report overflow or invalid input.",
        suggestion: "Use strtol() and check errno and the end pointer.",
        replacement: "strtol",
        shim: None,
    },
    Rule {
        id: "unsafe-atol",
        function: "atol",
        severity: Severity::Medium,
        cwe: "CWE-20",
        message: "atol() cannot report overflow or invalid input.",
        suggestion: "Use strtol() and check errno and the end pointer.",
        replacement: "strtol",
        shim: None,
    },
    Rule {
        id: "unsafe-atof",
        function: "atof",
        severity: Severity::Medium,
        cwe: "CWE-20",
        message: "atof() cannot report invalid input or range errors.",
        suggestion: "Use strtod() and check errno and the end pointer.",
        replacement: "strtod",
        shim: None,
    },
    Rule {
        id: "weak-rand",
        function: "rand",
        severity: Severity::Medium,
        cwe: "CWE-338",
        message: "rand() is not suitable for security-sensitive randomness.",
        suggestion: "Use getrandom() or arc4random_buf() for secrets; use a seeded PRNG only for simulations.",
        replacement: "getrandom",
        shim: None,
    },
    Rule {
        id: "weak-srand",
        function: "srand",
        severity: Severity::Medium,
        cwe: "CWE-338",
        message: "Time-seeded srand() produces predictable sequences.",
        suggestion: "Do not use srand() for security; use getrandom() or arc4random_buf().",
        replacement: "getrandom",
        shim: None,
    },
    Rule {
        id: "weak-random",
        function: "random",
        severity: Severity::Medium,
        cwe: "CWE-338",
        message: "random() is not suitable for security-sensitive randomness.",
        suggestion: "Use getrandom() or arc4random_buf() for secrets; use a seeded PRNG only for simulations.",
        replacement: "getrandom",
        shim: None,
    },
    Rule {
        id: "weak-srandom",
        function: "srandom",
        severity: Severity::Medium,
        cwe: "CWE-338",
        message: "srandom() seeds a predictable PRNG.",
        suggestion: "Do not use srandom() for security; use getrandom() or arc4random_buf().",
        replacement: "getrandom",
        shim: None,
    },
    Rule {
        id: "weak-drand48",
        function: "drand48",
        severity: Severity::Medium,
        cwe: "CWE-338",
        message: "drand48() is not suitable for security-sensitive randomness.",
        suggestion: "Use getrandom() or arc4random_buf() for secrets; use a seeded PRNG only for simulations.",
        replacement: "getrandom",
        shim: None,
    },
    Rule {
        id: "unsafe-strtok",
        function: "strtok",
        severity: Severity::Medium,
        cwe: "CWE-676",
        message: "strtok() keeps hidden global state and is not thread-safe.",
        suggestion: "Use strtok_r() with an explicit save pointer.",
        replacement: "strtok_r",
        shim: None,
    },
    Rule {
        id: "unsafe-asctime",
        function: "asctime",
        severity: Severity::Medium,
        cwe: "CWE-676",
        message: "asctime() returns a pointer to static storage.",
        suggestion: "Use asctime_r() or format the time with strftime().",
        replacement: "strftime",
        shim: None,
    },
    Rule {
        id: "unsafe-ctime",
        function: "ctime",
        severity: Severity::Medium,
        cwe: "CWE-676",
        message: "ctime() returns a pointer to static storage.",
        suggestion: "Use ctime_r() or format the time with strftime().",
        replacement: "strftime",
        shim: None,
    },
    Rule {
        id: "unsafe-gmtime",
        function: "gmtime",
        severity: Severity::Medium,
        cwe: "CWE-676",
        message: "gmtime() returns a pointer to static storage.",
        suggestion: "Use gmtime_r() with a caller-owned struct tm.",
        replacement: "gmtime_r",
        shim: None,
    },
    Rule {
        id: "unsafe-localtime",
        function: "localtime",
        severity: Severity::Medium,
        cwe: "CWE-676",
        message: "localtime() returns a pointer to static storage.",
        suggestion: "Use localtime_r() with a caller-owned struct tm.",
        replacement: "localtime_r",
        shim: None,
    },
    Rule {
        id: "unsafe-gethostbyname",
        function: "gethostbyname",
        severity: Severity::Medium,
        cwe: "CWE-676",
        message: "gethostbyname() is obsolete, non-reentrant, and IPv4-only.",
        suggestion: "Use getaddrinfo() and free the result with freeaddrinfo().",
        replacement: "getaddrinfo",
        shim: None,
    },
    Rule {
        id: "unsafe-gethostbyaddr",
        function: "gethostbyaddr",
        severity: Severity::Medium,
        cwe: "CWE-676",
        message: "gethostbyaddr() is obsolete and non-reentrant.",
        suggestion: "Use getnameinfo() with a caller-owned buffer.",
        replacement: "getnameinfo",
        shim: None,
    },
    Rule {
        id: "unsafe-putenv",
        function: "putenv",
        severity: Severity::Medium,
        cwe: "CWE-676",
        message: "putenv() stores the caller's buffer in the process environment.",
        suggestion: "Use setenv(), which copies the value.",
        replacement: "setenv",
        shim: None,
    },
    Rule {
        id: "unsafe-getwd",
        function: "getwd",
        severity: Severity::Medium,
        cwe: "CWE-676",
        message: "getwd() has no buffer size argument.",
        suggestion: "Use getcwd(buffer, sizeof buffer) and handle ERANGE.",
        replacement: "getcwd",
        shim: None,
    },
];

pub fn rules() -> &'static [Rule] {
    RULES
}

/// Windows legacy APIs have ANSI and wide variants that share one rule.
const WINDOWS_AW_BASES: &[&str] = &["lstrcpy", "lstrcat", "wsprintf", "wvsprintf"];

pub fn rule_for(function: &str) -> Option<&'static Rule> {
    if let Some(rule) = find_rule(function) {
        return Some(rule);
    }

    let mut characters = function.char_indices();
    let (index, last) = characters.next_back()?;
    if !matches!(last, 'A' | 'W' | 'a' | 'w') {
        return None;
    }

    let base = &function[..index];
    if WINDOWS_AW_BASES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(base))
    {
        find_rule(base)
    } else {
        None
    }
}

fn find_rule(function: &str) -> Option<&'static Rule> {
    RULES
        .iter()
        .find(|rule| rule.function.eq_ignore_ascii_case(function))
}

/// A mechanical source edit that resolves one finding in place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AutoFix {
    pub(crate) start_byte: usize,
    pub(crate) end_byte: usize,
    pub(crate) replacement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub path: PathBuf,
    pub line: usize,
    /// One-based column in Unicode code points.
    pub column: usize,
    /// One-based line where the call ends.
    pub end_line: usize,
    /// One-based exclusive column, in Unicode code points, where the call ends.
    pub end_column: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub function: String,
    pub rule_id: String,
    pub severity: Severity,
    pub cwe: String,
    pub message: String,
    pub suggestion: String,
    pub replacement: String,
    pub shim: Option<String>,
    pub snippet: String,
    pub call: String,
    /// Safe in-place rewrite for this finding, when one is provable.
    #[serde(skip)]
    pub(crate) auto_fix: Option<AutoFix>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Diagnostic {
    pub path: PathBuf,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReport {
    pub path: PathBuf,
    pub language: Language,
    pub bytes: u64,
    pub findings: usize,
    pub has_parse_errors: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_scanned: u64,
    pub findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl Stats {
    fn from_findings(
        findings: &[Finding],
        files_scanned: usize,
        files_skipped: usize,
        bytes_scanned: u64,
    ) -> Self {
        let mut stats = Self {
            files_scanned,
            files_skipped,
            bytes_scanned,
            ..Self::default()
        };

        for finding in findings {
            stats.findings += 1;
            match finding.severity {
                Severity::Critical => stats.critical += 1,
                Severity::High => stats.high += 1,
                Severity::Medium => stats.medium += 1,
                Severity::Low => stats.low += 1,
            }
        }

        stats
    }
}

#[derive(Debug, Serialize)]
pub struct AnalysisReport {
    pub root: PathBuf,
    pub generated_at_unix: u64,
    pub duration_ms: u64,
    pub files: Vec<FileReport>,
    pub findings: Vec<Finding>,
    pub diagnostics: Vec<Diagnostic>,
    pub skipped: Vec<SkippedFile>,
    pub stats: Stats,
    pub suppressed_inline: usize,
    pub suppressed_context: usize,
    pub suppressed_config: usize,
    pub suppressed_baseline: usize,
    /// Context-suppressed findings, populated only when requested.
    pub suppressed_context_findings: Vec<ContextSuppression>,
}

impl AnalysisReport {
    pub fn total_suppressed(&self) -> usize {
        self.suppressed_inline
            + self.suppressed_context
            + self.suppressed_config
            + self.suppressed_baseline
    }
}

/// Rebuild the aggregate counters after findings were filtered or rewritten.
pub fn recompute_stats(report: &mut AnalysisReport) {
    report.stats = Stats::from_findings(
        &report.findings,
        report.stats.files_scanned,
        report.stats.files_skipped,
        report.stats.bytes_scanned,
    );
}

struct SourceAnalysis {
    findings: Vec<Finding>,
    diagnostics: Vec<Diagnostic>,
    has_parse_errors: bool,
    suppressed_inline: usize,
    suppressed_context: usize,
    suppressed_context_findings: Vec<ContextSuppression>,
}

/// A finding that context-aware analysis proved safe, kept for auditability.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextSuppression {
    pub finding: Finding,
    pub reason: String,
}

#[derive(Debug, Clone, Copy)]
pub struct AnalyzeOptions {
    pub context_aware: bool,
    /// Record context-suppressed findings so they can be shown to the user.
    pub keep_suppressed_context: bool,
    /// Worker threads. Zero selects the available parallelism.
    pub jobs: usize,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            context_aware: true,
            keep_suppressed_context: false,
            jobs: 0,
        }
    }
}

/// Result of one analysis pass, including cache hit counts.
pub struct AnalyzeOutcome {
    pub report: AnalysisReport,
    pub cache_hits: usize,
    pub cache_misses: usize,
}

#[cfg(test)]
pub fn analyze(scan: ScanResult, options: AnalyzeOptions) -> Result<AnalysisReport> {
    Ok(analyze_with_cache(scan, options, None)?.report)
}

pub fn analyze_with_cache(
    scan: ScanResult,
    options: AnalyzeOptions,
    cache: Option<&mut Cache>,
) -> Result<AnalyzeOutcome> {
    let started = Instant::now();

    let mut builder = rayon::ThreadPoolBuilder::new();
    if options.jobs > 0 {
        builder = builder.num_threads(options.jobs);
    }
    let pool = builder.build().context("failed to start worker threads")?;

    let cache_enabled = cache.is_some();
    // `collect` preserves file order, so the report is deterministic even
    // though files are parsed concurrently.
    let outcomes: Vec<AnalyzedFile> = {
        let cache_ref = cache.as_deref();
        pool.install(|| {
            scan.files
                .par_iter()
                .map_init(Parser::new, |parser, source_file| {
                    analyze_file(source_file, options, parser, cache_ref)
                })
                .collect()
        })
    };

    let mut cache_hits = 0usize;
    let mut cache_misses = 0usize;
    if cache_enabled {
        for analyzed in &outcomes {
            if analyzed.cache_hit {
                cache_hits += 1;
            } else {
                cache_misses += 1;
            }
        }
    }
    if let Some(cache) = cache {
        for analyzed in &outcomes {
            if let Some(pending) = &analyzed.pending_cache {
                cache.insert(
                    &pending.path,
                    pending.content_hash.clone(),
                    pending.source_language,
                    options.context_aware,
                    &analyzed.outcome,
                );
            }
        }
    }

    let mut file_reports = Vec::with_capacity(outcomes.len());
    let mut findings = Vec::new();
    let mut diagnostics = Vec::new();
    let mut bytes_scanned = 0u64;
    let mut suppressed_inline = 0usize;
    let mut suppressed_context = 0usize;
    let mut suppressed_context_findings = Vec::new();

    for analyzed in outcomes {
        let outcome = analyzed.outcome;
        bytes_scanned += outcome.bytes_scanned;
        suppressed_inline += outcome.suppressed_inline;
        suppressed_context += outcome.suppressed_context;
        if options.keep_suppressed_context {
            suppressed_context_findings.extend(outcome.suppressed_context_findings);
        }
        diagnostics.extend(outcome.diagnostics);
        findings.extend(outcome.findings);
        if let Some(file) = outcome.file {
            file_reports.push(file);
        }
    }

    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.column.cmp(&right.column))
            .then_with(|| left.severity.cmp(&right.severity))
    });

    suppressed_context_findings.sort_by(|left, right| {
        left.finding
            .path
            .cmp(&right.finding.path)
            .then_with(|| left.finding.line.cmp(&right.finding.line))
            .then_with(|| left.finding.column.cmp(&right.finding.column))
    });

    let stats = Stats::from_findings(
        &findings,
        file_reports.len(),
        scan.skipped.len(),
        bytes_scanned,
    );

    Ok(AnalyzeOutcome {
        report: AnalysisReport {
            root: scan.root,
            generated_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0),
            duration_ms: started.elapsed().as_millis() as u64,
            files: file_reports,
            findings,
            diagnostics,
            skipped: scan.skipped,
            stats,
            suppressed_inline,
            suppressed_context,
            suppressed_config: 0,
            suppressed_baseline: 0,
            suppressed_context_findings,
        },
        cache_hits,
        cache_misses,
    })
}

/// Per-file analysis result, produced independently by one worker.
pub(crate) struct FileOutcome {
    pub(crate) file: Option<FileReport>,
    pub(crate) findings: Vec<Finding>,
    pub(crate) diagnostics: Vec<Diagnostic>,
    pub(crate) suppressed_inline: usize,
    pub(crate) suppressed_context: usize,
    pub(crate) suppressed_context_findings: Vec<ContextSuppression>,
    pub(crate) bytes_scanned: u64,
}

struct PendingCache {
    path: PathBuf,
    content_hash: String,
    source_language: Language,
}

struct AnalyzedFile {
    outcome: FileOutcome,
    cache_hit: bool,
    pending_cache: Option<PendingCache>,
}

impl FileOutcome {
    fn diagnostic(path: &Path, message: String) -> Self {
        Self {
            file: None,
            findings: Vec::new(),
            diagnostics: vec![Diagnostic {
                path: path.to_path_buf(),
                line: None,
                column: None,
                message,
            }],
            suppressed_inline: 0,
            suppressed_context: 0,
            suppressed_context_findings: Vec::new(),
            bytes_scanned: 0,
        }
    }
}

fn analyze_file(
    source_file: &SourceFile,
    options: AnalyzeOptions,
    parser: &mut Parser,
    cache: Option<&Cache>,
) -> AnalyzedFile {
    let path = &source_file.path;
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return AnalyzedFile {
                outcome: FileOutcome::diagnostic(path, format!("failed to read file: {error}")),
                cache_hit: false,
                pending_cache: None,
            };
        }
    };

    let content_hash = cache.map(|_| crate::cache::content_hash(&bytes));
    if let (Some(cache), Some(hash)) = (cache, content_hash.as_deref()) {
        if let Some(outcome) = cache.lookup(path, hash, source_file.language, options.context_aware)
        {
            return AnalyzedFile {
                outcome,
                cache_hit: true,
                pending_cache: None,
            };
        }
    }

    if is_utf16(&bytes) {
        return AnalyzedFile {
            outcome: FileOutcome::diagnostic(
                path,
                "UTF-16 source files are not supported; convert the file to UTF-8".to_string(),
            ),
            cache_hit: false,
            pending_cache: None,
        };
    }

    let bytes_scanned = bytes.len() as u64;
    let source = strip_utf8_bom(&bytes);
    let language = resolve_language(source_file.language, path, source);
    let analysis = analyze_source(path, language, source, options, parser);

    AnalyzedFile {
        outcome: FileOutcome {
            file: Some(FileReport {
                path: path.clone(),
                language,
                bytes: bytes_scanned,
                findings: analysis.findings.len(),
                has_parse_errors: analysis.has_parse_errors,
            }),
            findings: analysis.findings,
            diagnostics: analysis.diagnostics,
            suppressed_inline: analysis.suppressed_inline,
            suppressed_context: analysis.suppressed_context,
            suppressed_context_findings: analysis.suppressed_context_findings,
            bytes_scanned,
        },
        cache_hit: false,
        pending_cache: content_hash.map(|content_hash| PendingCache {
            path: path.clone(),
            content_hash,
            source_language: source_file.language,
        }),
    }
}

fn analyze_source(
    path: &Path,
    language: Language,
    source: &[u8],
    options: AnalyzeOptions,
    parser: &mut Parser,
) -> SourceAnalysis {
    let mut diagnostics = Vec::new();
    let ts_language: tree_sitter::Language = match language {
        Language::C => tree_sitter_c::LANGUAGE.into(),
        Language::Cpp => tree_sitter_cpp::LANGUAGE.into(),
    };

    if let Err(error) = parser.set_language(&ts_language) {
        diagnostics.push(Diagnostic {
            path: path.to_path_buf(),
            line: None,
            column: None,
            message: format!("failed to load {} parser: {error}", language.label()),
        });
        return SourceAnalysis {
            findings: Vec::new(),
            diagnostics,
            has_parse_errors: true,
            suppressed_inline: 0,
            suppressed_context: 0,
            suppressed_context_findings: Vec::new(),
        };
    }

    let Some(tree) = parser.parse(source, None) else {
        diagnostics.push(Diagnostic {
            path: path.to_path_buf(),
            line: None,
            column: None,
            message: format!("failed to parse file as {}", language.label()),
        });
        return SourceAnalysis {
            findings: Vec::new(),
            diagnostics,
            has_parse_errors: true,
            suppressed_inline: 0,
            suppressed_context: 0,
            suppressed_context_findings: Vec::new(),
        };
    };

    let root = tree.root_node();
    let mut has_parse_errors = false;

    if root.has_error() {
        has_parse_errors = true;
        let (line, column, kind) = first_error(root)
            .map(|node| {
                let position = node.start_position();
                (position.row + 1, position.column + 1, node.kind())
            })
            .unwrap_or((1, 1, "ERROR"));

        diagnostics.push(Diagnostic {
            path: path.to_path_buf(),
            line: Some(line),
            column: Some(column),
            message: format!("parse errors detected near '{kind}'; analysis may be incomplete"),
        });
    }

    let text = String::from_utf8_lossy(source);
    let lines: Vec<&str> = text.lines().collect();
    let mut findings = Vec::new();
    let mut suppressed_context = 0usize;
    let mut suppressed_context_findings = Vec::new();
    let context = collect_file_context(root, source);
    let mut stack = vec![root];

    while let Some(node) = stack.pop() {
        if node.kind() == "call_expression" {
            if let Some(mut finding) = check_call(node, path, source, &lines) {
                let reason = if options.context_aware {
                    static_safety(node, source, &finding.function, &context)
                } else {
                    None
                };

                if let Some(reason) = reason {
                    suppressed_context += 1;
                    // Kept for the cache even when the report does not show it.
                    suppressed_context_findings.push(ContextSuppression {
                        finding,
                        reason: reason.to_string(),
                    });
                } else {
                    if !has_parse_errors {
                        finding.auto_fix = suggest_auto_fix(node, source, &finding, &context);
                    }
                    findings.push(finding);
                }
            }
        }

        push_children_respecting_preprocessor(node, source, &mut stack);
    }

    findings.sort_by(|left, right| {
        left.line
            .cmp(&right.line)
            .then_with(|| left.column.cmp(&right.column))
    });

    let suppressed_inline = apply_inline_suppressions(&mut findings, &lines);

    SourceAnalysis {
        findings,
        diagnostics,
        has_parse_errors,
        suppressed_inline,
        suppressed_context,
        suppressed_context_findings,
    }
}

/// Push the children of `node`, skipping inactive preprocessor branches.
///
/// `#if 0` bodies are never compiled, so findings inside them are noise. When a
/// conditional is definitively `0` only the alternative branches are visited;
/// when it is definitively `1` the alternatives are skipped. Unknown conditions
/// keep every branch.
fn push_children_respecting_preprocessor<'tree>(
    node: Node<'tree>,
    source: &[u8],
    stack: &mut Vec<Node<'tree>>,
) {
    let mut cursor = node.walk();
    let children: Vec<Node<'tree>> = node.children(&mut cursor).collect();

    if !matches!(node.kind(), "preproc_if" | "preproc_elif") {
        stack.extend(children);
        return;
    }

    let Some(condition) = node
        .child_by_field_name("condition")
        .and_then(|condition| node_text(condition, source))
    else {
        stack.extend(children);
        return;
    };

    let condition = condition.trim();
    let visit_alternative = if condition == "0" {
        true
    } else if condition == "1" {
        false
    } else {
        stack.extend(children);
        return;
    };

    for child in children {
        let is_alternative = matches!(child.kind(), "preproc_else" | "preproc_elif");
        if is_alternative == visit_alternative {
            stack.push(child);
        }
    }
}

/// Rules whose names are common member or template names and must only match
/// unqualified calls from C.
const UNQUALIFIED_ONLY_RULES: &[&str] = &["weak-random", "weak-srandom", "weak-drand48"];

/// Randomness APIs are lowercase C functions; `Random()` constructors and
/// other mixed-case names are not the same API.
const CASE_SENSITIVE_RULES: &[&str] = &[
    "weak-rand",
    "weak-srand",
    "weak-random",
    "weak-srandom",
    "weak-drand48",
];

fn check_call(node: Node<'_>, path: &Path, source: &[u8], lines: &[&str]) -> Option<Finding> {
    let function_node = node.child_by_field_name("function")?;
    let raw_name = callee_name(function_node, source)?;
    let normalized = normalize_function_name(&raw_name);
    let rule = rule_for(&normalized)?;

    if CASE_SENSITIVE_RULES.contains(&rule.id) && raw_name != rule.function {
        return None;
    }

    if UNQUALIFIED_ONLY_RULES.contains(&rule.id) && function_node.kind() != "identifier" {
        return None;
    }

    let position = node.start_position();
    let line = position.row + 1;
    let column = column_in_chars(source, node.start_byte()) + 1;
    let (end_line, end_column) =
        end_position(source, lines, node.end_byte(), node.end_position(), line);

    let snippet = lines
        .get(position.row)
        .map(|text| truncate(text.trim(), 200))
        .unwrap_or_default();
    let call = node_text(node, source)
        .map(|text| truncate(&text, 240))
        .unwrap_or_default();

    Some(Finding {
        path: path.to_path_buf(),
        line,
        column,
        end_line,
        end_column,
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        function: normalized,
        rule_id: rule.id.to_string(),
        severity: rule.severity,
        cwe: rule.cwe.to_string(),
        message: rule.message.to_string(),
        suggestion: rule.suggestion.to_string(),
        replacement: rule.replacement.to_string(),
        shim: rule.shim.map(str::to_string),
        snippet,
        call,
        auto_fix: None,
    })
}

/// Zero-based column of `byte` within its line, counted in Unicode code points.
fn column_in_chars(source: &[u8], byte: usize) -> usize {
    let end = byte.min(source.len());
    let line_start = source[..end]
        .iter()
        .rposition(|&value| value == b'\n')
        .map_or(0, |index| index + 1);

    std::str::from_utf8(&source[line_start..end])
        .map(|text| text.chars().count())
        .unwrap_or(end - line_start)
}

/// Compute the one-based inclusive end line and exclusive end column.
///
/// Tree-sitter reports an end position just after the call. When a call ends at
/// a line boundary, the position points at column zero of the following line, so
/// it is moved back to the end of the previous line instead.
fn end_position(
    source: &[u8],
    lines: &[&str],
    end_byte: usize,
    position: tree_sitter::Point,
    start_line: usize,
) -> (usize, usize) {
    let mut end_line = position.row + 1;
    let mut end_column = column_in_chars(source, end_byte) + 1;

    if end_line > start_line && end_column == 1 {
        end_line -= 1;
        end_column = lines
            .get(end_line - 1)
            .map(|text| text.chars().count() + 1)
            .unwrap_or(1);
    }

    (end_line, end_column)
}

#[derive(Debug, Default)]
struct SuppressionMap {
    file_wide: bool,
    by_line: HashMap<usize, Vec<Option<String>>>,
}

impl SuppressionMap {
    fn is_empty(&self) -> bool {
        !self.file_wide && self.by_line.is_empty()
    }

    fn suppresses(&self, finding: &Finding) -> bool {
        if self.file_wide {
            return true;
        }

        self.by_line.get(&finding.line).is_some_and(|targets| {
            targets.iter().any(|target| match target {
                None => true,
                Some(target) => {
                    target.eq_ignore_ascii_case(&finding.rule_id)
                        || target.eq_ignore_ascii_case(&finding.function)
                }
            })
        })
    }
}

/// Remove findings disabled by `lp-ignore` comments and return the count.
///
/// Supported directives:
/// - `// lp-ignore-file`
/// - `// lp-ignore-next-line [rule-or-function]`
/// - `// lp-ignore-line [rule-or-function]` (or a bare `lp-ignore`)
fn apply_inline_suppressions(findings: &mut Vec<Finding>, lines: &[&str]) -> usize {
    let map = parse_suppressions(lines);
    if map.is_empty() {
        return 0;
    }

    let before = findings.len();
    findings.retain(|finding| !map.suppresses(finding));
    before - findings.len()
}

fn parse_suppressions(lines: &[&str]) -> SuppressionMap {
    const DIRECTIVE: &str = "lp-ignore";
    let mut map = SuppressionMap::default();

    for (index, line) in lines.iter().enumerate() {
        let Some(position) = line.find(DIRECTIVE) else {
            continue;
        };

        let prefix = &line[..position];
        if !prefix.contains("//") && !prefix.contains("/*") {
            continue;
        }

        let rest = line[position + DIRECTIVE.len()..]
            .trim_start()
            .trim_start_matches(|character: char| {
                character == '-' || character == ':' || character.is_whitespace()
            });

        let (kind, remainder) = if let Some(remainder) = rest.strip_prefix("file") {
            ("file", remainder)
        } else if let Some(remainder) = rest.strip_prefix("next-line") {
            ("next", remainder)
        } else if let Some(remainder) = rest.strip_prefix("line") {
            ("line", remainder)
        } else {
            ("line", rest)
        };

        let target = directive_target(remainder);
        match kind {
            "file" => map.file_wide = true,
            "next" => map.by_line.entry(index + 2).or_default().push(target),
            _ => map.by_line.entry(index + 1).or_default().push(target),
        }
    }

    map
}

fn directive_target(text: &str) -> Option<String> {
    let token: String = text
        .trim_start_matches(|character: char| {
            character.is_whitespace() || matches!(character, ':' | '-' | '*' | '/')
        })
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
        .collect();

    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

/// A fixed-size array declaration in a local scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ArrayInfo {
    /// Number of elements when it can be determined from the source.
    elements: Option<usize>,
    /// Whether the element type is `char`, `signed char`, or `unsigned char`.
    char_like: bool,
}

/// The declared type of an expression the pass can resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
enum VarType {
    /// A fixed-size array with a known or unknown element count.
    Array(ArrayInfo),
    /// A `struct`, `union`, or `class` value.
    ///
    /// `pointer` is true when the declaration is a pointer, which is required
    /// to justify `->` member access instead of `.`.
    Struct { tag: String, pointer: bool },
    /// Any other declaration; it shadows outer names but cannot prove safety.
    Other,
}

/// File-scope declarations, visible inside every function unless shadowed.
#[derive(Debug, Default)]
struct GlobalDecls {
    decls: HashMap<String, Option<VarType>>,
}

impl GlobalDecls {
    fn get(&self, name: &str) -> Option<VarType> {
        self.decls.get(name).and_then(|entry| entry.clone())
    }

    fn insert(&mut self, name: String, info: VarType) {
        match self.decls.get(&name) {
            None => {
                self.decls.insert(name, Some(info));
            }
            Some(Some(existing)) if *existing == info => {}
            _ => {
                self.decls.insert(name, None);
            }
        }
    }
}

/// Struct, union, and class definitions keyed by tag or typedef alias.
///
/// Only array fields are recorded; any ambiguity poisons the entry so the pass
/// never suppresses a finding based on conflicting definitions.
#[derive(Debug, Default)]
struct StructTable {
    structs: HashMap<String, Option<HashMap<String, ArrayInfo>>>,
}

impl StructTable {
    fn get(&self, tag: &str) -> Option<&HashMap<String, ArrayInfo>> {
        self.structs.get(tag).and_then(|entry| entry.as_ref())
    }

    fn insert(&mut self, tag: String, fields: HashMap<String, ArrayInfo>) {
        match self.structs.get(&tag) {
            None => {
                self.structs.insert(tag, Some(fields));
            }
            Some(Some(existing)) if *existing == fields => {}
            _ => {
                self.structs.insert(tag, None);
            }
        }
    }
}

/// Typedef aliases that name a struct, union, or class.
#[derive(Debug, Default)]
struct TypedefTable {
    aliases: HashMap<String, Option<(String, bool)>>,
}

impl TypedefTable {
    fn get(&self, name: &str) -> Option<(String, bool)> {
        self.aliases.get(name).and_then(|entry| entry.clone())
    }

    fn insert(&mut self, alias: String, tag: String, pointer: bool) {
        let value = (tag, pointer);
        match self.aliases.get(&alias) {
            None => {
                self.aliases.insert(alias, Some(value));
            }
            Some(Some(existing)) if *existing == value => {}
            _ => {
                self.aliases.insert(alias, None);
            }
        }
    }
}

/// Per-file type facts used by context-aware suppression.
#[derive(Debug, Default)]
struct FileContext {
    globals: GlobalDecls,
    structs: StructTable,
    typedefs: TypedefTable,
    /// Whether `<stdio.h>` or `<cstdio>` is included in this file.
    has_stdio: bool,
}

/// Index struct definitions, typedef aliases, and file-scope declarations once.
fn collect_file_context(root: Node<'_>, source: &[u8]) -> FileContext {
    let mut context = FileContext::default();
    if root.kind() != "translation_unit" {
        return context;
    }

    collect_typedefs(root, source, &mut context.typedefs);
    collect_struct_definitions(root, source, &mut context.structs);
    collect_global_decls(root, source, &mut context);
    context.has_stdio = has_stdio_include(root, source);
    context
}

/// Whether the file text includes `<stdio.h>` or `<cstdio>` anywhere.
fn has_stdio_include(root: Node<'_>, source: &[u8]) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "preproc_include" {
            if let Some(path) = node.child_by_field_name("path") {
                if let Some(text) = node_text(path, source) {
                    if text == "<stdio.h>" || text == "<cstdio>" {
                        return true;
                    }
                }
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

/// Record typedef aliases that name a struct, union, or class.
fn collect_typedefs(root: Node<'_>, source: &[u8], typedefs: &mut TypedefTable) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "type_definition" {
            if let Some(type_node) = node.child_by_field_name("type") {
                if matches!(
                    type_node.kind(),
                    "struct_specifier" | "union_specifier" | "class_specifier"
                ) {
                    if let Some(declarator) = node.child_by_field_name("declarator") {
                        if let Some(alias) = declarator_name(declarator, source) {
                            let tag = type_node
                                .child_by_field_name("name")
                                .and_then(|name| node_text(name, source))
                                .unwrap_or_else(|| anonymous_typedef_tag(&alias));
                            typedefs.insert(alias, tag, declarator_has_pointer(declarator));
                        }
                    }
                }
            }
        }

        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
}

/// Record the array fields of every struct, union, and class definition.
fn collect_struct_definitions(root: Node<'_>, source: &[u8], structs: &mut StructTable) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "struct_specifier" | "union_specifier" | "class_specifier"
        ) {
            if let Some(body) = node.child_by_field_name("body") {
                let tag = node
                    .child_by_field_name("name")
                    .and_then(|name| node_text(name, source))
                    .or_else(|| {
                        // An anonymous definition is named by its typedef alias.
                        node.parent()
                            .filter(|parent| parent.kind() == "type_definition")
                            .and_then(|parent| parent.child_by_field_name("declarator"))
                            .and_then(|declarator| declarator_name(declarator, source))
                            .map(|alias| anonymous_typedef_tag(&alias))
                    });

                if let Some(tag) = tag {
                    structs.insert(tag, struct_fields(body, source));
                }
            }
        }

        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
}

/// Internal tag for an anonymous struct named only by a typedef alias.
fn anonymous_typedef_tag(alias: &str) -> String {
    format!("@{alias}")
}

/// Collect the fixed-size array fields declared directly in a struct body.
fn struct_fields(body: Node<'_>, source: &[u8]) -> HashMap<String, ArrayInfo> {
    let mut fields = HashMap::new();
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        if child.kind() != "field_declaration" {
            continue;
        }
        let Some(type_node) = child.child_by_field_name("type") else {
            continue;
        };
        let char_like = is_char_type(&node_text(type_node, source).unwrap_or_default());
        let type_id = type_node.id();

        let mut inner = child.walk();
        for declarator in child.named_children(&mut inner) {
            if declarator.id() == type_id {
                continue;
            }
            if let Some((name, info)) = array_declaration(declarator, source, char_like) {
                fields.insert(name, info);
            }
        }
    }

    fields
}

/// Index the direct declarations of the translation unit once per file.
fn collect_global_decls(root: Node<'_>, source: &[u8], context: &mut FileContext) {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if child.kind() != "declaration" {
            continue;
        }
        let Some(type_node) = child.child_by_field_name("type") else {
            continue;
        };
        let char_like = is_char_type(&node_text(type_node, source).unwrap_or_default());
        let type_id = type_node.id();

        let mut inner = child.walk();
        for declarator in child.named_children(&mut inner) {
            if declarator.id() == type_id {
                continue;
            }
            if let Some((name, info)) = array_declaration(declarator, source, char_like) {
                context.globals.insert(name, VarType::Array(info));
                continue;
            }
            if let Some(name) = declarator_name(declarator, source) {
                let info = declared_var_type(type_node, declarator, source, context);
                context.globals.insert(name, info);
            }
        }
    }
}

/// Resolve a declaration to an array or struct type when the base type is known.
fn declared_var_type(
    type_node: Node<'_>,
    declarator: Node<'_>,
    source: &[u8],
    context: &FileContext,
) -> VarType {
    let pointer = declarator_has_pointer(declarator);
    let type_text = node_text(type_node, source).unwrap_or_default();

    let tag = match type_node.kind() {
        "struct_specifier" | "union_specifier" | "class_specifier" => type_node
            .child_by_field_name("name")
            .and_then(|name| node_text(name, source)),
        "type_identifier" | "identifier" => {
            let name = type_text.trim();
            if name.is_empty() {
                None
            } else if let Some((tag, alias_pointer)) = context.typedefs.get(name) {
                return VarType::Struct {
                    tag,
                    pointer: pointer || alias_pointer,
                };
            } else if context.structs.get(name).is_some() {
                Some(name.to_string())
            } else {
                None
            }
        }
        _ => None,
    };

    match tag {
        Some(tag) => VarType::Struct { tag, pointer },
        None => VarType::Other,
    }
}

/// Whether a declarator introduces a pointer before its identifier.
fn declarator_has_pointer(node: Node<'_>) -> bool {
    let mut current = if node.kind() == "init_declarator" {
        node.child_by_field_name("declarator").unwrap_or(node)
    } else {
        node
    };

    loop {
        match current.kind() {
            "pointer_declarator" => return true,
            "array_declarator" | "parenthesized_declarator" | "function_declarator" => {
                let Some(next) = current
                    .child_by_field_name("declarator")
                    .or_else(|| current.named_child(0))
                else {
                    return false;
                };
                current = next;
            }
            _ => return false,
        }
    }
}

/// Return a reason string when the call is provably safe for its destination.
///
/// The analysis is deliberately local and conservative: it only suppresses a
/// finding when every fact needed to prove safety is visible at the call site.
/// Anything uncertain keeps the finding, because a missed vulnerability is worse
/// than a false positive.
fn static_safety(
    node: Node<'_>,
    source: &[u8],
    function: &str,
    context: &FileContext,
) -> Option<&'static str> {
    let args = call_arguments(node);

    match function {
        "strcpy" | "stpcpy" => {
            let [dst, src] = args.as_slice() else {
                return None;
            };
            let info = resolve_place(node, *dst, source, context)?;
            if !info.char_like {
                return None;
            }
            let capacity = info.elements?;
            let length = string_literal_len(*src, source)? + 1;
            (length <= capacity).then_some("string literal fits the destination buffer")
        }
        "memcpy" | "memmove" => {
            let [dst, _src, count] = args.as_slice() else {
                return None;
            };
            let dst_text = destination_text(*dst, source)?;
            // Resolving the destination proves it is a fixed-size array, not a
            // pointer with an unknown pointee.
            resolve_place(node, *dst, source, context)?;
            let count_text = node_text(*count, source)?;
            sizeof_operand_matches(&count_text, &dst_text)
                .then_some("copy size is sizeof the destination array")
        }
        "strncpy" => {
            let [dst, src, count] = args.as_slice() else {
                return None;
            };
            let dst_text = destination_text(*dst, source)?;
            let info = resolve_place(node, *dst, source, context)?;
            if !info.char_like {
                return None;
            }
            let capacity = info.elements?;
            let length = string_literal_len(*src, source)? + 1;
            let count_text = node_text(*count, source)?;
            let count = parse_count(&count_text)
                .or_else(|| sizeof_operand_matches(&count_text, &dst_text).then_some(capacity))?;

            (length <= count && count <= capacity)
                .then_some("string literal is NUL-terminated within the destination")
        }
        "scanf" | "fscanf" | "sscanf" => {
            let format_index = if function == "scanf" { 0 } else { 1 };
            let format_node = *args.get(format_index)?;
            let format = string_literal_contents(format_node, source)?;
            let specs = parse_scanf_specs(&format)?;
            let targets = args.get(format_index + 1..)?;
            if specs.len() != targets.len() {
                return None;
            }

            for (spec, target) in specs.iter().zip(targets) {
                let info = resolve_place(node, *target, source, context)?;
                if !info.char_like {
                    return None;
                }
                if info.elements? < spec.required {
                    return None;
                }
            }

            Some("scanf conversions are width-bounded and fit each destination")
        }
        _ => None,
    }
}

/// The shape of a rule that has a safe mechanical rewrite.
struct FixSpec {
    function: &'static str,
    replacement: &'static str,
    needs_stdio: bool,
    discard_result: bool,
    exact_args: Option<usize>,
}

fn fix_spec(rule_id: &str) -> Option<FixSpec> {
    match rule_id {
        "unsafe-sprintf" => Some(FixSpec {
            function: "sprintf",
            replacement: "snprintf",
            needs_stdio: true,
            discard_result: true,
            exact_args: None,
        }),
        "unsafe-vsprintf" => Some(FixSpec {
            function: "vsprintf",
            replacement: "vsnprintf",
            needs_stdio: true,
            discard_result: true,
            exact_args: Some(3),
        }),
        "unsafe-strcpy" => Some(FixSpec {
            function: "strcpy",
            replacement: "snprintf",
            needs_stdio: true,
            discard_result: true,
            exact_args: Some(2),
        }),
        "unsafe-stpcpy" => Some(FixSpec {
            function: "stpcpy",
            replacement: "snprintf",
            needs_stdio: true,
            discard_result: true,
            exact_args: Some(2),
        }),
        "unsafe-getwd" => Some(FixSpec {
            function: "getwd",
            replacement: "getcwd",
            needs_stdio: false,
            discard_result: false,
            exact_args: Some(1),
        }),
        _ => None,
    }
}

/// Build a safe in-place rewrite for one call, when the rule supports it.
///
/// The rewrite is only offered when the destination is provably a fixed-size
/// character array, the call is a direct free-function call whose result may be
/// replaced, and any newly required header is already included.
fn suggest_auto_fix(
    call: Node<'_>,
    source: &[u8],
    finding: &Finding,
    context: &FileContext,
) -> Option<AutoFix> {
    let spec = fix_spec(&finding.rule_id)?;
    if spec.needs_stdio && !context.has_stdio {
        return None;
    }

    let function_node = call.child_by_field_name("function")?;
    let name_node = free_function_name_node(function_node, source)?;
    if node_text(name_node, source)?.as_str() != spec.function {
        return None;
    }

    if inside_macro_definition(call) {
        return None;
    }

    if spec.discard_result
        && call.parent().map(|parent| parent.kind()) != Some("expression_statement")
    {
        return None;
    }

    let args = call_arguments(call);
    let arity_ok = spec
        .exact_args
        .map_or(args.len() >= 2, |required| args.len() == required);
    if !arity_ok {
        return None;
    }

    let dst = *args.first()?;
    let dst_text = auto_fix_destination(call, dst, source, context)?;

    let call_text = call.utf8_text(source).ok()?;
    let call_start = call.start_byte();
    let name_start = name_node.start_byte().checked_sub(call_start)?;
    let name_end = name_node.end_byte().checked_sub(call_start)?;
    if name_start > name_end || name_end > call_text.len() {
        return None;
    }

    let mut edits: Vec<(usize, usize, String)> =
        vec![(name_start, name_end, spec.replacement.to_string())];

    let dst_end = dst.end_byte().checked_sub(call_start)?;
    if dst_end > call_text.len() {
        return None;
    }
    edits.push((dst_end, dst_end, format!(", sizeof {dst_text}")));

    if matches!(finding.rule_id.as_str(), "unsafe-strcpy" | "unsafe-stpcpy") {
        let src = args.get(1)?;
        let src_start = src.start_byte().checked_sub(call_start)?;
        if src_start > call_text.len() {
            return None;
        }
        edits.push((src_start, src_start, "\"%s\", ".to_string()));
    }

    // Apply right-to-left so earlier byte offsets stay valid.
    edits.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| right.1.cmp(&left.1)));
    let mut replacement = call_text.to_string();
    for (start, end, text) in edits {
        if start > end || end > replacement.len() {
            return None;
        }
        replacement.replace_range(start..end, &text);
    }

    Some(AutoFix {
        start_byte: call_start,
        end_byte: call.end_byte(),
        replacement,
    })
}

/// The final identifier of a direct free-function callee.
///
/// Member calls, function-pointer expressions, templates, and arbitrary scope
/// chains are rejected. Unqualified names, `std::name`, and `::name` are kept.
fn free_function_name_node<'tree>(function: Node<'tree>, source: &[u8]) -> Option<Node<'tree>> {
    match function.kind() {
        "identifier" => Some(function),
        "qualified_identifier" => {
            let name = function.child_by_field_name("name")?;
            if name.kind() != "identifier" {
                return None;
            }
            match function.child_by_field_name("scope") {
                Some(scope) => (node_text(scope, source)?.as_str() == "std").then_some(name),
                None => node_text(function, source)?
                    .starts_with("::")
                    .then_some(name),
            }
        }
        _ => None,
    }
}

/// Whether `node` is part of a preprocessor macro definition.
fn inside_macro_definition(node: Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(
            parent.kind(),
            "preproc_def" | "preproc_function_def" | "preproc_arg"
        ) {
            return true;
        }
        current = parent.parent();
    }
    false
}

/// Return the destination text when an argument is a simple, resolved
/// fixed-size character array.
fn auto_fix_destination(
    call: Node<'_>,
    argument: Node<'_>,
    source: &[u8],
    context: &FileContext,
) -> Option<String> {
    match argument.kind() {
        "identifier" => {}
        "field_expression" => {
            let base = argument.child_by_field_name("argument")?;
            if !matches!(base.kind(), "identifier" | "this") {
                return None;
            }
            argument.child_by_field_name("field")?;
            field_operator(argument, source)?;
        }
        _ => return None,
    }

    let info = resolve_place(call, argument, source, context)?;
    if !info.char_like || info.elements.is_none() {
        return None;
    }

    compact_expression(argument, source)
}

/// A parsed `scanf` conversion that writes into a character buffer.
struct ScanfSpec {
    /// Bytes the destination must hold, including a terminating NUL for `%s`.
    required: usize,
}

/// Return the arguments of a call expression in source order.
fn call_arguments<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    let Some(list) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };

    let mut cursor = list.walk();
    list.named_children(&mut cursor).collect()
}

/// Return the text of an expression with all whitespace removed.
///
/// This makes `sizeof p->buf`, `sizeof(p->buf)`, and the destination argument
/// comparable without depending on formatting.
fn compact_expression(node: Node<'_>, source: &[u8]) -> Option<String> {
    let text = node_text(node, source)?;
    Some(
        text.chars()
            .filter(|character| !character.is_whitespace())
            .collect(),
    )
}

/// The object text written by a destination argument, ignoring `&` and
/// parentheses so it can be compared with a `sizeof` operand.
fn destination_text(argument: Node<'_>, source: &[u8]) -> Option<String> {
    let mut current = argument;
    loop {
        match current.kind() {
            "parenthesized_expression" => current = current.named_child(0)?,
            "pointer_expression" if pointer_operator(current, source).as_deref() == Some("&") => {
                current = current
                    .child_by_field_name("argument")
                    .or_else(|| current.named_child(0))?;
            }
            _ => break,
        }
    }
    compact_expression(current, source)
}

/// Resolve a destination argument to a visible array declaration.
///
/// Member expressions (`p->buf`, `req.name`, `this->buf`) resolve through the
/// declared type of their base when that type is defined in the same file.
fn resolve_place(
    call: Node<'_>,
    argument: Node<'_>,
    source: &[u8],
    context: &FileContext,
) -> Option<ArrayInfo> {
    let mut current = argument;
    loop {
        match current.kind() {
            "parenthesized_expression" => {
                current = current.named_child(0)?;
            }
            "pointer_expression" if pointer_operator(current, source).as_deref() == Some("&") => {
                // `&array` names the same destination object as `array`.
                current = current
                    .child_by_field_name("argument")
                    .or_else(|| current.named_child(0))?;
            }
            _ => break,
        }
    }

    match resolve_expr_type(call, current, source, context)? {
        VarType::Array(info) => Some(info),
        _ => None,
    }
}

/// Resolve the declared type of an expression when it is a simple identifier,
/// a `this` reference, or a single-level member access.
fn resolve_expr_type(
    call: Node<'_>,
    node: Node<'_>,
    source: &[u8],
    context: &FileContext,
) -> Option<VarType> {
    match node.kind() {
        "identifier" => {
            let name = node_text(node, source)?;
            visible_type(call, &name, source, context)
        }
        "parenthesized_expression" => {
            let inner = node.named_child(0)?;
            resolve_expr_type(call, inner, source, context)
        }
        "field_expression" => resolve_field_type(call, node, source, context),
        "this" => {
            let tag = enclosing_class_tag(call, source)?;
            Some(VarType::Struct { tag, pointer: true })
        }
        _ => None,
    }
}

/// Resolve a `base->field` or `base.field` expression through the base type.
fn resolve_field_type(
    call: Node<'_>,
    node: Node<'_>,
    source: &[u8],
    context: &FileContext,
) -> Option<VarType> {
    let argument = node.child_by_field_name("argument")?;
    let field = node
        .child_by_field_name("field")
        .and_then(|field| node_text(field, source))?;
    let operator = field_operator(node, source)?;

    let (tag, pointer) = match resolve_expr_type(call, argument, source, context)? {
        VarType::Struct { tag, pointer } => (tag, pointer),
        _ => return None,
    };

    // `->` requires a pointer base and `.` requires a value base. Reject the
    // other combination instead of guessing through an implicit conversion.
    let wants_pointer = operator == "->";
    if wants_pointer != pointer {
        return None;
    }

    context
        .structs
        .get(&tag)?
        .get(&field)
        .copied()
        .map(VarType::Array)
}

/// The `.` or `->` operator of a field expression.
fn field_operator(node: Node<'_>, source: &[u8]) -> Option<String> {
    if let Some(operator) = node
        .child_by_field_name("operator")
        .and_then(|operator| node_text(operator, source))
    {
        return Some(operator);
    }

    let text = compact_expression(node, source)?;
    if text.contains("->") {
        Some("->".to_string())
    } else if text.contains('.') {
        Some(".".to_string())
    } else {
        None
    }
}

/// The unary `&` or `*` operator of a pointer expression.
fn pointer_operator(node: Node<'_>, source: &[u8]) -> Option<String> {
    if let Some(operator) = node
        .child_by_field_name("operator")
        .and_then(|operator| node_text(operator, source))
    {
        return Some(operator);
    }

    let text = node_text(node, source)?;
    match text.trim_start().chars().next() {
        Some('&') => Some("&".to_string()),
        Some('*') => Some("*".to_string()),
        _ => None,
    }
}

/// The name of the nearest enclosing class or struct definition.
fn enclosing_class_tag(node: Node<'_>, source: &[u8]) -> Option<String> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(
            parent.kind(),
            "class_specifier" | "struct_specifier" | "union_specifier"
        ) {
            if let Some(name) = parent
                .child_by_field_name("name")
                .and_then(|name| node_text(name, source))
            {
                return Some(name);
            }
            if let Some(alias) = parent
                .parent()
                .filter(|grandparent| grandparent.kind() == "type_definition")
                .and_then(|grandparent| grandparent.child_by_field_name("declarator"))
                .and_then(|declarator| declarator_name(declarator, source))
            {
                return Some(anonymous_typedef_tag(&alias));
            }
        }
        current = parent.parent();
    }

    None
}

/// Find the declaration visible for `name` at `call`, respecting lexical blocks
/// and declaration order.
///
/// The lookup walks outward from the call and inspects only the direct
/// declarations of each enclosing block. Any nearer declaration of the same
/// name, even one this pass cannot type, shadows the ones outside it and
/// disables suppression.
fn visible_type(
    call: Node<'_>,
    name: &str,
    source: &[u8],
    context: &FileContext,
) -> Option<VarType> {
    let mut current = call;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "compound_statement" => {
                match block_lookup(parent, name, call.start_byte(), source, context) {
                    Some(Some(info)) => return Some(info),
                    Some(None) => return None,
                    None => {}
                }
            }
            "function_definition" => {
                return match parameter_lookup(parent, name, source, context) {
                    Some(Some(info)) => Some(info),
                    Some(None) => None,
                    None => context.globals.get(name),
                };
            }
            // Captures may copy or alias an object in ways this pass cannot
            // prove, so calls inside lambdas are never suppressed.
            "lambda_expression" => return None,
            _ => {}
        }
        current = parent;
    }

    context.globals.get(name)
}

/// Look up `name` in a block's direct declarations.
///
/// `None` means the block does not declare the name before the call.
/// `Some(Some(info))` is the resolved type and `Some(None)` is a declaration
/// this pass cannot type; both shadow outer scopes.
fn block_lookup(
    block: Node<'_>,
    name: &str,
    before_byte: usize,
    source: &[u8],
    context: &FileContext,
) -> Option<Option<VarType>> {
    let mut found = None;
    let mut cursor = block.walk();
    for child in block.named_children(&mut cursor) {
        if child.kind() != "declaration" || child.start_byte() >= before_byte {
            continue;
        }
        if let Some(result) = declaration_lookup(child, name, source, context) {
            // Later declarations are closer to the call and win.
            found = Some(result);
        }
    }

    found
}

/// Resolve `name` within a single declaration statement.
fn declaration_lookup(
    node: Node<'_>,
    name: &str,
    source: &[u8],
    context: &FileContext,
) -> Option<Option<VarType>> {
    let type_node = node.child_by_field_name("type")?;
    let char_like = is_char_type(&node_text(type_node, source).unwrap_or_default());
    let type_id = type_node.id();

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.id() == type_id || declarator_name(child, source).as_deref() != Some(name) {
            continue;
        }
        if let Some((declared, info)) = array_declaration(child, source, char_like) {
            if declared == name {
                return Some(Some(VarType::Array(info)));
            }
        }
        return Some(Some(declared_var_type(type_node, child, source, context)));
    }

    None
}

/// Resolve a function parameter that shadows `name`.
///
/// Array parameters decay to pointers, so they resolve to [`VarType::Other`]
/// and never justify an array-based suppression.
fn parameter_lookup(
    function: Node<'_>,
    name: &str,
    source: &[u8],
    context: &FileContext,
) -> Option<Option<VarType>> {
    let parameters = function
        .child_by_field_name("declarator")
        .and_then(|declarator| first_of_kind(declarator, "parameter_list"))?;

    let mut cursor = parameters.walk();
    for child in parameters.named_children(&mut cursor) {
        if child.kind() != "parameter_declaration" {
            continue;
        }
        let Some(declarator) = child.child_by_field_name("declarator") else {
            continue;
        };
        if declarator_name(declarator, source).as_deref() != Some(name) {
            continue;
        }
        if first_of_kind(declarator, "array_declarator").is_some() {
            return Some(Some(VarType::Other));
        }
        let Some(type_node) = child.child_by_field_name("type") else {
            return Some(None);
        };
        return Some(Some(declared_var_type(
            type_node, declarator, source, context,
        )));
    }

    None
}

/// Depth-first search for the first descendant of `kind`.
fn first_of_kind<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    if node.kind() == kind {
        return Some(node);
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(found) = first_of_kind(child, kind) {
            return Some(found);
        }
    }

    None
}

/// Extract the simple identifier a declarator introduces.
///
/// Returns `None` for declarators this pass cannot name, such as function
/// pointers; callers then treat the declaration as unknown rather than safe.
fn declarator_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    let mut current = node;
    if current.kind() == "init_declarator" {
        current = current.child_by_field_name("declarator")?;
    }

    loop {
        match current.kind() {
            "array_declarator"
            | "pointer_declarator"
            | "parenthesized_declarator"
            | "function_declarator" => {
                current = current
                    .child_by_field_name("declarator")
                    .or_else(|| current.named_child(0))?;
            }
            "identifier" | "field_identifier" | "type_identifier" => {
                return node_text(current, source);
            }
            _ => return None,
        }
    }
}

fn array_declaration(
    node: Node<'_>,
    source: &[u8],
    char_like: bool,
) -> Option<(String, ArrayInfo)> {
    let mut current = node;
    let mut string_initializer = None;

    if current.kind() == "init_declarator" {
        if let Some(value) = current.child_by_field_name("value") {
            string_initializer = string_literal_len(value, source).map(|len| len + 1);
        }
        current = current.child_by_field_name("declarator")?;
    }

    while current.kind() == "parenthesized_declarator" {
        current = current
            .child_by_field_name("declarator")
            .or_else(|| current.named_child(0))?;
    }

    if current.kind() != "array_declarator" {
        return None;
    }

    let name_node = current.child_by_field_name("declarator")?;
    if !matches!(name_node.kind(), "identifier" | "field_identifier") {
        return None;
    }
    let name = node_text(name_node, source)?;
    let elements = current
        .child_by_field_name("size")
        .and_then(|size| node_text(size, source))
        .and_then(|text| parse_count(&text))
        .or(string_initializer);

    Some((
        name,
        ArrayInfo {
            elements,
            char_like,
        },
    ))
}

fn is_char_type(text: &str) -> bool {
    let words: Vec<&str> = text
        .split_whitespace()
        .filter(|word| {
            !matches!(
                *word,
                "const" | "volatile" | "restrict" | "_Atomic" | "__restrict" | "__restrict__"
            )
        })
        .collect();

    matches!(
        words.as_slice(),
        ["char"] | ["signed", "char"] | ["unsigned", "char"]
    )
}

/// Byte length of a simple string literal, excluding the quotes.
///
/// Only single literals without escape sequences are accepted; everything else
/// (wide strings, concatenation, escapes) is treated as unknown.
fn string_literal_len(node: Node<'_>, source: &[u8]) -> Option<usize> {
    string_literal_contents(node, source).map(|text| text.len())
}

fn string_literal_contents(node: Node<'_>, source: &[u8]) -> Option<String> {
    if node.kind() != "string_literal" {
        return None;
    }

    let text = node_text(node, source)?;
    let inner = text.strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('"') || inner.contains('\\') {
        return None;
    }

    Some(inner.to_string())
}

/// Whether `text` is `sizeof name` or `sizeof(name)` for exactly `name`.
fn sizeof_operand_matches(text: &str, name: &str) -> bool {
    let Some(rest) = text.trim().strip_prefix("sizeof") else {
        return false;
    };
    let rest = rest.trim();
    let operand = if let Some(inner) = rest.strip_prefix('(') {
        match inner.strip_suffix(')') {
            Some(inner) => inner.trim(),
            None => return false,
        }
    } else {
        rest
    };

    let compact = |text: &str| -> String {
        text.chars()
            .filter(|character| !character.is_whitespace())
            .collect()
    };
    compact(operand) == compact(name)
}

/// Parse a small non-negative integer literal, allowing `u`/`l` suffixes.
fn parse_count(text: &str) -> Option<usize> {
    let trimmed = text.trim();
    let digits = trimmed.trim_end_matches(['u', 'U', 'l', 'L']);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }

    digits.parse().ok()
}

/// Parse scanf conversions that write into character buffers.
///
/// `None` means at least one conversion is unbounded or targets a non-string
/// type, which disables suppression for the whole call.
fn parse_scanf_specs(format: &str) -> Option<Vec<ScanfSpec>> {
    let bytes = format.as_bytes();
    let mut specs = Vec::new();
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] != b'%' {
            index += 1;
            continue;
        }

        index += 1;
        let conversion = *bytes.get(index)?;
        if conversion == b'%' {
            index += 1;
            continue;
        }
        if conversion == b'*' {
            return None;
        }

        let width_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        let width =
            (index > width_start).then(|| format[width_start..index].parse::<usize>().ok())?;

        let conversion = *bytes.get(index)?;
        index += 1;

        let required = match conversion {
            b's' => width?.checked_add(1)?,
            b'c' => width.unwrap_or(1),
            b'[' => {
                if bytes.get(index) == Some(&b'^') {
                    index += 1;
                }
                if bytes.get(index) == Some(&b']') {
                    index += 1;
                }
                while bytes.get(index).is_some_and(|byte| *byte != b']') {
                    index += 1;
                }
                if bytes.get(index) != Some(&b']') {
                    return None;
                }
                index += 1;
                width?.checked_add(1)?
            }
            _ => return None,
        };

        specs.push(ScanfSpec { required });
    }

    Some(specs)
}

fn callee_name(node: Node<'_>, source: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier" | "field_identifier" | "type_identifier" | "operator_name"
        | "destructor_name" => node_text(node, source),
        "field_expression" => node
            .child_by_field_name("field")
            .and_then(|field| node_text(field, source))
            .or_else(|| node_text(node, source)),
        "qualified_identifier" => node
            .child_by_field_name("name")
            .and_then(|name| node_text(name, source))
            .or_else(|| node_text(node, source)),
        "template_function" => node
            .child_by_field_name("name")
            .and_then(|name| node_text(name, source))
            .or_else(|| node_text(node, source)),
        "parenthesized_expression" => node
            .named_child(0)
            .and_then(|child| callee_name(child, source)),
        "pointer_expression" => node
            .child_by_field_name("argument")
            .or_else(|| node.named_child(0))
            .and_then(|child| callee_name(child, source)),
        _ => node_text(node, source),
    }
}

fn node_text(node: Node<'_>, source: &[u8]) -> Option<String> {
    node.utf8_text(source)
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

/// Convert a callee expression into the simple function name used by rules.
///
/// Examples: `std::strcpy` -> `strcpy`, `obj->strcpy` -> `strcpy`,
/// `(*strcpy)` -> `strcpy`.
pub fn normalize_function_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(|character: char| {
        character.is_whitespace() || matches!(character, '(' | ')' | '*' | '&')
    });
    let without_template = trimmed.split('<').next().unwrap_or(trimmed);
    let without_scope = without_template
        .rsplit("::")
        .next()
        .unwrap_or(without_template);
    let without_arrow = without_scope.rsplit("->").next().unwrap_or(without_scope);
    let without_dot = without_arrow.rsplit('.').next().unwrap_or(without_arrow);

    without_dot.trim().to_ascii_lowercase()
}

fn first_error<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    if node.is_error() || node.is_missing() {
        return Some(node);
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.has_error() || child.is_error() || child.is_missing() {
            if let Some(found) = first_error(child) {
                return Some(found);
            }
        }
    }

    None
}

fn resolve_language(language: Language, path: &Path, source: &[u8]) -> Language {
    let is_header = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.eq_ignore_ascii_case("h"))
        .unwrap_or(false);

    if language == Language::C && is_header && looks_like_cpp(source) {
        Language::Cpp
    } else {
        language
    }
}

fn strip_utf8_bom(source: &[u8]) -> &[u8] {
    const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

    if source.starts_with(UTF8_BOM) {
        &source[UTF8_BOM.len()..]
    } else {
        source
    }
}

fn is_utf16(source: &[u8]) -> bool {
    source.starts_with(&[0xFF, 0xFE]) || source.starts_with(&[0xFE, 0xFF])
}

fn looks_like_cpp(source: &[u8]) -> bool {
    const MARKERS: &[&str] = &[
        "class ",
        "namespace ",
        "template<",
        "template <",
        "std::",
        "public:",
        "private:",
        "protected:",
        "extern \"C++\"",
    ];

    let sample_length = source.len().min(64 * 1024);
    let sample = String::from_utf8_lossy(&source[..sample_length]);
    MARKERS.iter().any(|marker| sample.contains(marker))
}

fn truncate(text: &str, max_characters: usize) -> String {
    let mut result = String::new();

    for (index, character) in text.chars().enumerate() {
        if index == max_characters {
            result.push_str("...");
            break;
        }
        result.push(character);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_qualified_callees() {
        assert_eq!(normalize_function_name("std::strcpy"), "strcpy");
        assert_eq!(normalize_function_name("obj->strcpy"), "strcpy");
        assert_eq!(normalize_function_name("(*strcpy)"), "strcpy");
        assert_eq!(normalize_function_name("  strcat  "), "strcat");
    }

    #[test]
    fn finds_known_rules() {
        let rule = rule_for("strcpy").expect("strcpy rule");
        assert_eq!(rule.severity, Severity::Critical);
        assert_eq!(rule.cwe, "CWE-120");
        assert_eq!(rule.shim, Some("lp_strcpy"));
    }

    #[test]
    fn windows_ansi_and_wide_names_share_rules() {
        assert_eq!(rule_for("lstrcpyA").unwrap().id, "unsafe-lstrcpy");
        assert_eq!(rule_for("LSTRCPYW").unwrap().id, "unsafe-lstrcpy");
        assert_eq!(rule_for("wsprintfW").unwrap().id, "unsafe-wsprintf");
        assert_eq!(rule_for("wvsprintfA").unwrap().id, "unsafe-wvsprintf");
        assert!(rule_for("lstrcpyn").is_none());
        assert!(rule_for("myfuncA").is_none());
    }

    #[test]
    fn common_random_names_require_unqualified_calls() {
        let analysis = analyze_cpp_text(
            r#"
            void f() {
                Random(1);
                Rand(1);
                random();
                std::random(1);
                internal::random(1);
                obj.random();
                ptr->random();
                random<int>();
            }
            "#,
        );

        let findings: Vec<_> = analysis
            .findings
            .iter()
            .filter(|finding| finding.rule_id == "weak-random")
            .collect();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].function, "random");
        assert!(!analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "weak-rand"));
    }

    #[test]
    fn detects_variadic_scan_windows_and_randomness_rules() {
        let analysis = analyze_text(
            r#"
            void f(va_list args, const char *text) {
                vscanf("%s", args);
                vfscanf(stdin, "%s", args);
                vsscanf(text, "%s", args);
                lstrcpyA(dst, src);
                lstrcpyW(wdst, wsrc);
                lstrcatA(dst, src);
                wsprintfA(dst, "%s", src);
                wvsprintfA(dst, "%s", args);
                _tcscpy(dst, src);
                _tcscat(dst, src);
                _stprintf(dst, "%s", src);
                _vstprintf(dst, "%s", args);
                random();
                srandom(1);
                drand48();
            }
            "#,
        );

        assert_eq!(analysis.findings.len(), 15);
        for rule_id in [
            "unsafe-vscanf",
            "unsafe-vfscanf",
            "unsafe-vsscanf",
            "unsafe-lstrcpy",
            "unsafe-lstrcat",
            "unsafe-wsprintf",
            "unsafe-wvsprintf",
            "unsafe-tcscpy",
            "unsafe-tcscat",
            "unsafe-stprintf",
            "unsafe-vstprintf",
            "weak-random",
            "weak-srandom",
            "weak-drand48",
        ] {
            assert!(
                analysis
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == rule_id),
                "missing {rule_id}"
            );
        }
    }

    #[test]
    fn strips_utf8_bom_before_parsing() {
        let source = b"\xEF\xBB\xBFint main(void) { return 0; }";
        assert_eq!(strip_utf8_bom(source), b"int main(void) { return 0; }");
    }

    #[test]
    fn detects_utf16_sources() {
        assert!(is_utf16(&[0xFF, 0xFE, 0x00, 0x00]));
        assert!(is_utf16(&[0xFE, 0xFF, 0x00, 0x00]));
        assert!(!is_utf16(b"int main(void) { return 0; }"));
    }

    fn test_finding(rule_id: &str, function: &str, line: usize) -> Finding {
        Finding {
            path: PathBuf::from("demo.c"),
            line,
            column: 1,
            end_line: line,
            end_column: 1,
            start_byte: 0,
            end_byte: 0,
            function: function.to_string(),
            rule_id: rule_id.to_string(),
            severity: Severity::Critical,
            cwe: String::new(),
            message: String::new(),
            suggestion: String::new(),
            replacement: String::new(),
            shim: None,
            snippet: String::new(),
            call: String::new(),
            auto_fix: None,
        }
    }

    #[test]
    fn inline_ignore_next_line_can_target_a_rule() {
        let lines = [
            "// lp-ignore-next-line unsafe-strcpy",
            "strcpy(a, b);",
            "strcpy(c, d);",
        ];
        let mut findings = vec![
            test_finding("unsafe-strcpy", "strcpy", 2),
            test_finding("unsafe-strcpy", "strcpy", 3),
        ];

        assert_eq!(apply_inline_suppressions(&mut findings, &lines), 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 3);
    }

    #[test]
    fn inline_ignore_file_removes_everything() {
        let lines = ["/* lp-ignore-file */", "strcpy(a, b);"];
        let mut findings = vec![test_finding("unsafe-strcpy", "strcpy", 2)];

        assert_eq!(apply_inline_suppressions(&mut findings, &lines), 1);
        assert!(findings.is_empty());
    }

    #[test]
    fn inline_ignore_requires_a_comment() {
        let lines = ["const char *s = \"lp-ignore-file\";", "strcpy(a, b);"];
        let mut findings = vec![test_finding("unsafe-strcpy", "strcpy", 2)];

        assert_eq!(apply_inline_suppressions(&mut findings, &lines), 0);
        assert_eq!(findings.len(), 1);
    }

    fn analyze_text(source: &str) -> SourceAnalysis {
        let mut parser = Parser::new();
        analyze_source(
            Path::new("demo.c"),
            Language::C,
            source.as_bytes(),
            AnalyzeOptions {
                context_aware: true,
                keep_suppressed_context: true,
                jobs: 1,
            },
            &mut parser,
        )
    }

    fn analyze_cpp_text(source: &str) -> SourceAnalysis {
        let mut parser = Parser::new();
        analyze_source(
            Path::new("demo.cpp"),
            Language::Cpp,
            source.as_bytes(),
            AnalyzeOptions {
                context_aware: true,
                keep_suppressed_context: true,
                jobs: 1,
            },
            &mut parser,
        )
    }

    #[test]
    fn suppresses_strcpy_with_literal_that_fits() {
        let analysis = analyze_text(r#"void f(void) { char b[8]; strcpy(b, "abc"); }"#);

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
        assert_eq!(analysis.suppressed_context_findings.len(), 1);
    }

    #[test]
    fn keeps_strcpy_with_unbounded_source() {
        let analysis = analyze_text(r#"void f(const char *s) { char b[8]; strcpy(b, s); }"#);

        assert_eq!(analysis.findings.len(), 1);
        assert_eq!(analysis.suppressed_context, 0);
    }

    #[test]
    fn keeps_strcpy_when_literal_does_not_fit() {
        let analysis = analyze_text(r#"void f(void) { char b[4]; strcpy(b, "abcdef"); }"#);

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn keeps_strcpy_into_a_pointer_destination() {
        let analysis = analyze_text(r#"void f(char *d) { char b[8]; strcpy(d, "abc"); }"#);

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn suppresses_memcpy_using_sizeof_destination() {
        let analysis = analyze_text(r#"void f(char *s) { char b[16]; memcpy(b, s, sizeof b); }"#);

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn suppresses_memcpy_using_sizeof_with_parentheses() {
        let analysis = analyze_text(r#"void f(char *s) { char b[16]; memcpy(b, s, sizeof(b)); }"#);

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn keeps_memcpy_with_wrong_size() {
        let analysis = analyze_text(r#"void f(char *s) { char b[16]; memcpy(b, s, 32); }"#);

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn suppresses_strncpy_with_literal_within_capacity() {
        let analysis = analyze_text(r#"void f(void) { char b[16]; strncpy(b, "abc", sizeof b); }"#);

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn keeps_strncpy_when_literal_does_not_fit() {
        let analysis =
            analyze_text(r#"void f(void) { char b[4]; strncpy(b, "abcdef", sizeof b); }"#);

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn suppresses_width_bounded_scanf() {
        let analysis = analyze_text(r#"void f(void) { char b[8]; scanf("%4s", b); }"#);

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn keeps_scanf_without_a_width() {
        let analysis = analyze_text(r#"void f(void) { char b[8]; scanf("%s", b); }"#);

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn keeps_scanf_when_the_buffer_is_too_small() {
        let analysis = analyze_text(r#"void f(void) { char b[4]; scanf("%4s", b); }"#);

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn keeps_scanf_with_a_numeric_conversion() {
        let analysis =
            analyze_text(r#"void f(void) { char b[8]; int n; scanf("%4s %d", b, &n); }"#);

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn scopes_do_not_leak_between_functions() {
        let analysis = analyze_text(
            r#"
            void a(void) { char big[64]; strcpy(big, "ok"); }
            void b(void) { strcpy(big, "ok"); }
            "#,
        );

        assert_eq!(analysis.findings.len(), 1);
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn file_scope_arrays_are_visible_inside_functions() {
        let analysis = analyze_text(r#"char global[32]; void f(void) { strcpy(global, "abc"); }"#);

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn local_arrays_shadow_file_scope_arrays() {
        let analysis = analyze_text(
            r#"char global[64]; void f(void) { char global[2]; strcpy(global, "abcdef"); }"#,
        );

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn inner_block_arrays_do_not_leak_outward() {
        let analysis = analyze_text(
            r#"
            void f(char *b) {
                {
                    char b[64];
                    strcpy(b, "abc");
                }
                strcpy(b, "x");
            }
            "#,
        );

        assert_eq!(analysis.findings.len(), 1);
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn resolves_member_arrays_through_parameters() {
        let analysis = analyze_text(
            r#"struct s { char buf[16]; };
               void f(struct s *p) { strcpy(p->buf, "short"); }"#,
        );

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn resolves_member_arrays_through_values_and_globals() {
        let analysis = analyze_text(
            r#"struct s { char buf[16]; };
               struct s global;
               void f(void) { strcpy(global.buf, "short"); }"#,
        );

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn resolves_typedef_and_anonymous_struct_members() {
        let analysis = analyze_text(
            r#"typedef struct { char host[256]; } config_t;
               void f(config_t *cfg) { strcpy(cfg->host, "localhost"); }"#,
        );

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn resolves_memcpy_member_sizeof() {
        let analysis = analyze_text(
            r#"struct s { char buf[16]; };
               void f(struct s *p, char *src) { memcpy(p->buf, src, sizeof(p->buf)); }"#,
        );

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn resolves_memcpy_member_address_sizeof() {
        let analysis = analyze_text(
            r#"struct s { char buf[16]; };
               void f(struct s *p, char *src) { memcpy(&p->buf, src, sizeof p->buf); }"#,
        );

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn resolves_scanf_into_member_arrays() {
        let analysis = analyze_text(
            r#"struct s { char name[8]; };
               void f(struct s *p) { scanf("%4s", p->name); }"#,
        );

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn resolves_union_member_arrays() {
        let analysis = analyze_text(
            r#"union u { char buf[16]; int code; };
               void f(union u *p) { strcpy(p->buf, "short"); }"#,
        );

        assert!(analysis.findings.is_empty());
        assert_eq!(analysis.suppressed_context, 1);
    }

    #[test]
    fn keeps_member_calls_when_the_literal_does_not_fit() {
        let analysis = analyze_text(
            r#"struct s { char buf[4]; };
               void f(struct s *p) { strcpy(p->buf, "abcdef"); }"#,
        );

        assert_eq!(analysis.findings.len(), 1);
        assert_eq!(analysis.suppressed_context, 0);
    }

    #[test]
    fn keeps_member_calls_without_a_same_file_definition() {
        // The struct is only forward-declared, so its fields are unknown.
        let analysis = analyze_text(
            r#"struct s;
               void f(struct s *p) { strcpy(p->buf, "short"); }"#,
        );

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn keeps_member_calls_when_the_field_is_not_an_array() {
        let analysis = analyze_text(
            r#"struct s { char *buf; };
               void f(struct s *p) { strcpy(p->buf, "short"); }"#,
        );

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn keeps_member_calls_with_the_wrong_access_operator() {
        // `p` is a value but is accessed with `->`; do not guess.
        let analysis = analyze_text(
            r#"struct s { char buf[16]; };
               void f(struct s p) { strcpy(p->buf, "short"); }"#,
        );

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn keeps_member_calls_with_unknown_sizes() {
        let analysis = analyze_text(
            r#"struct s { char buf[SIZE]; };
               void f(struct s *p) { strcpy(p->buf, "short"); }"#,
        );

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn poisons_conflicting_struct_definitions() {
        let analysis = analyze_text(
            r#"
            void a(void) {
                struct s { char buf[16]; };
                struct s *p;
                strcpy(p->buf, "short");
            }
            void b(void) { struct s { char buf[2]; }; }
            "#,
        );

        // Conflicting definitions disable suppression instead of picking one.
        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn keeps_member_calls_through_casts_and_nested_chains() {
        let analysis = analyze_text(
            r#"struct inner { char buf[16]; };
               struct outer { struct inner in; };
               void f(struct outer *o, void *raw) {
                   strcpy(((struct inner *)raw)->buf, "short");
                   strcpy(o->in.buf, "short");
               }"#,
        );

        assert_eq!(analysis.findings.len(), 2);
    }

    #[test]
    fn shadows_struct_parameters_with_inner_pointer_declarations() {
        let analysis = analyze_text(
            r#"struct s { char buf[16]; };
               void f(struct s *p) {
                   {
                       char *p;
                       strcpy(p->buf, "short");
                   }
               }"#,
        );

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn pointer_parameters_shadow_file_scope_arrays() {
        let analysis = analyze_text(r#"char b[64]; void f(char *b) { strcpy(b, "x"); }"#);

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn array_parameters_decay_and_are_not_treated_as_arrays() {
        let analysis =
            analyze_text(r#"char b[64]; void f(char b[8]) { strcpy(b, "abcdefghij"); }"#);

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn inner_pointer_declarations_shadow_outer_arrays() {
        let analysis = analyze_text(
            r#"
            void f(char *p) {
                char b[64];
                {
                    char *b = p;
                    strcpy(b, "x");
                }
            }
            "#,
        );

        assert_eq!(analysis.findings.len(), 1);
    }

    #[test]
    fn skips_findings_in_if_zero_branches() {
        let analysis = analyze_text(
            r#"
            void f(void) {
            #if 0
                char b[4];
                strcpy(b, s);
            #else
                char c[4];
                strcpy(c, s);
            #endif
            }
            "#,
        );

        assert_eq!(analysis.findings.len(), 1);
        assert_eq!(analysis.findings[0].call, "strcpy(c, s)");
    }

    #[test]
    fn skips_alternatives_of_if_one() {
        let analysis = analyze_text(
            r#"
            void f(void) {
            #if 1
                char b[4];
                strcpy(b, s);
            #else
                char c[4];
                strcpy(c, s);
            #endif
            }
            "#,
        );

        assert_eq!(analysis.findings.len(), 1);
        assert_eq!(analysis.findings[0].call, "strcpy(b, s)");
    }

    #[test]
    fn keeps_both_branches_for_unknown_conditions() {
        let analysis = analyze_text(
            r#"
            void f(void) {
            #ifdef FEATURE
                char b[4];
                strcpy(b, s);
            #else
                char c[4];
                strcpy(c, s);
            #endif
            }
            "#,
        );

        assert_eq!(analysis.findings.len(), 2);
    }

    #[test]
    fn malformed_input_does_not_panic() {
        for source in [
            "",
            "void f(void) {",
            "strcpy(",
            "char b[",
            "#if 0\nstrcpy(a, b);\n#endif\n",
            "void f(void) { char b[] = \"abc\"; strcpy(b, \"abcdef\"); }",
        ] {
            let analysis = analyze_text(source);
            let _ = analysis.findings.len();
        }
    }

    #[test]
    fn parallel_and_sequential_analysis_match() {
        let build_scan = || ScanResult {
            root: PathBuf::from("examples/vulnerable"),
            files: vec![
                SourceFile {
                    path: PathBuf::from("examples/vulnerable/demo.c"),
                    language: Language::C,
                    bytes: 0,
                },
                SourceFile {
                    path: PathBuf::from("examples/vulnerable/demo.cpp"),
                    language: Language::Cpp,
                    bytes: 0,
                },
                SourceFile {
                    path: PathBuf::from("examples/vulnerable/legacy.h"),
                    language: Language::C,
                    bytes: 0,
                },
            ],
            skipped: Vec::new(),
            total_bytes: 0,
        };

        let sequential = analyze(
            build_scan(),
            AnalyzeOptions {
                jobs: 1,
                ..Default::default()
            },
        )
        .expect("sequential analysis");
        let parallel = analyze(
            build_scan(),
            AnalyzeOptions {
                jobs: 4,
                ..Default::default()
            },
        )
        .expect("parallel analysis");

        assert_eq!(
            serde_json::to_string(&sequential.findings).unwrap(),
            serde_json::to_string(&parallel.findings).unwrap()
        );
        assert_eq!(sequential.suppressed_context, parallel.suppressed_context);
        assert_eq!(
            sequential
                .files
                .iter()
                .map(|file| (&file.path, file.findings))
                .collect::<Vec<_>>(),
            parallel
                .files
                .iter()
                .map(|file| (&file.path, file.findings))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn resolves_explicit_this_member_arrays_only() {
        let analysis = analyze_cpp_text(
            r#"class box {
               public:
                   char buf[16];
                   void set() {
                       strcpy(buf, "short");
                       strcpy(this->buf, "tiny");
                   }
               };"#,
        );

        // Implicit member access is not resolved; explicit `this->` is.
        assert_eq!(analysis.findings.len(), 1);
        assert_eq!(analysis.suppressed_context, 1);
    }

    fn fix_text(analysis: &SourceAnalysis, index: usize) -> Option<&str> {
        analysis.findings[index]
            .auto_fix
            .as_ref()
            .map(|fix| fix.replacement.as_str())
    }

    #[test]
    fn auto_fix_rewrites_sprintf_and_vsprintf() {
        let analysis = analyze_text(
            r#"#include <stdio.h>
               #include <stdarg.h>
               void f(va_list ap) {
                   char buf[16];
                   sprintf(buf, "%d", 1);
                   vsprintf(buf, "%s", ap);
               }"#,
        );

        assert_eq!(analysis.findings.len(), 2);
        assert_eq!(
            fix_text(&analysis, 0),
            Some(r#"snprintf(buf, sizeof buf, "%d", 1)"#)
        );
        assert_eq!(
            fix_text(&analysis, 1),
            Some(r#"vsnprintf(buf, sizeof buf, "%s", ap)"#)
        );
    }

    #[test]
    fn auto_fix_rewrites_strcpy_and_stpcpy() {
        let analysis = analyze_text(
            r#"#include <stdio.h>
               void f(const char *s) {
                   char buf[16];
                   strcpy(buf, s);
                   stpcpy(buf, s);
               }"#,
        );

        assert_eq!(analysis.findings.len(), 2);
        assert_eq!(
            fix_text(&analysis, 0),
            Some(r#"snprintf(buf, sizeof buf, "%s", s)"#)
        );
        assert_eq!(
            fix_text(&analysis, 1),
            Some(r#"snprintf(buf, sizeof buf, "%s", s)"#)
        );
    }

    #[test]
    fn auto_fix_rewrites_member_destination_and_getwd() {
        let analysis = analyze_text(
            r#"#include <stdio.h>
               #include <unistd.h>
               struct s { char host[32]; };
               void f(struct s *p, const char *src) {
                   strcpy(p->host, src);
                   getwd(p->host);
               }"#,
        );

        assert_eq!(analysis.findings.len(), 2);
        assert_eq!(
            fix_text(&analysis, 0),
            Some(r#"snprintf(p->host, sizeof p->host, "%s", src)"#)
        );
        assert_eq!(
            fix_text(&analysis, 1),
            Some("getcwd(p->host, sizeof p->host)")
        );
    }

    #[test]
    fn auto_fix_preserves_std_qualification() {
        let analysis = analyze_cpp_text(
            r#"#include <cstdio>
               void f(const char *s) {
                   char buf[16];
                   std::sprintf(buf, "%s", s);
               }"#,
        );

        assert_eq!(analysis.findings.len(), 1);
        assert_eq!(
            fix_text(&analysis, 0),
            Some(r#"std::snprintf(buf, sizeof buf, "%s", s)"#)
        );
    }

    #[test]
    fn auto_fix_skips_used_results() {
        let analysis = analyze_text(
            r#"#include <stdio.h>
               void f(const char *s) {
                   char buf[16];
                   int n = sprintf(buf, "%d", 1);
                   char *p = strcpy(buf, s);
                   if (sprintf(buf, "%s", s)) {}
                   (void)n;
               }"#,
        );

        assert_eq!(analysis.findings.len(), 3);
        assert!(analysis
            .findings
            .iter()
            .all(|finding| finding.auto_fix.is_none()));
    }

    #[test]
    fn auto_fix_requires_stdio_include() {
        let analysis = analyze_text(
            r#"void f(const char *s) {
                   char buf[16];
                   strcpy(buf, s);
                   sprintf(buf, "%s", s);
                   getwd(buf);
               }"#,
        );

        assert_eq!(analysis.findings.len(), 3);
        assert!(fix_text(&analysis, 0).is_none());
        assert!(fix_text(&analysis, 1).is_none());
        // getwd does not introduce a stdio call.
        assert_eq!(fix_text(&analysis, 2), Some("getcwd(buf, sizeof buf)"));
    }

    #[test]
    fn auto_fix_skips_pointer_and_unknown_size_destinations() {
        let analysis = analyze_text(
            r#"#include <stdio.h>
               #define SIZE 16
               struct s { char macro[SIZE]; };
               void f(char *ptr, struct s *p, const char *src) {
                   strcpy(ptr, src);
                   strcpy(p->macro, src);
               }"#,
        );

        assert_eq!(analysis.findings.len(), 2);
        assert!(analysis
            .findings
            .iter()
            .all(|finding| finding.auto_fix.is_none()));
    }

    #[test]
    fn auto_fix_skips_member_calls_and_other_rules() {
        let analysis = analyze_cpp_text(
            r#"#include <cstdio>
               struct box {
                   char buf[16];
                   void set(const char *s) {
                       this->sprintf(buf, "%s", s);
                       strcat(buf, s);
                       gets(buf);
                   }
               };"#,
        );

        assert!(analysis.findings.len() >= 3);
        assert!(analysis
            .findings
            .iter()
            .all(|finding| finding.auto_fix.is_none()));
    }

    #[test]
    fn auto_fix_skips_files_with_parse_errors() {
        let analysis = analyze_text(
            r#"#include <stdio.h>
               void f(const char *s) {
                   char buf[16];
                   strcpy(buf, s);
               "#,
        );

        assert!(!analysis.findings.is_empty());
        assert!(analysis
            .findings
            .iter()
            .all(|finding| finding.auto_fix.is_none()));
    }
}
