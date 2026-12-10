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

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser};

use crate::scanner::{Language, ScanResult, SkippedFile};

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

pub fn rule_for(function: &str) -> Option<&'static Rule> {
    RULES
        .iter()
        .find(|rule| rule.function.eq_ignore_ascii_case(function))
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
}

#[derive(Debug, Clone, Copy)]
pub struct AnalyzeOptions {
    pub context_aware: bool,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            context_aware: true,
        }
    }
}

pub fn analyze(scan: ScanResult, options: AnalyzeOptions) -> Result<AnalysisReport> {
    let started = Instant::now();
    let mut file_reports = Vec::new();
    let mut findings = Vec::new();
    let mut diagnostics = Vec::new();
    let mut bytes_scanned = 0u64;
    let mut suppressed_inline = 0usize;
    let mut suppressed_context = 0usize;

    for source_file in &scan.files {
        let bytes = match fs::read(&source_file.path) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(Diagnostic {
                    path: source_file.path.clone(),
                    line: None,
                    column: None,
                    message: format!("failed to read file: {error}"),
                });
                continue;
            }
        };

        if is_utf16(&bytes) {
            diagnostics.push(Diagnostic {
                path: source_file.path.clone(),
                line: None,
                column: None,
                message: "UTF-16 source files are not supported; convert the file to UTF-8"
                    .to_string(),
            });
            continue;
        }

        bytes_scanned += bytes.len() as u64;
        let source = strip_utf8_bom(&bytes);
        let language = resolve_language(source_file.language, &source_file.path, source);
        let analysis = analyze_source(&source_file.path, language, source, options);

        suppressed_inline += analysis.suppressed_inline;
        suppressed_context += analysis.suppressed_context;
        diagnostics.extend(analysis.diagnostics);

        file_reports.push(FileReport {
            path: source_file.path.clone(),
            language,
            bytes: bytes.len() as u64,
            findings: analysis.findings.len(),
            has_parse_errors: analysis.has_parse_errors,
        });
        findings.extend(analysis.findings);
    }

    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| left.column.cmp(&right.column))
            .then_with(|| left.severity.cmp(&right.severity))
    });

    let stats = Stats::from_findings(
        &findings,
        file_reports.len(),
        scan.skipped.len(),
        bytes_scanned,
    );

    Ok(AnalysisReport {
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
    })
}

fn analyze_source(
    path: &Path,
    language: Language,
    source: &[u8],
    options: AnalyzeOptions,
) -> SourceAnalysis {
    let mut diagnostics = Vec::new();
    let mut parser = Parser::new();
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
    let mut stack = vec![root];

    while let Some(node) = stack.pop() {
        if node.kind() == "call_expression" {
            if let Some(finding) = check_call(node, path, source, &lines) {
                if options.context_aware && is_statically_safe(node, source, &finding.function) {
                    suppressed_context += 1;
                } else {
                    findings.push(finding);
                }
            }
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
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
    }
}

fn check_call(node: Node<'_>, path: &Path, source: &[u8], lines: &[&str]) -> Option<Finding> {
    let function_node = node.child_by_field_name("function")?;
    let raw_name = callee_name(function_node, source)?;
    let normalized = normalize_function_name(&raw_name);
    let rule = rule_for(&normalized)?;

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

/// Conservative context check used to drop findings that are provably safe.
///
/// This is filled in by the context-aware analysis pass; returning `false`
/// keeps the finding.
fn is_statically_safe(_node: Node<'_>, _source: &[u8], _function: &str) -> bool {
    false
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
}
