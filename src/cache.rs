// SPDX-License-Identifier: MPL-2.0

//! Persistent per-file analysis cache.
//!
//! The cache stores raw analysis outcomes keyed by file path and content hash.
//! Report filters (configuration, severity, baseline, diff, and fixes) run
//! after loading cached outcomes, so one cache entry can serve any combination
//! of filters. A cache file from a different tool version or schema is ignored.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::analyzer::{AutoFix, ContextSuppression, Diagnostic, FileOutcome, FileReport, Finding};
use crate::scanner::Language;

const CACHE_FILE_NAME: &str = "cache.json";
const CACHE_SCHEMA: u32 = 1;
const CACHE_TOOL: &str = "legacy-polisher";

/// In-memory view of the persistent cache for one scan invocation.
pub struct Cache {
    dir: PathBuf,
    entries: BTreeMap<String, CacheEntry>,
    dirty: bool,
}

impl Cache {
    /// Load a cache directory. Missing, corrupt, or version-mismatched files
    /// are treated as an empty cache so they can never affect scan results.
    pub fn load(dir: &Path) -> Self {
        let mut cache = Self {
            dir: dir.to_path_buf(),
            entries: BTreeMap::new(),
            dirty: false,
        };

        let Ok(text) = fs::read_to_string(cache.path()) else {
            return cache;
        };

        match serde_json::from_str::<CacheFile>(&text) {
            Ok(file)
                if file.tool == CACHE_TOOL
                    && file.version == env!("CARGO_PKG_VERSION")
                    && file.schema == CACHE_SCHEMA =>
            {
                cache.entries = file.entries;
            }
            _ => {
                // Replace an incompatible file on the next save.
                cache.dirty = true;
            }
        }

        cache
    }

    /// Return a cached outcome when the file content and analysis options match.
    pub fn lookup(
        &self,
        path: &Path,
        content_hash: &str,
        source_language: Language,
        context_aware: bool,
    ) -> Option<FileOutcome> {
        let entry = self.entries.get(&path_key(path))?;
        if entry.content_hash != content_hash
            || entry.source_language != source_language
            || entry.context_aware != context_aware
        {
            return None;
        }

        let mut outcome = FileOutcome {
            file: entry.file.clone(),
            findings: entry
                .findings
                .iter()
                .cloned()
                .map(CachedFinding::into_finding)
                .collect(),
            diagnostics: entry.diagnostics.clone(),
            suppressed_inline: entry.suppressed_inline,
            suppressed_context: entry.suppressed_context,
            suppressed_context_findings: entry.suppressed_context_findings.clone(),
            bytes_scanned: entry.bytes_scanned,
        };
        // Reuse an entry even when the same file is addressed by another path
        // spelling (for example, relative in one run and absolute in another).
        let current_path = path.to_path_buf();
        if let Some(file) = &mut outcome.file {
            file.path = current_path.clone();
        }
        for finding in &mut outcome.findings {
            finding.path = current_path.clone();
        }
        for diagnostic in &mut outcome.diagnostics {
            diagnostic.path = current_path.clone();
        }
        for suppression in &mut outcome.suppressed_context_findings {
            suppression.finding.path = current_path.clone();
        }
        Some(outcome)
    }

    /// Store an analyzed outcome, replacing stale data for the same path.
    pub fn insert(
        &mut self,
        path: &Path,
        content_hash: String,
        source_language: Language,
        context_aware: bool,
        outcome: &FileOutcome,
    ) {
        let key = path_key(path);
        let unchanged = self.entries.get(&key).is_some_and(|entry| {
            entry.content_hash == content_hash
                && entry.source_language == source_language
                && entry.context_aware == context_aware
        });
        if unchanged {
            return;
        }

        self.entries.insert(
            key,
            CacheEntry {
                content_hash,
                source_language,
                context_aware,
                file: outcome.file.clone(),
                findings: outcome
                    .findings
                    .iter()
                    .map(CachedFinding::from_finding)
                    .collect(),
                diagnostics: outcome.diagnostics.clone(),
                suppressed_inline: outcome.suppressed_inline,
                suppressed_context: outcome.suppressed_context,
                suppressed_context_findings: outcome.suppressed_context_findings.clone(),
                bytes_scanned: outcome.bytes_scanned,
            },
        );
        self.dirty = true;
    }

    /// Persist the cache when entries changed. A clean cache is not rewritten.
    pub fn save(&self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }

        fs::create_dir_all(&self.dir)
            .with_context(|| format!("failed to create cache directory {}", self.dir.display()))?;

        let file = CacheFileRef {
            tool: CACHE_TOOL,
            version: env!("CARGO_PKG_VERSION"),
            schema: CACHE_SCHEMA,
            entries: &self.entries,
        };
        let mut data = serde_json::to_vec(&file).context("failed to serialize cache")?;
        data.push(b'\n');

        fs::write(self.path(), data)
            .with_context(|| format!("failed to write cache {}", self.path().display()))
    }

    fn path(&self) -> PathBuf {
        self.dir.join(CACHE_FILE_NAME)
    }
}

fn path_key(path: &Path) -> String {
    fs::canonicalize(path)
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// Stable content fingerprint used to detect changed source files.
///
/// This is a 128-bit FNV-1a hash of the length and raw file bytes. It only
/// guards cache reuse; the cache is local and disposable.
pub fn content_hash(bytes: &[u8]) -> String {
    const OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

    let mut hash = OFFSET_BASIS;
    for byte in (bytes.len() as u64).to_le_bytes() {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    for byte in bytes {
        hash ^= u128::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }

    format!("{hash:032x}")
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheFile {
    tool: String,
    version: String,
    schema: u32,
    entries: BTreeMap<String, CacheEntry>,
}

#[derive(Serialize)]
struct CacheFileRef<'a> {
    tool: &'static str,
    version: &'static str,
    schema: u32,
    entries: &'a BTreeMap<String, CacheEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEntry {
    content_hash: String,
    source_language: Language,
    context_aware: bool,
    file: Option<FileReport>,
    findings: Vec<CachedFinding>,
    diagnostics: Vec<Diagnostic>,
    suppressed_inline: usize,
    suppressed_context: usize,
    suppressed_context_findings: Vec<ContextSuppression>,
    bytes_scanned: u64,
}

/// Cache wrapper that preserves `Finding.auto_fix`, which reports omit.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedFinding {
    #[serde(flatten)]
    finding: Finding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_fix: Option<AutoFix>,
}

impl CachedFinding {
    fn from_finding(finding: &Finding) -> Self {
        let auto_fix = finding.auto_fix.clone();
        let mut plain = finding.clone();
        plain.auto_fix = None;
        Self {
            finding: plain,
            auto_fix,
        }
    }

    fn into_finding(self) -> Finding {
        let mut finding = self.finding;
        finding.auto_fix = self.auto_fix;
        finding
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_content_and_length() {
        let first = content_hash(b"int main(void) { return 0; }");
        let same = content_hash(b"int main(void) { return 0; }");
        let different = content_hash(b"int main(void) { return 1; }");
        let empty = content_hash(b"");
        let zero = content_hash(&[0]);

        assert_eq!(first, same);
        assert_ne!(first, different);
        assert_ne!(empty, zero);
        assert_eq!(first.len(), 32);
        assert!(first.chars().all(|character| character.is_ascii_hexdigit()));
    }

    #[test]
    fn rejects_wrong_schema_and_corrupt_files() {
        let dir = std::env::temp_dir().join(format!(
            "legacy-polisher-cache-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        fs::write(
            dir.join(CACHE_FILE_NAME),
            r#"{"tool":"legacy-polisher","version":"0.0.0","schema":1,"entries":{}}"#,
        )
        .expect("write wrong version");
        let cache = Cache::load(&dir);
        assert!(cache.entries.is_empty());
        assert!(cache.dirty);

        fs::write(dir.join(CACHE_FILE_NAME), "not json").expect("write corrupt");
        let cache = Cache::load(&dir);
        assert!(cache.entries.is_empty());
        assert!(cache.dirty);

        let _ = fs::remove_dir_all(dir);
    }
}
