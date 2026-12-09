// SPDX-License-Identifier: MPL-2.0

//! Source discovery for C and C++ projects.
//!
//! The scanner is intentionally independent from the parser: it only walks the
//! filesystem, filters files, and records metadata. The analyzer decides how to
//! parse each file.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use walkdir::{DirEntry, WalkDir};

/// Extensions understood by the built-in C/C++ analyzer.
pub const DEFAULT_EXTENSIONS: &[&str] = &[
    "c", "h", "cc", "cpp", "cxx", "c++", "hh", "hpp", "hxx", "h++", "ipp", "inl",
];

/// Directories that are almost never part of the source tree being audited.
const DEFAULT_EXCLUDES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    "build",
    "dist",
    "out",
    ".cache",
    "vendor",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    C,
    Cpp,
}

impl Language {
    pub fn label(self) -> &'static str {
        match self {
            Language::C => "C",
            Language::Cpp => "C++",
        }
    }

    pub fn from_extension(extension: &str) -> Option<Self> {
        match extension.to_ascii_lowercase().as_str() {
            "c" | "h" => Some(Language::C),
            "cc" | "cpp" | "cxx" | "c++" | "hh" | "hpp" | "hxx" | "h++" | "ipp" | "inl" => {
                Some(Language::Cpp)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub root: PathBuf,
    pub extensions: Vec<String>,
    pub excludes: Vec<String>,
    pub use_default_excludes: bool,
    pub include_hidden: bool,
    pub follow_links: bool,
    pub max_file_size: u64,
    pub max_depth: Option<usize>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            extensions: normalize_extensions(&[]),
            excludes: Vec::new(),
            use_default_excludes: true,
            include_hidden: false,
            follow_links: false,
            max_file_size: 2 * 1024 * 1024,
            max_depth: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceFile {
    pub path: PathBuf,
    pub language: Language,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkippedFile {
    pub path: PathBuf,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub root: PathBuf,
    pub files: Vec<SourceFile>,
    pub skipped: Vec<SkippedFile>,
    pub total_bytes: u64,
}

/// Normalize user-provided extensions (with or without a leading dot).
/// An empty input selects the built-in C/C++ extension set.
pub fn normalize_extensions(input: &[String]) -> Vec<String> {
    if input.is_empty() {
        return DEFAULT_EXTENSIONS
            .iter()
            .map(|ext| (*ext).to_string())
            .collect();
    }

    let mut extensions: Vec<String> = input
        .iter()
        .map(|ext| ext.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|ext| !ext.is_empty())
        .collect();
    extensions.sort();
    extensions.dedup();
    extensions
}

pub fn scan(options: &ScanOptions) -> Result<ScanResult> {
    let root = &options.root;

    if !root.exists() {
        bail!("path does not exist: {}", root.display());
    }

    if root.is_file() {
        return scan_single_file(root, options);
    }

    if !root.is_dir() {
        bail!(
            "path is neither a regular file nor a directory: {}",
            root.display()
        );
    }

    let mut files = Vec::new();
    let mut skipped = Vec::new();

    let walker = WalkDir::new(root)
        .follow_links(options.follow_links)
        .max_depth(options.max_depth.unwrap_or(usize::MAX))
        .into_iter()
        .filter_entry(|entry| keep_entry(entry, options));

    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                skipped.push(SkippedFile {
                    path: error
                        .path()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| root.clone()),
                    reason: format!("walk error: {error}"),
                });
                continue;
            }
        };

        if !entry.file_type().is_file() {
            continue;
        }

        let path = entry.path();
        let Some(extension) = path.extension().and_then(OsStr::to_str) else {
            continue;
        };
        let extension = extension.to_ascii_lowercase();

        let Some(language) = Language::from_extension(&extension) else {
            continue;
        };
        if !options.extensions.iter().any(|item| item == &extension) {
            continue;
        }

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                skipped.push(SkippedFile {
                    path: path.to_path_buf(),
                    reason: format!("metadata error: {error}"),
                });
                continue;
            }
        };

        if metadata.len() > options.max_file_size {
            skipped.push(SkippedFile {
                path: path.to_path_buf(),
                reason: format!(
                    "file size {} exceeds limit {}",
                    metadata.len(),
                    options.max_file_size
                ),
            });
            continue;
        }

        files.push(SourceFile {
            path: path.to_path_buf(),
            language,
            bytes: metadata.len(),
        });
    }

    files.sort_by(|left, right| left.path.cmp(&right.path));
    skipped.sort_by(|left, right| left.path.cmp(&right.path));

    let total_bytes = files.iter().map(|file| file.bytes).sum();

    Ok(ScanResult {
        root: root.clone(),
        files,
        skipped,
        total_bytes,
    })
}

fn scan_single_file(path: &Path, options: &ScanOptions) -> Result<ScanResult> {
    let extension = path
        .extension()
        .and_then(OsStr::to_str)
        .map(str::to_ascii_lowercase)
        .with_context(|| format!("file has no extension: {}", path.display()))?;

    let Some(language) = Language::from_extension(&extension) else {
        bail!(
            "unsupported file extension '{}': {}",
            extension,
            path.display()
        );
    };

    if !options.extensions.iter().any(|item| item == &extension) {
        bail!(
            "extension '{}' is not enabled; pass --extensions {}",
            extension,
            extension
        );
    }

    let metadata = fs::metadata(path)
        .with_context(|| format!("failed to read metadata for {}", path.display()))?;

    if metadata.len() > options.max_file_size {
        bail!(
            "file size {} exceeds --max-file-size {}: {}",
            metadata.len(),
            options.max_file_size,
            path.display()
        );
    }

    Ok(ScanResult {
        root: path.to_path_buf(),
        files: vec![SourceFile {
            path: path.to_path_buf(),
            language,
            bytes: metadata.len(),
        }],
        skipped: Vec::new(),
        total_bytes: metadata.len(),
    })
}

fn keep_entry(entry: &DirEntry, options: &ScanOptions) -> bool {
    if entry.depth() == 0 {
        return true;
    }

    let name = entry.file_name().to_string_lossy();

    if !options.include_hidden && is_hidden_entry(entry) {
        return false;
    }

    if options
        .excludes
        .iter()
        .any(|pattern| matches_component(&name, pattern))
    {
        return false;
    }

    if entry.file_type().is_dir() && options.use_default_excludes && is_default_excluded(&name) {
        return false;
    }

    true
}

#[cfg(windows)]
fn is_hidden_entry(entry: &DirEntry) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

    if entry.file_name().to_string_lossy().starts_with('.') {
        return true;
    }

    entry
        .metadata()
        .map(|metadata| metadata.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0)
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn is_hidden_entry(entry: &DirEntry) -> bool {
    entry.file_name().to_string_lossy().starts_with('.')
}

fn matches_component(name: &str, pattern: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }

    if let Some(prefix) = pattern.strip_suffix('*') {
        return name.starts_with(prefix);
    }

    name == pattern
}

fn is_default_excluded(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    DEFAULT_EXCLUDES.contains(&name.as_str()) || name.starts_with("cmake-build-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_extensions() {
        let extensions = normalize_extensions(&[".C".to_string(), "hpp".to_string()]);
        assert_eq!(extensions, vec!["c".to_string(), "hpp".to_string()]);
    }

    #[test]
    fn recognizes_languages() {
        assert_eq!(Language::from_extension("c"), Some(Language::C));
        assert_eq!(Language::from_extension("H"), Some(Language::C));
        assert_eq!(Language::from_extension("cpp"), Some(Language::Cpp));
        assert_eq!(Language::from_extension("rs"), None);
    }

    #[test]
    fn matches_wildcard_excludes() {
        assert!(matches_component("cmake-build-debug", "cmake-build-*"));
        assert!(matches_component("vendor", "vendor"));
        assert!(!matches_component("src", "vendor"));
    }

    #[test]
    fn default_excludes_are_case_insensitive() {
        assert!(is_default_excluded("target"));
        assert!(is_default_excluded("TARGET"));
        assert!(is_default_excluded("CMake-Build-Debug"));
    }
}
