// SPDX-License-Identifier: MPL-2.0

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "legacy-polisher-cache-{name}-{}-{nanos}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&path, contents).expect("write file");
        path
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.join(name)).expect("read file")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_legacy-polisher")
}

fn scan_path(scan_path: &Path, args: &[&str]) -> Output {
    Command::new(binary())
        .arg("scan")
        .arg(scan_path)
        .args(args)
        .output()
        .expect("run legacy-polisher")
}

fn scan(dir: &TempDir, args: &[&str]) -> Output {
    scan_path(&dir.join("src"), args)
}

fn json_report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("valid JSON report")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn without_timing(mut report: Value) -> Value {
    if let Some(object) = report.as_object_mut() {
        object.remove("generated_at_unix");
        object.remove("duration_ms");
    }
    report
}

#[test]
fn cache_reuses_unchanged_files_and_matches_uncached_report() {
    let dir = TempDir::new("hit");
    dir.write(
        "src/demo.c",
        r#"#include <stdio.h>
#include <string.h>
void f(const char *src) {
    char buf[16];
    strcpy(buf, src);
    strcpy(buf, "ok");
}
"#,
    );
    dir.write(
        "src/other.c",
        r#"#include <stdio.h>
void g(const char *src) {
    char buf[8];
    strcpy(buf, src);
}
"#,
    );
    let cache = dir.join("cache");
    let cache_arg = cache.to_str().expect("utf-8 cache path");

    let uncached = scan(&dir, &["--fail-on", "none", "--format", "json"]);
    assert_eq!(uncached.status.code(), Some(0), "{}", stderr(&uncached));
    let uncached_report = json_report(&uncached);
    assert_eq!(uncached_report["total_findings"], 2);

    let first = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    assert!(
        stderr(&first).contains("Cache: 0 hit(s), 2 miss(es)"),
        "{}",
        stderr(&first)
    );
    let first_report = json_report(&first);
    assert_eq!(
        without_timing(first_report.clone()),
        without_timing(uncached_report)
    );

    let second = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    assert!(
        stderr(&second).contains("Cache: 2 hit(s), 0 miss(es)"),
        "{}",
        stderr(&second)
    );
    assert_eq!(
        without_timing(json_report(&second)),
        without_timing(first_report)
    );

    dir.write(
        "src/demo.c",
        r#"#include <stdio.h>
#include <string.h>
void f(const char *src) {
    char buf[16];
    strcpy(buf, src);
    sprintf(buf, "%d", 1);
    strcpy(buf, "ok");
}
"#,
    );
    let third = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(third.status.code(), Some(0), "{}", stderr(&third));
    assert!(
        stderr(&third).contains("Cache: 1 hit(s), 1 miss(es)"),
        "{}",
        stderr(&third)
    );
    assert_eq!(json_report(&third)["total_findings"], 3);
}

#[test]
fn cache_invalidates_when_context_aware_changes() {
    let dir = TempDir::new("context");
    dir.write(
        "src/demo.c",
        r#"#include <string.h>
void f(void) {
    char buf[8];
    strcpy(buf, "ok");
}
"#,
    );
    let cache = dir.join("cache");
    let cache_arg = cache.to_str().expect("utf-8 cache path");

    let first = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    assert!(stderr(&first).contains("Cache: 0 hit(s), 1 miss(es)"));
    let first_report = json_report(&first);
    assert_eq!(first_report["total_findings"], 0);
    assert_eq!(first_report["suppressed_context"], 1);

    dir.write("src/.legacy-polisher.toml", "context_aware = false\n");
    let second = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    assert!(
        stderr(&second).contains("Cache: 0 hit(s), 1 miss(es)"),
        "{}",
        stderr(&second)
    );
    let second_report = json_report(&second);
    assert_eq!(second_report["total_findings"], 1);
    assert_eq!(second_report["suppressed_context"], 0);

    let third = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(third.status.code(), Some(0), "{}", stderr(&third));
    assert!(stderr(&third).contains("Cache: 1 hit(s), 0 miss(es)"));
    assert_eq!(json_report(&third)["total_findings"], 1);
}

#[test]
fn cache_ignores_and_rewrites_corrupt_files() {
    let dir = TempDir::new("corrupt");
    dir.write(
        "src/demo.c",
        r#"#include <stdio.h>
void f(const char *src) {
    char buf[8];
    strcpy(buf, src);
}
"#,
    );
    let cache = dir.join("cache");
    fs::create_dir_all(&cache).expect("create cache dir");
    fs::write(cache.join("cache.json"), "not valid cache data").expect("write corrupt cache");
    let cache_arg = cache.to_str().expect("utf-8 cache path");

    let first = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    assert!(
        stderr(&first).contains("Cache: 0 hit(s), 1 miss(es)"),
        "{}",
        stderr(&first)
    );
    assert!(!stderr(&first).contains("Cache warning"));
    assert_eq!(json_report(&first)["total_findings"], 1);

    let second = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    assert!(stderr(&second).contains("Cache: 1 hit(s), 0 miss(es)"));
}

#[test]
fn cache_preserves_auto_fix_candidates() {
    let dir = TempDir::new("autofix");
    dir.write(
        "src/demo.c",
        r#"#include <stdio.h>
#include <string.h>
void f(const char *src) {
    char buf[16];
    strcpy(buf, src);
}
"#,
    );
    let cache = dir.join("cache");
    let cache_arg = cache.to_str().expect("utf-8 cache path");

    let populate = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(populate.status.code(), Some(0), "{}", stderr(&populate));
    assert!(stderr(&populate).contains("Cache: 0 hit(s), 1 miss(es)"));
    assert!(dir.read("src/demo.c").contains("strcpy(buf, src);"));

    let fix = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fix",
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(fix.status.code(), Some(0), "{}", stderr(&fix));
    let fix_err = stderr(&fix);
    assert!(fix_err.contains("Cache: 1 hit(s), 0 miss(es)"), "{fix_err}");
    assert!(
        fix_err.contains("Fixed: 1 finding(s) in 1 file(s)."),
        "{fix_err}"
    );
    assert!(fix_err.contains("Re-scanning after fixes..."), "{fix_err}");
    assert!(fix_err.contains("Cache: 0 hit(s), 1 miss(es)"), "{fix_err}");
    assert!(dir
        .read("src/demo.c")
        .contains("snprintf(buf, sizeof buf, \"%s\", src);"));
    assert_eq!(json_report(&fix)["total_findings"], 0);

    let clean = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fix",
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));
    assert!(stderr(&clean).contains("Cache: 1 hit(s), 0 miss(es)"));
    assert!(stderr(&clean).contains("no safe automatic fixes were applied."));
}

#[test]
fn cache_preserves_suppressed_context_details() {
    let dir = TempDir::new("suppressed");
    dir.write(
        "src/demo.c",
        r#"#include <string.h>
void f(void) {
    char buf[8];
    strcpy(buf, "ok");
}
"#,
    );
    let cache = dir.join("cache");
    let cache_arg = cache.to_str().expect("utf-8 cache path");

    let first = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    assert!(!stderr(&first).contains("Context-suppressed findings"));
    assert_eq!(json_report(&first)["suppressed_context"], 1);

    let second = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--show-suppressed-context",
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    let second_err = stderr(&second);
    assert!(
        second_err.contains("Cache: 1 hit(s), 0 miss(es)"),
        "{second_err}"
    );
    assert!(
        second_err.contains("Context-suppressed findings (1):"),
        "{second_err}"
    );
    assert!(second_err.contains("strcpy(buf, \"ok\")"), "{second_err}");
    assert_eq!(json_report(&second)["suppressed_context"], 1);
}

#[test]
fn cache_entries_compose_with_baseline_and_config_filters() {
    let dir = TempDir::new("filters");
    dir.write(
        "src/demo.c",
        r#"#include <stdio.h>
#include <unistd.h>
void f(const char *src) {
    char buf[16];
    sprintf(buf, "%s", src);
    getwd(buf);
}
"#,
    );
    let cache = dir.join("cache");
    let cache_arg = cache.to_str().expect("utf-8 cache path");
    let baseline = dir.join("baseline.json");
    let baseline_arg = baseline.to_str().expect("utf-8 baseline path");

    let initial = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--write-baseline",
            baseline_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(initial.status.code(), Some(0), "{}", stderr(&initial));
    assert!(stderr(&initial).contains("Cache: 0 hit(s), 1 miss(es)"));
    assert_eq!(json_report(&initial)["total_findings"], 2);

    let suppressed = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--baseline",
            baseline_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(suppressed.status.code(), Some(0), "{}", stderr(&suppressed));
    assert!(stderr(&suppressed).contains("Cache: 1 hit(s), 0 miss(es)"));
    let suppressed_report = json_report(&suppressed);
    assert_eq!(suppressed_report["total_findings"], 0);
    assert_eq!(suppressed_report["suppressed_baseline"], 2);

    dir.write(
        "src/.legacy-polisher.toml",
        "[rules]\ndisable = [\"unsafe-getwd\"]\n",
    );
    let filtered = scan(
        &dir,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(filtered.status.code(), Some(0), "{}", stderr(&filtered));
    assert!(stderr(&filtered).contains("Cache: 1 hit(s), 0 miss(es)"));
    let filtered_report = json_report(&filtered);
    assert_eq!(filtered_report["total_findings"], 1);
    assert_eq!(filtered_report["suppressed_config"], 1);
    assert_eq!(filtered_report["findings"][0]["rule_id"], "unsafe-sprintf");
}

#[test]
fn cache_reuses_entries_across_relative_and_absolute_paths() {
    let dir = TempDir::new("paths");
    dir.write(
        "src/demo.c",
        r#"#include <stdio.h>
void f(const char *src) {
    char buf[8];
    strcpy(buf, src);
}
"#,
    );
    let cache = dir.join("cache");

    let relative = Command::new(binary())
        .current_dir(dir.path())
        .arg("scan")
        .arg("src")
        .args([
            "--cache-dir",
            "cache",
            "--fail-on",
            "none",
            "--format",
            "json",
        ])
        .output()
        .expect("run legacy-polisher");
    assert_eq!(relative.status.code(), Some(0), "{}", stderr(&relative));
    assert!(stderr(&relative).contains("Cache: 0 hit(s), 1 miss(es)"));
    let relative_file = Path::new("src").join("demo.c");
    assert_eq!(
        json_report(&relative)["findings"][0]["path"].as_str(),
        relative_file.to_str()
    );

    let absolute_src = dir.join("src");
    let cache_arg = cache.to_str().expect("utf-8 cache path");
    let absolute = scan_path(
        &absolute_src,
        &[
            "--cache-dir",
            cache_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(absolute.status.code(), Some(0), "{}", stderr(&absolute));
    assert!(stderr(&absolute).contains("Cache: 1 hit(s), 0 miss(es)"));
    let expected_path = absolute_src.join("demo.c");
    assert_eq!(
        json_report(&absolute)["findings"][0]["path"].as_str(),
        expected_path.to_str()
    );
}
