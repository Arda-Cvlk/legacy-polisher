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
            "legacy-polisher-fix-{name}-{}-{nanos}-{id}",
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

fn scan(dir: &TempDir, args: &[&str]) -> Output {
    Command::new(binary())
        .arg("scan")
        .arg(dir.path())
        .args(args)
        .output()
        .expect("run legacy-polisher")
}

fn json_report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("valid JSON report")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn git(dir: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git")
}

#[test]
fn fixes_supported_rules_and_rescans() {
    let dir = TempDir::new("rules");
    dir.write(
        "demo.c",
        r#"#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>

struct session { char host[64]; };

void f(struct session *cfg, const char *src, va_list ap)
{
    char buf[16];
    strcpy(buf, src);
    strcpy(cfg->host, src);
    sprintf(buf, "%s", src);
    vsprintf(buf, "%s", ap);
    getwd(buf);
    char *end = stpcpy(buf, src);
    (void)end;
}
"#,
    );

    let output = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains("Fixed: 5 finding(s) in 1 file(s)."), "{err}");
    assert!(err.contains("unsafe-strcpy: 2"), "{err}");
    assert!(err.contains("Re-scanning after fixes..."), "{err}");

    let report = json_report(&output);
    assert_eq!(report["total_findings"], 1);
    assert_eq!(report["findings"][0]["rule_id"], "unsafe-stpcpy");

    let expected = r#"#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>

struct session { char host[64]; };

void f(struct session *cfg, const char *src, va_list ap)
{
    char buf[16];
    snprintf(buf, sizeof buf, "%s", src);
    snprintf(cfg->host, sizeof cfg->host, "%s", src);
    snprintf(buf, sizeof buf, "%s", src);
    vsnprintf(buf, sizeof buf, "%s", ap);
    getcwd(buf, sizeof buf);
    char *end = stpcpy(buf, src);
    (void)end;
}
"#;
    assert_eq!(dir.read("demo.c"), expected);

    let second = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    assert_eq!(dir.read("demo.c"), expected, "fixing must be idempotent");
    assert!(stderr(&second).contains("no safe automatic fixes were applied."));
    assert_eq!(json_report(&second)["total_findings"], 1);
}

#[test]
fn dry_run_previews_without_writing() {
    let dir = TempDir::new("dry");
    let original = r#"#include <stdio.h>
#include <string.h>
void f(const char *src) {
    char buf[16];
    strcpy(buf, src);
    sprintf(buf, "%s", src);
}
"#;
    dir.write("demo.c", original);

    let output = scan(
        &dir,
        &[
            "--fix",
            "--dry-run",
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let err = stderr(&output);
    assert!(
        err.contains("Fix preview: 2 finding(s) in 1 file(s):"),
        "{err}"
    );
    assert!(
        err.contains(r#"strcpy(buf, src) -> snprintf(buf, sizeof buf, "%s", src)"#),
        "{err}"
    );
    assert_eq!(dir.read("demo.c"), original);
    assert_eq!(json_report(&output)["total_findings"], 2);
}

#[test]
fn dry_run_requires_fix_or_shim() {
    let dir = TempDir::new("dryvalidate");
    dir.write("demo.c", "void f(void) {}\n");

    let output = scan(&dir, &["--dry-run", "--fail-on", "none"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("--dry-run requires --fix, --shim, or --shim-dir"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn skips_used_results_and_pointer_destinations() {
    let dir = TempDir::new("used");
    let original = r#"#include <stdio.h>
#include <string.h>
void f(char *ptr, const char *src) {
    char buf[16];
    char *p = strcpy(buf, src);
    int n = sprintf(buf, "%s", src);
    strcpy(ptr, src);
    (void)p;
    (void)n;
}
"#;
    dir.write("demo.c", original);

    let output = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(dir.read("demo.c"), original);
    assert!(stderr(&output).contains("no safe automatic fixes were applied."));
    assert_eq!(json_report(&output)["total_findings"], 3);
}

#[test]
fn missing_stdio_include_is_not_added() {
    let dir = TempDir::new("nohdr");
    let original = r#"#include <string.h>
void f(const char *src) {
    char buf[16];
    strcpy(buf, src);
    sprintf(buf, "%s", src);
}
"#;
    dir.write("demo.c", original);

    let output = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(dir.read("demo.c"), original);
    assert_eq!(json_report(&output)["total_findings"], 2);
}

#[test]
fn context_and_inline_suppressed_calls_are_not_fixed() {
    let dir = TempDir::new("suppressed");
    let original = r#"#include <stdio.h>
#include <string.h>
void f(void) {
    char buf[16];
    strcpy(buf, "ok");
    // lp-ignore-next-line unsafe-sprintf
    sprintf(buf, "%s", "hi");
}
"#;
    dir.write("demo.c", original);

    let output = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(dir.read("demo.c"), original);
    let report = json_report(&output);
    assert_eq!(report["total_findings"], 0);
    assert_eq!(report["suppressed_context"], 1);
    assert_eq!(report["suppressed_inline"], 1);
}

#[test]
fn min_severity_limits_which_findings_are_fixed() {
    let dir = TempDir::new("severity");
    dir.write(
        "demo.c",
        r#"#include <stdio.h>
#include <unistd.h>
void f(const char *src) {
    char buf[16];
    sprintf(buf, "%s", src);
    getwd(buf);
}
"#,
    );

    let output = scan(
        &dir,
        &[
            "--fix",
            "--min-severity",
            "high",
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let after_high = r#"#include <stdio.h>
#include <unistd.h>
void f(const char *src) {
    char buf[16];
    snprintf(buf, sizeof buf, "%s", src);
    getwd(buf);
}
"#;
    assert_eq!(dir.read("demo.c"), after_high);
    assert_eq!(json_report(&output)["total_findings"], 1);

    let final_run = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(final_run.status.code(), Some(0), "{}", stderr(&final_run));
    assert_eq!(
        dir.read("demo.c"),
        after_high.replace("getwd(buf);", "getcwd(buf, sizeof buf);")
    );
    assert_eq!(json_report(&final_run)["total_findings"], 0);
}

#[test]
fn baseline_suppressed_findings_are_not_fixed() {
    let dir = TempDir::new("baseline");
    let original = r#"#include <stdio.h>
#include <string.h>
void f(const char *src) {
    char buf[16];
    strcpy(buf, src);
}
"#;
    dir.write("demo.c", original);
    let baseline = dir.join("baseline.json");
    let baseline_arg = baseline.to_str().expect("utf-8 path");

    let write = scan(
        &dir,
        &[
            "--write-baseline",
            baseline_arg,
            "--fail-on",
            "none",
            "--quiet",
        ],
    );
    assert_eq!(write.status.code(), Some(0), "{}", stderr(&write));

    let output = scan(
        &dir,
        &[
            "--fix",
            "--baseline",
            baseline_arg,
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(dir.read("demo.c"), original);
    let report = json_report(&output);
    assert_eq!(report["total_findings"], 0);
    assert_eq!(report["suppressed_baseline"], 1);
    assert!(stderr(&output).contains("Baseline suppressed: 1"));
}

#[test]
fn disabled_rules_are_not_fixed() {
    let dir = TempDir::new("config");
    dir.write(
        ".legacy-polisher.toml",
        "[rules]\ndisable = [\"unsafe-strcpy\"]\n",
    );
    dir.write(
        "demo.c",
        r#"#include <stdio.h>
#include <string.h>
void f(const char *src) {
    char buf[16];
    strcpy(buf, src);
    sprintf(buf, "%s", src);
}
"#,
    );

    let output = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let expected = r#"#include <stdio.h>
#include <string.h>
void f(const char *src) {
    char buf[16];
    strcpy(buf, src);
    snprintf(buf, sizeof buf, "%s", src);
}
"#;
    assert_eq!(dir.read("demo.c"), expected);
    let report = json_report(&output);
    assert_eq!(report["total_findings"], 0);
    assert_eq!(report["suppressed_config"], 1);
}

#[test]
fn preserves_crlf_line_endings() {
    let dir = TempDir::new("crlf");
    let original = b"#include <stdio.h>\r\nvoid f(const char *src) {\r\n    char buf[16];\r\n    strcpy(buf, src);\r\n}\r\n";
    dir.write("demo.c", original);

    let output = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let expected = String::from_utf8_lossy(
        b"#include <stdio.h>\r\nvoid f(const char *src) {\r\n    char buf[16];\r\n    snprintf(buf, sizeof buf, \"%s\", src);\r\n}\r\n",
    )
    .into_owned();
    assert_eq!(dir.read("demo.c"), expected);
    let bytes = fs::read(dir.join("demo.c")).expect("read bytes");
    assert!(
        !String::from_utf8_lossy(&bytes)
            .replace("\r\n", "")
            .contains('\n'),
        "must not introduce LF-only line endings"
    );
}

#[test]
fn overlapping_calls_fix_the_inner_call_first() {
    let dir = TempDir::new("overlap");
    dir.write(
        "demo.c",
        r#"#include <stdio.h>
#include <unistd.h>
void f(void) {
    char buf[64];
    char path[16];
    sprintf(buf, "%s", getwd(path));
}
"#,
    );

    let first = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(first.status.code(), Some(0), "{}", stderr(&first));
    let err = stderr(&first);
    assert!(err.contains("Fixed: 1 finding(s) in 1 file(s)."), "{err}");
    assert!(
        err.contains("1 overlapping call(s) were left for a later run"),
        "{err}"
    );
    let after_first = dir.read("demo.c");
    assert!(
        after_first.contains("sprintf(buf, \"%s\", getcwd(path, sizeof path));"),
        "{after_first}"
    );
    assert_eq!(json_report(&first)["total_findings"], 1);

    let second = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    assert!(dir
        .read("demo.c")
        .contains("snprintf(buf, sizeof buf, \"%s\", getcwd(path, sizeof path));"));
    assert_eq!(json_report(&second)["total_findings"], 0);
}

#[test]
fn parse_errors_are_not_modified() {
    let dir = TempDir::new("parse");
    let original =
        "#include <stdio.h>\nvoid f(const char *src) {\n    char buf[16];\n    strcpy(buf, src);\n";
    dir.write("demo.c", original);

    let output = scan(&dir, &["--fix", "--fail-on", "none", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(dir.read("demo.c"), original);
    assert!(stderr(&output).contains("no safe automatic fixes were applied."));
}

#[test]
fn diff_filter_limits_which_findings_are_fixed() {
    let dir = TempDir::new("diff");
    dir.write(
        "demo.c",
        r#"#include <stdio.h>
#include <string.h>
void f(const char *src, const char *other) {
    char buf[16];
    char old[16];
    strcpy(old, other);
    strcpy(buf, src);
}
"#,
    );

    assert!(git(dir.path(), &["init", "-q"]).status.success());
    assert!(git(dir.path(), &["config", "user.email", "ci@example.com"])
        .status
        .success());
    assert!(git(dir.path(), &["config", "user.name", "CI"])
        .status
        .success());
    assert!(git(dir.path(), &["add", "demo.c"]).status.success());
    assert!(git(dir.path(), &["commit", "-q", "-m", "initial"])
        .status
        .success());

    // Only the second call's line changes after the commit.
    dir.write(
        "demo.c",
        r#"#include <stdio.h>
#include <string.h>
void f(const char *src, const char *other) {
    char buf[16];
    char old[16];
    strcpy(old, other);
    strcpy(buf, src); // touched
}
"#,
    );

    let output = scan(
        &dir,
        &[
            "--fix",
            "--diff",
            "HEAD",
            "--fail-on",
            "none",
            "--format",
            "json",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let after = dir.read("demo.c");
    assert!(after.contains("strcpy(old, other);"), "{after}");
    assert!(
        after.contains("snprintf(buf, sizeof buf, \"%s\", src); // touched"),
        "{after}"
    );
    assert_eq!(json_report(&output)["total_findings"], 0);
}
