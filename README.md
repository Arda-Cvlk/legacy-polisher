# Legacy Polisher

[![Cross-platform tests](https://github.com/Arda-Cvlk/legacy-polisher/actions/workflows/ci.yml/badge.svg)](https://github.com/Arda-Cvlk/legacy-polisher/actions/workflows/ci.yml)

Legacy Polisher is a Rust CLI for auditing legacy C and C++ projects. It uses
tree-sitter to find unsafe API calls, reports a severity and CWE reference for
each finding, suggests modern replacements, and can generate a small checked
compatibility shim for old software running on modern systems.

The tool is intentionally conservative: by default it reports risky call sites
for review. Optional `--fix` rewrites only calls whose destination it can
resolve as a fixed-size array and whose replacement is mechanical; everything
else stays a finding.

> **Accuracy note:** Legacy Polisher is a syntax-based tool, not a C/C++
> compiler or semantic analyzer. It does not preprocess includes or expand
> macros, resolve overloads or argument-dependent lookup (ADL), instantiate
> templates, build a cross-file symbol table, or perform full data-flow/alias
> analysis. Findings can therefore be both false positives and false negatives.
> Read [Limitations and known issues](#limitations-and-known-issues) before
> relying on the output.

## Status

Early development (alpha). The CLI works and is tested on Linux, macOS, and
Windows, but the rule set, configuration keys, and output formats may change
before 1.0. Treat findings as review prompts, not as proof of a vulnerability,
and do not use the tool as a replacement for a compiler, sanitizers, or a full
security audit. In particular, tree-sitter provides a syntax tree, not the
semantic information needed to decide whether a same-named C++ function is
really the legacy C API.

The tool has no telemetry and makes no network requests. Source code never leaves
your machine.

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and
[SECURITY.md](SECURITY.md).

## Features

- Runs on Linux, macOS, and Windows with the native Rust toolchain.
- Parallel file analysis (`--jobs N`), so large codebases finish quickly.
- Optional persistent cache (`--cache`) that reuses unchanged per-file results
  between scans; `--cache-dir DIR` chooses where the cache lives.
- Recursive C/C++ source discovery with `walkdir`.
- Tree-sitter parsing for C and C++.
- Detection of 48 legacy APIs, including `strcpy`, `strcat`, `sprintf`, `gets`,
  `strncpy`, `memcpy`, `scanf`, `atoi`, `system`, `popen`, Windows
  `lstrcpy`/`wsprintf`, and variadic `vsscanf`.
- Severity levels: critical, high, medium, and low.
- CWE references and concrete replacement suggestions.
- Text, JSON, Markdown, and SARIF 2.1.0 reports.
- Baselines so existing findings do not block CI, plus inline
  `lp-ignore` comments for individual call sites.
- `--diff REV` to report only findings on lines changed since a Git revision.
- Optional `--fix` for safe mechanical rewrites of `sprintf`, `vsprintf`,
  `strcpy`, `stpcpy`, and `getwd` calls when the destination is a resolved
  fixed-size array. `--fix --dry-run` previews the edits without writing.
- Triage views: `--stats`, `--group-by`, and `--explain` for deciding what to
  fix first, plus baseline owner, reason, and expiry metadata.
- Syntax-based context-aware suppression for a few locally provable cases,
  such as a `strcpy` from a string literal that fits a local array or a
  same-file struct member array. It is conservative within those local rules,
  but it is not semantic analysis; see
  [Limitations and known issues](#limitations-and-known-issues).
  `--show-suppressed-context` lists what was suppressed.
- Literal `#if 0` branches are skipped, so dead code does not produce findings.
  Preprocessor handling is intentionally minimal; see the limitations below.
- Optional `.legacy-polisher.toml` configuration for rule severity, disabled
  rules, and path excludes.
- Optional generated shim with checked wrappers and portable compatibility
  helpers for `strlcpy`, `strlcat`, `asprintf`, `vasprintf`, `getline`, `index`,
  `rindex`, `bcopy`, `bzero`, and `bcmp`.
- CI-friendly exit codes and severity thresholds.

## Requirements

- Rust 1.90 or newer.
- A C/C++ build toolchain for the tree-sitter grammars.

Platform notes:

- **Linux:** GCC or Clang plus `make`.
- **macOS:** Xcode Command Line Tools (`xcode-select --install`).
- **Windows:** the Rust MSVC toolchain and Visual Studio Build Tools with the
  "Desktop development with C++" workload.

Linux install commands:

```sh
# Fedora/RHEL
sudo dnf install gcc gcc-c++ make

# Debian/Ubuntu
sudo apt install build-essential
```

macOS:

```sh
xcode-select --install
```

Windows:

```powershell
rustup default stable-msvc
```

Then install the Visual Studio Build Tools C++ workload from the official
Microsoft installer.

Cargo downloads and builds all Rust dependencies. The tree-sitter CLI is not
required because the C/C++ grammars ship with pre-generated parsers.

## Build

```sh
cargo build --release
```

Cargo writes a platform-native executable into `target/release/`. On Windows,
the executable has the `.exe` suffix. This project does not create an installer
or a disk image; it only builds the Cargo binary.

The GitHub Actions workflow in `.github/workflows/ci.yml` runs the test suite, a
CLI smoke test, a SARIF report check, and a shim-compilation check on Ubuntu,
macOS, and Windows. It does not upload release artifacts.

## Usage

Scan the current directory:

```sh
cargo run -- scan .
```

Scan a specific project and write a JSON report:

```sh
cargo run -- scan /path/to/project --format json --output report.json
```

Write a SARIF report for GitHub code scanning or another SARIF consumer:

```sh
cargo run -- scan . --format sarif --output legacy-polisher.sarif
```

Show only high and critical findings:

```sh
cargo run -- scan . --min-severity high
```

Fail CI only on critical findings:

```sh
cargo run -- scan . --fail-on critical
```

Report only findings on lines changed since a branch:

```sh
cargo run -- scan . --diff origin/main
```

Preview safe automatic fixes, then apply them:

```sh
cargo run -- scan . --fix --dry-run
cargo run -- scan . --fix
```

Reuse cached analysis on repeated scans:

```sh
cargo run -- scan . --cache
```

Generate a compatibility shim in `legacy-shim/`:

```sh
cargo run -- scan . --shim
```

Choose a different shim directory:

```sh
cargo run -- scan . --shim-dir build/compat
```

List the built-in rules:

```sh
cargo run -- rules
cargo run -- rules --format json
```

Disable colors explicitly:

```sh
cargo run -- scan . --color never
```

`NO_COLOR=1` is also respected when `--color auto` is used.

## Working with a legacy codebase

### Accept the current findings with a baseline

Record everything that is already known, then fail CI only for new findings:

```sh
legacy-polisher scan . --write-baseline .legacy-polisher-baseline.json --fail-on none
legacy-polisher scan . --baseline .legacy-polisher-baseline.json
```

Baseline entries are keyed by path, rule id, and whitespace-insensitive call
text, so they survive line shifts and formatting changes. Commit the baseline
file and refresh it when the accepted debt changes.

Add audit metadata when you create a baseline:

```sh
legacy-polisher scan . --write-baseline .legacy-polisher-baseline.json \
  --baseline-owner security-team \
  --baseline-reason "Accepted legacy debt; tracked in SEC-42" \
  --baseline-expires 2027-06-30
```

The owner, reason, and expiry date are copied into every entry and can be edited
per entry in the JSON file. An entry stops suppressing findings after its
`expires` date (UTC), so accepted debt returns to the report for review instead
of staying hidden forever. The scan reports how many baseline entries expired.

### Triage a large report

Overview first, then detail:

```sh
# Severity, rule, and top-file breakdown
legacy-polisher scan . --stats

# Group findings by rule instead of by file
legacy-polisher scan . --group-by rule

# Explain the rules behind the findings
legacy-polisher scan . --explain

# Shareable triage report
legacy-polisher scan . --stats --group-by directory --format markdown --output triage.md
```

`--group-by` accepts `file` (default), `rule`, `severity`, `directory`, or
`cwe`. Grouping and explanations affect text and Markdown output; JSON always
contains every finding and adds `statistics` and `rule_explanations` objects
when those flags are used.

### Silence individual findings

```c
// lp-ignore-next-line unsafe-strcpy
strcpy(dst, src);

strcpy(dst, src); // lp-ignore-line

/* lp-ignore-file */
```

The optional argument accepts a rule id (`unsafe-strcpy`) or a function name
(`strcpy`). Directives are only recognized inside comments. The report shows
how many findings were suppressed by inline directives, configuration, or a
baseline.

### Configure the project

Create `.legacy-polisher.toml` next to the scan root (or pass `--config FILE`):

```toml
min_severity = "low"
fail_on = "high"
context_aware = true
exclude = ["vendor/*", "third_party/*"]

[rules]
disable = ["weak-rand"]

[rules.severity]
"unsafe-memcpy" = "medium"
```

Command-line flags override the configuration file. Unknown rule ids are
rejected so a typo cannot silently disable a check.

### Pull request mode

`--diff REV` keeps only findings that overlap lines changed since `REV`, so a
pull request is judged on the code it introduces instead of the repository's
existing debt:

```sh
legacy-polisher scan . --diff origin/main --fail-on high
```

The filter reads `git diff --unified=0`, so it requires Git and a checkout that
contains the base revision. Files that are not tracked yet count as fully
changed. Findings outside the repository are ignored.

`--diff` composes with a baseline: the baseline removes accepted debt, and the
diff filter then narrows the rest to changed lines. For pull requests, `--diff`
is usually stronger on its own because it also hides new findings in code the
pull request did not touch.

### Apply safe automatic fixes

`--fix` rewrites a small set of calls only when the analyzer resolves the
destination to a fixed-size character array and the replacement is mechanical:

| Rule | Rewrite |
| --- | --- |
| `unsafe-sprintf` | `sprintf(dst, fmt, ...)` → `snprintf(dst, sizeof dst, fmt, ...)` |
| `unsafe-vsprintf` | `vsprintf(dst, fmt, ap)` → `vsnprintf(dst, sizeof dst, fmt, ap)` |
| `unsafe-strcpy` | `strcpy(dst, src)` → `snprintf(dst, sizeof dst, "%s", src)` |
| `unsafe-stpcpy` | `stpcpy(dst, src)` → `snprintf(dst, sizeof dst, "%s", src)` |
| `unsafe-getwd` | `getwd(dst)` → `getcwd(dst, sizeof dst)` |

The other 43 rules remain suggestions for manual review. `--fix` never touches
findings suppressed by context-aware analysis, inline `lp-ignore` comments,
configuration, a baseline, or `--diff`, and it only selects findings at or above
the effective `--min-severity`.

A rewrite is offered only when all of these hold:

- The destination resolves to a fixed-size `char` array in the same file, written
  as a plain identifier or one-level member expression (`buf`, `p->buf`,
  `obj.buf`, or `this->buf`). Pointers, unknown or macro sizes, casts, `&`, and
  nested chains are skipped.
- The call is a direct free-function call. Member calls such as `obj.sprintf`,
  function-pointer calls, templates, and calls inside macro definitions are
  skipped. `std::` and `::` qualifications are preserved.
- For the four copy/format rules, the call result is discarded. `getwd` may use
  its result because `getcwd` returns the same type.
- The file already includes `<stdio.h>` or `<cstdio>` when the rewrite
  introduces `snprintf`, `vsnprintf`, or `getcwd`. Includes are never added
  automatically.
- The file parsed without errors.

Edits preserve the rest of the file byte for byte, including line endings and
formatting. If calls overlap, the inner call is fixed first and the outer call
is left for a later run. After writing fixes, the scan runs again and reports
the remaining findings with updated positions and exit status.

Use `--dry-run` to preview without writing:

```sh
legacy-polisher scan . --fix --dry-run
```

The normal report still shows the current findings, while stderr lists each
planned rewrite and the total. Without `--dry-run`, the stderr summary reports
the fixed count and rules touched; `--quiet` suppresses it. JSON, Markdown, and
SARIF output describe the remaining findings after the fixes.

### Context-aware analysis

Not every `strcpy` is a vulnerability. Context-aware analysis looks at the
declaration of the destination in the same function (or at file scope) and
suppresses a finding only when its local, syntax-level check can establish
safety at the call site:

- `strcpy(dst, "literal")` where the literal, including its terminator, fits the
  declared destination array.
- `memcpy(dst, src, sizeof dst)` bounded by the size of the destination object.
- `strncpy(dst, "literal", n)` where the literal is fully copied and terminated
  within the destination.
- `scanf("%4s", dst)` where every conversion has an explicit width that fits the
  destination. Numeric conversions and unbounded `%s` keep the finding.

`dst` may also be a member expression such as `cfg->host` or `req.name`. The
analyzer resolves it only when the base variable's struct, union, class, or
typedef is defined in the same file and the field is a fixed-size array. It also
resolves explicit `this->buf` access in non-template C++ classes.

Pointer destinations, member arrays whose type is defined in another file, fields
sized by a macro, variable-length arrays, unknown sizes, and anything the parser
cannot resolve keep the finding. Nested chains such as `a.b.c` and casts are not
resolved either. A nearer declaration of the same name, including a pointer or a
function parameter, also keeps it, so a shadowed array does not justify
suppression. The analysis is local on purpose: it only uses syntax visible in
the current file and does not preprocess macros or resolve symbols from other
files. It can still be wrong around edge cases not modeled by its local rules;
see [Limitations and known issues](#limitations-and-known-issues). Because a
suppression can hide a real defect, it is never silent:

```sh
legacy-polisher scan . --show-suppressed-context
```

This prints each suppressed finding to stderr with a one-line reason. The count
is also reported in the summary as `context N`. Set `context_aware = false` in
`.legacy-polisher.toml` to disable the whole pass.

Literal `#if 0` blocks are skipped because they are not compiled. For literal
`#if 1` the alternative branches are skipped. Unknown conditions, including
`#ifdef`, leave every branch in place. This is a small syntactic special case,
not a complete preprocessor implementation; see
[Limitations and known issues](#limitations-and-known-issues).

### Cache repeated scans

`--cache` stores per-file analysis results between runs. Entries are keyed by
absolute path, file content, language, `context_aware`, and the tool and cache
schema versions. Report options such as configuration, `--min-severity`,
baselines, `--diff`, and `--fix` are applied after cached results are loaded, so
one cache can serve different filters.

Use `--cache-dir DIR` to choose the directory; it implies `--cache`. Without
`--cache-dir`, the cache is stored under the platform cache directory:

- Linux: `$XDG_CACHE_HOME/legacy-polisher` or `~/.cache/legacy-polisher`
- macOS: `~/Library/Caches/legacy-polisher`
- Windows: `%LOCALAPPDATA%\legacy-polisher\cache`

```sh
legacy-polisher scan . --cache
legacy-polisher scan . --cache-dir .ci/legacy-polisher-cache
```

When the cache is enabled, stderr reports `Cache: N hit(s), M miss(es)` per pass;
`--quiet` suppresses this line. Changed files, configuration changes to
`context_aware`, and tool upgrades are reanalyzed automatically. Missing,
corrupt, or incompatible cache files are ignored and rebuilt. Cache entries are
not pruned when files are deleted, so delete the cache directory to reclaim
space or start fresh.

### Performance

Files are parsed in parallel by default, with one tree-sitter parser per worker.
`--jobs N` caps the worker count; when it is omitted the tool uses the available
parallelism and honors `RAYON_NUM_THREADS`. Output order is independent of
thread count, so reports and baselines stay stable.

Measured with a release build on a 12-thread development machine:

| Corpus | Files | Size | `--jobs 1` | Default |
| --- | ---: | ---: | ---: | ---: |
| KDE Klassy (C++) | 182 | 1.6 MB | 0.51 s | 0.18 s |
| KDE KWi (C++) | 127 | 1.0 MB | 0.37 s | 0.07 s |
| Linux kernel headers | 22,982 | 159.5 MB | 37.6 s | 5.9 s |
| `/usr/include` | 39,337 | 332.2 MB | 128.0 s | 19.8 s |

Times include source discovery, parsing, analysis, and report generation. They
vary with core count and how much code lives in each file. Use `--jobs 1` when
profiling or when a single-threaded run is required.

With `--cache`, a repeat scan of `/usr/include` on the same machine took 0.33 s
instead of 24.5 s (a 21 MB cache file), and the cached report matched the
uncached one.

### GitHub code scanning

SARIF output plugs into GitHub code scanning, which shows findings on the pull
request that introduced them. A minimal workflow:

```yaml
name: Legacy Polisher
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install --git https://github.com/Arda-Cvlk/legacy-polisher
      - run: legacy-polisher scan . --format sarif --output legacy-polisher.sarif --fail-on none
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: legacy-polisher.sarif
```

Results carry a stable `partialFingerprints` entry, so an unchanged finding is
recognized across runs and is not reported as new. Rule ids map to GitHub
severities as follows: critical and high become `error`, medium becomes
`warning`, and low becomes `note`. Each rule also publishes a `security-severity`
score and a CWE link.

Keep `--fail-on none` when the workflow only uploads SARIF. If you also want the
job to fail, run a second plain-text scan with your usual `--fail-on` level.

## Example

The repository contains a small vulnerable fixture:

```sh
cargo run -- scan examples/vulnerable --color never
```

A trimmed output looks like this:

```text
examples/vulnerable/demo.c
    17:5    CRITICAL  gets  CWE-242
        gets() cannot bound the input size and was removed from C11/C++14.
        > gets(name);
        Fix: Read with fgets(buffer, sizeof buffer, stdin) and strip the trailing newline.
        Shim: lp_gets()

    20:5    CRITICAL  strcat  CWE-120
        Unbounded string concatenation can overflow the destination buffer.
        > strcat(message, name);
        Fix: Use snprintf at the end of the buffer or the checked lp_strcat() shim.
        Shim: lp_strcat()
```

## Commands

Legacy Polisher intentionally has only two commands:

| Command | Purpose |
| --- | --- |
| `scan` | Discover files, analyze unsafe APIs, render a report, and optionally generate a shim. |
| `rules` | Print the built-in rule database. |

### `scan`

```text
legacy-polisher scan [PATH] [OPTIONS]
```

`PATH` defaults to the current directory. The options are grouped by purpose.

#### Report options

| Option | Description |
| --- | --- |
| `--config FILE` | Load settings from `FILE` instead of discovering `.legacy-polisher.toml`. |
| `--format text\|json\|markdown\|sarif` | Report format. Default: `text`. |
| `--output FILE` | Write the report to a file instead of stdout. |
| `--min-severity low\|medium\|high\|critical` | Hide lower-severity findings. Default: `low` (or config). |
| `--fail-on none\|low\|medium\|high\|critical` | Exit with status 1 at or above this severity. Default: `high` (or config). |
| `--diff REV` | Report only findings that overlap lines changed since `REV`. Requires Git. |
| `--show-suppressed-context` | List findings hidden by context-aware analysis on stderr, with the reason for each. |
| `--group-by file\|rule\|severity\|directory\|cwe` | Group findings in text and Markdown reports. Default: `file`. |
| `--stats` | Add a rule breakdown and top-file statistics to the report. |
| `--explain` | Explain the rules behind the reported findings. |
| `--quiet` | Suppress progress messages on stderr. |

#### Performance options

| Option | Description |
| --- | --- |
| `--jobs N` | Number of worker threads. Defaults to the available parallelism. |
| `--cache` | Cache per-file analysis results between scans. |
| `--cache-dir DIR` | Store the analysis cache in `DIR` (implies `--cache`). |

#### Baseline options

| Option | Description |
| --- | --- |
| `--baseline FILE` | Hide findings already recorded in `FILE`. |
| `--write-baseline FILE` | Write the current findings to `FILE` as a new baseline. |
| `--baseline-owner NAME` | Record an owner in every entry of a new baseline. Requires `--write-baseline`. |
| `--baseline-reason TEXT` | Record a reason in every entry of a new baseline. Requires `--write-baseline`. |
| `--baseline-expires DATE` | Record an expiry date (`YYYY-MM-DD`) in every entry of a new baseline. Requires `--write-baseline`. |

#### Fix options

| Option | Description |
| --- | --- |
| `--fix` | Apply safe automatic fixes to reported findings in place, then rescan. |

#### Shim options

| Option | Description |
| --- | --- |
| `--shim` | Generate a shim in `legacy-shim/`. |
| `--shim-dir DIR` | Generate a shim in `DIR`; implies `--shim`. |
| `--prefix PREFIX` | Symbol prefix for generated functions. Default: `lp`. |
| `--no-compat` | Omit legacy compatibility helpers. |
| `--force` | Overwrite existing shim files. |
| `--dry-run` | Print planned shim files or source fixes without writing them. Requires `--fix`, `--shim`, or `--shim-dir`. |

#### Discovery options (advanced)

| Option | Description |
| --- | --- |
| `--extensions EXT,...` | Source extensions to include. Defaults to common C/C++ extensions. |
| `--exclude NAME,...` | File or directory names to skip. A trailing `*` is a prefix match. |
| `--no-default-excludes` | Do not skip `target`, `.git`, `build`, and similar directories. |
| `--include-hidden` | Include hidden files and directories. |
| `--follow-links` | Follow symbolic links. |
| `--max-file-size BYTES` | Skip larger files. Default: 2 MiB. |
| `--max-depth N` | Limit directory traversal depth. |

`--min-severity` controls which findings appear in the report. `--fail-on`
controls the process exit status and always considers the full finding set.
For `--fix`, findings below `--min-severity` are neither rewritten nor counted
as candidates.

### Shim generation

`scan --shim` writes three files into the selected directory:

- `<prefix>_shim.h`: checked wrappers and optional compatibility declarations.
- `<prefix>_shim.c`: implementation of the wrappers.
- `README.md`: build and usage notes.

Example:

```sh
cargo run -- scan examples/vulnerable --shim --fail-on none
```

### `rules`

```text
legacy-polisher rules [--format text|json]
```

Prints the rule database, including severity, replacement API, CWE reference,
and optional shim wrapper.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed and no finding met the `--fail-on` threshold. |
| `1` | At least one finding met the `--fail-on` threshold. |
| `2` | Invalid arguments, unreadable path, or another runtime error. |

## Architecture

| Module | Responsibility |
| --- | --- |
| `src/main.rs` | CLI definition, command orchestration, exit codes, and output. |
| `src/scanner.rs` | Source discovery, extension filtering, and ignore rules. |
| `src/analyzer.rs` | Tree-sitter parsing, call-site matching, rule database, and report model. |
| `src/cache.rs` | Persistent per-file analysis cache with content-based validation. |
| `src/fixer.rs` | Safe in-place fix planning, previews, and file writes. |
| `src/config.rs` | `.legacy-polisher.toml` parsing and rule/path configuration. |
| `src/baseline.rs` | Baseline fingerprints and suppression of accepted findings. |
| `src/shim_generator.rs` | Checked wrappers and compatibility shim generation. |
| `src/reporter.rs` | Text, JSON, and Markdown rendering. |
| `src/gitdiff.rs` | `--diff` filtering based on `git diff` hunks. |
| `src/sarif.rs` | SARIF 2.1.0 rendering for code-scanning integrations. |

## Shim design

The generated shim provides two layers:

1. **Checked wrappers** such as `lp_strcpy`, `lp_strcat`, `lp_sprintf`,
   `lp_vsprintf`, `lp_strncpy`, `lp_gets`, and `lp_memcpy`. These take an
   explicit destination size and report truncation or invalid arguments.
2. **Compatibility helpers** for APIs that are missing or inconsistent on some
   modern systems. These are opt-in through `<PREFIX>_ENABLE_COMPAT_MACROS`.

Example:

```c
#define LP_ENABLE_COMPAT_MACROS 1
#include "lp_shim.h"

char buffer[64];
if (lp_strcpy(buffer, sizeof buffer, input) != 0) {
    /* Handle truncation. */
}
```

Compile the shim with the rest of the project on Linux or macOS:

```sh
cc -std=c11 -Wall -Wextra -c legacy-shim/lp_shim.c
cc -std=c11 -Wall -Wextra app.c legacy-shim/lp_shim.o -o app
```

On Windows, use MSVC 2019 16.8 or newer:

```bat
cl /nologo /W4 /std:c11 /c legacy-shim\lp_shim.c
cl /nologo /W4 /std:c11 app.c legacy-shim\lp_shim.obj
```

The generated shim is standard C11 and avoids POSIX-only types. In particular,
the `getline` fallback returns `ptrdiff_t` instead of `ssize_t`, so the same
header and source build with GCC, Clang, and MSVC.

The shim does not make unchecked code safe automatically. Replace unsafe call
sites with the checked wrappers or with standard alternatives such as
`snprintf`, `fgets`, and `strtol`.

## Detection rules

The rule database lives in `src/analyzer.rs`. Each rule contains:

- A stable rule ID.
- The function name to match.
- A severity and CWE reference.
- A human-readable explanation.
- A suggested replacement.
- An optional shim wrapper.

The analyzer normalizes qualified callees by their final identifier, so
`std::strcpy`, `obj->strcpy`, and `strcpy` all match the same rule. This is a
name-based heuristic, not C++ name lookup: it does not know which overload or
namespace the compiler would select. Windows ANSI and wide variants such as
`lstrcpyA` and `lstrcpyW` map to one base rule (`lstrcpy`).

Context-aware suppression resolves `p->field`, `obj.field`, and `this->field`
through struct, union, class, and typedef definitions in the same file. Only
single-level member access is resolved; nested chains, casts, and inherited or
externally defined fields are not.

Variadic scanf functions (`vscanf`, `vfscanf`, `vsscanf`) are reported at the
call site, but their destinations live in a `va_list`, so the analyzer cannot
check their widths.

## Limitations and known issues

Legacy Polisher is a review aid, not a sound static analyzer. This release
documents its accuracy limits explicitly so that a low finding count is not
mistaken for a clean bill of health.

### Tree-sitter is a parser, not a semantic analyzer

The analyzer walks tree-sitter syntax trees and matches call spellings. It does
not run the C/C++ preprocessor, invoke a compiler front end, build a symbol
table, or type-check expressions. Consequently it cannot reliably answer
questions that require compiler semantics:

- whether an identifier refers to the intended function, variable, field, or
  type after name lookup;
- which C++ overload a call selects;
- which namespace an unqualified call reaches through argument-dependent lookup
  (ADL);
- what a template instantiation or `auto`/deduced type resolves to;
- what a macro expands to, or whether a `#if` branch is active;
- values flowing through variables, pointer aliasing, casts, or library calls.

### C++ overloads and ADL can cause both kinds of errors

Rule matching is based on the final callee name. That means a user-defined
overload or a function found through ADL whose name happens to be `strcpy`,
`sprintf`, `memcpy`, or another rule name can be reported even if it is not the
legacy C API. Conversely, a real unsafe call reached through a wrapper, alias,
function pointer, template, or different spelling can be missed. Qualified
forms such as `std::strcpy` are matched as the same rule without checking that
the declaration really is the C library function. Treat findings and
suppressions in C++ code with extra care.

### Macros and preprocessing are not handled

Source files are parsed as written; includes are not expanded and macros are
not interpreted. This has several consequences:

- Calls generated by function-like macros, macro aliases, or conditional
  compilation may be missed.
- A project macro named `strcpy` or `sprintf` can be flagged as the C API, or
  can hide the real call from the analyzer.
- Array sizes, format strings, types, and field definitions supplied by macros
  remain unknown, so the analyzer declines to prove those calls safe.
- Only literal `#if 0` and `#if 1` are special-cased. Unknown `#if`/`#ifdef`
  conditions are all scanned, which can report dead branches or duplicates.
- Header-defined types are not followed across files, so member suppression
  only sees definitions in the current file.

Because tree-sitter produces only a syntax tree, these limitations are inherent
to the current architecture rather than bugs that can be fixed by adding a few
more patterns. A compiler-grade or include-aware semantic front end would be a
different design.

### Other known limitations

- The analyzer performs syntax-level matching, not control-flow or data-flow
  analysis. A reported `memcpy` may be safe in context; the finding is a review
  prompt.
- Rule coverage is a fixed list of 48 legacy APIs. Calls through wrappers,
  custom allocators, inline helpers, or APIs outside the list are not reported.
- `.h` files are parsed as C by default. A lightweight content heuristic switches
  to the C++ grammar when it sees common C++ constructs such as `class`,
  `namespace`, or `std::`.
- Source files are parsed as UTF-8. A UTF-8 BOM is accepted; UTF-16 files are
  reported and skipped.
- Parsing is parallel, but analysis is local to each file: the tool does not
  follow types or symbols across translation units. Struct and class member
  suppression therefore only sees definitions in the same file, and fields whose
  size comes from a macro or another header remain unresolved.
- Member suppression resolves one level of `p->field` or `obj.field`. Nested
  chains such as `a.b.c`, casts, and C++ implicit member access (a plain `buf`
  inside a method) keep the finding.
- Context-aware suppression is conservative within its local rules, but it is
  not a formal guarantee of safety. `--show-suppressed-context` exists so
  suppressions can be audited, and `context_aware = false` disables them.
- Parse errors leave the tree incomplete and can hide call sites; a diagnostic is
  emitted and automatic fixes are disabled for that file, but the scan continues.
- The compatibility helpers recreate POSIX-style APIs such as `strlcpy`,
  `asprintf`, and `getline` on platforms where they are missing. The generated
  code itself is portable C11.
- Macro-generated call sites and function-pointer calls may not be detected.
- The common-name rules `random`, `srandom`, and `drand48` match only
  unqualified lowercase C calls. C++ names such as `std::random`, `Random()`,
  and member functions named `random` are not reported.
- The tool does not modify source files unless `--fix` is passed. `--fix` covers
  only the five mechanical rules above; other findings remain review prompts,
  and it never adds includes or rewrites pointers, unknown or macro sizes,
  member calls, used return values (except `getwd`), or files with parse errors.
  A rewrite can still change behavior at runtime by truncating instead of
  overflowing, so review the resulting code and handle returned errors.
- The persistent cache is opt-in. Cache files are ignored when the tool version,
  cache schema, file content, language, or `context_aware` setting changes.
  Entries for deleted files are not removed automatically; clear the cache
  directory to reclaim space.
- Generated shims do not rewrite call sites automatically. Replacing a call
  with a checked wrapper changes return types and semantics (for example,
  `lp_strcpy` returns an `int` error code instead of `char *`).

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The example fixture under `examples/vulnerable` is intentionally unsafe and is
used for manual verification.

## License

Licensed under the Mozilla Public License 2.0 (MPL-2.0). See [LICENSE](LICENSE)
for the full text.

MPL 2.0 is a file-level copyleft license: this project can be combined with
code under other licenses, including proprietary code, but modifications to
MPL-covered files must remain under MPL 2.0.

Files generated by the tool, including the compatibility shim and the reports,
belong to the project they are generated for. They are not covered by the
Legacy Polisher license.
