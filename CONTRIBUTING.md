# Contributing to Legacy Polisher

Thanks for taking the time to contribute. This project is small and deliberately
conservative, so a short conversation before a large change saves everyone time.

## License of contributions

This project is licensed under the Mozilla Public License 2.0 (MPL-2.0).

There is no Contributor License Agreement (CLA). By opening a pull request you
agree that your contribution is licensed under MPL-2.0 ("inbound = outbound") and
that you have the right to submit it. Please sign off your commits:

```sh
git commit -s -m "Add a rule for vsprintf"
```

The `-s` flag adds a `Signed-off-by` trailer, which is the Developer Certificate
of Origin (DCO): <https://developercertificate.org/>

Do not add code copied from another project unless its license is compatible with
MPL-2.0 and you state where it came from.

## Development setup

You need Rust 1.90 or newer and a C/C++ build toolchain for the tree-sitter
grammars. See the "Requirements" section of the README.

```sh
cargo build
cargo test --all-targets
cargo run -- scan examples/vulnerable --fail-on none
```

The example fixture under `examples/vulnerable` is intentionally unsafe and is
the quickest way to see the analyzer work.

## What fits the project

- The CLI stays small: the only commands are `scan` and `rules`.
- All code, comments, CLI text, and documentation are in English.
- The tool reports; it does not rewrite source files.
- New detections are syntax-level and include a message, a suggested replacement,
  a severity, and a CWE reference where one exists.
- Prefer a small number of high-signal rules over a long list of noisy ones.

## Adding a detection rule

Rules live in `src/analyzer.rs`. Each rule has:

- a stable rule ID,
- the function name to match,
- a severity and CWE reference,
- a human-readable explanation,
- a suggested replacement,
- an optional shim wrapper name.

Add a unit test next to the existing rule tests and run the analyzer against
`examples/vulnerable` to confirm the finding appears in the text report.

## Before opening a pull request

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

All three must pass. The same checks run in CI on Ubuntu, macOS, and Windows.

Keep pull requests focused. A bug fix and an unrelated refactor belong in
separate pull requests. If you are unsure whether a change fits, open an issue
first and describe what you want to do.

## Reporting bugs and requesting rules

Use the issue templates. For anything security-related, follow
[SECURITY.md](SECURITY.md) instead of opening a public issue.
