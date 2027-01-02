<!-- A copy of CLAUDE.md, for GitHub Copilot. Change CLAUDE.md and copy it here: CI checks that the two match below this comment. -->

# Working on Lysis

Lysis is a Rust archiver: a library crate (`crates/lysis`) with a thin CLI
(`crates/lysis-cli`). `docs/design.md` is the specification, including the
ASN.1 module of the on-disk format. Read the parts a change touches before
writing code. `CONTRIBUTING.md` has the general rules; this file adds what a
Claude Code session must do. `.github/copilot-instructions.md` is a copy of
it, so GitHub Copilot follows the same rules: change both together, and CI
checks that they match.

## Unsafe code

The workspace forbids `unsafe`, except in these named crates:

- `crates/lysis-winfs`, the Windows file-system calls: the Windows half
  of the config file's permission check, the file attributes and security
  descriptors that extract records and sets back, file ids for hard links,
  and alternate data streams. Only Windows file-system code goes here;
- `crates/lysis-spawn`, the plugin host's loop over a plugin's pipes and
  the plugin sandbox. Its Windows module needs overlapped I/O, and its
  `exec` module runs between fork and exec on Unix (closing inherited
  descriptors and, on Linux, seccomp, Landlock and `execveat`), and its
  `winproc` module starts a plugin on Windows with `CreateProcessW` (an
  AppContainer, a job object and a handle list); its test
  probe, `lysis-sandbox-probe`, makes raw system calls. Its `unix` and
  `program` modules forbid `unsafe`.

Keep it there, small, with a `// SAFETY:` comment on every block, and don't
add `unsafe` anywhere else.

## Hand-written DER

Where `der` and `der_derive` can't express what the format needs
(context-tagged DEFAULT fields, EXPLICIT choices, ENUMERATED values,
lengths past `der`'s limits, element-by-element reading), use the helpers
in `crates/lysis-der`, and add any new one there with its tests. Don't
write tag, length or framing code anywhere else.

## The preflate plugin

`crates/lysis-preflate` is a plugin program, released on its own. It
depends on preflate-rs, whose `cabac` dependency is LGPL-3.0-or-later, so no
other crate may depend on it: the Lysis library and CLI must stay free of
LGPL code. Its prepped stream is an archive format (format 1, described in
its `format` module and in `docs/design.md`); changing what it writes, or
the preflate-rs version, is a new format version, never an edit to format 1.

## Developer roots

`lysis-trust`'s `dev-roots` feature (forwarded by `lysis-plugin`) lets a
`TrustStore` trust plugin and timestamp roots a developer supplies. Only
tests (through `lysis-testkit`) and development builds turn it on. Never put
it in a crate's default features. A release-profile build, or one with
`--cfg lysis_release`, refuses to compile with it, so build the release
binary alone (`cargo build --release -p lysis-cli`): the test kit is a
workspace member, and `cargo build --release --workspace` fails by design.

## Every change

1. **Scenarios first.** Write the Gherkin scenario (`tests/features/*.feature`)
   and the unit tests for the change, run them, and see them fail for the
   right reason before writing the code. Say in the PR that you did.
2. **Coverage: at least 95% of lines and 95% of branches, for the whole
   workspace.** Everything here is new code, so the gate applies to all of
   it. CI enforces it on every push and pull request (job "coverage").
   Check it locally before pushing:

   ```bash
   cargo +nightly llvm-cov --branch --workspace \
       --json --output-path coverage.json --fail-under-lines 95
   cargo run -q -p coverage-gate -- --json coverage.json
   ```

   Branches count per instantiation: generic code can behave differently
   with each type, so every instantiation of a generic function must reach
   95% on its own (copies of one function in separate test binaries are
   merged). Keep the logic in non-generic code over `&mut dyn Read` and the
   like, with generic functions as thin wrappers, so each type runs the same
   tested code. Test modules carry
   `#[cfg_attr(coverage_nightly, coverage(off))]` so they don't count.
   Don't game the number: test behaviour, not lines.
3. **Two reviews before a PR is ready, both on Opus.** Run the
   `adversarial-reviewer` and `security-reviewer` subagents
   (`.claude/agents/`) on the PR's diff. Fix every confirmed finding in the
   same PR with a test that failed before the fix. Report the rest, with
   reasons, in the PR description. Security matters here: the format will
   carry encryption (a post-quantum/traditional hybrid KEM, Argon2id, AES key
   wrap, AEAD), and every archive is untrusted input.
4. **Untrusted input.** Code that reads archive bytes must be exercised by
   a fuzz target in `fuzz/` (behind the digest and CRC checks too, as the
   `sealed_*` targets do) and covered by a property in
   `crates/lysis/tests/properties.rs` or `archive_properties.rs`. Before pushing a change to the reader,
   run the affected fuzz targets for at least ten minutes (see
   `CONTRIBUTING.md`) and turn every crash into a failing test first.
5. **Checks.** `cargo fmt --all --check`, `cargo clippy --workspace
   --all-targets -- -D warnings`, `cargo test --workspace`, and markdownlint
   on changed Markdown. CI runs them on Linux and Windows on the latest stable
   Rust. On Linux, test with `--target x86_64-unknown-linux-musl` (and
   measure coverage the same way): the plugin tests run the test plugin in
   the sandbox, which runs only statically linked programs. The CLI's plugin
   scenarios need a developer build: `cargo test -p lysis-cli --features
   dev-roots --test bdd`, after `cargo test --workspace --lib --bins` has
   built the test plugin; coverage adds `--features lysis-cli/dev-roots`.
6. **Conventional Commits.** Format changes are breaking unless they only add
   a codec or prep kind.

## Limits

- Never weaken a test, skip one or lower the gate to get green.
- Don't publish anything: the repository is private and the crates are not
  for crates.io.
- Material marked for the DNP CSTF (the KEM paper) stays out of the repo
  beyond what the code and design need. Never commit the paper itself.
- Merging is the maintainer's decision.
