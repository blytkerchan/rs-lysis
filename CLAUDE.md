# Working on Lysis

Lysis is a Rust archiver: a library crate (`crates/lysis`) with a thin CLI
(`crates/lysis-cli`). `docs/design.md` is the specification, including the
ASN.1 module of the on-disk format. Read the parts a change touches before
writing code. `CONTRIBUTING.md` has the general rules; this file adds what a
Claude Code session must do.

## Every change

1. **Scenarios first.** Write the Gherkin scenario (`tests/features/*.feature`)
   and the unit tests for the change, run them, and see them fail for the
   right reason before writing the code. Say in the PR that you did.
2. **Coverage of new code: at least 95% of lines and 95% of branches.** CI
   enforces this on every pull request (job "coverage of new code"). Check it
   locally before pushing:

   ```bash
   cargo +nightly llvm-cov --branch --workspace --lcov --output-path lcov.info
   python3 scripts/coverage/diff_coverage.py --lcov lcov.info --base origin/dev
   ```

   Use the PR's base branch for `--base` when the PR is stacked. Test modules
   carry `#[cfg_attr(coverage_nightly, coverage(off))]` so they don't count.
   Don't game the number: test behaviour, not lines.
3. **Two reviews before a PR is ready, both on Opus.** Run the
   `adversarial-reviewer` and `security-reviewer` subagents
   (`.claude/agents/`) on the PR's diff. Fix every confirmed finding in the
   same PR with a test that failed before the fix. Report the rest, with
   reasons, in the PR description. Security matters here: the format will
   carry encryption (a post-quantum/traditional hybrid KEM, Argon2id, AES key
   wrap, AEAD), and every archive is untrusted input.
4. **Checks.** `cargo fmt --all --check`, `cargo clippy --workspace
   --all-targets -- -D warnings`, `cargo test --workspace`, and markdownlint
   on changed Markdown. CI runs them on Linux and Windows on the latest stable
   Rust.
5. **Conventional Commits.** Format changes are breaking unless they only add
   a codec or prep kind.

## Limits

- Never weaken a test, skip one or lower the gate to get green.
- Don't publish anything: the repository is private and the crates are not
  for crates.io.
- Material marked for the DNP CSTF (the KEM paper) stays out of the repo
  beyond what the code and design need. Never commit the paper itself.
- Merging is the maintainer's decision.
