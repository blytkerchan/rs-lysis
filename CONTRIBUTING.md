# Contributing to Lysis

## Tests come first

Every change is covered by both kinds of test, written before the code:

- **BDD (acceptance):** a Gherkin scenario in `tests/features/*.feature`, run by
  [cucumber](https://crates.io/crates/cucumber) through `tests/bdd.rs`. Write
  the scenario first, watch it fail, then make it pass. Behaviour such as the
  round-trip check, codec selection and DER parsing is described here.
- **TDD (unit):** `#[cfg(test)]` tests next to the code in `src/`. Red, green,
  refactor.

Run both:

```bash
cargo test --lib --bins   # unit tests
cargo test --test bdd     # acceptance tests
```

CI runs both on Linux (static musl) and Windows (static CRT), plus `cargo fmt`
and `cargo clippy -D warnings`. A pull request without tests for its change
isn't ready for review.

## Coverage of new code

New code needs at least **95% line coverage and 95% branch coverage**. CI
measures it on every pull request with `cargo llvm-cov --branch` (on nightly,
because branch coverage is still unstable in rustc) and checks only the lines
the pull request adds, with `scripts/coverage/diff_coverage.py`:

```bash
cargo +nightly llvm-cov --branch --workspace --lcov --output-path lcov.info
python3 scripts/coverage/diff_coverage.py --lcov lcov.info --base origin/dev
```

Test modules are marked `#[cfg_attr(coverage_nightly, coverage(off))]` so they
don't count.

## Reviews

Every pull request gets an adversarial review and a security review before it
is ready, both run with Opus models (the `adversarial-reviewer` and
`security-reviewer` agents in `.claude/agents/`). Confirmed findings are fixed
in the same pull request, each with a test that failed before the fix; the
rest are listed in the pull request with the reason. Security carries extra
weight in this project because of the encryption and because every archive is
untrusted input.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/):
`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `ci:`, `chore:`, with `!` or a
`BREAKING CHANGE:` footer for breaking changes. release-please reads them to
pick the next version and write `CHANGELOG.md`, so the squash-merge message is
what counts.

Changes to the on-disk format (`docs/design.md`, "File format") are always
`feat!:` or `fix!:` unless they only add a new codec or prep kind, because old
archives must stay readable.

## Branches

`dev` is the default branch. Work on a branch and open a pull request against
`dev`.
