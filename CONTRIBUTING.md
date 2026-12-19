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
cargo test --lib --bins          # unit tests
cargo test --test bdd            # acceptance tests
cargo test --test properties     # property tests
```

CI runs both on Linux (static musl) and Windows (static CRT), plus `cargo fmt`
and `cargo clippy -D warnings`. A pull request without tests for its change
isn't ready for review.

## Untrusted input: property tests and fuzzing

Every archive is untrusted input, so the code that reads one gets two more
kinds of test:

- **Property tests** in `crates/lysis/tests/properties.rs`
  ([proptest](https://crates.io/crates/proptest)): generated archives must
  read back what was written, also after an append; every truncation and any
  bytes after the trailer must be rejected; a changed byte anywhere must
  either make the archive unreadable or leave the manifest and every payload
  that reads back unchanged; arbitrary bytes must never panic. Set
  `PROPTEST_CASES` to run more than the default 256 cases.
- **Fuzz targets** in `fuzz/` ([cargo-fuzz](https://crates.io/crates/cargo-fuzz),
  nightly, Linux or macOS): `trailer`, `records`, `der_records` (whatever
  decodes must encode back to the same bytes) and `open_archive` (open, read
  every payload, append). The crate is outside the workspace, so stable
  builds never see it. Seeds are in `fuzz/seeds/`. CI runs each target for
  60 seconds; run them longer before changing the reader:

  ```bash
  cd fuzz
  cargo +nightly fuzz run -O open_archive corpus/open_archive seeds/archives -- -max_total_time=600
  ```

  A crash leaves its input in `fuzz/artifacts/<target>/`. Fix it with a
  unit test or property that uses that input and fails before the fix.

New reader code must be reachable from a fuzz target and covered by a
property.

## Coverage

The workspace needs at least **95% line coverage and 95% branch coverage**,
measured over all of it, since all of it is new code. CI measures it on every
push and pull request with `cargo llvm-cov --branch` (on nightly, because
branch coverage is still unstable in rustc):

```bash
cargo +nightly llvm-cov --branch --workspace \
    --json --output-path coverage.json --fail-under-lines 95
cargo run -q -p coverage-gate -- --json coverage.json
```

Branches are counted per instantiation by `coverage-gate`
(`crates/coverage-gate`): generic code can behave differently with each type,
so every instantiation of a generic function must reach 95% on its own, and
the total counts each instantiation separately. Copies of one function that
separate test binaries make (the unit-test build and the build an integration
test links) are merged, since they are the same code. Keep the logic in
non-generic code over trait objects, with generic functions as thin wrappers,
so each type runs the same tested code.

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
