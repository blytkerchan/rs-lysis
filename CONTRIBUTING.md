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
cargo test --test properties --test archive_properties  # property tests
```

On Linux, add `--target x86_64-unknown-linux-musl` (with `musl-tools`
installed): the plugin tests run the test plugin in the plugin sandbox,
which runs only statically linked programs, so a default glibc build of the
test plugin is refused as "isn't statically linked".

The CLI's plugin scenarios install the test plugin, signed under the test
roots, which only a developer build trusts. Run them with
`cargo test -p lysis-cli --features dev-roots --test bdd`, after a run that
builds the test plugin (such as `cargo test --workspace --lib --bins`), and
measure coverage with `--features lysis-cli/dev-roots`.

CI runs both on Linux (static musl) and Windows (static CRT), plus `cargo fmt`
and `cargo clippy -D warnings`. A pull request without tests for its change
isn't ready for review.

## Untrusted input: property tests and fuzzing

Every archive is untrusted input, so the code that reads one gets two more
kinds of test:

- **Property tests** in `crates/lysis/tests/properties.rs` and
  `crates/lysis/tests/archive_properties.rs` (compressed files, any mix of
  excluded codecs, appends and damage)
  ([proptest](https://crates.io/crates/proptest)), over generated archives
  that use every manifest field (several parts, codecs with parameters, prep
  steps, restored digests, chunking, times, modes):
  - they read back what was written, field for field, also after an append;
  - every entry point accepts them;
  - every truncation and any bytes after the trailer are rejected;
  - a changed byte anywhere either makes the archive unreadable or leaves
    the manifest and every payload that reads back unchanged. This covers
    accidental damage only: the digests are not keyed, so it says nothing
    about a deliberate edit that recomputes them;
  - arbitrary bytes, alone or after a valid header record, never panic.

  Set `PROPTEST_CASES` to run more than the default 256 cases.
- **Fuzz targets** in `fuzz/` ([cargo-fuzz](https://crates.io/crates/cargo-fuzz),
  nightly, Linux or macOS). The crate is outside the workspace, so stable
  builds never see it. Seeds are in `fuzz/seeds/`.
  - `trailer` and `records`: the trailer and the record framing, for
    panics, hangs and unbounded allocation;
  - `der_records`: whatever decodes must encode back to the same bytes;
  - `open_archive`: open, check the chain of manifests, read every payload
    and append; payloads that read back must match their digests, an archive
    that opens has its header bound, and an append keeps a sound chain sound;
  - `sealed_manifest` and `sealed_trailer`: the input becomes the manifest
    or the trailer of a valid archive with the digest and CRC recomputed, so
    the checks behind them are fuzzed too, not only the integrity checks;
  - `sealed_chain`: the input becomes the three manifests of a valid archive
    with every trailer recomputed, so the chain check sees damaged older
    manifests and links;
  - `extract`: open with the archive reader, verify and extract every file;
    what extracts must match its content digest;
  - `decode`: the input becomes a zstd, xz or stored payload with honest or
    lying parameters; decoding must never write more than the recorded size;
  - `paths`: an accepted path must stay under the extraction directory.

  CI runs each target for 60 seconds with overflow checks and debug
  assertions on (`-a`), keeping its corpus between runs. Run them longer
  before changing the reader:

  ```bash
  cd fuzz
  cargo +nightly fuzz run -O -a sealed_manifest corpus/sealed_manifest seeds/manifests \
      -- -max_total_time=600 -timeout=10
  ```

  A crash leaves its input in `fuzz/artifacts/<target>/`. Fix it with a
  unit test or property that uses that input and fails before the fix.

New reader code must be exercised by a fuzz target, past the digest and
CRC checks where it sits behind them, and covered by a property.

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
