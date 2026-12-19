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
