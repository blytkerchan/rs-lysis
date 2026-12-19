//! Lysis: a per-file best-compressor archiver.
//!
//! All of Lysis's behaviour lives in this library so it can be embedded in
//! other software; the `lysis` command (crate `lysis-cli`) is a thin wrapper.
//! See `docs/design.md` for the design. This crate is scaffolding only so far:
//! every behaviour lands with a BDD scenario under `tests/features/` and unit
//! tests written before the code they cover.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

/// The library version, set by release-please in the workspace `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The version line a front end shows, e.g. `lysis --version`.
#[must_use]
pub fn version_line() -> String {
    format!("lysis {VERSION}")
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn version_line_starts_with_the_tool_name() {
        assert!(version_line().starts_with("lysis "));
    }

    #[test]
    fn version_line_carries_the_crate_version() {
        assert!(version_line().ends_with(env!("CARGO_PKG_VERSION")));
    }
}
