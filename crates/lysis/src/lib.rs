//! Lysis: a per-file best-compressor archiver.
//!
//! All of Lysis's behaviour lives in this library so it can be embedded in
//! other software; the `lysis` command (crate `lysis-cli`) is a thin wrapper.
//! See `docs/design.md` for the design. Every behaviour lands with a BDD
//! scenario under `tests/features/` and unit tests.
//!
//! So far: the DER record layer ([`container`]) and the ASN.1 types of the
//! `Lysis-Format-1` module for unencrypted archives ([`format`]).

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod archive;
pub mod chunk;
pub mod codec;
pub mod container;
pub mod crypt;
pub mod error;
pub mod files;
pub mod format;
pub mod hash;
pub mod limits;
pub mod links;
pub mod names;
pub mod restore;
pub mod steps;
pub use lysis_winacl::winsd;
pub mod xattrs;

/// The DER crate the format types are built on, so callers (and the fuzz
/// targets) encode and decode with the same version.
pub use der;
pub use error::{Error, Result};
pub use hash::HashAlgorithm;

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
