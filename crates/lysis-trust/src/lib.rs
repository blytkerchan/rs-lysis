//! Whether Lysis may use a plugin (step 4c, "Signed plugins" in
//! `docs/design.md`).
//!
//! A plugin comes with a DER `SignedPluginManifest`: what it offers, the
//! digest of each platform's binary, one or more signatures, and the
//! certificates from each signer up to, but not including, one of Vlinder's
//! built-in roots. [`accept`] checks it and, when one signature's whole check
//! passes, returns an [`AcceptedPlugin`]:
//!
//! - the manifest is well formed: every transform id sits in its plugin's
//!   codec or prep arc, every format list is ascending and includes what it
//!   writes, and the interface version is one this build speaks;
//! - the signer's certificate chains to a built-in root, with each
//!   certificate's signature, validity, basic constraints, key usage and
//!   extended key usage checked (a strict subset of RFC 5280: unknown
//!   critical extensions, name constraints and policies are refused);
//! - every certificate below the root carries `pluginArcs`, and every id the
//!   manifest names is allowed by all of them;
//! - the plugin signature verifies over a `PluginSignedContext` that names
//!   the signer's whole certificate;
//! - the owner's [`TrustPolicy`] doesn't distrust a certificate or key on the
//!   path or ask for a newer `versionNumber`.
//!
//! Roots are SLH-DSA-SHA2-256s and every certificate below them, and every
//! plugin signature, is ML-DSA-87 (Ronald, 2026-12-24). The allowed lists can
//! only be narrowed.
//!
//! Not yet (step 4c2): RFC 3161 timestamps and CRLs. Until then a signature
//! counts only while its whole chain is valid now, and nothing runs a plugin
//! before step 4e.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

mod accept;
pub mod algs;
pub mod asn1;
mod cert;
mod chain;
mod crl;
pub mod error;
mod manifest;
pub mod oids;
pub mod policy;
mod tlv;
mod tsp;

pub use accept::{
    AcceptedPlugin, Claim, PLUGIN_SIGNATURE_CONTEXT, accept, accept_manifest, claimed_plugin,
};
pub use error::{Error, ErrorKind, Result};
pub use manifest::good_name;
pub use policy::{DEV_ROOTS, Roots, TrustLimits, TrustPolicy, TrustStore};

// Fail-safe: a release-profile build refuses developer roots even if its
// workflow forgets `--cfg lysis_release`. (`cargo fuzz -O -a` and tests keep
// debug assertions on.)
#[cfg(all(feature = "dev-roots", any(lysis_release, not(debug_assertions))))]
compile_error!(
    "a release build (release profile or --cfg lysis_release) can't have the dev-roots feature: it would let a config trust any root"
);
