//! The built-in roots, the owner's trust policy and the limits on what is
//! read.

use std::collections::{BTreeMap, BTreeSet};

use der::asn1::ObjectIdentifier;

use crate::algs::{DigestAlgorithm, SignatureAlgorithm};
use crate::cert::Cert;
use crate::error::{Result, refused};

/// The DER certificates of Vlinder's plugin roots, compiled in. Two
/// SLH-DSA-SHA2-256s roots, a main one and a spare, so a stolen root can be
/// distrusted in the config and the spare take over without a release
/// (Ronald, 2026-12-24). Empty until the CA's root certificates exist; until
/// then a release accepts no plugin.
const BUILTIN_ROOTS: &[&[u8]] = &[];

/// The roots a plugin's chain may end at.
///
/// A release uses [`Roots::builtin`] only. [`Roots::from_der`] is for tests
/// and for library users who build their own tool: no config key, flag or
/// environment variable reaches it.
#[derive(Clone, Debug)]
pub struct Roots {
    pub(crate) certs: Vec<Cert>,
}

impl Roots {
    /// Vlinder's built-in plugin roots.
    ///
    /// # Panics
    /// Only if a compiled-in root doesn't parse, which a test rules out.
    #[must_use]
    pub fn builtin() -> Self {
        Self::from_der(BUILTIN_ROOTS).expect("the built-in roots parse")
    }

    /// Roots from their DER certificates. Each must be an SLH-DSA-SHA2-256s
    /// certificate, and no two may share a key.
    ///
    /// # Errors
    /// When a certificate doesn't parse, isn't SLH-DSA-SHA2-256s or repeats
    /// another's key.
    pub fn from_der(certs: &[&[u8]]) -> Result<Self> {
        let mut out = Vec::with_capacity(certs.len());
        let mut keys = BTreeSet::new();
        for der in certs {
            let c = Cert::parse(der)?;
            if c.key_alg != SignatureAlgorithm::SlhDsaSha2_256s {
                return refused(format!(
                    "a root's key must be SLH-DSA-SHA2-256s, not {}",
                    c.key_alg.name()
                ));
            }
            if !keys.insert(c.key_digest) {
                return refused("two roots have the same key");
            }
            out.push(c);
        }
        Ok(Self { certs: out })
    }

    /// How many roots there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.certs.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }
}

/// What the owner tightens (the config file sets these from step 4e). It can
/// distrust certificates and keys, ask for a minimum `versionNumber` and
/// narrow the allowed algorithms, never widen them.
#[derive(Clone, Debug)]
pub struct TrustPolicy {
    distrusted: BTreeSet<[u8; 32]>,
    min_versions: BTreeMap<ObjectIdentifier, u64>,
    root_algorithms: BTreeSet<SignatureAlgorithm>,
    certificate_algorithms: BTreeSet<SignatureAlgorithm>,
    digests: BTreeSet<DigestAlgorithm>,
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self {
            distrusted: BTreeSet::new(),
            min_versions: BTreeMap::new(),
            root_algorithms: Self::ROOT_ALGORITHMS.into_iter().collect(),
            certificate_algorithms: Self::CERTIFICATE_ALGORITHMS.into_iter().collect(),
            digests: DigestAlgorithm::ALL.into_iter().collect(),
        }
    }
}

impl TrustPolicy {
    /// The algorithms a root may sign with.
    pub const ROOT_ALGORITHMS: [SignatureAlgorithm; 1] = [SignatureAlgorithm::SlhDsaSha2_256s];
    /// The algorithms every certificate below a root, and every plugin
    /// signature, may use.
    pub const CERTIFICATE_ALGORITHMS: [SignatureAlgorithm; 1] = [SignatureAlgorithm::MlDsa87];

    /// Distrust the certificate or key whose SHA-256 is `digest`: of a
    /// certificate's whole DER, or of the DER `SubjectPublicKeyInfo` of its
    /// key. A distrusted root ends no chain.
    pub fn distrust(&mut self, digest: [u8; 32]) -> &mut Self {
        self.distrusted.insert(digest);
        self
    }

    /// Refuse builds of `plugin_id` older than `version_number`.
    pub fn require_version(
        &mut self,
        plugin_id: ObjectIdentifier,
        version_number: u64,
    ) -> &mut Self {
        self.min_versions.insert(plugin_id, version_number);
        self
    }

    /// Keep only those of `algorithms` that roots may already use.
    pub fn narrow_root_algorithms(&mut self, algorithms: &[SignatureAlgorithm]) -> &mut Self {
        self.root_algorithms.retain(|a| algorithms.contains(a));
        self
    }

    /// Keep only those of `algorithms` that certificates may already use.
    pub fn narrow_certificate_algorithms(
        &mut self,
        algorithms: &[SignatureAlgorithm],
    ) -> &mut Self {
        self.certificate_algorithms
            .retain(|a| algorithms.contains(a));
        self
    }

    /// Keep only those of `digests` that are already allowed.
    pub fn narrow_digests(&mut self, digests: &[DigestAlgorithm]) -> &mut Self {
        self.digests.retain(|d| digests.contains(d));
        self
    }

    pub(crate) fn is_distrusted(&self, digest: &[u8; 32]) -> bool {
        self.distrusted.contains(digest)
    }

    pub(crate) fn min_version(&self, plugin_id: &ObjectIdentifier) -> u64 {
        self.min_versions.get(plugin_id).copied().unwrap_or(1)
    }

    pub(crate) fn root_allows(&self, a: SignatureAlgorithm) -> bool {
        self.root_algorithms.contains(&a)
    }

    pub(crate) fn certificate_allows(&self, a: SignatureAlgorithm) -> bool {
        self.certificate_algorithms.contains(&a)
    }

    pub(crate) fn digest_allows(&self, d: DigestAlgorithm) -> bool {
        self.digests.contains(&d)
    }
}

/// Limits on what is read, so a hostile manifest costs little. Each has a
/// default and is a setting (the config file sets them from step 4e).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustLimits {
    /// The largest `SignedPluginManifest`, in octets (`max-plugin-manifest`,
    /// default 1 MiB).
    pub max_plugin_manifest: usize,
    /// The most certificates a manifest may carry (default 16).
    pub max_certificates: usize,
    /// The most certificates on a path below the root, the signer's
    /// included (default 8).
    pub max_path: usize,
    /// The most transforms a manifest may offer (default 256, as many as a
    /// plugin's hello may).
    pub max_transforms: usize,
    /// The most format versions one transform may read (default 64, as in
    /// the hello).
    pub max_reads: usize,
    /// The most binaries a manifest may list (default 64).
    pub max_binaries: usize,
    /// The most entries one certificate's `pluginArcs` may have (default
    /// 256).
    pub max_arcs: usize,
}

impl Default for TrustLimits {
    fn default() -> Self {
        Self {
            max_plugin_manifest: 1 << 20,
            max_certificates: 16,
            max_path: 8,
            max_transforms: 256,
            max_reads: 64,
            max_binaries: 64,
            max_arcs: 256,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn builtin_roots_parse() {
        // Empty until the CA's two root certificates exist; then this checks
        // that both are there.
        let r = Roots::builtin();
        assert_eq!(r.len(), BUILTIN_ROOTS.len());
        assert!(r.is_empty());
    }

    #[test]
    fn narrowing_never_widens() {
        let mut p = TrustPolicy::default();
        assert!(p.root_allows(SignatureAlgorithm::SlhDsaSha2_256s));
        assert!(!p.root_allows(SignatureAlgorithm::MlDsa87));
        p.narrow_root_algorithms(&SignatureAlgorithm::ALL);
        assert!(!p.root_allows(SignatureAlgorithm::MlDsa87));
        p.narrow_certificate_algorithms(&[SignatureAlgorithm::SlhDsaSha2_256s]);
        assert!(!p.certificate_allows(SignatureAlgorithm::MlDsa87));
        assert!(!p.certificate_allows(SignatureAlgorithm::SlhDsaSha2_256s));
        p.narrow_digests(&[DigestAlgorithm::Sha384]);
        assert!(p.digest_allows(DigestAlgorithm::Sha384));
        assert!(!p.digest_allows(DigestAlgorithm::Sha256));
        let id = ObjectIdentifier::new_unwrap("1.2.3");
        assert_eq!(p.min_version(&id), 1);
        p.require_version(id, 5).distrust([1; 32]);
        assert_eq!(p.min_version(&id), 5);
        assert!(p.is_distrusted(&[1; 32]));
        assert!(!p.is_distrusted(&[2; 32]));
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod roots_tests {
    use super::*;

    #[test]
    fn roots_must_be_slh_dsa_and_distinct() {
        let r = lysis_testkit::roots();
        let e = Roots::from_der(&[&lysis_testkit::issuing(0).der]).unwrap_err();
        assert!(e.message().contains("must be SLH-DSA-SHA2-256s"), "{e}");
        let e = Roots::from_der(&[&r[0].der, &r[0].der]).unwrap_err();
        assert!(e.message().contains("same key"), "{e}");
        assert_eq!(
            Roots::from_der(&lysis_testkit::root_ders()).unwrap().len(),
            2
        );
    }
}
