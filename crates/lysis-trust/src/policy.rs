//! The built-in roots, the owner's trust policy and the limits on what is
//! read.

use std::collections::{BTreeMap, BTreeSet};

use der::asn1::ObjectIdentifier;

use crate::algs::{DigestAlgorithm, SignatureAlgorithm};
use crate::cert::Cert;
use crate::error::{Result, refused};

/// The DER certificates that anchor timestamp authorities, compiled in:
/// Vlinder's TSA, whose key is ML-DSA-87 (Ronald, 2026-12-24). Empty until
/// its certificate exists; if the CA certifies it under the plugin roots,
/// this list holds those roots.
const BUILTIN_TSA_ROOTS: &[&[u8]] = &[];

/// The DER certificates of Vlinder's plugin roots, compiled in. Two
/// SLH-DSA-SHA2-256s roots, a main one and a spare, so a stolen root can be
/// distrusted in the config and the spare take over without a release
/// (Ronald, 2026-12-24). Empty until the CA's root certificates exist; until
/// then a release accepts no plugin.
const BUILTIN_ROOTS: &[&[u8]] = &[];

/// The roots a plugin's chain may end at.
///
/// A release uses `Roots::builtin` only, and no other roots can be made in
/// it: `Roots::from_der` exists only in this crate's tests and in
/// development builds (the `dev-roots` feature), which a release-profile or
/// `--cfg lysis_release` build refuses to compile.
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
        Self::parse(BUILTIN_ROOTS).expect("the built-in roots parse")
    }

    /// The built-in anchors for timestamp authorities.
    ///
    /// # Panics
    /// Only if a compiled-in anchor doesn't parse, which a test rules out.
    #[must_use]
    pub fn builtin_tsa() -> Self {
        Self::parse(BUILTIN_TSA_ROOTS).expect("the built-in TSA roots parse")
    }

    /// Roots from their DER certificates. Each must be an SLH-DSA-SHA2-256s
    /// certificate, and no two may share a key. Only tests and development
    /// builds (the `dev-roots` feature) can make roots other than the
    /// built-in ones.
    ///
    /// # Errors
    /// When a certificate doesn't parse, isn't SLH-DSA-SHA2-256s or repeats
    /// another's key.
    #[cfg(any(test, feature = "dev-roots"))]
    pub fn from_der(certs: &[&[u8]]) -> Result<Self> {
        Self::parse(certs)
    }

    fn parse(certs: &[&[u8]]) -> Result<Self> {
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

/// What Lysis trusts and knows: the plugin roots, the roots of timestamp
/// authorities, and CRLs given besides the ones a manifest bundles (from the
/// plugin's folder and the config).
#[derive(Clone, Debug)]
pub struct TrustStore {
    /// Where a plugin signer's chain may end.
    pub roots: Roots,
    /// Where a timestamp authority's chain may end.
    pub tsa_roots: Roots,
    /// More DER CRLs.
    pub crls: Vec<Vec<u8>>,
}

/// Whether this build can trust developer roots (the `dev-roots` feature).
/// A release build never can.
pub const DEV_ROOTS: bool = cfg!(feature = "dev-roots");

#[cfg(feature = "dev-roots")]
impl TrustStore {
    /// The built-in store with `plugin_roots` added to the plugin roots and
    /// `tsa_roots` to the timestamp roots: DER certificates a developer
    /// supplies, under the same rules as the built-in roots. Development
    /// builds only.
    ///
    /// # Errors
    /// As [`Roots::from_der`], for the built-in and added roots together.
    pub fn with_dev_roots(plugin_roots: &[&[u8]], tsa_roots: &[&[u8]]) -> Result<Self> {
        let join = |builtin: &[&'static [u8]], added: &[&[u8]]| -> Result<Roots> {
            let all: Vec<&[u8]> = builtin
                .iter()
                .copied()
                .chain(added.iter().copied())
                .collect();
            Roots::parse(&all)
        };
        Ok(Self {
            roots: join(BUILTIN_ROOTS, plugin_roots)?,
            tsa_roots: join(BUILTIN_TSA_ROOTS, tsa_roots)?,
            crls: Vec::new(),
        })
    }
}

impl Default for TrustStore {
    fn default() -> Self {
        Self {
            roots: Roots::builtin(),
            tsa_roots: Roots::builtin_tsa(),
            crls: Vec::new(),
        }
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
    timestamp_required: bool,
    crl_required: bool,
    clock_skew: u64,
    crl_grace: u64,
    tsa_policies: BTreeSet<ObjectIdentifier>,
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self {
            distrusted: BTreeSet::new(),
            min_versions: BTreeMap::new(),
            root_algorithms: Self::ROOT_ALGORITHMS.into_iter().collect(),
            certificate_algorithms: Self::CERTIFICATE_ALGORITHMS.into_iter().collect(),
            digests: DigestAlgorithm::ALL.into_iter().collect(),
            timestamp_required: true,
            crl_required: true,
            clock_skew: 5 * 60,
            crl_grace: 7 * 24 * 60 * 60,
            tsa_policies: BTreeSet::new(),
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

    /// Whether every plugin signature needs a timestamp
    /// (`plugin-timestamp-required`, default true). Without one, a signature
    /// counts only while its whole chain is valid now and none of it is
    /// revoked.
    pub fn set_timestamp_required(&mut self, required: bool) -> &mut Self {
        self.timestamp_required = required;
        self
    }

    /// Whether every certificate on a path needs a CRL from its issuer
    /// (`plugin-crl-required`, default true).
    pub fn set_crl_required(&mut self, required: bool) -> &mut Self {
        self.crl_required = required;
        self
    }

    /// How far a timestamp's `genTime` may be ahead of the local clock, in
    /// seconds (`plugin-clock-skew`, default 5 minutes).
    pub fn set_clock_skew(&mut self, seconds: u64) -> &mut Self {
        self.clock_skew = seconds;
        self
    }

    /// How long after a signature's time a CRL must have been issued to
    /// count for it, in seconds (`plugin-crl-grace`, default 7 days).
    pub fn set_crl_grace(&mut self, seconds: u64) -> &mut Self {
        self.crl_grace = seconds;
        self
    }

    /// Accept only timestamps under one of these TSA policies. Empty, the
    /// default, accepts any.
    pub fn accept_tsa_policy(&mut self, policy: ObjectIdentifier) -> &mut Self {
        self.tsa_policies.insert(policy);
        self
    }

    pub(crate) const fn timestamp_required(&self) -> bool {
        self.timestamp_required
    }

    pub(crate) const fn crl_required(&self) -> bool {
        self.crl_required
    }

    /// `plugin-clock-skew`, in seconds.
    #[must_use]
    pub const fn clock_skew(&self) -> u64 {
        self.clock_skew
    }

    /// `plugin-crl-grace`, in seconds.
    #[must_use]
    pub const fn crl_grace(&self) -> u64 {
        self.crl_grace
    }

    pub(crate) fn tsa_policy_allowed(&self, policy: &ObjectIdentifier) -> bool {
        self.tsa_policies.is_empty() || self.tsa_policies.contains(policy)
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
    /// The most CRLs considered, bundled and given together (default 64).
    pub max_crls: usize,
    /// The largest CRL file read from beside a plugin, in octets (`max-crl`,
    /// default 1 MiB).
    pub max_crl: usize,
    /// The most timestamp tokens one signature may carry (default 8).
    pub max_timestamps: usize,
    /// The most certificates one timestamp token may carry (default 8).
    pub max_token_certificates: usize,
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
            max_crls: 64,
            max_crl: 1 << 20,
            max_timestamps: 8,
            max_token_certificates: 8,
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
        assert!(Roots::builtin_tsa().is_empty());
        let s = TrustStore::default();
        assert!(s.roots.is_empty() && s.tsa_roots.is_empty() && s.crls.is_empty());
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
        assert!(p.timestamp_required() && p.crl_required());
        assert_eq!((p.clock_skew(), p.crl_grace()), (300, 604_800));
        assert!(p.tsa_policy_allowed(&id));
        p.set_timestamp_required(false)
            .set_crl_required(false)
            .set_clock_skew(1)
            .set_crl_grace(2)
            .accept_tsa_policy(ObjectIdentifier::new_unwrap("1.2.4"));
        assert!(!p.timestamp_required() && !p.crl_required());
        assert_eq!((p.clock_skew(), p.crl_grace()), (1, 2));
        assert!(!p.tsa_policy_allowed(&id));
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
