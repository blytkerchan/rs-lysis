//! Accepting a plugin: the whole check of a `SignedPluginManifest`.

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};

use crate::algs::{DigestAlgorithm, SignatureAlgorithm};
use crate::asn1::{
    Digest, PluginBinary, PluginManifest, PluginSignature, PluginSignedContext,
    SignedPluginManifest, TransformOffer,
};
use crate::cert::Cert;
use crate::chain;
use crate::error::{Error, ErrorKind, Result, damaged, limit, refused};
use crate::manifest;
use crate::oids;
use crate::policy::{Roots, TrustLimits, TrustPolicy};

/// The context string every plugin signature uses.
pub const PLUGIN_SIGNATURE_CONTEXT: &[u8] = b"Lysis plugin";

/// The most signatures a manifest carries (`SIZE (1..8)` in the format).
pub const MAX_SIGNATURES: usize = 8;

/// A plugin whose signed manifest passed every check. Only [`accept`] makes
/// one.
#[derive(Clone, Debug)]
pub struct AcceptedPlugin {
    manifest: PluginManifest,
    manifest_der: Vec<u8>,
    digest: DigestAlgorithm,
    signers: Vec<[u8; 32]>,
    ignored: Vec<String>,
}

impl AcceptedPlugin {
    /// The signed manifest.
    #[must_use]
    pub const fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    /// The DER of the signed `PluginManifest`, as its signers signed it.
    #[must_use]
    pub fn manifest_der(&self) -> &[u8] {
        &self.manifest_der
    }

    /// The plugin's id.
    #[must_use]
    pub const fn plugin_id(&self) -> &ObjectIdentifier {
        &self.manifest.plugin_id
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.manifest.name
    }

    /// Its `versionNumber`.
    #[must_use]
    pub const fn version_number(&self) -> u64 {
        self.manifest.version_number
    }

    /// What it offers: the only ids the host lets it serve.
    #[must_use]
    pub fn transforms(&self) -> &[TransformOffer] {
        &self.manifest.transforms
    }

    /// The transform it offers as `id`, if any.
    #[must_use]
    pub fn transform(&self, id: &ObjectIdentifier) -> Option<&TransformOffer> {
        self.manifest.transforms.iter().find(|t| t.id == *id)
    }

    /// The digest algorithm of its binaries.
    #[must_use]
    pub const fn digest_algorithm(&self) -> DigestAlgorithm {
        self.digest
    }

    /// Its binary for `platform` (a Rust target triple), if it has one.
    #[must_use]
    pub fn binary(&self, platform: &str) -> Option<&PluginBinary> {
        self.manifest
            .binaries
            .iter()
            .find(|b| b.platform == platform)
    }

    /// The SHA-256 of each accepted signer's whole certificate.
    #[must_use]
    pub fn signer_certificates(&self) -> &[[u8; 32]] {
        &self.signers
    }

    /// Why any signature whose path reaches no built-in root was ignored.
    #[must_use]
    pub fn ignored(&self) -> &[String] {
        &self.ignored
    }
}

/// Check `bytes`, a DER `SignedPluginManifest`, against `roots`, `policy`
/// and `limits` at `now`, and accept it when one signature's whole check
/// passes. Any signature whose path reaches a root and fails a check refuses
/// the plugin; signatures whose path reaches no root are ignored and listed
/// in [`AcceptedPlugin::ignored`].
///
/// # Errors
/// Why the plugin is refused.
pub fn accept(
    bytes: &[u8],
    roots: &Roots,
    policy: &TrustPolicy,
    limits: &TrustLimits,
    now: SystemTime,
) -> Result<AcceptedPlugin> {
    if bytes.len() > limits.max_plugin_manifest {
        return limit(format!(
            "a plugin manifest is larger than {} octets (max-plugin-manifest)",
            limits.max_plugin_manifest
        ));
    }
    let signed = SignedPluginManifest::from_der(bytes)
        .or_else(|e| damaged(format!("a plugin manifest isn't DER of its type: {e}")))?;
    let m = &signed.plugin_manifest;
    // First, so no message names a plugin by a name that isn't checked.
    let digest = manifest::check(m, policy, limits)?;
    if signed.signatures.is_empty() || signed.signatures.len() > MAX_SIGNATURES {
        return refused(format!(
            "{} must carry 1 to {MAX_SIGNATURES} signatures",
            m.name
        ));
    }
    if signed.certificates.is_empty() || signed.certificates.len() > limits.max_certificates {
        return limit(format!(
            "{} must carry 1 to {} certificates",
            m.name, limits.max_certificates
        ));
    }
    let min = policy.min_version(&m.plugin_id);
    if m.version_number < min {
        return refused(format!(
            "{} has versionNumber {}, older than the {min} the trust policy asks for",
            m.name, m.version_number
        ));
    }
    let bundle = bundle(&signed, roots, limits)?;
    let now = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let mut signer_ids = BTreeSet::new();
    if !signed
        .signatures
        .iter()
        .all(|s| signer_ids.insert(s.signer_info.signer_id.digest.as_bytes()))
    {
        return refused(format!("one signer signs twice on {}", m.name));
    }
    let mut signers = Vec::new();
    let mut ignored = Vec::new();
    for s in &signed.signatures {
        match signature(s, m, digest, &bundle, roots, policy, limits, now)? {
            Ok(signer) => signers.push(signer),
            Err(why) => ignored.push(why),
        }
    }
    if signers.is_empty() {
        let why = if roots.is_empty() {
            "this lysis has no built-in root yet, so it accepts no plugin".to_owned()
        } else {
            format!("no signature on {} reaches a trusted built-in root", m.name)
        };
        return Err(Error::new(ErrorKind::Untrusted, why));
    }
    Ok(AcceptedPlugin {
        manifest_der: m
            .to_der()
            .or_else(|e| damaged(format!("a manifest doesn't re-encode: {e}")))?,
        manifest: signed.plugin_manifest,
        digest,
        signers,
        ignored,
    })
}

/// What a manifest claims before anything is checked. Never trust it: it
/// only lets a caller skip work, or refuse a plugin whose newest build
/// fails its check rather than fall back to an older build.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claim {
    /// The plugin id it claims.
    pub plugin_id: ObjectIdentifier,
    /// The `versionNumber` it claims.
    pub version_number: u64,
    /// The name it claims.
    pub name: String,
}

/// What a manifest claims, without checking anything else. `None` when it
/// isn't DER of its type or is over the size limit.
#[must_use]
pub fn claimed_plugin(bytes: &[u8], limits: &TrustLimits) -> Option<Claim> {
    if bytes.len() > limits.max_plugin_manifest {
        return None;
    }
    SignedPluginManifest::from_der(bytes).ok().map(|s| Claim {
        plugin_id: s.plugin_manifest.plugin_id,
        version_number: s.plugin_manifest.version_number,
        name: s.plugin_manifest.name,
    })
}

/// Parse the carried certificates and refuse an ambiguous bundle: two with
/// one key, two with one subject, or one named like a root.
fn bundle(signed: &SignedPluginManifest, roots: &Roots, limits: &TrustLimits) -> Result<Vec<Cert>> {
    let mut certs = Vec::with_capacity(signed.certificates.len());
    let mut keys = BTreeSet::new();
    let mut subjects = BTreeSet::new();
    for any in &signed.certificates {
        let der = any
            .to_der()
            .or_else(|e| damaged(format!("a certificate doesn't re-encode: {e}")))?;
        let c = Cert::parse_limited(&der, limits.max_arcs)?;
        if !keys.insert(c.key_digest) {
            return refused("the manifest carries two certificates with the same key");
        }
        if !subjects.insert(c.subject.clone()) {
            return refused("the manifest carries two certificates with the same subject");
        }
        if roots.certs.iter().any(|r| r.subject == c.subject) {
            return refused("the manifest carries a certificate named like a built-in root");
        }
        certs.push(c);
    }
    Ok(certs)
}

/// Check one signature. `Ok(Ok(signer))` when it passes, `Ok(Err(why))`
/// when its path reaches no root (ignored), `Err` when its path reaches a
/// root and a check fails.
#[allow(clippy::too_many_arguments)]
fn signature(
    s: &PluginSignature,
    m: &PluginManifest,
    digest: DigestAlgorithm,
    bundle: &[Cert],
    roots: &Roots,
    policy: &TrustPolicy,
    limits: &TrustLimits,
    now: u64,
) -> Result<std::result::Result<[u8; 32], String>> {
    let info = &s.signer_info;
    if info.signer_id.algorithm != m.digest_algorithm {
        return refused("a signature's signerId isn't made with the manifest's digest algorithm");
    }
    let Some(signer) = bundle
        .iter()
        .find(|c| digest.digest(&c.der) == info.signer_id.digest.as_bytes())
    else {
        return Ok(Err(
            "a signature names a certificate the manifest doesn't carry".to_owned(),
        ));
    };
    let Some(path) = chain::find(signer, bundle, roots, limits)? else {
        return Ok(Err("a signature's path reaches no built-in root".to_owned()));
    };
    if let Some(why) = path.untrusted_root(policy) {
        return Ok(Err(why));
    }
    path.check(policy, now)?;
    let alg = SignatureAlgorithm::from_identifier(&info.algorithm);
    if alg != Some(signer.key_alg) {
        return refused("a signature's algorithm isn't its signer's key algorithm");
    }
    let context = PluginSignedContext {
        purpose: oids::ID_LYSIS_PLUGIN_SIGNATURE,
        signer_id: Digest {
            algorithm: info.signer_id.algorithm.clone(),
            digest: info.signer_id.digest.clone(),
        },
        algorithms: vec![info.algorithm.clone()],
        plugin_manifest: m.clone(),
    };
    let message = context
        .to_der()
        .or_else(|e| damaged(format!("a signed context doesn't encode: {e}")))?;
    if !signer.key_alg.verify(
        &signer.public_key,
        &message,
        PLUGIN_SIGNATURE_CONTEXT,
        info.signature.as_bytes(),
    ) {
        return refused(format!("a signature on {} doesn't verify", m.name));
    }
    if let Some(id) = std::iter::once(&m.plugin_id)
        .chain(m.transforms.iter().map(|t| &t.id))
        .find(|id| !path.allows(id))
    {
        return refused(format!(
            "{} names {id}, which a certificate on its signer's path doesn't allow (pluginArcs)",
            m.name
        ));
    }
    Ok(Ok(signer.digest))
}

/// Accept a plugin from its manifest bytes with Vlinder's built-in roots,
/// the given policy and limits, now.
///
/// # Errors
/// As [`accept`].
pub fn accept_manifest(
    bytes: &[u8],
    policy: &TrustPolicy,
    limits: &TrustLimits,
) -> Result<AcceptedPlugin> {
    accept(bytes, &Roots::builtin(), policy, limits, SystemTime::now())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn the_claimed_plugin_is_read_without_checks() {
        let m = lysis_testkit::manifest("p", 7, b"x", "x");
        let der = lysis_testkit::signed_der(&m, 0);
        let c = claimed_plugin(&der, &TrustLimits::default()).unwrap();
        assert_eq!(c.plugin_id.to_string(), lysis_testkit::TEST_PLUGIN);
        assert_eq!(c.version_number, 7);
        assert_eq!(c.name, "p");
        let small = TrustLimits {
            max_plugin_manifest: 10,
            ..TrustLimits::default()
        };
        assert!(claimed_plugin(&der, &small).is_none());
        assert!(claimed_plugin(b"junk", &TrustLimits::default()).is_none());
        // The built-in roots are empty for now, so nothing is accepted.
        let e =
            accept_manifest(&der, &TrustPolicy::default(), &TrustLimits::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Untrusted);
    }
}
