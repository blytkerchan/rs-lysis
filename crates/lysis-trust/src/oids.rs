//! The object identifiers plugin trust uses (`docs/design.md`, the ASN.1
//! module).

use der::asn1::ObjectIdentifier;

/// `id-lysis-purpose`, 1.3.6.1.4.1.49974.1.0.1.1: what a signature or key is
/// for.
pub const ID_LYSIS_PURPOSE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.1");
/// `id-lysis-pluginSignature`: the purpose a `PluginSignedContext` names.
pub const ID_LYSIS_PLUGIN_SIGNATURE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.1.2");
/// `id-lysis-kp-pluginSigning`: the extended key usage that lets a
/// certificate sign plugins.
pub const ID_LYSIS_KP_PLUGIN_SIGNING: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.1.3");
/// `id-lysis-pe-pluginArcs`: the critical extension listing the ids a
/// certificate may sign.
pub const ID_LYSIS_PE_PLUGIN_ARCS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.1.4");
/// `id-lysis-kp-pluginLoading`: the extended key usage for a loader of
/// unsigned plugins (loaders come after preflate).
pub const ID_LYSIS_KP_PLUGIN_LOADING: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.1.5");

/// `id-lysis-plugin`, 1.3.6.1.4.1.49974.1.0.1.2: Vlinder's plugins, each one
/// arc below it.
pub const ID_LYSIS_PLUGIN: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2");

/// `ML-DSA-87`, FIPS 204, RFC 9881.
pub const ID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");
/// `SLH-DSA-SHA2-256s`, FIPS 205, RFC 9909.
pub const ID_SLH_DSA_SHA2_256S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.24");

/// `id-kp-timeStamping`, RFC 5280.
pub const ID_KP_TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
/// `id-signedData`, RFC 5652.
pub const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
/// `id-ct-TSTInfo`, RFC 3161.
pub const ID_CT_TST_INFO: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
/// `id-contentType`, RFC 5652.
pub const ID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
/// `id-messageDigest`, RFC 5652.
pub const ID_MESSAGE_DIGEST: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
/// `id-aa-signingCertificateV2`, RFC 5035.
pub const ID_AA_SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");

/// SHA-256, RFC 5754.
pub const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
/// SHA-384.
pub const ID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
/// SHA-512.
pub const ID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
/// SHA3-256.
pub const ID_SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.8");
/// SHA3-384.
pub const ID_SHA3_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.9");
/// SHA3-512.
pub const ID_SHA3_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.10");

/// Certificate extensions (RFC 5280, section 4.2).
pub mod ext {
    use der::asn1::ObjectIdentifier;

    /// subjectKeyIdentifier.
    pub const SUBJECT_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
    /// keyUsage.
    pub const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
    /// basicConstraints.
    pub const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
    /// nameConstraints: refused.
    pub const NAME_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.30");
    /// cRLDistributionPoints: ignored (revocation comes from files, 4c2).
    pub const CRL_DISTRIBUTION_POINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.31");
    /// certificatePolicies: refused.
    pub const CERTIFICATE_POLICIES: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.32");
    /// policyMappings: refused.
    pub const POLICY_MAPPINGS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.33");
    /// authorityKeyIdentifier.
    pub const AUTHORITY_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
    /// policyConstraints: refused.
    pub const POLICY_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.36");
    /// extKeyUsage.
    pub const EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
    /// inhibitAnyPolicy: refused.
    pub const INHIBIT_ANY_POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.54");
}

/// Whether `id` is `base` or sits under it, compared component by component,
/// so 1.2.3 is not under 1.2.30.
#[must_use]
pub fn is_under_or_at(id: &ObjectIdentifier, base: &ObjectIdentifier) -> bool {
    let mut it = id.arcs();
    base.arcs().all(|b| it.next() == Some(b))
}

/// Whether `id` sits strictly under `base`.
#[must_use]
pub fn is_strictly_under(id: &ObjectIdentifier, base: &ObjectIdentifier) -> bool {
    id.arcs().count() > base.arcs().count() && is_under_or_at(id, base)
}

/// `base` with one more component, `arc`.
///
/// # Panics
/// Never for the ids Lysis builds: a plugin id with a component appended
/// stays a valid identifier unless it is already at der's length limit, and
/// the callers check that first with [`child_fits`].
#[must_use]
pub fn child(base: &ObjectIdentifier, arc: u32) -> ObjectIdentifier {
    base.push_arc(arc).expect("checked with child_fits")
}

/// Whether `base` can take one more component.
#[must_use]
pub fn child_fits(base: &ObjectIdentifier) -> bool {
    base.push_arc(1).is_ok()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn o(s: &str) -> ObjectIdentifier {
        ObjectIdentifier::new(s).unwrap()
    }

    #[test]
    fn compares_whole_components() {
        assert!(is_under_or_at(&o("1.2.3"), &o("1.2.3")));
        assert!(is_under_or_at(&o("1.2.3.4"), &o("1.2.3")));
        assert!(!is_under_or_at(&o("1.2.30"), &o("1.2.3")));
        assert!(!is_under_or_at(&o("1.2"), &o("1.2.3")));
        assert!(is_strictly_under(&o("1.2.3.4"), &o("1.2.3")));
        assert!(!is_strictly_under(&o("1.2.3"), &o("1.2.3")));
        assert_eq!(child(&o("1.2.3"), 7), o("1.2.3.7"));
        assert!(child_fits(&o("1.2.3")));
    }
}
