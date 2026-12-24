//! One certificate, parsed and checked on its own.
//!
//! What is checked here holds wherever a certificate sits on a path: X.509
//! v3, no unique ids, one of the accepted algorithms with no parameters on
//! both the key and the signature, the inner and outer signature algorithms
//! equal, no unused bits, validity in order, each extension at most once,
//! no name constraints or policies, no unknown critical extension, and
//! `pluginArcs` critical. Where it sits decides the rest ([`crate::chain`]).

use std::collections::BTreeSet;

use der::asn1::{Any, BitString, ObjectIdentifier};
use der::{Decode, Encode, Sequence};
use x509_cert::Certificate;
use x509_cert::certificate::Version;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};

use crate::algs::{SignatureAlgorithm, sha256};
use crate::asn1::{AlgorithmIdentifier, PluginArc, PluginArcs};
use crate::error::{Result, damaged, refused};
use crate::oids::{self, ext};

/// The outer SEQUENCE of a certificate, keeping the TBS part's own octets.
#[derive(Sequence)]
struct Outer {
    tbs: Any,
    algorithm: AlgorithmIdentifier,
    signature: BitString,
}

/// The extended key usage extension.
#[derive(Clone, Debug)]
pub(crate) struct Eku {
    pub(crate) critical: bool,
    pub(crate) purposes: Vec<ObjectIdentifier>,
}

/// A parsed certificate.
#[derive(Clone, Debug)]
pub(crate) struct Cert {
    /// SHA-256 of the whole DER certificate.
    pub(crate) digest: [u8; 32],
    /// SHA-256 of its DER `SubjectPublicKeyInfo`.
    pub(crate) key_digest: [u8; 32],
    /// The whole DER certificate.
    pub(crate) der: Vec<u8>,
    /// The DER `TBSCertificate`: what its issuer signed.
    pub(crate) tbs: Vec<u8>,
    pub(crate) sig_alg: SignatureAlgorithm,
    pub(crate) signature: Vec<u8>,
    /// DER of the issuer and subject names, compared octet for octet.
    pub(crate) issuer: Vec<u8>,
    pub(crate) subject: Vec<u8>,
    /// Validity, in seconds since the Unix epoch.
    pub(crate) not_before: u64,
    pub(crate) not_after: u64,
    pub(crate) key_alg: SignatureAlgorithm,
    pub(crate) public_key: Vec<u8>,
    /// basicConstraints: (critical, cA, pathLenConstraint).
    pub(crate) basic: Option<(bool, bool, Option<u8>)>,
    pub(crate) key_usage: Option<KeyUsage>,
    pub(crate) eku: Option<Eku>,
    pub(crate) arcs: Option<PluginArcs>,
    /// The content octets of its serial number's INTEGER.
    pub(crate) serial: Vec<u8>,
    /// Its subjectKeyIdentifier, if it has one.
    pub(crate) ski: Option<Vec<u8>>,
}

impl Cert {
    /// Parse one DER certificate and run the checks that don't depend on
    /// its place on a path.
    pub(crate) fn parse(der: &[u8]) -> Result<Self> {
        Self::parse_limited(der, usize::MAX)
    }

    /// As [`Cert::parse`], with at most `max_arcs` `pluginArcs` entries.
    pub(crate) fn parse_limited(der: &[u8], max_arcs: usize) -> Result<Self> {
        let outer =
            Outer::from_der(der).or_else(|e| damaged(format!("a certificate isn't DER: {e}")))?;
        let cert = Certificate::from_der(der)
            .or_else(|e| damaged(format!("a certificate isn't X.509: {e}")))?;
        if cert.to_der().ok().as_deref() != Some(der) {
            return damaged("a certificate isn't DER: it doesn't re-encode to the same octets");
        }
        let tbs = cert.tbs_certificate();
        if tbs.version() != Version::V3 {
            return refused("a certificate isn't X.509 version 3");
        }
        if tbs.issuer_unique_id().is_some() || tbs.subject_unique_id().is_some() {
            return refused("a certificate has a unique id");
        }
        let inner_alg = encode_alg(tbs.signature())?;
        if inner_alg != outer.algorithm {
            return refused("a certificate's two signature algorithms differ");
        }
        let Some(sig_alg) = SignatureAlgorithm::from_identifier(&outer.algorithm) else {
            return refused(
                "a certificate is signed with an algorithm plugin trust doesn't accept",
            );
        };
        let signature = whole_octets(&outer.signature, "a certificate's signature")?;
        let spki = tbs.subject_public_key_info();
        let key_id = encode_alg(&spki.algorithm)?;
        let Some(key_alg) = SignatureAlgorithm::from_identifier(&key_id) else {
            return refused("a certificate's key is of a kind plugin trust doesn't accept");
        };
        let public_key = whole_octets(&spki.subject_public_key, "a certificate's key")?;
        if public_key.len() != key_alg.public_key_len() {
            return refused(format!(
                "a certificate's {} key has the wrong length",
                key_alg.name()
            ));
        }
        let validity = tbs.validity();
        let not_before = validity.not_before.to_unix_duration().as_secs();
        let not_after = validity.not_after.to_unix_duration().as_secs();
        if not_before > not_after {
            return refused("a certificate's validity ends before it starts");
        }
        let mut c = Self {
            digest: sha256(der),
            key_digest: sha256(&to_der(spki)?),
            der: der.to_vec(),
            tbs: to_der(&outer.tbs)?,
            sig_alg,
            signature,
            issuer: to_der(tbs.issuer())?,
            subject: to_der(tbs.subject())?,
            not_before,
            not_after,
            key_alg,
            public_key,
            basic: None,
            key_usage: None,
            eku: None,
            arcs: None,
            serial: tbs.serial_number().as_bytes().to_vec(),
            ski: None,
        };
        let mut seen = BTreeSet::new();
        for e in tbs.extensions().map_or(&[][..], Vec::as_slice) {
            if !seen.insert(e.extn_id) {
                return refused("a certificate has an extension twice");
            }
            c.extension(&e.extn_id, e.critical, e.extn_value.as_bytes(), max_arcs)?;
        }
        Ok(c)
    }

    fn extension(
        &mut self,
        id: &ObjectIdentifier,
        critical: bool,
        value: &[u8],
        max_arcs: usize,
    ) -> Result<()> {
        let bad = |what: &str| format!("a certificate's {what} extension isn't DER of its type");
        if *id == ext::BASIC_CONSTRAINTS {
            let b =
                BasicConstraints::from_der(value).or_else(|_| refused(bad("basicConstraints")))?;
            self.basic = Some((critical, b.ca, b.path_len_constraint));
        } else if *id == ext::KEY_USAGE {
            self.key_usage = Some(KeyUsage::from_der(value).or_else(|_| refused(bad("keyUsage")))?);
        } else if *id == ext::EXT_KEY_USAGE {
            let e = ExtendedKeyUsage::from_der(value).or_else(|_| refused(bad("extKeyUsage")))?;
            self.eku = Some(Eku {
                critical,
                purposes: e.0,
            });
        } else if *id == ext::SUBJECT_KEY_ID {
            let k = der::asn1::OctetString::from_der(value)
                .or_else(|_| refused(bad("subjectKeyIdentifier")))?;
            self.ski = Some(k.as_bytes().to_vec());
        } else if *id == oids::ID_LYSIS_PE_PLUGIN_ARCS {
            if !critical {
                return refused("a certificate's pluginArcs extension isn't critical");
            }
            let arcs = PluginArcs::from_der(value).or_else(|_| refused(bad("pluginArcs")))?;
            if arcs.is_empty() {
                return refused("a certificate's pluginArcs is empty");
            }
            if arcs.len() > max_arcs {
                return refused(format!(
                    "a certificate's pluginArcs has more than {max_arcs} entries"
                ));
            }
            self.arcs = Some(arcs);
        } else if [
            ext::NAME_CONSTRAINTS,
            ext::CERTIFICATE_POLICIES,
            ext::POLICY_MAPPINGS,
            ext::POLICY_CONSTRAINTS,
            ext::INHIBIT_ANY_POLICY,
        ]
        .contains(id)
        {
            return refused(format!(
                "a certificate has name constraints or policies ({id}), which plugin trust refuses"
            ));
        } else if critical && ![ext::AUTHORITY_KEY_ID, ext::CRL_DISTRIBUTION_POINTS].contains(id) {
            return refused(format!(
                "a certificate has an unknown critical extension, {id}"
            ));
        }
        Ok(())
    }

    /// Whether this is a CA certificate: basicConstraints, critical, with cA.
    pub(crate) fn is_ca(&self) -> bool {
        matches!(self.basic, Some((true, true, _)))
    }

    /// Whether its key usage allows exactly digitalSignature.
    pub(crate) fn signs_only(&self) -> bool {
        self.key_usage
            .is_some_and(|k| k.0 == der::flagset::FlagSet::from(KeyUsages::DigitalSignature))
    }

    /// Whether its key usage allows signing certificates.
    pub(crate) fn signs_certificates(&self) -> bool {
        self.key_usage.is_some_and(|k| k.key_cert_sign())
    }

    /// Whether one of its `pluginArcs` entries allows `id`.
    pub(crate) fn arcs_allow(&self, id: &ObjectIdentifier) -> bool {
        self.arcs
            .as_ref()
            .is_some_and(|a| a.iter().any(|e: &PluginArc| e.allows(id)))
    }

    /// Whether `issuer` signed this certificate: names match and the
    /// signature verifies with an empty context.
    pub(crate) fn signed_by(&self, issuer: &Self) -> bool {
        self.issuer == issuer.subject
            && self.sig_alg == issuer.key_alg
            && issuer
                .key_alg
                .verify(&issuer.public_key, &self.tbs, b"", &self.signature)
    }

    /// Whether `now` (seconds since the epoch) is within its validity.
    pub(crate) const fn valid_at(&self, now: u64) -> bool {
        self.not_before <= now && now <= self.not_after
    }
}

fn to_der(v: &impl Encode) -> Result<Vec<u8>> {
    v.to_der()
        .or_else(|e| damaged(format!("a certificate doesn't re-encode: {e}")))
}

/// Our `AlgorithmIdentifier` from spki's, by way of DER.
fn encode_alg(a: &impl Encode) -> Result<AlgorithmIdentifier> {
    AlgorithmIdentifier::from_der(&to_der(a)?)
        .or_else(|e| damaged(format!("an algorithm isn't DER: {e}")))
}

fn whole_octets(b: &BitString, what: &str) -> Result<Vec<u8>> {
    match b.as_bytes() {
        Some(bytes) => Ok(bytes.to_vec()),
        None => refused(format!("{what} has unused bits")),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use lysis_testkit::lysis_trust::algs::{
        DigestAlgorithm as TkDigest, SignatureAlgorithm as TkAlg,
    };
    use lysis_testkit::lysis_trust::asn1::PluginArc;
    use lysis_testkit::{CertSpec, Key, ext, oid};

    use super::*;

    fn spec() -> CertSpec {
        CertSpec::signer("S", "I", vec![PluginArc::Subtree(oid("1.2.3"))])
    }

    fn parse_spec(s: &CertSpec) -> Result<Cert> {
        Cert::parse(&s.issue(&Key::ml_dsa(1), &Key::ml_dsa(2)))
    }

    fn refused_by(change: impl FnOnce(&mut CertSpec), why: &str) {
        let mut s = spec();
        change(&mut s);
        let e = parse_spec(&s).expect_err(why);
        assert!(e.message().contains(why), "{e} doesn't say {why:?}");
    }

    #[test]
    fn a_good_certificate_parses() {
        let c = parse_spec(&spec()).unwrap();
        assert!(!c.is_ca());
        assert!(c.signs_only());
        assert!(!c.signs_certificates());
        assert!(c.arcs_allow(&oid("1.2.3.4")));
        assert!(!c.arcs_allow(&oid("1.2.4")));
        assert!(c.valid_at(lysis_testkit::NOW));
        assert!(!c.valid_at(0));
    }

    #[test]
    fn structural_refusals() {
        refused_by(|s| s.issuer_unique_id = true, "unique id");
        refused_by(
            |s| s.outer_alg = Some(TkAlg::SlhDsaSha2_256s.identifier()),
            "two signature algorithms differ",
        );
        refused_by(
            |s| s.sig_alg = Some(TkDigest::Sha256.identifier()),
            "signed with an algorithm plugin trust doesn't accept",
        );
        refused_by(
            |s| s.key_alg = Some(TkDigest::Sha256.identifier()),
            "key is of a kind plugin trust doesn't accept",
        );
        refused_by(|s| s.key_octets = Some(vec![1; 10]), "wrong length");
        refused_by(
            |s| {
                s.not_before = 2_000_000_000;
                s.not_after = 1_900_000_000;
            },
            "ends before it starts",
        );
        refused_by(
            |s| {
                s.extra
                    .push(ext("2.5.29.15", true, &[0x03, 0x02, 0x07, 0x80]))
            },
            "an extension twice",
        );
        refused_by(|s| s.arcs = Some((true, Vec::new())), "pluginArcs is empty");
        refused_by(
            |s| s.extra.push(ext("2.5.29.19", true, &[0x05, 0x00])),
            "basicConstraints extension isn't DER",
        );
    }

    #[test]
    fn extensions_that_are_allowed() {
        let mut s = spec();
        // A critical subject key identifier, and an unknown extension that
        // isn't critical, are fine.
        s.extra.push(ext("2.5.29.14", true, &[0x04, 0x01, 0x01]));
        s.extra.push(ext("1.2.3.4", false, &[0x05, 0x00]));
        assert!(parse_spec(&s).is_ok());
    }

    #[test]
    fn arcs_are_limited() {
        let mut s = spec();
        s.arcs = Some((
            true,
            vec![PluginArc::Exact(oid("1.2")), PluginArc::Exact(oid("1.3"))],
        ));
        let der = s.issue(&Key::ml_dsa(1), &Key::ml_dsa(2));
        let e = Cert::parse_limited(&der, 1).unwrap_err();
        assert!(e.message().contains("more than 1 entries"), "{e}");
        assert!(Cert::parse_limited(&der, 2).is_ok());
    }

    #[test]
    fn signed_by_needs_names_algorithm_and_signature() {
        let issuer_key = Key::ml_dsa(2);
        let mut is = CertSpec::ca("I", "R", vec![PluginArc::Subtree(oid("1.2"))]);
        let issuer = Cert::parse(&is.issue(&issuer_key, &issuer_key)).unwrap();
        let child = parse_spec(&spec()).unwrap();
        assert!(child.signed_by(&issuer));
        is.subject = "Other".into();
        let renamed = Cert::parse(&is.issue(&issuer_key, &issuer_key)).unwrap();
        assert!(!child.signed_by(&renamed));
        let mut other_alg = issuer.clone();
        other_alg.key_alg = SignatureAlgorithm::SlhDsaSha2_256s;
        assert!(!child.signed_by(&other_alg));
        let mut other_key = issuer;
        other_key.public_key = Key::ml_dsa(3).public_key();
        assert!(!child.signed_by(&other_key));
    }

    #[test]
    fn a_certificate_must_be_der_as_it_stands() {
        // A multi-valued RDN with its two values out of DER order: der
        // sorts a SET OF when it decodes, so the names would be compared in
        // a form the issuer never signed.
        let atv = |v: u8| [0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, v];
        let mut name = vec![0x30, 0x16, 0x31, 0x14];
        name.extend(atv(b'b'));
        name.extend(atv(b'a'));
        let mut s = spec();
        s.subject_der = Some(name);
        let e = parse_spec(&s).unwrap_err();
        assert!(
            e.message().contains("doesn't re-encode to the same octets"),
            "{e}"
        );
    }

    #[test]
    fn damaged_der() {
        assert_eq!(
            Cert::parse(&[0x30, 0x00]).unwrap_err().kind(),
            crate::ErrorKind::Damaged
        );
    }
}
