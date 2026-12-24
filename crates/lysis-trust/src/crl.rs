//! Revocation against the signing time, from CRL files, without the network
//! ("Revocation against the signing time" in `docs/design.md`).
//!
//! Only complete, direct CRLs count: version 2 with a `cRLNumber`, no
//! delta indicator, no issuing distribution point and no entry for another
//! issuer. For each certificate on a path, the CRL from its issuer with the
//! highest `cRLNumber`, among those whose signature verifies, decides; a
//! bundled CRL can't stand in for a newer one the owner has.

use der::asn1::{BitString, ObjectIdentifier};
use der::{Decode, Encode, Sequence, Tagged};
use x509_cert::crl::CertificateList;

use crate::algs::SignatureAlgorithm;
use crate::asn1::AlgorithmIdentifier;
use crate::cert::Cert;
use crate::chain::Path;
use crate::error::{Result, damaged, refused};
use crate::policy::TrustPolicy;

const CRL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.20");
const DELTA_CRL_INDICATOR: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.27");
const ISSUING_DISTRIBUTION_POINT: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.28");
const AUTHORITY_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
const EXPIRED_CERTS_ON_CRL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.60");
const REASON_CODE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.21");
const INVALIDITY_DATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.24");
const CERTIFICATE_ISSUER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.29");

/// `keyCompromise` and `cACompromise` (RFC 5280, section 5.3.1).
const COMPROMISE_REASONS: [u8; 2] = [1, 2];

#[derive(Sequence)]
struct Outer {
    tbs: der::Any,
    algorithm: AlgorithmIdentifier,
    signature: BitString,
}

/// One revoked certificate.
#[derive(Clone, Debug)]
struct Entry {
    /// The content octets of its serial number's INTEGER.
    serial: Vec<u8>,
    /// When it counts as revoked from, before the reason is weighed.
    revoked: u64,
    invalidity: Option<u64>,
    compromise: bool,
}

/// A parsed CRL.
#[derive(Clone, Debug)]
pub(crate) struct Crl {
    issuer: Vec<u8>,
    /// `cRLNumber`, big-endian without leading zeros.
    number: Vec<u8>,
    this_update: u64,
    next_update: Option<u64>,
    expired_certs_on_crl: bool,
    entries: Vec<Entry>,
    tbs: Vec<u8>,
    sig_alg: SignatureAlgorithm,
    signature: Vec<u8>,
}

impl Crl {
    /// Parse a DER CRL and run the checks that don't depend on a path.
    pub(crate) fn parse(der: &[u8]) -> Result<Self> {
        let outer = Outer::from_der(der).or_else(|e| damaged(format!("a CRL isn't DER: {e}")))?;
        let list = CertificateList::<x509_cert::certificate::Rfc5280>::from_der(der)
            .or_else(|e| damaged(format!("a CRL isn't X.509: {e}")))?;
        if enc(&list)? != der {
            return damaged("a CRL isn't DER: it doesn't re-encode to the same octets");
        }
        let tbs = &list.tbs_cert_list;
        if tbs.version != x509_cert::Version::V2 {
            return refused("a CRL isn't version 2");
        }
        if tbs.signature != list.signature_algorithm {
            return refused("a CRL's two signature algorithms differ");
        }
        let Some(sig_alg) = SignatureAlgorithm::from_identifier(&outer.algorithm) else {
            return refused("a CRL is signed with an algorithm plugin trust doesn't accept");
        };
        let Some(signature) = outer.signature.as_bytes() else {
            return refused("a CRL's signature has unused bits");
        };
        let mut number = None;
        let mut expired_certs_on_crl = false;
        for e in tbs.crl_extensions.as_deref().unwrap_or(&[]) {
            if e.extn_id == CRL_NUMBER {
                let n = der::asn1::Uint::from_der(e.extn_value.as_bytes())
                    .or_else(|_| refused("a CRL's cRLNumber isn't DER of its type"))?;
                number = Some(n.as_bytes().to_vec());
            } else if e.extn_id == DELTA_CRL_INDICATOR {
                return refused("a delta CRL isn't accepted, only complete ones");
            } else if e.extn_id == ISSUING_DISTRIBUTION_POINT {
                return refused(
                    "a CRL with an issuing distribution point isn't accepted: it may not be complete or direct",
                );
            } else if e.extn_id == EXPIRED_CERTS_ON_CRL {
                expired_certs_on_crl = true;
            } else if e.critical && e.extn_id != AUTHORITY_KEY_ID {
                return refused(format!(
                    "a CRL has an unknown critical extension, {}",
                    e.extn_id
                ));
            }
        }
        let Some(number) = number else {
            return refused("a CRL has no cRLNumber");
        };
        let mut entries = Vec::new();
        for r in tbs.revoked_certificates.as_deref().unwrap_or(&[]) {
            let mut entry = Entry {
                serial: r.serial_number.as_bytes().to_vec(),
                revoked: r.revocation_date.to_unix_duration().as_secs(),
                invalidity: None,
                compromise: false,
            };
            for e in r.crl_entry_extensions.as_deref().unwrap_or(&[]) {
                if e.extn_id == REASON_CODE {
                    let reason = der::asn1::Any::from_der(e.extn_value.as_bytes())
                        .ok()
                        .filter(|a| a.tag() == der::Tag::Enumerated && a.value().len() == 1)
                        .map(|a| a.value()[0]);
                    let Some(reason) = reason else {
                        return refused("a CRL entry's reason code isn't DER of its type");
                    };
                    entry.compromise = COMPROMISE_REASONS.contains(&reason);
                } else if e.extn_id == INVALIDITY_DATE {
                    let t = der::asn1::GeneralizedTime::from_der(e.extn_value.as_bytes()).or_else(
                        |_| refused("a CRL entry's invalidity date isn't DER of its type"),
                    )?;
                    entry.invalidity = Some(t.to_unix_duration().as_secs());
                } else if e.extn_id == CERTIFICATE_ISSUER {
                    return refused("an indirect CRL isn't accepted, only direct ones");
                } else if e.critical {
                    return refused(format!(
                        "a CRL entry has an unknown critical extension, {}",
                        e.extn_id
                    ));
                }
            }
            entries.push(entry);
        }
        Ok(Self {
            issuer: enc(&tbs.issuer)?,
            number,
            this_update: tbs.this_update.to_unix_duration().as_secs(),
            next_update: tbs.next_update.map(|t| t.to_unix_duration().as_secs()),
            expired_certs_on_crl,
            entries,
            tbs: enc(&outer.tbs)?,
            sig_alg,
            signature: signature.to_vec(),
        })
    }

    /// Whether `issuer` issued this CRL: names match, its key may sign CRLs
    /// and the signature verifies with an empty context.
    fn issued_by(&self, issuer: &Cert) -> bool {
        self.issuer == issuer.subject
            && issuer.key_usage.is_some_and(|k| k.crl_sign())
            && self.sig_alg == issuer.key_alg
            && issuer
                .key_alg
                .verify(&issuer.public_key, &self.tbs, b"", &self.signature)
    }
}

fn enc(v: &impl Encode) -> Result<Vec<u8>> {
    v.to_der()
        .or_else(|e| damaged(format!("a CRL doesn't re-encode: {e}")))
}

/// When the certificates on a path are checked.
#[derive(Clone, Copy, Debug)]
pub(crate) enum When {
    /// At a timestamp's signing time (its `genTime` plus its accuracy).
    Signed(u64),
    /// Now, with no timestamp.
    Now(u64),
}

/// Check every certificate on `path` against `crls` at `when`.
pub(crate) fn check(path: &Path<'_>, crls: &[Crl], when: When, policy: &TrustPolicy) -> Result<()> {
    for (i, c) in path.certs.iter().enumerate() {
        let issuer = path.certs.get(i + 1).copied().unwrap_or(path.root);
        let allowed = if i + 1 < path.certs.len() {
            policy.certificate_allows(issuer.key_alg)
        } else {
            policy.root_allows(issuer.key_alg)
        };
        let best = crls
            .iter()
            .filter(|crl| allowed && crl.issued_by(issuer))
            .max_by(|a, b| (a.number.len(), &a.number).cmp(&(b.number.len(), &b.number)));
        let Some(crl) = best else {
            if policy.crl_required() {
                return refused(
                    "no CRL from a certificate's issuer, and the trust policy requires one (plugin-crl-required)",
                );
            }
            continue;
        };
        let (fresh, at) = match when {
            When::Signed(t) => (crl.this_update >= t.saturating_add(policy.crl_grace()), t),
            When::Now(now) => (
                crl.this_update <= now && crl.next_update.is_some_and(|n| now <= n),
                now,
            ),
        };
        // Without required CRLs, a stale CRL can't vouch for a certificate,
        // but a revocation it lists still counts.
        if !fresh && policy.crl_required() {
            return refused(match when {
                When::Signed(_) => {
                    "the newest CRL from a certificate's issuer was issued too soon after the signing time (plugin-crl-grace)"
                }
                When::Now(_) => "the newest CRL from a certificate's issuer isn't current",
            });
        }
        if !crl.expired_certs_on_crl && crl.this_update > c.not_after && policy.crl_required() {
            return refused(
                "the newest CRL from a certificate's issuer was issued after the certificate expired, and it doesn't keep expired certificates (expiredCertsOnCRL)",
            );
        }
        if let Some(e) = crl.entries.iter().find(|e| e.serial == c.serial) {
            let from = match (e.invalidity, e.compromise) {
                (Some(t), _) => t,
                (None, true) => c.not_before,
                (None, false) => e.revoked,
            };
            if from <= at {
                return refused(
                    "a certificate on the path was revoked before the signature was made",
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use lysis_testkit::{CertSpec, CrlSpec, Revoked, ext, issuing};

    use super::*;

    fn crl(change: impl FnOnce(&mut CrlSpec)) -> Result<Crl> {
        let mut spec = CrlSpec::new(&issuing(0).cn);
        change(&mut spec);
        Crl::parse(&spec.issue(&issuing(0).key))
    }

    fn refused_because(r: Result<Crl>, why: &str) {
        let e = r.unwrap_err();
        assert!(e.message().contains(why), "{e}");
    }

    #[test]
    fn what_a_crl_may_hold() {
        // A critical authorityKeyIdentifier and an unknown non-critical
        // extension are fine; so are reasons that aren't compromise.
        let mut r = Revoked::of(&CertSpec::signer("S", "I", Vec::new()), 5);
        r.reason = Some(4);
        r.extra.push(ext("1.2.3.4", false, &[0x05, 0x00]));
        let c = crl(|c| {
            c.extra.push(ext("2.5.29.35", true, &[0x30, 0x00]));
            c.extra.push(ext("1.2.3.5", false, &[0x05, 0x00]));
            c.revoked.push(r);
        })
        .unwrap();
        assert!(!c.entries[0].compromise);
        refused_because(crl(|c| c.version = Some(0)), "isn't version 2");
        refused_because(
            crl(|c| {
                c.outer_alg = Some(
                    lysis_testkit::lysis_trust::algs::SignatureAlgorithm::SlhDsaSha2_256s
                        .identifier(),
                );
            }),
            "differ",
        );
        refused_because(crl(|c| c.number = Some(vec![0x80])), "cRLNumber isn't DER");
        let mut bad_reason = Revoked::of(&CertSpec::signer("S", "I", Vec::new()), 5);
        bad_reason
            .extra
            .push(ext("2.5.29.21", false, &[0x02, 0x01, 0x01]));
        refused_because(crl(|c| c.revoked.push(bad_reason)), "reason code isn't DER");
        let mut bad_date = Revoked::of(&CertSpec::signer("S", "I", Vec::new()), 5);
        bad_date
            .extra
            .push(ext("2.5.29.24", false, &[0x02, 0x01, 0x01]));
        refused_because(
            crl(|c| c.revoked.push(bad_date)),
            "invalidity date isn't DER",
        );
    }

    #[test]
    fn algorithms_and_encodings() {
        // Signed with a key of an algorithm Lysis doesn't take: the issuing
        // CA's own algorithm is replaced with SHA-256's OID on both sides.
        let mut der = CrlSpec::new(&issuing(0).cn).issue(&issuing(0).key);
        let ml = SignatureAlgorithm::MlDsa87.oid().to_der().unwrap();
        let sha = crate::oids::ID_SHA256.to_der().unwrap();
        assert_eq!(ml.len(), sha.len());
        let mut at = 0;
        while let Some(i) = der[at..].windows(ml.len()).position(|w| w == ml) {
            der[at + i..at + i + ml.len()].copy_from_slice(&sha);
            at += i + ml.len();
        }
        refused_because(Crl::parse(&der), "algorithm plugin trust doesn't accept");
        // A BIT STRING with unused bits.
        let mut der = CrlSpec::new(&issuing(0).cn).issue(&issuing(0).key);
        let sig_len = 4627;
        let pos = der.len() - sig_len - 1;
        assert_eq!(der[pos], 0);
        der[pos] = 1;
        let last = der.len() - 1;
        der[last] &= 0xfe;
        refused_because(Crl::parse(&der), "unused bits");
    }
}
