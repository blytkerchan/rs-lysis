//! Revocation against the signing time, from CRL files, without the network
//! ("Revocation against the signing time" in `docs/design.md`).
//!
//! Only complete, direct CRLs count: version 2 with a `cRLNumber`, no
//! delta indicator, no issuing distribution point and no entry for another
//! issuer. For each certificate on a path, the CRL from its issuer with the
//! highest `cRLNumber`, among those whose signature verifies, decides; a
//! bundled CRL can't stand in for a newer one the owner has.

use std::cell::RefCell;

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

/// `keyCompromise`, `cACompromise` and `aACompromise` (RFC 5280, section
/// 5.3.1).
const COMPROMISE_REASONS: [u8; 3] = [1, 2, 10];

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
    /// `expiredCertsOnCRL`: certificates whose `notAfter` is at or after
    /// this time stay on the CRL once expired.
    keeps_expired_from: Option<u64>,
    entries: Vec<Entry>,
    tbs: Vec<u8>,
    sig_alg: SignatureAlgorithm,
    signature: Vec<u8>,
    /// Which issuer certificates (by digest) its signature was checked
    /// against, and the answer, so no CRL is verified twice for one issuer.
    verified: RefCell<Vec<([u8; 32], bool)>>,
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
        let mut keeps_expired_from = None;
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
                let t = der::asn1::GeneralizedTime::from_der(e.extn_value.as_bytes())
                    .or_else(|_| refused("a CRL's expiredCertsOnCRL isn't DER of its type"))?;
                keeps_expired_from = Some(t.to_unix_duration().as_secs());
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
            keeps_expired_from,
            entries,
            tbs: enc(&outer.tbs)?,
            sig_alg,
            signature: signature.to_vec(),
            verified: RefCell::new(Vec::new()),
        })
    }

    /// Whether `issuer` issued this CRL: names match, its key may sign CRLs
    /// and the signature verifies with an empty context.
    fn issued_by(&self, issuer: &Cert) -> bool {
        if self.issuer != issuer.subject
            || !issuer.key_usage.is_some_and(|k| k.crl_sign())
            || self.sig_alg != issuer.key_alg
        {
            return false;
        }
        if let Some((_, ok)) = self
            .verified
            .borrow()
            .iter()
            .find(|(d, _)| *d == issuer.digest)
        {
            return *ok;
        }
        let ok = issuer
            .key_alg
            .verify(&issuer.public_key, &self.tbs, b"", &self.signature);
        self.verified.borrow_mut().push((issuer.digest, ok));
        ok
    }

    /// Whether it can speak for `c`: issued before `c` expired, or keeping
    /// expired certificates as old as `c`.
    fn covers(&self, c: &Cert) -> bool {
        self.this_update <= c.not_after || self.keeps_expired_from.is_some_and(|d| c.not_after >= d)
    }
}

fn enc(v: &impl Encode) -> Result<Vec<u8>> {
    v.to_der()
        .or_else(|e| damaged(format!("a CRL doesn't re-encode: {e}")))
}

/// When the certificates on a path are checked.
#[derive(Clone, Copy, Debug)]
pub(crate) enum When {
    /// At a timestamp's signing time (its `genTime` plus its accuracy):
    /// the deciding CRL must have been issued at least `grace` seconds
    /// after it.
    Signed { at: u64, grace: u64 },
    /// Now, with no timestamp.
    Now(u64),
}

/// Which path a CRL is checked for, as a warning names it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Role {
    /// The plugin signer's.
    Signer,
    /// The timestamp authority's.
    Authority,
}

impl Role {
    const fn path(self) -> &'static str {
        match self {
            Self::Signer => "the signer's path",
            Self::Authority => "the timestamp authority's path",
        }
    }
}

/// Order CRLs by `cRLNumber`, which carries no leading zeros.
fn number_order(a: &Crl, b: &Crl) -> std::cmp::Ordering {
    (a.number.len(), &a.number).cmp(&(b.number.len(), &b.number))
}

/// Check every certificate on `path` against `crls` at `when`, `now` being
/// the time it is checked. Returns a warning for each deciding CRL past its
/// next update: against a signing time it still counts (Ronald, 2026-12-25:
/// "I would warn for staleness. I wouldn't put a limit on it, and I
/// wouldn't refuse a CRL because it's stale"), but a newer one may list a
/// revocation it doesn't.
pub(crate) fn check(
    path: &Path<'_>,
    crls: &[Crl],
    when: When,
    role: Role,
    policy: &TrustPolicy,
    now: u64,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    for (i, c) in path.certs.iter().enumerate() {
        let issuer = path.certs.get(i + 1).copied().unwrap_or(path.root);
        let allowed = if i + 1 < path.certs.len() {
            policy.certificate_allows(issuer.key_alg)
        } else {
            policy.root_allows(issuer.key_alg)
        };
        let issued: Vec<&Crl> = crls
            .iter()
            .filter(|crl| allowed && crl.issued_by(issuer))
            .collect();
        // A CRL issued after the certificate expired, that doesn't keep
        // expired certificates, may have dropped it, so it can't vouch for
        // it.
        let covering = issued.iter().copied().filter(|crl| crl.covers(c));
        let Some(crl) = covering.clone().max_by(|a, b| number_order(a, b)) else {
            if !policy.crl_required() {
                continue;
            }
            return refused(if issued.is_empty() {
                "no CRL from a certificate's issuer, and the trust policy requires one (plugin-crl-required)"
            } else {
                "every CRL from a certificate's issuer was issued after the certificate expired, and none keeps expired certificates (expiredCertsOnCRL)"
            });
        };
        if covering
            .filter(|o| number_order(o, crl).is_eq())
            .any(|o| o.tbs != crl.tbs)
        {
            return refused(
                "two different CRLs from a certificate's issuer have the same cRLNumber",
            );
        }
        let (fresh, at) = match when {
            // A CRL dated past now (beyond the clock skew) can't vouch yet.
            When::Signed { at, grace } => (
                crl.this_update >= at.saturating_add(grace)
                    && crl.this_update <= now.saturating_add(policy.clock_skew()),
                at,
            ),
            When::Now(now) => (
                crl.this_update <= now && crl.next_update.is_some_and(|n| now <= n),
                now,
            ),
        };
        // Without required CRLs, a stale CRL can't vouch for a certificate,
        // but a revocation it lists still counts.
        if !fresh && policy.crl_required() {
            return refused(match when {
                When::Signed { .. }
                    if crl.this_update > now.saturating_add(policy.clock_skew()) =>
                {
                    format!(
                        "the newest CRL from an issuer on {} is dated in the future",
                        role.path()
                    )
                }
                When::Signed { grace: 0, .. } => format!(
                    "the newest CRL from an issuer on {} was issued before the signing time",
                    role.path()
                ),
                When::Signed { .. } => format!(
                    "the newest CRL from an issuer on {} was issued too soon after the signing time (plugin-crl-grace)",
                    role.path()
                ),
                When::Now(_) => {
                    "the newest CRL from a certificate's issuer isn't current".to_owned()
                }
            });
        }
        // The warning goes by the issuer's newest CRL, covering or not: a
        // newer one's revocations count below, so an old deciding CRL for
        // an expired certificate is no reason to warn when a current one is
        // at hand.
        let newest = issued.iter().copied().max_by(|a, b| number_order(a, b));
        if matches!(when, When::Signed { .. })
            && newest.is_some_and(|n| n.next_update.is_none_or(|u| u < now))
        {
            let w = format!(
                "a CRL for {} is past its next update or gives none, so a newer one may list a revocation it doesn't",
                role.path()
            );
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
        // The deciding CRL, and any newer one from the issuer, even one that
        // can't vouch for an expired certificate: a revocation it lists
        // still counts, as for a key found compromised after expiry.
        let entry = issued
            .iter()
            .filter(|o| number_order(o, crl).is_ge())
            .find_map(|o| o.entries.iter().find(|e| e.serial == c.serial));
        if let Some(e) = entry {
            // On the authority's path, a compromised key refuses every
            // timestamp it made, whatever date the entry gives: the
            // authority sets the signing time itself, so a stolen key could
            // stamp a time before any date (Ronald, 2026-12-25: a key
            // compromise refuses everything the key signed, whatever the
            // date).
            let from = match (e.invalidity, e.compromise, role) {
                (_, true, Role::Authority) | (None, true, Role::Signer) => c.not_before,
                (Some(t), _, _) => t,
                (None, false, _) => e.revoked,
            };
            if from <= at {
                return refused(match when {
                    When::Signed { .. } => {
                        "a certificate on the path was revoked before the signature was made"
                    }
                    When::Now(_) => "a certificate on the path is revoked",
                });
            }
        }
    }
    Ok(warnings)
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
        let mut aa = Revoked::of(&CertSpec::signer("T", "I", Vec::new()), 5);
        aa.reason = Some(10);
        let mut r = Revoked::of(&CertSpec::signer("S", "I", Vec::new()), 5);
        r.reason = Some(4);
        r.extra.push(ext("1.2.3.4", false, &[0x05, 0x00]));
        let c = crl(|c| {
            c.extra.push(ext("2.5.29.35", true, &[0x30, 0x00]));
            c.extra.push(ext("1.2.3.5", false, &[0x05, 0x00]));
            c.revoked.push(r);
            c.revoked.push(aa);
        })
        .unwrap();
        assert!(!c.entries[0].compromise);
        assert!(c.entries[1].compromise);
        refused_because(
            crl(|c| c.extra.push(ext("2.5.29.60", false, &[0x02, 0x01, 0x01]))),
            "expiredCertsOnCRL isn't DER",
        );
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
