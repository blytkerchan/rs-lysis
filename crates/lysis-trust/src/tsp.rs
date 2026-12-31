//! RFC 3161 timestamp tokens over a plugin signature ("Timestamps" in
//! `docs/design.md`).
//!
//! A token is CMS `SignedData` (RFC 5652) holding a `TSTInfo`, signed by a
//! timestamp authority whose key is ML-DSA-87, in pure mode with an empty
//! context, over the DER of its signed attributes (RFC 9882). Everything is
//! read strictly, with SET OF elements as they stand, since a signature
//! covers them. The authority's own chain must hold now: renewing tokens
//! before the authority's certificate expires comes later.

use der::Decode;
use der::asn1::ObjectIdentifier;

use crate::algs::{DigestAlgorithm, SignatureAlgorithm};
use crate::asn1::AlgorithmIdentifier;
use crate::cert::Cert;
use crate::chain;
use crate::crl::{self, Crl};
use crate::error::{Error, ErrorKind, Result, damaged, limit, refused};
use crate::oids;
use crate::policy::{Roots, TrustLimits, TrustPolicy};
use crate::tlv::{self, Tlv};

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const BOOLEAN: u8 = 0x01;
const GENERALIZED_TIME: u8 = 0x18;

/// The shortest digest a token may use for its imprint or its attributes:
/// 384 bits, to keep NIST category 5 (`docs/design.md`).
const MIN_DIGEST: usize = 48;

/// When a timestamp says the signature existed: between `lo` and `hi`,
/// seconds since the epoch, its `genTime` widened by its accuracy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Stamp {
    pub(crate) lo: u64,
    pub(crate) hi: u64,
}

/// Where a token's parts are found.
struct Parts<'a> {
    digest_algorithms: Vec<Tlv<'a>>,
    tst_info: &'a [u8],
    certificates: Vec<Tlv<'a>>,
    signer: Tlv<'a>,
}

/// Check `token` as a timestamp over `signature`, its authority chained to
/// `tsa_roots`, valid now and at the time the token gives, and not revoked
/// before that time per `crls`. Returns the time it
/// gives and any warning about its authority's CRLs.
pub(crate) fn check(
    token: &[u8],
    signature: &[u8],
    tsa_roots: &Roots,
    crls: &[Crl],
    policy: &TrustPolicy,
    limits: &TrustLimits,
    now: u64,
) -> Result<(Stamp, Vec<String>)> {
    let parts = parts(token)?;
    if parts.certificates.len() > limits.max_token_certificates {
        return limit(format!(
            "a timestamp carries more than {} certificates (max-token-certificates)",
            limits.max_token_certificates
        ));
    }
    let mut certs = Vec::with_capacity(parts.certificates.len());
    for c in &parts.certificates {
        let c = Cert::parse_limited(c.whole, limits.max_arcs)?;
        if certs.iter().any(|o: &Cert| o.subject == c.subject) {
            return refused("a timestamp carries two certificates with the same subject");
        }
        certs.push(c);
    }
    let tsa = signer_info(&parts, &certs, policy)?;
    let stamp = tst_info(parts.tst_info, signature, policy, now)?;
    let Some(path) = chain::find(tsa, &certs, tsa_roots, limits)? else {
        return refused("a timestamp's authority doesn't reach a trusted root for timestamps");
    };
    if let Some(why) = path.untrusted_root(policy) {
        return refused(format!("a timestamp's authority isn't trusted: {why}"));
    }
    path.check_tsa(policy, now, stamp.lo, stamp.hi)?;
    // The authority's CRL need only postdate the signing time (Ronald,
    // 2026-12-25: "what you're looking for is that the timestamp of the CRL
    // post dates the time of signing"), so a restore long after the bundled
    // CRLs' next update still works.
    let warnings = crl::check(
        &path,
        crls,
        crl::When::Signed {
            at: stamp.hi,
            grace: 0,
        },
        crl::Role::Authority,
        policy,
        now,
    )?;
    Ok((stamp, warnings))
}

fn oid(t: &Tlv<'_>) -> Result<ObjectIdentifier> {
    if t.tag != OID {
        return damaged("a timestamp has something else where an OID belongs");
    }
    ObjectIdentifier::from_bytes(t.value).or_else(|_| damaged("a timestamp has a bad OID"))
}

fn alg(t: &Tlv<'_>) -> Result<AlgorithmIdentifier> {
    AlgorithmIdentifier::from_der(t.whole)
        .or_else(|_| damaged("a timestamp has a bad AlgorithmIdentifier"))
}

/// A digest `a` names, as a verifier reads it (RFC 5754); a known digest
/// whose parameters neither RFC 5754 nor RFC 8702 allows is refused with
/// its own message.
fn cms_digest(a: &AlgorithmIdentifier, what: &str) -> Result<Option<DigestAlgorithm>> {
    let d = DigestAlgorithm::from_cms_identifier(a);
    if d.is_none() && DigestAlgorithm::ALL.iter().any(|k| k.oid() == a.algorithm) {
        return refused(format!(
            "a timestamp's {what} names a digest with parameters RFC 5754 and RFC 8702 don't allow"
        ));
    }
    Ok(d)
}

/// A digest algorithm the policy allows, at least 384 bits long.
fn strong_digest(t: &Tlv<'_>, policy: &TrustPolicy, what: &str) -> Result<DigestAlgorithm> {
    match cms_digest(&alg(t)?, what)? {
        Some(d) if policy.digest_allows(d) && d.output_len() >= MIN_DIGEST => Ok(d),
        _ => refused(format!(
            "a timestamp's {what} isn't a digest of 384 bits or more that the trust policy allows"
        )),
    }
}

fn small_uint(t: &Tlv<'_>) -> Option<u8> {
    (t.tag == INTEGER && t.value.len() == 1 && t.value[0] < 0x80).then(|| t.value[0])
}

fn parts(token: &[u8]) -> Result<Parts<'_>> {
    let ci = tlv::elements(tlv::only(token, SEQUENCE)?.value)?;
    let [content_type, content] = ci.as_slice() else {
        return damaged("a timestamp isn't a ContentInfo");
    };
    if oid(content_type)? != oids::ID_SIGNED_DATA || content.tag != 0xa0 {
        return refused("a timestamp isn't CMS SignedData");
    }
    let sd = tlv::elements(tlv::only(content.value, SEQUENCE)?.value)?;
    let mut it = sd.iter().peekable();
    let bad = || {
        Error::new(
            ErrorKind::Damaged,
            "a timestamp's SignedData isn't DER of its type",
        )
    };
    let version = it.next().ok_or_else(bad)?;
    if small_uint(version) != Some(3) {
        return refused("a timestamp's SignedData isn't version 3");
    }
    let digests = it.next().filter(|t| t.tag == SET).ok_or_else(bad)?;
    let encap = it.next().filter(|t| t.tag == SEQUENCE).ok_or_else(bad)?;
    let certificates = match it.next_if(|t| t.tag == 0xa0) {
        Some(t) => tlv::set_of(t.value)?,
        None => Vec::new(),
    };
    // CRLs inside a token aren't used; the plugin's own CRLs count.
    let _ = it.next_if(|t| t.tag == 0xa1);
    let signers = it.next().filter(|t| t.tag == SET).ok_or_else(bad)?;
    if it.next().is_some() {
        return Err(bad());
    }
    let encap = tlv::elements(encap.value)?;
    let [e_type, e_content] = encap.as_slice() else {
        return refused("a timestamp carries no TSTInfo");
    };
    if oid(e_type)? != oids::ID_CT_TST_INFO || e_content.tag != 0xa0 {
        return refused("a timestamp's content isn't a TSTInfo");
    }
    let tst_info = tlv::only(e_content.value, OCTET_STRING)?.value;
    let signers = tlv::set_of(signers.value)?;
    let [signer] = signers.as_slice() else {
        return refused("a timestamp must have exactly one signer");
    };
    Ok(Parts {
        digest_algorithms: tlv::set_of(digests.value)?,
        tst_info,
        certificates,
        signer: *signer,
    })
}

/// Check the token's one `SignerInfo` and return the authority's
/// certificate.
fn signer_info<'c>(parts: &Parts<'_>, certs: &'c [Cert], policy: &TrustPolicy) -> Result<&'c Cert> {
    let bad = || {
        Error::new(
            ErrorKind::Damaged,
            "a timestamp's SignerInfo isn't DER of its type",
        )
    };
    let si = tlv::elements(tlv::only(parts.signer.whole, SEQUENCE)?.value)?;
    let mut it = si.iter().peekable();
    let version = it.next().and_then(small_uint).ok_or_else(bad)?;
    let sid = it.next().ok_or_else(bad)?;
    let tsa = match (version, sid.tag) {
        (1, SEQUENCE) => {
            let ias = tlv::elements(sid.value)?;
            let [issuer, serial] = ias.as_slice() else {
                return Err(bad());
            };
            if issuer.tag != SEQUENCE || !tlv::is_integer(serial) {
                return Err(bad());
            }
            certs
                .iter()
                .find(|c| c.issuer == issuer.whole && c.serial == serial.value)
        }
        (3, 0x80) => certs.iter().find(|c| c.ski.as_deref() == Some(sid.value)),
        _ => return refused("a timestamp's SignerInfo has a version that doesn't fit its sid"),
    };
    let Some(tsa) = tsa else {
        return refused("a timestamp doesn't carry its authority's certificate");
    };
    let digest_alg = it.next().filter(|t| t.tag == SEQUENCE).ok_or_else(bad)?;
    let digest = strong_digest(digest_alg, policy, "attribute digest")?;
    // The same digest, its parameters absent or NULL (RFC 5754). Every
    // entry must be an AlgorithmIdentifier, listed or not.
    let listed = parts
        .digest_algorithms
        .iter()
        .map(alg)
        .collect::<Result<Vec<_>>>()?;
    if !listed
        .iter()
        .any(|a| DigestAlgorithm::from_cms_identifier(a) == Some(digest))
    {
        return refused("a timestamp's SignerInfo uses a digest its SignedData doesn't list");
    }
    let Some(attrs) = it.next_if(|t| t.tag == 0xa0) else {
        return refused("a timestamp has no signed attributes");
    };
    let sig_alg = it.next().filter(|t| t.tag == SEQUENCE).ok_or_else(bad)?;
    let sig = it
        .next()
        .filter(|t| t.tag == OCTET_STRING)
        .ok_or_else(bad)?;
    let _unsigned = it.next_if(|t| t.tag == 0xa1);
    if it.next().is_some() {
        return Err(bad());
    }
    let alg = SignatureAlgorithm::from_identifier(&alg(sig_alg)?);
    if alg != Some(tsa.key_alg) || !policy.certificate_allows(tsa.key_alg) {
        return refused(
            "a timestamp's signature algorithm isn't its authority's key algorithm, or isn't allowed there",
        );
    }
    let mut signed = attrs.whole.to_vec();
    signed[0] = SET;
    if !tsa.key_alg.verify(&tsa.public_key, &signed, b"", sig.value) {
        return refused("a timestamp's signature doesn't verify");
    }
    let (mut content_type, mut message_digest, mut signing_cert) = (None, None, None);
    let mut seen = Vec::new();
    for a in tlv::set_of(attrs.value)? {
        let av = tlv::elements(tlv::only(a.whole, SEQUENCE)?.value)?;
        let [ty, values] = av.as_slice() else {
            return damaged("a timestamp's attribute isn't DER of its type");
        };
        let ty = oid(ty)?;
        if seen.contains(&ty) {
            return refused("a timestamp has an attribute twice");
        }
        seen.push(ty);
        if values.tag != SET {
            return damaged("a timestamp's attribute values aren't a SET");
        }
        tlv::set_of(values.value)?;
        let one = || -> Result<Tlv<'_>> {
            match tlv::set_of(values.value)?.as_slice() {
                [v] => Ok(*v),
                _ => refused("a timestamp's attribute must have exactly one value"),
            }
        };
        if ty == oids::ID_CONTENT_TYPE {
            content_type = Some(oid(&one()?)?);
        } else if ty == oids::ID_MESSAGE_DIGEST {
            message_digest = Some(one()?);
        } else if ty == oids::ID_AA_SIGNING_CERTIFICATE_V2 {
            signing_cert = Some(one()?);
        }
    }
    if content_type != Some(oids::ID_CT_TST_INFO) {
        return refused("a timestamp's content-type attribute isn't TSTInfo");
    }
    match message_digest {
        Some(d) if d.tag == OCTET_STRING && d.value == digest.digest(parts.tst_info) => {}
        _ => return refused("a timestamp's message-digest attribute doesn't match its TSTInfo"),
    }
    let Some(signing_cert) = signing_cert else {
        return refused("a timestamp has no signing-certificate-v2 attribute");
    };
    ess_cert_id(&signing_cert, tsa, policy)?;
    Ok(tsa)
}

/// The first `ESSCertIDv2` of `SigningCertificateV2` must name the
/// authority's certificate (RFC 5035).
fn ess_cert_id(v: &Tlv<'_>, tsa: &Cert, policy: &TrustPolicy) -> Result<()> {
    let bad = || {
        Error::new(
            ErrorKind::Damaged,
            "a timestamp's signing-certificate-v2 isn't DER of its type",
        )
    };
    let sc = tlv::elements(tlv::only(v.whole, SEQUENCE)?.value)?;
    let certs = sc.first().filter(|t| t.tag == SEQUENCE).ok_or_else(bad)?;
    let first = tlv::elements(certs.value)?;
    let first = first
        .first()
        .filter(|t| t.tag == SEQUENCE)
        .ok_or_else(bad)?;
    let id = tlv::elements(first.value)?;
    let (digest, hash) = match id.as_slice() {
        [h, ..] if h.tag == OCTET_STRING => {
            if !policy.digest_allows(DigestAlgorithm::Sha256) {
                return refused(
                    "a timestamp's signing-certificate-v2 uses a digest the trust policy doesn't allow",
                );
            }
            (DigestAlgorithm::Sha256, h)
        }
        [a, h, ..] if a.tag == SEQUENCE && h.tag == OCTET_STRING => {
            let a = alg(a)?;
            match cms_digest(&a, "signing-certificate-v2")? {
                // DER leaves out a DEFAULT value: SHA-256 with its
                // parameters absent. With NULL it is another value.
                Some(DigestAlgorithm::Sha256) if a.parameters.is_none() => return Err(bad()),
                Some(d) if policy.digest_allows(d) => (d, h),
                _ => {
                    return refused(
                        "a timestamp's signing-certificate-v2 uses a digest the trust policy doesn't allow",
                    );
                }
            }
        }
        _ => return Err(bad()),
    };
    if hash.value != digest.digest(&tsa.der) {
        return refused("a timestamp's signing-certificate-v2 names another certificate");
    }
    Ok(())
}

/// Check `TSTInfo` and return when it says the signature existed.
fn tst_info(der: &[u8], signature: &[u8], policy: &TrustPolicy, now: u64) -> Result<Stamp> {
    let bad = || {
        Error::new(
            ErrorKind::Damaged,
            "a timestamp's TSTInfo isn't DER of its type",
        )
    };
    let tst = tlv::elements(tlv::only(der, SEQUENCE)?.value)?;
    let mut it = tst.iter().peekable();
    if it.next().and_then(small_uint) != Some(1) {
        return refused("a timestamp's TSTInfo isn't version 1");
    }
    let tsa_policy = oid(it.next().ok_or_else(bad)?)?;
    if !policy.tsa_policy_allowed(&tsa_policy) {
        return refused(format!(
            "a timestamp's TSA policy, {tsa_policy}, isn't one the trust policy accepts"
        ));
    }
    let imprint = it.next().filter(|t| t.tag == SEQUENCE).ok_or_else(bad)?;
    let imprint = tlv::elements(imprint.value)?;
    let [imprint_alg, hashed] = imprint.as_slice() else {
        return Err(bad());
    };
    let d = strong_digest(imprint_alg, policy, "message imprint")?;
    if hashed.tag != OCTET_STRING || hashed.value != d.digest(signature) {
        return refused("a timestamp isn't over this signature");
    }
    it.next().filter(|t| tlv::is_integer(t)).ok_or_else(bad)?;
    let gen_time = it
        .next()
        .filter(|t| t.tag == GENERALIZED_TIME)
        .ok_or_else(bad)?;
    let (floor, ceil) = generalized_time(gen_time.value).ok_or_else(bad)?;
    let accuracy = match it.next_if(|t| t.tag == SEQUENCE) {
        Some(a) => accuracy(a.value).ok_or_else(bad)?,
        None => 0,
    };
    if let Some(o) = it.next_if(|t| t.tag == BOOLEAN)
        && o.value != [0xff]
    {
        // DER leaves out ordering's DEFAULT FALSE.
        return Err(bad());
    }
    if it
        .next_if(|t| t.tag == INTEGER)
        .is_some_and(|n| !tlv::is_integer(n))
    {
        return Err(bad());
    }
    let _tsa = it.next_if(|t| t.tag == 0xa0);
    if let Some(exts) = it.next_if(|t| t.tag == 0xa1) {
        for e in tlv::elements(exts.value)? {
            let parts = tlv::elements(tlv::only(e.whole, SEQUENCE)?.value)?;
            match parts.as_slice() {
                [_, v] if v.tag == OCTET_STRING => {}
                [_, c, v] if c.tag == BOOLEAN && c.value == [0xff] && v.tag == OCTET_STRING => {
                    return refused("a timestamp has a critical extension");
                }
                _ => return Err(bad()),
            }
            oid(&parts[0])?;
        }
    }
    if it.next().is_some() {
        return Err(bad());
    }
    if floor > now.saturating_add(policy.clock_skew()) {
        return refused("a timestamp's time is later than now (plugin-clock-skew)");
    }
    Ok(Stamp {
        lo: floor.saturating_sub(accuracy),
        hi: ceil.saturating_add(accuracy),
    })
}

/// `Accuracy` in whole seconds, rounded up.
fn accuracy(value: &[u8]) -> Option<u64> {
    let mut secs = 0u64;
    let mut fraction = false;
    let mut last = 0u8;
    for t in tlv::elements(value).ok()? {
        let order = match t.tag {
            INTEGER => 1,
            0x80 => 2,
            0x81 => 3,
            _ => return None,
        };
        if order <= last || t.value.is_empty() || t.value.len() > 8 || t.value[0] & 0x80 != 0 {
            return None;
        }
        if t.value.len() > 1 && t.value[0] == 0 && t.value[1] & 0x80 == 0 {
            return None;
        }
        last = order;
        let n = t.value.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
        if order == 1 {
            secs = n;
        } else if (1..=999).contains(&n) {
            fraction = true;
        } else {
            return None;
        }
    }
    Some(secs.saturating_add(u64::from(fraction)))
}

/// A DER `GeneralizedTime` (`YYYYMMDDHHMMSS[.f]Z`, no trailing zero in the
/// fraction) as seconds since the epoch, rounded down and up.
fn generalized_time(v: &[u8]) -> Option<(u64, u64)> {
    let digits = |r: std::ops::Range<usize>| -> Option<u64> {
        v.get(r)?.iter().try_fold(0u64, |n, b| {
            b.is_ascii_digit().then(|| n * 10 + u64::from(b - b'0'))
        })
    };
    let (year, month, day) = (digits(0..4)?, digits(4..6)?, digits(6..8)?);
    let (hour, minute, second) = (digits(8..10)?, digits(10..12)?, digits(12..14)?);
    let rest = v.get(14..)?;
    let fraction = match rest {
        [b'Z'] => false,
        [b'.', f @ .., b'Z']
            if !f.is_empty() && f.iter().all(u8::is_ascii_digit) && f.last() != Some(&b'0') =>
        {
            true
        }
        _ => return None,
    };
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > days_in[usize::try_from(month - 1).ok()?] {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let floor = days * 86_400 + hour * 3600 + minute * 60 + second;
    Some((floor, floor + u64::from(fraction)))
}

/// Days from 1970-01-01 to a date on or after it (Howard Hinnant's
/// algorithm).
const fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use der::Encode;
    use lysis_testkit::{Key, NOW, TokenSpec, tlv as enc, tsa};

    use super::*;

    /// A DER tree to break tokens with.
    #[derive(Clone, Debug)]
    enum Node {
        Prim(u8, Vec<u8>),
        Cons(u8, Vec<Node>),
    }

    impl Node {
        fn parse(der: &[u8]) -> Self {
            let (t, rest) = tlv::read(der).unwrap();
            assert!(rest.is_empty());
            Self::of(&t)
        }

        fn of(t: &Tlv<'_>) -> Self {
            if t.tag & 0x20 == 0 {
                Self::Prim(t.tag, t.value.to_vec())
            } else {
                Self::Cons(
                    t.tag,
                    tlv::elements(t.value)
                        .unwrap()
                        .iter()
                        .map(Self::of)
                        .collect(),
                )
            }
        }

        fn der(&self) -> Vec<u8> {
            match self {
                Self::Prim(t, v) => enc(*t, v),
                Self::Cons(t, kids) => {
                    enc(*t, &kids.iter().flat_map(Self::der).collect::<Vec<_>>())
                }
            }
        }

        fn at(&mut self, path: &[usize]) -> &mut Self {
            match (path.split_first(), self) {
                (None, n) => n,
                (Some((i, rest)), Self::Cons(_, kids)) => kids[*i].at(rest),
                _ => panic!("not constructed"),
            }
        }

        fn kids(&mut self) -> &mut Vec<Self> {
            match self {
                Self::Cons(_, k) => k,
                Self::Prim(..) => panic!("primitive"),
            }
        }
    }

    type Edit = Box<dyn Fn(&mut Node)>;
    type Case = (Edit, &'static str);

    fn token() -> Node {
        Node::parse(&TokenSpec::default().token(b"sig"))
    }

    /// The SignedData of a token.
    const SD: [usize; 2] = [1, 0];

    fn parts_of(n: &Node) -> Result<()> {
        parts(&n.der()).map(|_| ())
    }

    fn damaged_or(r: Result<()>, why: &str) {
        let e = r.unwrap_err();
        assert!(
            e.kind() == crate::ErrorKind::Damaged || e.message().contains(why),
            "{e}"
        );
    }

    #[test]
    fn the_token_shell() {
        assert!(parts_of(&token()).is_ok());
        let cases: Vec<Case> = vec![
            (
                Box::new(|n| n.kids().push(Node::Prim(5, vec![]))),
                "ContentInfo",
            ),
            (Box::new(|n| *n.at(&[0]) = Node::Prim(2, vec![1])), "OID"),
            (
                Box::new(|n| *n.at(&[0]) = Node::Prim(6, vec![0x80])),
                "bad OID",
            ),
            (
                Box::new(|n| *n.at(&[1]) = Node::Cons(0xa1, vec![])),
                "SignedData",
            ),
            (Box::new(|n| n.at(&SD).kids().clear()), "DER"),
            (
                Box::new(|n| *n.at(&[1, 0, 0]) = Node::Prim(2, vec![4])),
                "version 3",
            ),
            (Box::new(|n| n.at(&SD).kids().truncate(1)), "DER"),
            (
                Box::new(|n| *n.at(&[1, 0, 1]) = Node::Prim(5, vec![])),
                "DER",
            ),
            (Box::new(|n| n.at(&SD).kids().truncate(2)), "DER"),
            (
                Box::new(|n| *n.at(&[1, 0, 2]) = Node::Prim(5, vec![])),
                "DER",
            ),
            (Box::new(|n| n.at(&SD).kids().truncate(4)), "DER"),
            (
                Box::new(|n| n.at(&SD).kids().push(Node::Prim(5, vec![]))),
                "DER",
            ),
            (
                Box::new(|n| n.at(&[1, 0, 2]).kids().truncate(1)),
                "no TSTInfo",
            ),
            (
                Box::new(|n| *n.at(&[1, 0, 2, 0]) = Node::Prim(6, vec![0x2a])),
                "isn't a TSTInfo",
            ),
            (
                Box::new(|n| *n.at(&[1, 0, 2, 1]) = Node::Cons(0xa1, vec![])),
                "isn't a TSTInfo",
            ),
            (
                Box::new(|n| *n.at(&[1, 0, 2, 1]) = Node::Cons(0xa0, vec![Node::Prim(5, vec![])])),
                "DER",
            ),
            (
                Box::new(|n| n.at(&[1, 0, 4]).kids().clear()),
                "exactly one signer",
            ),
            (
                Box::new(|n| *n.at(&[1, 0, 3]) = Node::Prim(0xa0, vec![0x05])),
                "DER",
            ),
        ];
        for (i, (f, why)) in cases.iter().enumerate() {
            let mut n = token();
            f(&mut n);
            let r = parts_of(&n);
            assert!(r.is_err(), "case {i}");
            damaged_or(r, why);
        }
        assert!(parts(&[0x31, 0x00]).is_err());
    }

    /// Re-sign a token's SignerInfo after its signed attributes changed.
    fn resign(n: &mut Node) {
        let attrs = n.at(&[1, 0, 4, 0, 3]).der();
        let mut signed = attrs;
        signed[0] = 0x31;
        let sig = Key::ml_dsa(70).sign(&signed, b"");
        *n.at(&[1, 0, 4, 0, 5]) = Node::Prim(0x04, sig);
    }

    fn check_signer(n: &Node, policy: &TrustPolicy) -> Result<()> {
        let der = n.der();
        let p = parts(&der)?;
        let certs: Vec<Cert> = p
            .certificates
            .iter()
            .map(|c| Cert::parse(c.whole).unwrap())
            .collect();
        signer_info(&p, &certs, policy).map(|_| ())
    }

    #[test]
    fn the_signer_info() {
        let policy = TrustPolicy::default();
        assert!(check_signer(&token(), &policy).is_ok());
        let si = [1, 0, 4, 0];
        let ski = |n: &mut Node| *n.at(&[1, 0, 4, 0, 1]) = Node::Prim(0x80, vec![1; 20]);
        let cases: Vec<Case> = vec![
            (Box::new(move |n| n.at(&si).kids().clear()), "DER"),
            (Box::new(move |n| n.at(&si).kids().truncate(1)), "DER"),
            (Box::new(ski), "doesn't fit its sid"),
            (
                Box::new(move |n| {
                    *n.at(&[1, 0, 4, 0, 0]) = Node::Prim(2, vec![3]);
                    ski(n);
                }),
                "doesn't carry its authority's certificate",
            ),
            (
                Box::new(move |n| n.at(&[1, 0, 4, 0, 1]).kids().truncate(1)),
                "DER",
            ),
            (
                Box::new(move |n| *n.at(&[1, 0, 4, 0, 1, 1]) = Node::Prim(4, vec![1])),
                "DER",
            ),
            (
                Box::new(move |n| *n.at(&[1, 0, 4, 0, 1, 0]) = Node::Prim(4, vec![1])),
                "DER",
            ),
            (Box::new(move |n| n.at(&si).kids().truncate(2)), "DER"),
            (
                Box::new(move |n| {
                    n.at(&si).kids().remove(3);
                }),
                "no signed attributes",
            ),
            (Box::new(move |n| n.at(&si).kids().truncate(4)), "DER"),
            (Box::new(move |n| n.at(&si).kids().truncate(5)), "DER"),
            (
                Box::new(move |n| n.at(&si).kids().push(Node::Prim(5, vec![]))),
                "DER",
            ),
            (
                Box::new(move |n| {
                    *n.at(&[1, 0, 4, 0, 4]) = Node::parse(
                        &crate::algs::SignatureAlgorithm::SlhDsaSha2_256s
                            .identifier()
                            .to_der()
                            .unwrap(),
                    );
                }),
                "isn't its authority's key algorithm",
            ),
            (
                Box::new(move |n| *n.at(&[1, 0, 4, 0, 2]) = Node::Prim(5, vec![])),
                "AlgorithmIdentifier",
            ),
        ];
        for (i, (f, why)) in cases.iter().enumerate() {
            let mut n = token();
            f(&mut n);
            let r = check_signer(&n, &policy);
            assert!(r.is_err(), "case {i}");
            damaged_or(r, why);
        }
        // Attributes broken in shape, re-signed so the signature passes.
        let attr_cases: Vec<Case> = vec![
            (
                Box::new(|n| n.at(&[1, 0, 4, 0, 3, 0]).kids().truncate(1)),
                "attribute isn't DER",
            ),
            (
                Box::new(|n| *n.at(&[1, 0, 4, 0, 3, 0, 1]) = Node::Prim(4, vec![])),
                "values aren't a SET",
            ),
            (
                Box::new(|n| *n.at(&[1, 0, 4, 0, 3, 0, 0]) = Node::Prim(4, vec![])),
                "OID",
            ),
        ];
        for (i, (f, why)) in attr_cases.iter().enumerate() {
            let mut n = token();
            f(&mut n);
            resign(&mut n);
            let r = check_signer(&n, &policy);
            assert!(r.is_err(), "attr case {i}");
            damaged_or(r, why);
        }
        // signing-certificate-v2 with a digest the policy no longer allows.
        let t = TokenSpec {
            ess: lysis_testkit::Ess::Alg(
                lysis_testkit::lysis_trust::algs::DigestAlgorithm::Sha3_512,
            ),
            ..TokenSpec::default()
        };
        let n = Node::parse(&t.token(b"sig"));
        let mut narrow = TrustPolicy::default();
        narrow.narrow_digests(&[DigestAlgorithm::Sha512]);
        damaged_or(check_signer(&n, &narrow), "doesn't allow");
        assert!(check_signer(&n, &policy).is_ok());
        // SHA-256 with NULL parameters is held to the policy as its DEFAULT is.
        let t = TokenSpec {
            ess: lysis_testkit::Ess::AlgWith(
                lysis_testkit::lysis_trust::algs::DigestAlgorithm::Sha256,
                vec![0x05, 0x00],
            ),
            ..TokenSpec::default()
        };
        let n = Node::parse(&t.token(b"sig"));
        damaged_or(check_signer(&n, &narrow), "doesn't allow");
        assert!(check_signer(&n, &policy).is_ok());
    }

    #[test]
    fn ess_cert_ids() {
        let tsa_cert = Cert::parse(&tsa(0).der).unwrap();
        let policy = TrustPolicy::default();
        let hash = DigestAlgorithm::Sha256.digest(&tsa(0).der);
        let check = |der: Vec<u8>| {
            let (t, _) = tlv::read(&der).map(|(t, r)| (t, r.len())).unwrap();
            ess_cert_id(&t, &tsa_cert, &policy)
        };
        let seq = |parts: &[Vec<u8>]| enc(0x30, &parts.concat());
        assert!(check(seq(&[seq(&[seq(&[enc(4, &hash)])])])).is_ok());
        assert!(check(enc(0x31, &[])).is_err());
        assert!(check(seq(&[])).is_err());
        assert!(check(seq(&[enc(4, &[])])).is_err());
        assert!(check(seq(&[seq(&[])])).is_err());
        assert!(check(seq(&[seq(&[enc(4, &[])])])).is_err());
        assert!(check(seq(&[seq(&[seq(&[])])])).is_err());
        assert!(check(seq(&[seq(&[seq(&[enc(5, &[])])])])).is_err());
        let mut narrow = TrustPolicy::default();
        narrow.narrow_digests(&[DigestAlgorithm::Sha512]);
        let der = seq(&[seq(&[seq(&[enc(4, &hash)])])]);
        let (t, _) = tlv::read(&der).unwrap();
        assert!(ess_cert_id(&t, &tsa_cert, &narrow).is_err());
        let unknown = seq(&[enc(6, &[0x2a, 0x03])]);
        assert!(check(seq(&[seq(&[seq(&[unknown, enc(4, &hash)])])])).is_err());
    }

    fn tst(n: &Node) -> Result<Stamp> {
        tst_info(&n.der(), b"sig", &TrustPolicy::default(), NOW)
    }

    fn tst_node() -> Node {
        let mut t = token();
        let Node::Prim(_, v) = t.at(&[1, 0, 2, 1, 0]).clone() else {
            panic!()
        };
        Node::parse(&v)
    }

    #[test]
    fn the_tst_info() {
        assert!(tst(&tst_node()).is_ok());
        let cases: Vec<Edit> = vec![
            Box::new(|n| n.kids().truncate(1)),
            Box::new(|n| n.kids().truncate(2)),
            Box::new(|n| *n.at(&[2]) = Node::Prim(5, vec![])),
            Box::new(|n| n.at(&[2]).kids().truncate(1)),
            Box::new(|n| *n.at(&[2, 1]) = Node::Prim(5, vec![])),
            Box::new(|n| n.kids().truncate(3)),
            Box::new(|n| *n.at(&[3]) = Node::Prim(5, vec![])),
            Box::new(|n| n.kids().truncate(4)),
            Box::new(|n| *n.at(&[4]) = Node::Prim(0x18, b"2027".to_vec())),
            Box::new(|n| n.kids().push(Node::Cons(0x30, vec![Node::Prim(4, vec![])]))),
            Box::new(|n| n.kids().push(Node::Prim(1, vec![0]))),
            Box::new(|n| n.kids().push(Node::Prim(5, vec![]))),
            Box::new(|n| n.kids().push(Node::Cons(0xa1, vec![Node::Prim(5, vec![])]))),
            Box::new(|n| {
                n.kids().push(Node::Cons(
                    0xa1,
                    vec![Node::Cons(0x30, vec![Node::Prim(5, vec![])])],
                ))
            }),
            Box::new(|n| {
                n.kids().push(Node::Cons(
                    0xa1,
                    vec![Node::Cons(
                        0x30,
                        vec![Node::Prim(6, vec![0x80]), Node::Prim(4, vec![])],
                    )],
                ));
            }),
        ];
        for (i, f) in cases.iter().enumerate() {
            let mut n = tst_node();
            f(&mut n);
            assert!(tst(&n).is_err(), "case {i}");
        }
    }

    #[test]
    fn generalized_times() {
        assert_eq!(generalized_time(b"19700101000000Z"), Some((0, 0)));
        assert_eq!(
            generalized_time(b"20270115080000Z"),
            Some((1_800_000_000, 1_800_000_000))
        );
        let (f, c) = generalized_time(b"20000229235959.5Z").unwrap();
        assert_eq!(c, f + 1);
        assert_eq!(f, 951_868_799);
        for bad in [
            &b"20000229235959.50Z"[..],
            b"20000229235959.Z",
            b"20000229235959",
            b"20000230000000Z",
            b"19000229000000Z",
            b"19690101000000Z",
            b"20001301000000Z",
            b"20000101240000Z",
            b"20000101006000Z",
            b"20000101000060Z",
            b"2000010100000aZ",
            b"20000100000000Z",
            b"2000",
        ] {
            assert_eq!(
                generalized_time(bad),
                None,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn accuracies() {
        assert_eq!(accuracy(&[]), Some(0));
        assert_eq!(accuracy(&[0x02, 0x01, 0x05]), Some(5));
        assert_eq!(accuracy(&[0x02, 0x01, 0x05, 0x80, 0x01, 0x01]), Some(6));
        assert_eq!(accuracy(&[0x81, 0x02, 0x03, 0xe7]), Some(1));
        assert_eq!(accuracy(&[0x80, 0x02, 0x03, 0xe8]), None);
        assert_eq!(accuracy(&[0x80, 0x01, 0x00]), None);
        assert_eq!(accuracy(&[0x80, 0x01, 0x01, 0x02, 0x01, 0x05]), None);
        assert_eq!(accuracy(&[0x02, 0x01, 0x80]), None);
        assert_eq!(accuracy(&[0x02, 0x02, 0x00, 0x05]), None);
        assert_eq!(accuracy(&[0x02, 0x02, 0x00, 0x85]), Some(0x85));
        assert_eq!(accuracy(&[0x02, 0x00]), None);
        assert_eq!(accuracy(&[0x04, 0x01, 0x05]), None);
        assert_eq!(accuracy(&[0x02, 0x05]), None);
        assert_eq!(accuracy(&[0x02, 0x09, 1, 1, 1, 1, 1, 1, 1, 1, 1]), None);
    }
}
