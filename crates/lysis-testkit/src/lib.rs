//! Test support only: certificate authorities made at test time from fixed
//! seeds, and signed plugin manifests, for the tests of `lysis-trust` and
//! `lysis-plugin`. No private key is stored anywhere: each key is derived
//! from a one-octet seed when a test needs it.
//!
//! Every certificate is built from a [`CertSpec`], so a test can break any
//! one field. The standard chain is a test root (SLH-DSA-SHA2-256s), an
//! issuing CA and a plugin signer (both ML-DSA-87). Each root signs only its
//! issuing CA, once per process, because SLH-DSA signing is slow.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
#![cfg_attr(coverage_nightly, coverage(off))]

use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Duration;

use der::asn1::{Any, BitString, GeneralizedTime, Int, ObjectIdentifier, OctetString, UtcTime};
use der::{Decode, Encode, Sequence};
use lysis_trust::algs::{DigestAlgorithm, SignatureAlgorithm};
use lysis_trust::asn1::{
    AlgorithmIdentifier, Digest, PluginArc, PluginBinary, PluginManifest, PluginSignature,
    PluginSignedContext, SignedPluginManifest, SignerInfo, TransformOffer,
};
use lysis_trust::oids;

/// The `lysis-trust` this kit builds with, for unit tests inside
/// `lysis-trust` itself (which see a second copy of the crate).
pub use lysis_trust;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::name::Name;
use x509_cert::time::Time;

/// A signing key derived from a one-octet seed.
pub enum Key {
    /// ML-DSA-87.
    MlDsa(Box<ml_dsa::SigningKey<ml_dsa::MlDsa87>>),
    /// SLH-DSA-SHA2-256s.
    SlhDsa(Box<slh_dsa::SigningKey<slh_dsa::Sha2_256s>>),
}

impl Key {
    /// An ML-DSA-87 key from `seed`.
    #[must_use]
    pub fn ml_dsa(seed: u8) -> Self {
        let s = ml_dsa::Seed::from([seed; 32]);
        Self::MlDsa(Box::new(ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(
            &s,
        )))
    }

    /// An SLH-DSA-SHA2-256s key from `seed`.
    #[must_use]
    pub fn slh_dsa(seed: u8) -> Self {
        Self::SlhDsa(Box::new(
            slh_dsa::SigningKey::<slh_dsa::Sha2_256s>::slh_keygen_internal(
                &[seed; 32],
                &[seed ^ 0x55; 32],
                &[seed ^ 0xaa; 32],
            ),
        ))
    }

    /// Its algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::MlDsa(_) => SignatureAlgorithm::MlDsa87,
            Self::SlhDsa(_) => SignatureAlgorithm::SlhDsaSha2_256s,
        }
    }

    /// The raw public key.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            Self::MlDsa(k) => ml_dsa::Keypair::verifying_key(&**k).encode().to_vec(),
            Self::SlhDsa(k) => {
                let vk: &slh_dsa::VerifyingKey<slh_dsa::Sha2_256s> = (**k).as_ref();
                vk.to_vec()
            }
        }
    }

    /// A deterministic signature over `msg` with context `ctx`.
    #[must_use]
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        match self {
            Self::MlDsa(k) => k
                .expanded_key()
                .sign_deterministic(msg, ctx)
                .expect("sign")
                .encode()
                .to_vec(),
            Self::SlhDsa(k) => k
                .try_sign_with_context(msg, ctx, None)
                .expect("sign")
                .to_vec(),
        }
    }
}

/// A `SubjectPublicKeyInfo` built by hand.
#[derive(Sequence)]
struct Spki {
    algorithm: AlgorithmIdentifier,
    key: BitString,
}

/// A validity built by hand.
#[derive(Sequence)]
struct Validity {
    not_before: Time,
    not_after: Time,
}

/// A `TBSCertificate` built by hand, so a test can set any field.
#[derive(Sequence)]
struct Tbs {
    #[asn1(context_specific = "0", optional = "true")]
    version: Option<u8>,
    serial: Int,
    signature: AlgorithmIdentifier,
    issuer: Name,
    validity: Validity,
    subject: Any,
    spki: Any,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    issuer_unique_id: Option<BitString>,
    #[asn1(context_specific = "3", optional = "true")]
    extensions: Option<Vec<Extension>>,
}

#[derive(Sequence)]
struct Outer {
    tbs: Any,
    algorithm: AlgorithmIdentifier,
    signature: BitString,
}

/// Seconds since the epoch at which test certificates start.
pub const NOT_BEFORE: u64 = 1_700_000_000; // 2023-11
/// Seconds since the epoch at which test certificates end.
pub const NOT_AFTER: u64 = 2_600_000_000; // 2052, so GeneralizedTime is used too
/// A time within every test certificate's validity.
pub const NOW: u64 = 1_800_000_000; // 2027-01

/// Everything about a certificate a test may change.
#[derive(Clone)]
pub struct CertSpec {
    /// Subject CN.
    pub subject: String,
    /// Issuer CN.
    pub issuer: String,
    /// X.509 version field (2 means v3; `None` omits it, which is v1).
    pub version: Option<u8>,
    /// Validity in seconds since the epoch.
    pub not_before: u64,
    /// Validity in seconds since the epoch.
    pub not_after: u64,
    /// basicConstraints: (critical, cA, pathLen).
    pub basic: Option<(bool, bool, Option<u8>)>,
    /// keyUsage bits.
    pub key_usage: Option<Vec<KeyUsages>>,
    /// extKeyUsage: (critical, purposes).
    pub eku: Option<(bool, Vec<ObjectIdentifier>)>,
    /// pluginArcs: (critical, entries).
    pub arcs: Option<(bool, Vec<PluginArc>)>,
    /// More extensions, as they are.
    pub extra: Vec<Extension>,
    /// An issuerUniqueID.
    pub issuer_unique_id: bool,
    /// Replace the outer signature algorithm with this.
    pub outer_alg: Option<AlgorithmIdentifier>,
    /// Replace both signature algorithms, inner and outer, with this.
    pub sig_alg: Option<AlgorithmIdentifier>,
    /// Replace the key's algorithm with this, keeping the key octets.
    pub key_alg: Option<AlgorithmIdentifier>,
    /// Use these key octets instead of the key's.
    pub key_octets: Option<Vec<u8>>,
    /// Flip a bit of the signature.
    pub bad_signature: bool,
    /// Use this DER as the subject name instead of `CN=<subject>`.
    pub subject_der: Option<Vec<u8>>,
    /// The serial number's content octets; `None` derives one from the
    /// subject, so certificates with different subjects differ.
    pub serial: Option<Vec<u8>>,
}

impl CertSpec {
    /// A valid CA certificate spec.
    #[must_use]
    pub fn ca(subject: &str, issuer: &str, arcs: Vec<PluginArc>) -> Self {
        Self {
            subject: subject.into(),
            issuer: issuer.into(),
            version: Some(2),
            not_before: NOT_BEFORE,
            not_after: NOT_AFTER,
            basic: Some((true, true, None)),
            key_usage: Some(vec![KeyUsages::KeyCertSign, KeyUsages::CRLSign]),
            eku: None,
            arcs: Some((true, arcs)),
            extra: Vec::new(),
            issuer_unique_id: false,
            outer_alg: None,
            sig_alg: None,
            key_alg: None,
            key_octets: None,
            bad_signature: false,
            subject_der: None,
            serial: None,
        }
    }

    /// A valid plugin-signer certificate spec.
    #[must_use]
    pub fn signer(subject: &str, issuer: &str, arcs: Vec<PluginArc>) -> Self {
        Self {
            basic: None,
            key_usage: Some(vec![KeyUsages::DigitalSignature]),
            eku: Some((true, vec![oids::ID_LYSIS_KP_PLUGIN_SIGNING])),
            ..Self::ca(subject, issuer, arcs)
        }
    }

    /// The serial number's content octets.
    #[must_use]
    pub fn serial(&self) -> Vec<u8> {
        self.serial
            .clone()
            .unwrap_or_else(|| serial_for(&self.subject))
    }

    /// Build and sign this certificate for `key`'s public key with
    /// `issuer_key`.
    #[must_use]
    pub fn issue(&self, key: &Key, issuer_key: &Key) -> Vec<u8> {
        let alg = self
            .sig_alg
            .clone()
            .unwrap_or_else(|| issuer_key.algorithm().identifier());
        let spki = Spki {
            algorithm: self
                .key_alg
                .clone()
                .unwrap_or_else(|| key.algorithm().identifier()),
            key: BitString::from_bytes(
                &self.key_octets.clone().unwrap_or_else(|| key.public_key()),
            )
            .unwrap(),
        };
        let mut exts = Vec::new();
        if let Some((critical, ca, path)) = self.basic {
            let bc = BasicConstraints {
                ca,
                path_len_constraint: path,
            };
            exts.push(ext("2.5.29.19", critical, &bc.to_der().unwrap()));
        }
        if let Some(bits) = &self.key_usage {
            let mut flags = der::flagset::FlagSet::<KeyUsages>::default();
            for b in bits {
                flags |= *b;
            }
            exts.push(ext("2.5.29.15", true, &KeyUsage(flags).to_der().unwrap()));
        }
        if let Some((critical, purposes)) = &self.eku {
            let e = ExtendedKeyUsage(purposes.clone());
            exts.push(ext("2.5.29.37", *critical, &e.to_der().unwrap()));
        }
        if let Some((critical, arcs)) = &self.arcs {
            exts.push(Extension {
                extn_id: oids::ID_LYSIS_PE_PLUGIN_ARCS,
                critical: *critical,
                extn_value: OctetString::new(arcs.to_der().unwrap()).unwrap(),
            });
        }
        exts.extend(self.extra.iter().cloned());
        let tbs = Tbs {
            version: self.version,
            serial: Int::new(&self.serial()).unwrap(),
            signature: alg.clone(),
            issuer: name(&self.issuer),
            validity: Validity {
                not_before: time(self.not_before),
                not_after: time(self.not_after),
            },
            subject: Any::from_der(
                &self
                    .subject_der
                    .clone()
                    .unwrap_or_else(|| name(&self.subject).to_der().unwrap()),
            )
            .unwrap(),
            spki: Any::from_der(&spki.to_der().unwrap()).unwrap(),
            issuer_unique_id: self
                .issuer_unique_id
                .then(|| BitString::from_bytes(&[1]).unwrap()),
            extensions: (!exts.is_empty()).then_some(exts),
        };
        let tbs_der = tbs.to_der().unwrap();
        let mut sig = issuer_key.sign(&tbs_der, b"");
        if self.bad_signature {
            sig[0] ^= 1;
        }
        Outer {
            tbs: Any::from_der(&tbs_der).unwrap(),
            algorithm: self.outer_alg.clone().unwrap_or(alg),
            signature: BitString::from_bytes(&sig).unwrap(),
        }
        .to_der()
        .unwrap()
    }
}

/// A positive eight-octet serial number derived from `subject`.
#[must_use]
pub fn serial_for(subject: &str) -> Vec<u8> {
    let mut s = lysis_trust::algs::sha256(subject.as_bytes())[..8].to_vec();
    s[0] = (s[0] & 0x7f) | 0x01;
    s
}

/// An extension with a DER value.
#[must_use]
pub fn ext(id: &str, critical: bool, value: &[u8]) -> Extension {
    Extension {
        extn_id: ObjectIdentifier::new(id).unwrap(),
        critical,
        extn_value: OctetString::new(value.to_vec()).unwrap(),
    }
}

fn name(cn: &str) -> Name {
    Name::from_str(&format!("CN={cn}")).unwrap()
}

fn time(secs: u64) -> Time {
    let d = Duration::from_secs(secs);
    if secs < 2_524_608_000 {
        Time::UtcTime(UtcTime::from_unix_duration(d).unwrap())
    } else {
        Time::GeneralTime(GeneralizedTime::from_unix_duration(d).unwrap())
    }
}

/// Vlinder's plugin arc: `id-lysis-plugin`.
pub const PLUGIN_ARC: &str = "1.3.6.1.4.1.49974.1.0.1.2";
/// The test plugin's id, under `id-lysis-plugin`.
pub const TEST_PLUGIN: &str = "1.3.6.1.4.1.49974.1.0.1.2.99";
/// The test roots' CNs: main and spare.
pub const ROOT_CN: [&str; 2] = ["Test Plugin Root", "Test Plugin Root Spare"];

/// An OID from text.
#[must_use]
pub fn oid(s: &str) -> ObjectIdentifier {
    ObjectIdentifier::new(s).unwrap()
}

/// A test root: its key and its self-signed certificate.
pub struct Root {
    /// Its key.
    pub key: Key,
    /// Its certificate.
    pub der: Vec<u8>,
}

/// The test roots, made once per process: 0 is the main root, 1 the spare.
pub fn roots() -> &'static [Root; 2] {
    static ROOTS: OnceLock<[Root; 2]> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let make = |seed, cn: &str| {
            let key = Key::slh_dsa(seed);
            let mut spec = CertSpec::ca(cn, cn, Vec::new());
            spec.arcs = None;
            let der = spec.issue(&key, &key);
            Root { key, der }
        };
        [make(1, ROOT_CN[0]), make(2, ROOT_CN[1])]
    })
}

/// A standard issuing CA: key, certificate and CN.
pub struct Issuing {
    /// Its key.
    pub key: Key,
    /// Its certificate.
    pub der: Vec<u8>,
    /// Its CN.
    pub cn: String,
}

/// The standard issuing CA under root `i`, allowed all of `id-lysis-plugin`.
pub fn issuing(i: usize) -> &'static Issuing {
    static ISSUING: [OnceLock<Issuing>; 2] = [OnceLock::new(), OnceLock::new()];
    ISSUING[i].get_or_init(|| {
        let cn = format!("Test Issuing CA {i}");
        let key = Key::ml_dsa(10 + u8::try_from(i).unwrap());
        let der = CertSpec::ca(&cn, ROOT_CN[i], vec![PluginArc::Subtree(oid(PLUGIN_ARC))])
            .issue(&key, &roots()[i].key);
        Issuing { key, der, cn }
    })
}

/// The root certificates' DER, for `Roots::from_der`.
#[must_use]
pub fn root_ders() -> Vec<&'static [u8]> {
    roots().iter().map(|r| r.der.as_slice()).collect()
}

/// A manifest for the test plugin with a codec and a prep offer, as the
/// test plugin's hello offers them, digesting `binary` for `platform`.
#[must_use]
pub fn manifest(name: &str, version_number: u64, binary: &[u8], platform: &str) -> PluginManifest {
    PluginManifest {
        plugin_id: oid(TEST_PLUGIN),
        name: name.into(),
        version: format!("{version_number}.0.0"),
        version_number,
        interface_version: 1,
        digest_algorithm: DigestAlgorithm::Sha256.identifier(),
        transforms: vec![
            TransformOffer {
                id: oid(&format!("{TEST_PLUGIN}.1.1")),
                writes: 1,
                max_expansion: Some(1),
                reads: vec![1, 2],
            },
            TransformOffer {
                id: oid(&format!("{TEST_PLUGIN}.2.1")),
                writes: 1,
                max_expansion: Some(4),
                reads: vec![1],
            },
        ],
        binaries: vec![PluginBinary {
            platform: platform.into(),
            digest: digest(DigestAlgorithm::Sha256, binary),
        }],
        loadable_arcs: None,
    }
}

/// A `Digest` of `data`.
#[must_use]
pub fn digest(alg: DigestAlgorithm, data: &[u8]) -> Digest {
    Digest {
        algorithm: alg.identifier(),
        digest: OctetString::new(alg.digest(data)).unwrap(),
    }
}

/// One signer for [`sign`]: its certificate and key.
pub struct Signer<'a> {
    /// The certificate.
    pub cert: &'a [u8],
    /// The key that signs.
    pub key: &'a Key,
}

/// Sign `m` with each signer and carry `certificates`: each signature with
/// the standard timestamp, and the standard CRLs bundled.
#[must_use]
pub fn sign(
    m: &PluginManifest,
    signers: &[Signer<'_>],
    certificates: &[&[u8]],
) -> SignedPluginManifest {
    let digest_alg =
        DigestAlgorithm::from_identifier(&m.digest_algorithm).unwrap_or(DigestAlgorithm::Sha256);
    let signatures = signers
        .iter()
        .map(|s| {
            let signer_id = Digest {
                algorithm: m.digest_algorithm.clone(),
                digest: OctetString::new(digest_alg.digest(s.cert)).unwrap(),
            };
            let algorithm = s.key.algorithm().identifier();
            let ctx = PluginSignedContext {
                purpose: oids::ID_LYSIS_PLUGIN_SIGNATURE,
                signer_id: signer_id.clone(),
                algorithms: vec![algorithm.clone()],
                plugin_manifest: m.clone(),
            };
            let sig = s.key.sign(
                &ctx.to_der().unwrap(),
                lysis_trust::PLUGIN_SIGNATURE_CONTEXT,
            );
            let token = Any::from_der(&standard_token(&sig, root_of(s.cert))).unwrap();
            PluginSignature {
                signer_info: SignerInfo {
                    signer_id,
                    algorithm,
                    signature: OctetString::new(sig).unwrap(),
                },
                timestamps: Some(vec![token]),
            }
        })
        .collect();
    SignedPluginManifest {
        plugin_manifest: m.clone(),
        signatures,
        certificates: certificates
            .iter()
            .map(|c| Any::from_der(c).unwrap())
            .collect(),
        crls: Some(
            standard_crls()
                .iter()
                .map(|c| Any::from_der(c).unwrap())
                .collect(),
        ),
    }
}

/// A standard signer certificate under issuing CA `i`, for `arcs`, and its
/// key (seed 20 + i).
#[must_use]
pub fn standard_signer(i: usize, arcs: Vec<PluginArc>) -> (Vec<u8>, Key) {
    let key = Key::ml_dsa(20 + u8::try_from(i).unwrap());
    let cert =
        CertSpec::signer("Test Plugin Signer", &issuing(i).cn, arcs).issue(&key, &issuing(i).key);
    (cert, key)
}

/// A whole signed manifest for `m` under root `i`, as DER.
#[must_use]
pub fn signed_der(m: &PluginManifest, i: usize) -> Vec<u8> {
    let (cert, key) = standard_signer(i, vec![PluginArc::Subtree(oid(TEST_PLUGIN))]);
    sign(
        m,
        &[Signer {
            cert: &cert,
            key: &key,
        }],
        &[&cert, &issuing(i).der],
    )
    .to_der()
    .unwrap()
}

/// Install a plugin folder `dir/<name>`: copy `program` in as
/// `<name><exe_suffix>` and write `<name>.lysplugin`, made by `make` from a
/// standard manifest for the copied program. Returns the folder.
///
/// # Panics
/// When a file can't be written.
pub fn install(
    dir: &std::path::Path,
    name: &str,
    program: &std::path::Path,
    platform: &str,
    exe_suffix: &str,
    make: impl FnOnce(&mut PluginManifest) -> Vec<u8>,
) -> std::path::PathBuf {
    let folder = dir.join(name);
    std::fs::create_dir_all(&folder).unwrap();
    let target = folder.join(format!("{name}{exe_suffix}"));
    std::fs::copy(program, &target).unwrap();
    let bytes = std::fs::read(&target).unwrap();
    let mut m = manifest(name, 1, &bytes, platform);
    let der = make(&mut m);
    std::fs::write(folder.join(format!("{name}.lysplugin")), der).unwrap();
    folder
}

/// A second issuing CA under the main root, allowed every private
/// enterprise arc (`1.3.6.1.4.1`), for plugins outside Vlinder's arc.
pub fn issuing_wide() -> &'static Issuing {
    static WIDE: OnceLock<Issuing> = OnceLock::new();
    WIDE.get_or_init(|| {
        let cn = "Test Wide CA".to_owned();
        let key = Key::ml_dsa(12);
        let der = CertSpec::ca(
            &cn,
            ROOT_CN[0],
            vec![PluginArc::Subtree(oid("1.3.6.1.4.1"))],
        )
        .issue(&key, &roots()[0].key);
        Issuing { key, der, cn }
    })
}

/// A whole signed manifest for `m` under [`issuing_wide`], its signer
/// allowed `arc`, as DER.
#[must_use]
pub fn signed_der_wide(m: &PluginManifest, arc: &str) -> Vec<u8> {
    let key = Key::ml_dsa(22);
    let wide = issuing_wide();
    let cert = CertSpec::signer(
        "Test Wide Signer",
        &wide.cn,
        vec![PluginArc::Subtree(oid(arc))],
    )
    .issue(&key, &wide.key);
    sign(
        m,
        &[Signer {
            cert: &cert,
            key: &key,
        }],
        &[&cert, &wide.der],
    )
    .to_der()
    .unwrap()
}

/// When the standard timestamp says plugins were signed: 30 days before
/// [`NOW`].
pub const SIGNED_AT: u64 = NOW - 30 * DAY;
/// One day in seconds.
pub const DAY: u64 = 86_400;
/// The test timestamp authorities' CNs: under the main root and the
/// spare. One key (seed 70) has a certificate under each.
pub const TSA_CN: [&str; 2] = ["Test Timestamp Authority 0", "Test Timestamp Authority 1"];
/// The test TSA policy.
pub const TSA_POLICY: &str = "1.2.3.4.5.6";

/// A DER element: `tag`, a definite length and `content`.
#[must_use]
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap());
    } else {
        let len = n.to_be_bytes();
        let skip = len.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | u8::try_from(len.len() - skip).unwrap());
        out.extend(&len[skip..]);
    }
    out.extend(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn set_of(mut parts: Vec<Vec<u8>>, sorted: bool) -> Vec<u8> {
    if sorted {
        parts.sort();
    } else {
        parts.sort_by(|a, b| b.cmp(a));
    }
    tlv(0x31, &parts.concat())
}

fn oid_der(o: &ObjectIdentifier) -> Vec<u8> {
    o.to_der().unwrap()
}

/// A DER `GeneralizedTime` of `secs`, with `fraction` digits after the
/// seconds if given.
#[must_use]
pub fn generalized_time(secs: u64, fraction: &str) -> Vec<u8> {
    let t = GeneralizedTime::from_unix_duration(Duration::from_secs(secs))
        .unwrap()
        .to_der()
        .unwrap();
    if fraction.is_empty() {
        return t;
    }
    let text = &t[2..t.len() - 1];
    tlv(
        0x18,
        format!("{}.{fraction}Z", std::str::from_utf8(text).unwrap()).as_bytes(),
    )
}

/// The test TSA CAs' CNs, one under each root.
pub const TSA_CA_CN: [&str; 2] = ["Test TSA CA 0", "Test TSA CA 1"];

/// The spec of the CA for timestamp authorities under root `i`: a critical
/// extended key usage for timestamping, no `pluginArcs`.
#[must_use]
pub fn tsa_ca_spec(i: usize) -> CertSpec {
    CertSpec {
        eku: Some((true, vec![oids::ID_KP_TIME_STAMPING])),
        arcs: None,
        ..CertSpec::ca(TSA_CA_CN[i], ROOT_CN[i], Vec::new())
    }
}

/// The CA for timestamp authorities under root `i` (key seed 72 + i).
pub fn tsa_ca(i: usize) -> &'static Issuing {
    static CA: [OnceLock<Issuing>; 2] = [OnceLock::new(), OnceLock::new()];
    CA[i].get_or_init(|| {
        let key = Key::ml_dsa(72 + u8::try_from(i).unwrap());
        let der = tsa_ca_spec(i).issue(&key, &roots()[i].key);
        Issuing {
            key,
            der,
            cn: TSA_CA_CN[i].into(),
        }
    })
}

/// The test timestamp authority's certificate spec under the TSA CA of
/// root `i`: for timestamping alone, with a subjectKeyIdentifier.
#[must_use]
pub fn tsa_spec(i: usize) -> CertSpec {
    let key = Key::ml_dsa(70);
    let ski = OctetString::new(lysis_trust::algs::sha256(&key.public_key())[..20].to_vec())
        .unwrap()
        .to_der()
        .unwrap();
    CertSpec {
        basic: None,
        key_usage: Some(vec![KeyUsages::DigitalSignature]),
        eku: Some((true, vec![oids::ID_KP_TIME_STAMPING])),
        arcs: None,
        extra: vec![ext("2.5.29.14", false, &ski)],
        ..CertSpec::ca(TSA_CN[i], TSA_CA_CN[i], Vec::new())
    }
}

/// The test timestamp authority under root `i`: its key (seed 70) and
/// certificate.
pub fn tsa(i: usize) -> &'static Issuing {
    static TSA: [OnceLock<Issuing>; 2] = [OnceLock::new(), OnceLock::new()];
    TSA[i].get_or_init(|| Issuing {
        key: Key::ml_dsa(70),
        der: tsa_spec(i).issue(&Key::ml_dsa(70), &tsa_ca(i).key),
        cn: TSA_CN[i].into(),
    })
}

/// How a token names its authority's certificate in signing-certificate-v2.
#[derive(Clone, Debug)]
pub enum Ess {
    /// With SHA-256, the default, left out.
    Sha256,
    /// With this algorithm, written out.
    Alg(DigestAlgorithm),
    /// With SHA-256 written out, which DER doesn't allow.
    Sha256Explicit,
    /// With this algorithm written out, and these parameter octets after
    /// its OID.
    AlgWith(DigestAlgorithm, Vec<u8>),
    /// With a hash of another certificate.
    Wrong,
    /// No such attribute.
    Absent,
}

/// `d`'s `AlgorithmIdentifier` with `params` after its OID: none when
/// empty.
fn alg_with(d: DigestAlgorithm, params: &[u8]) -> Vec<u8> {
    seq(&[&oid_der(&d.oid()), params])
}

/// Everything about a timestamp token a test may change.
#[derive(Clone, Debug)]
pub struct TokenSpec {
    /// `genTime`.
    pub gen_time: Vec<u8>,
    /// `Accuracy`'s content octets, if any.
    pub accuracy: Option<Vec<u8>>,
    /// The TSA policy.
    pub policy: ObjectIdentifier,
    /// The message imprint's algorithm.
    pub imprint_alg: DigestAlgorithm,
    /// Parameter octets after the imprint algorithm's OID, as
    /// `openssl ts -query` writes NULL there.
    pub imprint_params: Vec<u8>,
    /// Parameter octets after the signer's digest OID in the SignerInfo.
    pub digest_params: Vec<u8>,
    /// Parameter octets after the signer's digest OID in `digestAlgorithms`.
    pub listed_params: Vec<u8>,
    /// Use this imprint instead of the right one.
    pub imprint: Option<Vec<u8>>,
    /// The signer's digest algorithm.
    pub digest_alg: DigestAlgorithm,
    /// Whether `digestAlgorithms` lists it.
    pub list_digest: bool,
    /// One more `digestAlgorithms` entry, as it stands.
    pub listed_extra: Option<Vec<u8>>,
    /// The content-type attribute.
    pub content_type: ObjectIdentifier,
    /// Use this message digest instead of the right one.
    pub message_digest: Option<Vec<u8>>,
    /// signing-certificate-v2.
    pub ess: Ess,
    /// Name the authority by subjectKeyIdentifier, not issuer and serial.
    pub sid_ski: bool,
    /// Which root's authority signs it.
    pub root: usize,
    /// The certificates the token carries; `None` carries the authority's
    /// and its issuing CA's.
    pub certs: Option<Vec<Vec<u8>>>,
    /// The authority's certificate, if not the standard one (its key stays
    /// seed 70).
    pub tsa_cert: Option<Vec<u8>>,
    /// Flip a bit of the signature.
    pub bad_signature: bool,
    /// A critical TSTInfo extension.
    pub critical_extension: bool,
    /// A non-critical TSTInfo extension.
    pub extension: bool,
    /// `TSTInfo`'s version.
    pub tst_version: u8,
    /// `SignedData`'s version.
    pub sd_version: u8,
    /// How many SignerInfos.
    pub signers: usize,
    /// Signed attributes out of DER order.
    pub unsorted_attrs: bool,
    /// The content-type attribute twice.
    pub duplicate_attr: bool,
    /// Two values in the message-digest attribute.
    pub two_values: bool,
    /// The optional TSTInfo fields: ordering TRUE, a nonce, a TSA name.
    pub optional_fields: bool,
    /// CRLs inside the token, and an unsigned attribute.
    pub token_crls: bool,
}

impl Default for TokenSpec {
    fn default() -> Self {
        Self {
            gen_time: generalized_time(SIGNED_AT, ""),
            accuracy: None,
            policy: oid(TSA_POLICY),
            imprint_alg: DigestAlgorithm::Sha512,
            imprint_params: Vec::new(),
            digest_params: Vec::new(),
            listed_params: Vec::new(),
            imprint: None,
            digest_alg: DigestAlgorithm::Sha512,
            list_digest: true,
            listed_extra: None,
            content_type: oids::ID_CT_TST_INFO,
            message_digest: None,
            ess: Ess::Sha256,
            sid_ski: false,
            root: 0,
            certs: None,
            tsa_cert: None,
            bad_signature: false,
            critical_extension: false,
            extension: false,
            tst_version: 1,
            sd_version: 3,
            signers: 1,
            unsorted_attrs: false,
            duplicate_attr: false,
            two_values: false,
            optional_fields: false,
            token_crls: false,
        }
    }
}

impl TokenSpec {
    /// A token at `secs`.
    #[must_use]
    pub fn at(secs: u64) -> Self {
        Self {
            gen_time: generalized_time(secs, ""),
            ..Self::default()
        }
    }

    /// Build and sign the token over `signature`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn token(&self, signature: &[u8]) -> Vec<u8> {
        let tsa_der = self
            .tsa_cert
            .clone()
            .unwrap_or_else(|| tsa(self.root).der.clone());
        let tsa_key = &tsa(self.root).key;
        let imprint = self
            .imprint
            .clone()
            .unwrap_or_else(|| self.imprint_alg.digest(signature));
        let mut tst = vec![
            tlv(0x02, &[self.tst_version]),
            oid_der(&self.policy),
            seq(&[
                &alg_with(self.imprint_alg, &self.imprint_params),
                &tlv(0x04, &imprint),
            ]),
            tlv(0x02, &[0x2a]),
            self.gen_time.clone(),
        ];
        if let Some(a) = &self.accuracy {
            tst.push(tlv(0x30, a));
        }
        if self.optional_fields {
            tst.push(tlv(0x01, &[0xff]));
            tst.push(tlv(0x02, &[0x07]));
            tst.push(tlv(0xa0, &tlv(0x82, b"tsa.example")));
        }
        let mut exts = Vec::new();
        if self.extension {
            exts.push(seq(&[&oid_der(&oid("1.2.3.9")), &tlv(0x04, &[0x05, 0x00])]));
        }
        if self.critical_extension {
            exts.push(seq(&[
                &oid_der(&oid("1.2.3.10")),
                &tlv(0x01, &[0xff]),
                &tlv(0x04, &[0x05, 0x00]),
            ]));
        }
        if !exts.is_empty() {
            tst.push(tlv(0xa1, &exts.concat()));
        }
        let tst = seq(&tst.iter().map(Vec::as_slice).collect::<Vec<_>>());
        let attr = |ty: &ObjectIdentifier, values: Vec<Vec<u8>>| {
            seq(&[&oid_der(ty), &set_of(values, true)])
        };
        let md = self
            .message_digest
            .clone()
            .unwrap_or_else(|| self.digest_alg.digest(&tst));
        let mut md_values = vec![tlv(0x04, &md)];
        if self.two_values {
            md_values.push(tlv(0x04, &[0]));
        }
        let mut attrs = vec![
            attr(&oids::ID_CONTENT_TYPE, vec![oid_der(&self.content_type)]),
            attr(&oids::ID_MESSAGE_DIGEST, md_values),
        ];
        if self.duplicate_attr {
            attrs.push(attr(&oids::ID_CONTENT_TYPE, vec![oid_der(&oid("1.2.3"))]));
        }
        let ess_id = match &self.ess {
            Ess::Sha256 => Some(seq(&[&tlv(
                0x04,
                &DigestAlgorithm::Sha256.digest(&tsa_der),
            )])),
            &Ess::Alg(d) => Some(seq(&[
                &d.identifier().to_der().unwrap(),
                &tlv(0x04, &d.digest(&tsa_der)),
            ])),
            Ess::Sha256Explicit => Some(seq(&[
                &DigestAlgorithm::Sha256.identifier().to_der().unwrap(),
                &tlv(0x04, &DigestAlgorithm::Sha256.digest(&tsa_der)),
            ])),
            Ess::AlgWith(d, params) => Some(seq(&[
                &alg_with(*d, params),
                &tlv(0x04, &d.digest(&tsa_der)),
            ])),
            Ess::Wrong => Some(seq(&[&tlv(
                0x04,
                &DigestAlgorithm::Sha256.digest(b"another"),
            )])),
            Ess::Absent => None,
        };
        if let Some(id) = ess_id {
            attrs.push(attr(
                &oids::ID_AA_SIGNING_CERTIFICATE_V2,
                vec![seq(&[&seq(&[&id])])],
            ));
        }
        let attrs = set_of(attrs, !self.unsorted_attrs);
        let mut sig = tsa_key.sign(&attrs, b"");
        if self.bad_signature {
            sig[0] ^= 1;
        }
        let cert = x509_cert::Certificate::from_der(&tsa_der).unwrap();
        let tbs = cert.tbs_certificate();
        let (version, sid) = if self.sid_ski {
            let ski =
                OctetString::new(lysis_trust::algs::sha256(&tsa_key.public_key())[..20].to_vec())
                    .unwrap();
            (3, tlv(0x80, ski.as_bytes()))
        } else {
            (
                1,
                seq(&[
                    &tbs.issuer().to_der().unwrap(),
                    &tbs.serial_number().to_der().unwrap(),
                ]),
            )
        };
        let digest_id = alg_with(self.digest_alg, &self.digest_params);
        let mut signed_attrs = attrs.clone();
        signed_attrs[0] = 0xa0;
        let mut si = vec![
            tlv(0x02, &[version]),
            sid,
            digest_id.clone(),
            signed_attrs,
            tsa_key.algorithm().identifier().to_der().unwrap(),
            tlv(0x04, &sig),
        ];
        if self.token_crls {
            si.push(tlv(
                0xa1,
                &seq(&[&oid_der(&oid("1.2.3.11")), &tlv(0x31, &[0x05, 0x00])]),
            ));
        }
        let si = seq(&si.iter().map(Vec::as_slice).collect::<Vec<_>>());
        let certs = self
            .certs
            .clone()
            .unwrap_or_else(|| vec![tsa_der.clone(), tsa_ca(self.root).der.clone()]);
        let digests: Vec<Vec<u8>> = if self.list_digest {
            vec![alg_with(self.digest_alg, &self.listed_params)]
        } else {
            vec![DigestAlgorithm::Sha384.identifier().to_der().unwrap()]
        };
        let digests = [digests, self.listed_extra.clone().into_iter().collect()].concat();
        let mut sd = vec![
            tlv(0x02, &[self.sd_version]),
            set_of(digests, true),
            seq(&[
                &oid_der(&oids::ID_CT_TST_INFO),
                &tlv(0xa0, &tlv(0x04, &tst)),
            ]),
        ];
        if !certs.is_empty() {
            let mut c = set_of(certs, true);
            c[0] = 0xa0;
            sd.push(c);
        }
        if self.token_crls {
            sd.push(tlv(0xa1, &[]));
        }
        sd.push(set_of(vec![si; self.signers], true));
        let sd = seq(&sd.iter().map(Vec::as_slice).collect::<Vec<_>>());
        seq(&[&oid_der(&oids::ID_SIGNED_DATA), &tlv(0xa0, &sd)])
    }
}

/// One revoked certificate on a [`CrlSpec`].
#[derive(Clone)]
pub struct Revoked {
    /// The serial number's content octets.
    pub serial: Vec<u8>,
    /// The revocation date.
    pub date: u64,
    /// A reason code.
    pub reason: Option<u8>,
    /// An invalidity date.
    pub invalidity: Option<u64>,
    /// More entry extensions.
    pub extra: Vec<Extension>,
}

impl Revoked {
    /// The certificate with `spec`'s serial, revoked at `date`.
    #[must_use]
    pub fn of(spec: &CertSpec, date: u64) -> Self {
        Self {
            serial: spec.serial(),
            date,
            reason: None,
            invalidity: None,
            extra: Vec::new(),
        }
    }
}

/// Everything about a CRL a test may change.
#[derive(Clone)]
pub struct CrlSpec {
    /// The issuer's CN.
    pub issuer: String,
    /// The version field (1 means v2; `None` omits it).
    pub version: Option<u8>,
    /// thisUpdate.
    pub this_update: u64,
    /// nextUpdate.
    pub next_update: Option<u64>,
    /// cRLNumber's content octets.
    pub number: Option<Vec<u8>>,
    /// The revoked certificates.
    pub revoked: Vec<Revoked>,
    /// expiredCertsOnCRL.
    pub expired_certs_on_crl: bool,
    /// The time expiredCertsOnCRL gives.
    pub keeps_expired_from: u64,
    /// More CRL extensions.
    pub extra: Vec<Extension>,
    /// Flip a bit of the signature.
    pub bad_signature: bool,
    /// Replace the outer signature algorithm with this.
    pub outer_alg: Option<AlgorithmIdentifier>,
}

impl CrlSpec {
    /// A current, empty CRL from `issuer`: issued a day before [`NOW`],
    /// good for 30 days, number 1.
    #[must_use]
    pub fn new(issuer: &str) -> Self {
        Self {
            issuer: issuer.into(),
            version: Some(1),
            this_update: NOW - DAY,
            next_update: Some(NOW + 30 * DAY),
            number: Some(vec![1]),
            revoked: Vec::new(),
            expired_certs_on_crl: false,
            keeps_expired_from: NOT_BEFORE,
            extra: Vec::new(),
            bad_signature: false,
            outer_alg: None,
        }
    }

    /// Build and sign the CRL with `key`.
    #[must_use]
    pub fn issue(&self, key: &Key) -> Vec<u8> {
        let alg = key.algorithm().identifier();
        let mut exts = Vec::new();
        if let Some(n) = &self.number {
            exts.push(ext(
                "2.5.29.20",
                false,
                &Int::new(n).unwrap().to_der().unwrap(),
            ));
        }
        if self.expired_certs_on_crl {
            exts.push(ext(
                "2.5.29.60",
                false,
                &GeneralizedTime::from_unix_duration(Duration::from_secs(self.keeps_expired_from))
                    .unwrap()
                    .to_der()
                    .unwrap(),
            ));
        }
        exts.extend(self.extra.iter().cloned());
        let revoked: Vec<RevokedEntry> = self
            .revoked
            .iter()
            .map(|r| {
                let mut e = Vec::new();
                if let Some(code) = r.reason {
                    e.push(ext("2.5.29.21", false, &[0x0a, 0x01, code]));
                }
                if let Some(t) = r.invalidity {
                    e.push(ext(
                        "2.5.29.24",
                        false,
                        &GeneralizedTime::from_unix_duration(Duration::from_secs(t))
                            .unwrap()
                            .to_der()
                            .unwrap(),
                    ));
                }
                e.extend(r.extra.iter().cloned());
                RevokedEntry {
                    serial: Int::new(&r.serial).unwrap(),
                    date: time(r.date),
                    extensions: (!e.is_empty()).then_some(e),
                }
            })
            .collect();
        let tbs = TbsCrl {
            version: self.version,
            signature: alg.clone(),
            issuer: name(&self.issuer),
            this_update: time(self.this_update),
            next_update: self.next_update.map(time),
            revoked: (!revoked.is_empty()).then_some(revoked),
            extensions: (!exts.is_empty()).then_some(exts),
        };
        let tbs_der = tbs.to_der().unwrap();
        let mut sig = key.sign(&tbs_der, b"");
        if self.bad_signature {
            sig[0] ^= 1;
        }
        Outer {
            tbs: Any::from_der(&tbs_der).unwrap(),
            algorithm: self.outer_alg.clone().unwrap_or(alg),
            signature: BitString::from_bytes(&sig).unwrap(),
        }
        .to_der()
        .unwrap()
    }
}

#[derive(Sequence)]
struct RevokedEntry {
    serial: Int,
    date: Time,
    #[asn1(optional = "true")]
    extensions: Option<Vec<Extension>>,
}

#[derive(Sequence)]
struct TbsCrl {
    #[asn1(optional = "true")]
    version: Option<u8>,
    signature: AlgorithmIdentifier,
    issuer: Name,
    this_update: Time,
    #[asn1(optional = "true")]
    next_update: Option<Time>,
    #[asn1(optional = "true")]
    revoked: Option<Vec<RevokedEntry>>,
    #[asn1(context_specific = "0", optional = "true")]
    extensions: Option<Vec<Extension>>,
}

/// The standard CRLs, made once per process: one current, empty CRL from
/// each test root, each standard issuing CA and each TSA CA.
pub fn standard_crls() -> &'static [Vec<u8>] {
    static CRLS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    CRLS.get_or_init(|| {
        vec![
            CrlSpec::new(ROOT_CN[0]).issue(&roots()[0].key),
            CrlSpec::new(ROOT_CN[1]).issue(&roots()[1].key),
            CrlSpec::new(&issuing(0).cn).issue(&issuing(0).key),
            CrlSpec::new(&issuing(1).cn).issue(&issuing(1).key),
            CrlSpec::new(&issuing_wide().cn).issue(&issuing_wide().key),
            CrlSpec::new(TSA_CA_CN[0]).issue(&tsa_ca(0).key),
            CrlSpec::new(TSA_CA_CN[1]).issue(&tsa_ca(1).key),
        ]
    })
}

/// The standard token over `signature`: at [`SIGNED_AT`] from the test
/// authority under root `i`.
#[must_use]
pub fn standard_token(signature: &[u8], i: usize) -> Vec<u8> {
    TokenSpec {
        root: i,
        ..TokenSpec::default()
    }
    .token(signature)
}

/// Which test root a certificate sits under: 1 if issuing CA 1 issued it,
/// else 0.
#[must_use]
pub fn root_of(cert: &[u8]) -> usize {
    let c = x509_cert::Certificate::from_der(cert).unwrap();
    usize::from(*c.tbs_certificate().issuer() == name(&issuing(1).cn))
}

/// The test trust store: both test roots anchor plugin signers and the
/// timestamp authority; no CRLs beyond the bundled ones.
#[must_use]
pub fn store() -> lysis_trust::TrustStore {
    let roots = lysis_trust::Roots::from_der(&root_ders()).unwrap();
    lysis_trust::TrustStore {
        roots: roots.clone(),
        tsa_roots: roots,
        crls: Vec::new(),
    }
}
