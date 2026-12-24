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
            serial: Int::new(&[0x01]).unwrap(),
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
                max_expansion: Some(1),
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

/// Sign `m` with each signer and carry `certificates`.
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
            PluginSignature {
                signer_info: SignerInfo {
                    signer_id,
                    algorithm,
                    signature: OctetString::new(sig).unwrap(),
                },
                timestamps: None,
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
        crls: None,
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
