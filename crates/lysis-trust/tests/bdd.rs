//! BDD acceptance tests for plugin trust. Feature files live in
//! `tests/features/`. Run with `cargo test -p lysis-trust --test bdd`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cucumber::{World, given, then, when};
use der::{Decode, Encode};
use lysis_testkit::{
    CertSpec, CrlSpec, DAY, Ess, Key, NOT_BEFORE, NOW, ROOT_CN, Revoked, SIGNED_AT, Signer,
    TEST_PLUGIN, TSA_POLICY, TokenSpec, digest, ext, generalized_time, issuing, manifest, oid,
    roots, serial_for, sign, standard_crls, tsa, tsa_ca, tsa_ca_spec, tsa_spec,
};
use lysis_trust::algs::{DigestAlgorithm, SignatureAlgorithm, sha256};
use lysis_trust::asn1::{PluginArc, PluginManifest};
use lysis_trust::{AcceptedPlugin, Error, ErrorKind, Roots, TrustLimits, TrustPolicy, accept};
use x509_cert::Certificate;
use x509_cert::ext::pkix::KeyUsages;

/// The test kit turns on developer roots for every test build.
const _: () = assert!(lysis_trust::DEV_ROOTS);

/// A second signature beside the standard one.
#[derive(Debug)]
enum Second {
    Unanchored,
    OtherManifest,
    Spare,
    Same,
}

/// `CertSpec` has no `Debug`; the world needs one.
struct Spec(CertSpec);

impl std::fmt::Debug for Spec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.subject)
    }
}

#[derive(Debug, World)]
#[world(init = Self::new)]
struct TrustWorld {
    manifest: PluginManifest,
    root: usize,
    builtin_roots: bool,
    signer: Spec,
    sub_ca: Option<Spec>,
    issuing: Option<Spec>,
    signer_unanchored: bool,
    second: Option<Second>,
    extra_same_key: bool,
    extra_root_named: bool,
    change_version_after: bool,
    signer_id_unknown: bool,
    claim_slh: bool,
    signer_id_sha512: bool,
    cut_short: bool,
    policy: TrustPolicy,
    distrust_signer_key: bool,
    limits: TrustLimits,
    result: Option<Result<AcceptedPlugin, Error>>,
    signer_der: Vec<u8>,
    distrust_signer_cert: bool,
    same_subject: bool,
    signature_count: Option<usize>,
    looped: bool,
    token: Option<TokenSpec>,
    tsa: Option<Spec>,
    tsa_issuing_eku: bool,
    tsa_ca_no_eku: bool,
    tsa_by_issuing: bool,
    tsa_twice: bool,
    no_timestamp: bool,
    two_timestamps: bool,
    not_a_token: bool,
    no_tsa_roots: bool,
    drop_crls: bool,
    drop_issuing_crl: bool,
    drop_tsa_crl: bool,
    extra_crls: Vec<Vec<u8>>,
    store_crls: Vec<Vec<u8>>,
    not_a_crl: bool,
    dev_roots: Option<Vec<Vec<u8>>>,
}

const SIGNER_CN: &str = "Test Plugin Signer";
const SUB_CN: &str = "Test Sub CA";

impl TrustWorld {
    fn new() -> Self {
        Self {
            manifest: manifest(
                "lysis-test-plugin",
                3,
                b"binary",
                "x86_64-unknown-linux-musl",
            ),
            root: 0,
            builtin_roots: false,
            signer: Spec(CertSpec::signer(
                SIGNER_CN,
                "",
                vec![PluginArc::Subtree(oid(TEST_PLUGIN))],
            )),
            sub_ca: None,
            issuing: None,
            signer_unanchored: false,
            second: None,
            extra_same_key: false,
            extra_root_named: false,
            change_version_after: false,
            signer_id_unknown: false,
            claim_slh: false,
            signer_id_sha512: false,
            cut_short: false,
            policy: TrustPolicy::default(),
            distrust_signer_key: false,
            limits: TrustLimits::default(),
            result: None,
            signer_der: Vec::new(),
            distrust_signer_cert: false,
            same_subject: false,
            signature_count: None,
            looped: false,
            token: None,
            tsa: None,
            tsa_issuing_eku: false,
            tsa_ca_no_eku: false,
            tsa_by_issuing: false,
            tsa_twice: false,
            no_timestamp: false,
            two_timestamps: false,
            not_a_token: false,
            no_tsa_roots: false,
            drop_crls: false,
            drop_issuing_crl: false,
            drop_tsa_crl: false,
            extra_crls: Vec::new(),
            store_crls: Vec::new(),
            not_a_crl: false,
            dev_roots: None,
        }
    }

    fn token(&mut self) -> &mut TokenSpec {
        let root = self.root;
        self.token.get_or_insert_with(|| TokenSpec {
            root,
            ..TokenSpec::default()
        })
    }

    fn tsa(&mut self) -> &mut CertSpec {
        let root = self.root;
        &mut self.tsa.get_or_insert_with(|| Spec(tsa_spec(root))).0
    }

    /// A CRL from the plugin's issuing CA, number 2, revoking `revoked`.
    fn issuing_crl(&mut self, revoked: Vec<Revoked>) {
        let i = self.root;
        let mut crl = CrlSpec::new(&issuing(i).cn);
        crl.number = Some(vec![2]);
        crl.revoked = revoked;
        self.extra_crls.push(crl.issue(&issuing(i).key));
    }

    /// Replace the plugin's issuing CA's standard CRL with `crl`.
    fn only_issuing_crl(&mut self, crl: &CrlSpec) {
        self.drop_issuing_crl = true;
        self.extra_crls.push(crl.issue(&issuing(self.root).key));
    }

    /// Replace the timestamp authority's CA's standard CRL with `crl`.
    fn only_tsa_crl(&mut self, crl: &CrlSpec) {
        self.drop_tsa_crl = true;
        self.extra_crls.push(crl.issue(&tsa_ca(self.root).key));
    }

    /// The timestamp and CRL parts of the world, applied to `signed`.
    fn stamp(&mut self, signed: &mut lysis_trust::asn1::SignedPluginManifest) {
        use der::asn1::Any;
        let i = self.root;
        let custom_tsa = self.tsa_issuing_eku || self.tsa_ca_no_eku || self.tsa_by_issuing;
        if self.tsa.is_some() || custom_tsa || self.tsa_twice {
            let by_issuing = self.tsa_by_issuing;
            let tsa_spec = self.tsa();
            let (ca_key, issuing_der) = if by_issuing {
                tsa_spec.issuer.clone_from(&issuing(i).cn);
                (&issuing(i).key, issuing(i).der.clone())
            } else if self.tsa_issuing_eku || self.tsa_ca_no_eku {
                let mut spec = tsa_ca_spec(i);
                spec.eku = self
                    .tsa_issuing_eku
                    .then(|| (true, vec![lysis_trust::oids::ID_LYSIS_KP_PLUGIN_SIGNING]));
                (&tsa_ca(i).key, spec.issue(&tsa_ca(i).key, &roots()[i].key))
            } else {
                (&tsa_ca(i).key, tsa_ca(i).der.clone())
            };
            let tsa_der = self.tsa().issue(&Key::ml_dsa(70), ca_key);
            let mut certs = vec![tsa_der.clone(), issuing_der];
            if self.tsa_twice {
                certs.push(tsa_der.clone());
            }
            let t = self.token();
            t.tsa_cert = Some(tsa_der);
            t.certs.get_or_insert(certs);
        }
        if let Some(t) = &self.token {
            let s = &mut signed.signatures[0];
            let token = t.token(s.signer_info.signature.as_bytes());
            s.timestamps = Some(vec![Any::from_der(&token).unwrap()]);
        }
        if self.not_a_token {
            signed.signatures[0].timestamps = Some(vec![
                Any::from_der(&[0x30, 0x03, 0x02, 0x01, 0x01]).unwrap(),
            ]);
        }
        if self.two_timestamps {
            let t = signed.signatures[0].timestamps.clone().unwrap();
            signed.signatures[0].timestamps = Some([t.clone(), t].concat());
        }
        if self.no_timestamp {
            signed.signatures[0].timestamps = None;
        }
        let issuing_crl = &standard_crls()[2 + i];
        let tsa_crl = &standard_crls()[5 + i];
        let mut crls: Vec<Any> = standard_crls()
            .iter()
            .filter(|c| !(self.drop_issuing_crl && *c == issuing_crl))
            .filter(|c| !(self.drop_tsa_crl && *c == tsa_crl))
            .chain(&self.extra_crls)
            .map(|c| Any::from_der(c).unwrap())
            .collect();
        if self.not_a_crl {
            crls.push(Any::from_der(&[0x30, 0x03, 0x02, 0x01, 0x01]).unwrap());
        }
        signed.crls = (!self.drop_crls).then_some(crls);
    }

    fn sub_spec(&mut self) -> &mut CertSpec {
        &mut self.sub_ca.as_mut().expect("a sub-CA").0
    }

    /// Build the signed manifest's DER from the world.
    #[allow(clippy::too_many_lines)]
    fn build(&mut self) -> Vec<u8> {
        let i = self.root;
        let issuing_der = match &self.issuing {
            Some(spec) => spec.0.issue(&issuing(i).key, &roots()[i].key),
            None => issuing(i).der.clone(),
        };
        let issuing_key = &issuing(i).key;
        let sub_key = Key::ml_dsa(30);
        let unknown_key = Key::ml_dsa(40);
        let mut chain: Vec<Vec<u8>> = Vec::new();
        let loop_a = Key::ml_dsa(60);
        let loop_b = Key::ml_dsa(61);
        let (issuer_cn, issuer_key): (String, &Key) = if self.looped {
            let arcs = vec![PluginArc::Subtree(oid(TEST_PLUGIN))];
            chain.push(CertSpec::ca("Loop A", "Loop B", arcs.clone()).issue(&loop_a, &loop_b));
            chain.push(CertSpec::ca("Loop B", "Loop A", arcs).issue(&loop_b, &loop_a));
            ("Loop A".into(), &loop_a)
        } else if self.signer_unanchored {
            ("Unknown CA".into(), &unknown_key)
        } else if let Some(sub) = &mut self.sub_ca {
            sub.0.issuer.clone_from(&issuing(i).cn);
            chain.push(sub.0.issue(&sub_key, issuing_key));
            self.extra_crls.push(CrlSpec::new(SUB_CN).issue(&sub_key));
            (SUB_CN.into(), &sub_key)
        } else {
            (issuing(i).cn.clone(), issuing_key)
        };
        chain.push(issuing_der);
        let signer_key = Key::ml_dsa(20);
        self.signer.0.issuer.clone_from(&issuer_cn);
        let signer = self.signer.0.issue(&signer_key, issuer_key);
        self.signer_der.clone_from(&signer);
        if self.distrust_signer_key {
            self.policy.distrust(spki_digest(&signer));
        }
        if self.distrust_signer_cert {
            self.policy.distrust(sha256(&signer));
        }
        let arcs = || vec![PluginArc::Subtree(oid(TEST_PLUGIN))];
        let twin =
            CertSpec::signer("Twin Signer", &issuer_cn, arcs()).issue(&signer_key, issuer_key);
        let root_named =
            CertSpec::ca(ROOT_CN[0], &issuer_cn, arcs()).issue(&Key::ml_dsa(50), issuer_key);
        let other_key = Key::ml_dsa(41);
        let other =
            CertSpec::signer("Other Signer", "Unknown CA", arcs()).issue(&other_key, &unknown_key);
        let same_subject =
            CertSpec::signer(SIGNER_CN, &issuer_cn, arcs()).issue(&Key::ml_dsa(51), issuer_key);
        let mut certs: Vec<&[u8]> = vec![&signer];
        certs.extend(chain.iter().map(Vec::as_slice));
        if self.same_subject {
            certs.push(&same_subject);
        }
        if self.extra_same_key {
            certs.push(&twin);
        }
        if self.extra_root_named {
            certs.push(&root_named);
        }
        let mut signers = vec![Signer {
            cert: &signer,
            key: &signer_key,
        }];
        if matches!(self.second, Some(Second::Unanchored)) {
            certs.push(&other);
            signers.push(Signer {
                cert: &other,
                key: &other_key,
            });
        }
        let second_key = Key::ml_dsa(23);
        let second =
            CertSpec::signer("Second Signer", &issuer_cn, arcs()).issue(&second_key, issuer_key);
        if matches!(self.second, Some(Second::OtherManifest)) {
            certs.push(&second);
        }
        let spare_key = Key::ml_dsa(21);
        let spare = CertSpec::signer("Spare Signer", &issuing(1).cn, arcs())
            .issue(&spare_key, &issuing(1).key);
        if matches!(self.second, Some(Second::Spare)) {
            certs.push(&spare);
            certs.push(&issuing(1).der);
            signers.push(Signer {
                cert: &spare,
                key: &spare_key,
            });
        }
        let mut signed = sign(&self.manifest, &signers, &certs);
        if matches!(self.second, Some(Second::Same)) {
            signed.signatures.push(signed.signatures[0].clone());
        }
        if matches!(self.second, Some(Second::OtherManifest)) {
            let mut m = self.manifest.clone();
            m.version_number = 9;
            let s = sign(
                &m,
                &[Signer {
                    cert: &second,
                    key: &second_key,
                }],
                &certs,
            );
            signed.signatures.push(s.signatures[0].clone());
        }
        if let Some(n) = self.signature_count {
            let first = signed.signatures[0].clone();
            signed.signatures = vec![first; n];
        }
        if signed.signatures.is_empty() {
            return signed.to_der().unwrap();
        }
        self.stamp(&mut signed);
        let info = &mut signed.signatures[0].signer_info;
        if self.signer_id_unknown {
            let mut d = info.signer_id.digest.as_bytes().to_vec();
            d[0] ^= 1;
            info.signer_id.digest = der::asn1::OctetString::new(d).unwrap();
        }
        if self.claim_slh {
            info.algorithm = SignatureAlgorithm::SlhDsaSha2_256s.identifier();
        }
        if self.signer_id_sha512 {
            info.signer_id = digest(DigestAlgorithm::Sha512, &signer);
        }
        if self.change_version_after {
            signed.plugin_manifest.version_number = 4;
        }
        let mut der = signed.to_der().unwrap();
        if self.cut_short {
            der.truncate(der.len() / 2);
        }
        der
    }
}

fn spki_digest(cert: &[u8]) -> [u8; 32] {
    let c = Certificate::from_der(cert).unwrap();
    sha256(
        &c.tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap(),
    )
}

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NOW)
}

#[given("the test roots, a main one and a spare")]
fn test_roots(_: &mut TrustWorld) {}

#[given("a manifest for the test plugin")]
fn a_manifest(_: &mut TrustWorld) {}

#[given("the plugin is signed under the spare root")]
fn spare(w: &mut TrustWorld) {
    w.root = 1;
}

#[given("the trust policy distrusts the main root's key")]
fn distrust_root_key(w: &mut TrustWorld) {
    w.policy.distrust(spki_digest(&roots()[0].der));
}

#[given("the trust policy distrusts the main root's certificate")]
fn distrust_root_cert(w: &mut TrustWorld) {
    w.policy.distrust(sha256(&roots()[0].der));
}

#[given("only the built-in roots")]
fn builtin(w: &mut TrustWorld) {
    w.builtin_roots = true;
}

#[given(expr = "a sub-CA under the issuing CA allowed {string}")]
fn sub_ca(w: &mut TrustWorld, arc: String) {
    w.sub_ca = Some(Spec(CertSpec::ca(
        SUB_CN,
        "",
        vec![PluginArc::Subtree(oid(&arc))],
    )));
}

#[given("the sub-CA isn't a CA")]
fn sub_not_ca(w: &mut TrustWorld) {
    w.sub_spec().basic = None;
}

#[given("the sub-CA's key usage is digitalSignature only")]
fn sub_ku(w: &mut TrustWorld) {
    w.sub_spec().key_usage = Some(vec![KeyUsages::DigitalSignature]);
}

#[given(expr = "the issuing CA's path length is {int}")]
fn issuing_path(w: &mut TrustWorld, n: u8) {
    let i = w.root;
    let mut spec = CertSpec::ca(
        &issuing(i).cn,
        ROOT_CN[i],
        vec![PluginArc::Subtree(oid(lysis_testkit::PLUGIN_ARC))],
    );
    spec.basic = Some((true, true, Some(n)));
    w.issuing = Some(Spec(spec));
}

#[given(expr = "the longest path below the root is {int} certificates")]
fn max_path(w: &mut TrustWorld, n: usize) {
    w.limits.max_path = n;
}

#[given("the manifest's version number is changed after signing")]
fn change_after(w: &mut TrustWorld) {
    w.change_version_after = true;
}

#[given("the signer's certificate is issued by a CA the manifest doesn't carry")]
fn unanchored(w: &mut TrustWorld) {
    w.signer_unanchored = true;
}

#[given("a second signature whose path reaches no root")]
fn second_unanchored(w: &mut TrustWorld) {
    w.second = Some(Second::Unanchored);
}

#[given("a second signature that reaches the root but is made over another manifest")]
fn second_other(w: &mut TrustWorld) {
    w.second = Some(Second::OtherManifest);
}

#[given("the signature names a certificate the manifest doesn't carry")]
fn unknown_signer_id(w: &mut TrustWorld) {
    w.signer_id_unknown = true;
}

#[given("the signature claims to be SLH-DSA-SHA2-256s")]
fn claim_slh(w: &mut TrustWorld) {
    w.claim_slh = true;
}

#[given("the signature's signerId is made with SHA-512")]
fn sha512_id(w: &mut TrustWorld) {
    w.signer_id_sha512 = true;
}

#[given("the signer's certificate expired before now")]
fn expired(w: &mut TrustWorld) {
    w.signer.0.not_before = NOT_BEFORE;
    w.signer.0.not_after = NOW - 1;
}

#[given("the signer's certificate starts after the signing time")]
fn not_yet(w: &mut TrustWorld) {
    w.signer.0.not_before = SIGNED_AT + 1;
}

#[given("the signer's certificate is a CA certificate")]
fn signer_ca(w: &mut TrustWorld) {
    w.signer.0.basic = Some((true, true, None));
}

#[given("the signer's key usage also allows signing certificates")]
fn signer_ku(w: &mut TrustWorld) {
    w.signer.0.key_usage = Some(vec![KeyUsages::DigitalSignature, KeyUsages::KeyCertSign]);
}

#[given("the signer's certificate has no extended key usage")]
fn no_eku(w: &mut TrustWorld) {
    w.signer.0.eku = None;
}

#[given("the signer's extended key usage isn't critical")]
fn eku_not_critical(w: &mut TrustWorld) {
    if let Some(e) = &mut w.signer.0.eku {
        e.0 = false;
    }
}

#[given(expr = "the signer's extended key usage also lists {string}")]
fn eku_also(w: &mut TrustWorld, p: String) {
    if let Some(e) = &mut w.signer.0.eku {
        e.1.push(oid(&p));
    }
}

#[given(expr = "the signer's extended key usage is only {string}")]
fn eku_only(w: &mut TrustWorld, p: String) {
    w.signer.0.eku = Some((true, vec![oid(&p)]));
}

#[given("the signer's certificate carries an SLH-DSA-SHA2-256s key")]
fn signer_slh(w: &mut TrustWorld) {
    w.signer.0.key_alg = Some(SignatureAlgorithm::SlhDsaSha2_256s.identifier());
    w.signer.0.key_octets = Some(vec![7; 64]);
}

#[given("the trust policy distrusts the signer's key")]
fn distrust_signer(w: &mut TrustWorld) {
    w.distrust_signer_key = true;
}

#[given("the signer's certificate has no pluginArcs")]
fn no_arcs(w: &mut TrustWorld) {
    w.signer.0.arcs = None;
}

#[given("the signer's pluginArcs isn't critical")]
fn arcs_not_critical(w: &mut TrustWorld) {
    if let Some(a) = &mut w.signer.0.arcs {
        a.0 = false;
    }
}

#[given(expr = "the signer is allowed only {string} as a subtree")]
fn only_subtree(w: &mut TrustWorld, arc: String) {
    w.signer.0.arcs = Some((true, vec![PluginArc::Subtree(oid(&arc))]));
}

#[given(expr = "the signer is allowed only {string} exactly")]
fn only_exact(w: &mut TrustWorld, arc: String) {
    w.signer.0.arcs = Some((true, vec![PluginArc::Exact(oid(&arc))]));
}

#[given("the signer's certificate signature is damaged")]
fn bad_sig(w: &mut TrustWorld) {
    w.signer.0.bad_signature = true;
}

#[given("the signer's certificate has an unknown critical extension")]
fn unknown_ext(w: &mut TrustWorld) {
    w.signer.0.extra.push(ext("1.2.3.4", true, &[0x05, 0x00]));
}

#[given("the signer's certificate has name constraints")]
fn name_constraints(w: &mut TrustWorld) {
    w.signer.0.extra.push(ext("2.5.29.30", true, &[0x30, 0x00]));
}

#[given("the signer's certificate is version 1")]
fn version_1(w: &mut TrustWorld) {
    w.signer.0.version = None;
}

#[given("the manifest also carries a second certificate for the signer's key")]
fn twin(w: &mut TrustWorld) {
    w.extra_same_key = true;
}

#[given("the manifest also carries a certificate named like the main root")]
fn root_named(w: &mut TrustWorld) {
    w.extra_root_named = true;
}

#[given(expr = "the manifest offers {string}")]
fn offers(w: &mut TrustWorld, id: String) {
    w.manifest.transforms[0].id = oid(&id);
}

#[given(expr = "the manifest's codec writes format {int}")]
fn writes(w: &mut TrustWorld, n: u64) {
    w.manifest.transforms[0].writes = n;
}

#[given(expr = "the manifest's codec reads formats {int}, {int}")]
fn reads(w: &mut TrustWorld, a: u64, b: u64) {
    w.manifest.transforms[0].reads = vec![a, b];
}

#[given(expr = "the manifest's interface version is {int}")]
fn interface(w: &mut TrustWorld, n: u64) {
    w.manifest.interface_version = n;
}

#[given("the manifest is a loader")]
fn loader(w: &mut TrustWorld) {
    w.manifest.loadable_arcs = Some(vec![PluginArc::Subtree(oid(TEST_PLUGIN))]);
}

#[given(expr = "the trust policy asks for version {int} of the test plugin")]
fn min_version(w: &mut TrustWorld, n: u64) {
    w.policy.require_version(oid(TEST_PLUGIN), n);
}

#[given("the trust policy allows only SHA-384")]
fn only_sha384(w: &mut TrustWorld) {
    w.policy.narrow_digests(&[DigestAlgorithm::Sha384]);
}

#[given(expr = "the largest plugin manifest is {int} octets")]
fn max_manifest(w: &mut TrustWorld, n: usize) {
    w.limits.max_plugin_manifest = n;
}

#[given("the manifest bytes are cut short")]
fn cut(w: &mut TrustWorld) {
    w.cut_short = true;
}

#[given("the trust policy allows no root algorithm")]
fn no_root_alg(w: &mut TrustWorld) {
    w.policy.narrow_root_algorithms(&[]);
}

#[given("the manifest carries no signature")]
fn no_signature(w: &mut TrustWorld) {
    w.signature_count = Some(0);
}

#[given("the manifest carries nine signatures")]
fn nine_signatures(w: &mut TrustWorld) {
    w.signature_count = Some(9);
}

#[given("the trust policy distrusts the signer's certificate")]
fn distrust_signer_cert(w: &mut TrustWorld) {
    w.distrust_signer_cert = true;
}

#[given("the signer's certificate is issued by one of two CAs that issued each other")]
fn looped(w: &mut TrustWorld) {
    w.looped = true;
}

#[given("the manifest also carries another certificate with the signer's subject")]
fn same_subject(w: &mut TrustWorld) {
    w.same_subject = true;
}

#[given(expr = "a manifest may carry at most {int} certificate")]
fn max_certs(w: &mut TrustWorld, n: usize) {
    w.limits.max_certificates = n;
}

#[given("a second signature under the spare root")]
fn second_spare(w: &mut TrustWorld) {
    w.second = Some(Second::Spare);
}

#[given("the manifest carries the same signature twice")]
fn same_twice(w: &mut TrustWorld) {
    w.second = Some(Second::Same);
}

#[given(expr = "the manifest's plugin id is {string} offering {string}")]
fn plugin_id(w: &mut TrustWorld, id: String, offer: String) {
    w.manifest.plugin_id = oid(&id);
    w.manifest.transforms.truncate(1);
    w.manifest.transforms[0].id = oid(&offer);
}

#[given("the manifest's name has a terminal escape in it")]
fn name_escape(w: &mut TrustWorld) {
    w.manifest.name = "x\u{1b}[2J\u{7}".into();
}

#[given("the manifest's version has a terminal escape in it")]
fn version_escape(w: &mut TrustWorld) {
    w.manifest.version = "1\u{1b}]0;pwned\u{7}".into();
}

#[then("the refusal holds no control character")]
fn no_control(w: &mut TrustWorld) {
    let e = w
        .result
        .as_ref()
        .expect("checked")
        .as_ref()
        .expect_err("refused");
    assert!(!e.message().chars().any(char::is_control), "{e:?}");
}

#[when("the plugin is checked")]
fn checked(w: &mut TrustWorld) {
    let der = w.build();
    let mut store = lysis_testkit::store();
    if let Some(dev) = &w.dev_roots {
        let dev: Vec<&[u8]> = dev.iter().map(Vec::as_slice).collect();
        match lysis_trust::TrustStore::with_dev_roots(&dev, &dev) {
            Ok(s) => store = s,
            Err(e) => {
                w.result = Some(Err(e));
                return;
            }
        }
    }
    if w.builtin_roots {
        store.roots = Roots::builtin();
    }
    if w.no_tsa_roots {
        store.tsa_roots = Roots::from_der(&[]).unwrap();
    }
    store.crls.append(&mut w.store_crls);
    w.result = Some(accept(&der, &store, &w.policy, &w.limits, now()));
}

fn accepted(w: &TrustWorld) -> &AcceptedPlugin {
    match w.result.as_ref().expect("checked") {
        Ok(a) => a,
        Err(e) => panic!("refused: {e}"),
    }
}

fn refusal(w: &TrustWorld, kind: ErrorKind, why: &str) {
    match w.result.as_ref().expect("checked") {
        Ok(_) => panic!("accepted, but should be refused because {why}"),
        Err(e) => {
            assert_eq!(e.kind(), kind, "{e}");
            assert!(e.message().contains(why), "{e} doesn't say {why:?}");
        }
    }
}

#[then(expr = "it is accepted as {string} version {int}")]
fn is_accepted(w: &mut TrustWorld, name: String, version: u64) {
    let a = accepted(w);
    assert_eq!(a.name(), name);
    assert_eq!(a.version_number(), version);
    assert_eq!(*a.plugin_id(), oid(TEST_PLUGIN));
    assert_eq!(a.manifest_der(), a.manifest().to_der().unwrap());
    assert_eq!(a.digest_algorithm(), DigestAlgorithm::Sha256);
    assert!(a.binary("x86_64-unknown-linux-musl").is_some());
    assert!(a.binary("nowhere").is_none());
}

#[then(expr = "it may serve {string} and {string}")]
fn may_serve(w: &mut TrustWorld, a: String, b: String) {
    let p = accepted(w);
    let ids: Vec<String> = p.transforms().iter().map(|t| t.id.to_string()).collect();
    assert_eq!(ids, [a.clone(), b]);
    assert!(p.transform(&oid(&a)).is_some());
    assert!(p.transform(&oid("1.2.3")).is_none());
    assert!(p.ignored().is_empty());
}

#[then("it names its signer's certificate")]
fn names_signer(w: &mut TrustWorld) {
    assert_eq!(accepted(w).signer_certificates(), [sha256(&w.signer_der)]);
}

#[then(expr = "one signature was ignored because {string}")]
fn one_ignored(w: &mut TrustWorld, why: String) {
    let ignored = accepted(w).ignored();
    assert_eq!(ignored.len(), 1);
    assert!(ignored[0].contains(&why), "{ignored:?}");
}

#[then(expr = "it is refused because {string}")]
fn is_refused(w: &mut TrustWorld, why: String) {
    refusal(w, ErrorKind::Refused, &why);
}

#[then(expr = "it is untrusted because {string}")]
fn is_untrusted(w: &mut TrustWorld, why: String) {
    refusal(w, ErrorKind::Untrusted, &why);
}

#[then(expr = "it is unsupported because {string}")]
fn is_unsupported(w: &mut TrustWorld, why: String) {
    refusal(w, ErrorKind::Unsupported, &why);
}

#[then(expr = "it is refused at a limit because {string}")]
fn is_limit(w: &mut TrustWorld, why: String) {
    refusal(w, ErrorKind::Limit, &why);
}

#[then("it is refused as damaged")]
fn is_damaged(w: &mut TrustWorld) {
    refusal(w, ErrorKind::Damaged, "");
}

/// The scenarios build several post-quantum keys in one step, and an
/// unoptimised ML-DSA signing key is large on the stack: more than the
/// 1 MiB a Windows main thread has. So they run on a thread of their own.
const STACK: usize = 32 << 20;

fn main() {
    std::thread::Builder::new()
        .name("scenarios".into())
        .stack_size(STACK)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(
                    TrustWorld::cucumber()
                        .max_concurrent_scenarios(4)
                        .fail_on_skipped()
                        .run_and_exit("tests/features"),
                );
        })
        .expect("thread")
        .join()
        .expect("scenarios");
}

// Timestamps

#[given("the timestamp names its authority by key identifier")]
fn sid_ski(w: &mut TrustWorld) {
    w.token().sid_ski = true;
}

#[given("the timestamp has every optional field")]
fn optional_fields(w: &mut TrustWorld) {
    let t = w.token();
    t.optional_fields = true;
    t.token_crls = true;
    t.accuracy = Some(vec![0x02, 0x01, 0x01, 0x80, 0x01, 0x05]);
}

#[given("the timestamp names its authority's certificate with SHA-512")]
fn ess_sha512(w: &mut TrustWorld) {
    w.token().ess = Ess::Alg(DigestAlgorithm::Sha512);
}

#[given("the timestamp has a non-critical extension")]
fn tst_ext(w: &mut TrustWorld) {
    w.token().extension = true;
}

#[given("the timestamp has a critical extension")]
fn tst_critical(w: &mut TrustWorld) {
    w.token().critical_extension = true;
}

#[given("the timestamp's time has a fraction of a second")]
fn fraction(w: &mut TrustWorld) {
    w.token().gen_time = generalized_time(SIGNED_AT, "25");
}

#[given(expr = "the timestamp is {int} seconds after now")]
fn future(w: &mut TrustWorld, n: u64) {
    w.token().gen_time = generalized_time(NOW + n, "");
}

#[given("the trust policy doesn't require timestamps")]
fn no_ts_required(w: &mut TrustWorld) {
    w.policy.set_timestamp_required(false);
}

#[given("the signature has no timestamp")]
fn no_ts(w: &mut TrustWorld) {
    w.no_timestamp = true;
}

#[given("the trust policy accepts only the test TSA policy")]
fn tsa_policy_ok(w: &mut TrustWorld) {
    w.policy.accept_tsa_policy(oid(TSA_POLICY));
}

#[given(expr = "the trust policy accepts only TSA policy {string}")]
fn tsa_policy_other(w: &mut TrustWorld, p: String) {
    w.policy.accept_tsa_policy(oid(&p));
}

#[given("the timestamp is over another signature")]
fn other_imprint(w: &mut TrustWorld) {
    w.token().imprint = Some(DigestAlgorithm::Sha512.digest(b"another signature"));
}

#[given("the timestamp's signature is damaged")]
fn ts_bad_sig(w: &mut TrustWorld) {
    w.token().bad_signature = true;
}

#[given("the signer's certificate starts 10 seconds before the signing time")]
fn starts_close(w: &mut TrustWorld) {
    w.signer.0.not_before = SIGNED_AT - 10;
}

#[given("the timestamp's accuracy is 60 seconds")]
fn accuracy(w: &mut TrustWorld) {
    w.token().accuracy = Some(vec![0x02, 0x01, 60]);
}

#[given("the timestamp's message imprint is made with SHA-256")]
fn imprint_256(w: &mut TrustWorld) {
    w.token().imprint_alg = DigestAlgorithm::Sha256;
}

/// DER NULL, as parameters.
const NULL: [u8; 2] = [0x05, 0x00];

#[given("the timestamp's message imprint identifier has NULL parameters")]
fn imprint_null(w: &mut TrustWorld) {
    w.token().imprint_params = NULL.to_vec();
}

#[given("the timestamp's message imprint is made with SHA3-512 and NULL parameters")]
fn imprint_sha3_null(w: &mut TrustWorld) {
    w.token().imprint_alg = DigestAlgorithm::Sha3_512;
    w.token().imprint_params = NULL.to_vec();
}

#[given("the timestamp's message imprint identifier has an OCTET STRING as parameters")]
fn imprint_other_params(w: &mut TrustWorld) {
    w.token().imprint_params = vec![0x04, 0x00];
}

#[given("the timestamp's attribute digest identifier has NULL parameters")]
fn digest_null(w: &mut TrustWorld) {
    w.token().digest_params = NULL.to_vec();
    w.token().listed_params = NULL.to_vec();
}

#[given("the timestamp's message imprint identifier has a NULL that holds an octet")]
fn imprint_full_null(w: &mut TrustWorld) {
    w.token().imprint_params = vec![0x05, 0x01, 0x00];
}

#[given("the timestamp's attribute digest is made with SHA3-512 and NULL parameters")]
fn digest_sha3_null(w: &mut TrustWorld) {
    w.token().digest_alg = DigestAlgorithm::Sha3_512;
    w.token().digest_params = NULL.to_vec();
}

#[given("the timestamp names its authority's certificate with SHA3-512 and NULL parameters")]
fn ess_sha3_null(w: &mut TrustWorld) {
    w.token().ess = Ess::AlgWith(DigestAlgorithm::Sha3_512, NULL.to_vec());
}

#[given("the timestamp's SignerInfo names its digest with NULL parameters")]
fn signer_null(w: &mut TrustWorld) {
    w.token().digest_params = NULL.to_vec();
}

#[given("the timestamp's SignedData also lists something that isn't an AlgorithmIdentifier")]
fn listed_junk(w: &mut TrustWorld) {
    w.token().listed_extra = Some(vec![0x30, 0x03, 0x02, 0x01, 0x01]);
}

#[given("the timestamp's SignedData lists its digest with NULL parameters")]
fn listed_null(w: &mut TrustWorld) {
    w.token().listed_params = NULL.to_vec();
}

#[given("the timestamp names its authority's certificate with SHA-512 and NULL parameters")]
fn ess_sha512_null(w: &mut TrustWorld) {
    w.token().ess = Ess::AlgWith(DigestAlgorithm::Sha512, NULL.to_vec());
}

#[given("the timestamp names its authority's certificate with SHA-256 and NULL parameters")]
fn ess_sha256_null(w: &mut TrustWorld) {
    w.token().ess = Ess::AlgWith(DigestAlgorithm::Sha256, NULL.to_vec());
}

#[given("the timestamp's attributes are digested with SHA-256")]
fn attrs_256(w: &mut TrustWorld) {
    w.token().digest_alg = DigestAlgorithm::Sha256;
}

#[given("the timestamp's SignedData lists another digest")]
fn digest_unlisted(w: &mut TrustWorld) {
    w.token().list_digest = false;
}

#[given("the timestamp's TSTInfo is version 2")]
fn tst_v2(w: &mut TrustWorld) {
    w.token().tst_version = 2;
}

#[given("the timestamp's SignedData is version 1")]
fn sd_v1(w: &mut TrustWorld) {
    w.token().sd_version = 1;
}

#[given("the timestamp has two signers")]
fn two_signers(w: &mut TrustWorld) {
    w.token().signers = 2;
}

#[given("the timestamp's content-type attribute isn't TSTInfo")]
fn wrong_ct(w: &mut TrustWorld) {
    w.token().content_type = oid("1.2.840.113549.1.7.1");
}

#[given("the timestamp's message-digest attribute is wrong")]
fn wrong_md(w: &mut TrustWorld) {
    w.token().message_digest = Some(vec![0; 64]);
}

#[given("the timestamp's signing-certificate-v2 names another certificate")]
fn ess_wrong(w: &mut TrustWorld) {
    w.token().ess = Ess::Wrong;
}

#[given("the timestamp has no signing-certificate-v2")]
fn ess_absent(w: &mut TrustWorld) {
    w.token().ess = Ess::Absent;
}

#[given("the timestamp's signing-certificate-v2 writes out SHA-256")]
fn ess_explicit(w: &mut TrustWorld) {
    w.token().ess = Ess::Sha256Explicit;
}

#[given("the timestamp has its content-type attribute twice")]
fn dup_attr(w: &mut TrustWorld) {
    w.token().duplicate_attr = true;
}

#[given("the timestamp's message-digest attribute has two values")]
fn two_values(w: &mut TrustWorld) {
    w.token().two_values = true;
}

#[given("the timestamp's signed attributes are out of DER order")]
fn unsorted(w: &mut TrustWorld) {
    w.token().unsorted_attrs = true;
}

#[given("the timestamp isn't a ContentInfo")]
fn not_a_token(w: &mut TrustWorld) {
    w.not_a_token = true;
}

#[given(expr = "a signature may carry at most {int} timestamp")]
fn max_ts(w: &mut TrustWorld, n: usize) {
    w.limits.max_timestamps = n;
}

#[given("the signature carries two timestamps")]
fn two_ts(w: &mut TrustWorld) {
    w.two_timestamps = true;
}

#[given(expr = "a timestamp may carry at most {int} certificate")]
fn max_token_certs(w: &mut TrustWorld, n: usize) {
    w.limits.max_token_certificates = n;
}

#[given("the timestamp carries no certificates")]
fn no_token_certs(w: &mut TrustWorld) {
    w.token().certs = Some(Vec::new());
}

#[given("no root anchors timestamp authorities")]
fn no_tsa_roots(w: &mut TrustWorld) {
    w.no_tsa_roots = true;
}

#[given("the timestamp comes from the authority under the main root")]
fn main_tsa(w: &mut TrustWorld) {
    w.token().root = 0;
}

#[given("the timestamp authority's certificate expired before now")]
fn tsa_expired(w: &mut TrustWorld) {
    w.tsa().not_after = NOW - 1;
}

#[given(expr = "the timestamp authority's extended key usage is only {string}")]
fn tsa_eku(w: &mut TrustWorld, p: String) {
    w.tsa().eku = Some((true, vec![oid(&p)]));
}

#[given("the timestamp authority's extended key usage isn't critical")]
fn tsa_eku_not_critical(w: &mut TrustWorld) {
    if let Some(e) = &mut w.tsa().eku {
        e.0 = false;
    }
}

#[given("the timestamp authority's certificate is a CA certificate")]
fn tsa_is_ca(w: &mut TrustWorld) {
    w.tsa().basic = Some((true, true, None));
}

#[given("the timestamp authority's key usage also allows signing certificates")]
fn tsa_ku(w: &mut TrustWorld) {
    w.tsa().key_usage = Some(vec![KeyUsages::DigitalSignature, KeyUsages::KeyCertSign]);
}

#[given("the timestamp authority's CA lists only plugin signing")]
fn tsa_issuing_eku(w: &mut TrustWorld) {
    w.tsa_issuing_eku = true;
}

#[given("the timestamp authority's CA has no extended key usage")]
fn tsa_ca_no_eku(w: &mut TrustWorld) {
    w.tsa_ca_no_eku = true;
}

#[given("the timestamp authority is issued by the plugin issuing CA")]
fn tsa_by_issuing(w: &mut TrustWorld) {
    w.tsa_by_issuing = true;
}

#[given("the timestamp authority's certificate has pluginArcs")]
fn tsa_arcs(w: &mut TrustWorld) {
    w.tsa().arcs = Some((true, vec![PluginArc::Subtree(oid(TEST_PLUGIN))]));
}

#[given("the timestamp authority's certificate starts after the signing time")]
fn tsa_not_yet(w: &mut TrustWorld) {
    w.tsa().not_before = SIGNED_AT + 1;
}

#[given("the timestamp carries its authority's certificate twice")]
fn tsa_twice(w: &mut TrustWorld) {
    w.tsa_twice = true;
}

// CRLs

fn days(n: u64, side: &str) -> u64 {
    if side == "before" {
        SIGNED_AT - n * DAY
    } else {
        SIGNED_AT + n * DAY
    }
}

#[given(
    regex = r"^the issuing CA revoked the signer's certificate (\d+) days? (before|after) the signing time$"
)]
fn revoked_signer(w: &mut TrustWorld, n: u64, side: String) {
    let r = Revoked::of(&w.signer.0, days(n, &side));
    w.issuing_crl(vec![r]);
}

#[given("the issuing CA revoked the signer's key as compromised from 1 day after the signing time")]
fn compromised_from(w: &mut TrustWorld) {
    let mut r = Revoked::of(&w.signer.0, SIGNED_AT + DAY);
    r.reason = Some(1);
    r.invalidity = Some(SIGNED_AT + DAY);
    w.issuing_crl(vec![r]);
}

#[given("the issuing CA revoked the signer's key as compromised 1 day after the signing time")]
fn compromised(w: &mut TrustWorld) {
    let mut r = Revoked::of(&w.signer.0, SIGNED_AT + DAY);
    r.reason = Some(1);
    w.issuing_crl(vec![r]);
}

#[given(
    "the issuing CA revoked the signer's certificate 1 day after the signing time, invalid from 1 day before it"
)]
fn invalid_before(w: &mut TrustWorld) {
    let mut r = Revoked::of(&w.signer.0, SIGNED_AT + DAY);
    r.reason = Some(4);
    r.invalidity = Some(SIGNED_AT - DAY);
    w.issuing_crl(vec![r]);
}

#[given("the main root revoked the issuing CA 1 day before the signing time")]
fn root_revoked_issuing(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(ROOT_CN[0]);
    crl.number = Some(vec![2]);
    crl.revoked = vec![Revoked {
        serial: serial_for(&issuing(0).cn),
        date: SIGNED_AT - DAY,
        reason: None,
        invalidity: None,
        extra: Vec::new(),
    }];
    w.extra_crls.push(crl.issue(&roots()[0].key));
}

#[given(
    "Lysis is given a CRL in which the issuing CA revoked the signer's certificate 1 day before the signing time"
)]
fn given_crl(w: &mut TrustWorld) {
    w.issuing_crl(vec![Revoked::of(&w.signer.0, SIGNED_AT - DAY)]);
    let crl = w.extra_crls.pop().unwrap();
    w.store_crls.push(crl);
}

#[given("the issuing CA's CRL number 3 revokes nothing")]
fn crl_3(w: &mut TrustWorld) {
    let i = w.root;
    let mut crl = CrlSpec::new(&issuing(i).cn);
    crl.number = Some(vec![3]);
    w.extra_crls.push(crl.issue(&issuing(i).key));
}

fn revoke_tsa(w: &mut TrustWorld, at: u64, compromise: bool) {
    let i = w.root;
    let mut r = Revoked::of(&tsa_spec(i), at);
    assert_eq!(r.serial, serial_for(&tsa(i).cn));
    if compromise {
        // keyCompromise.
        r.reason = Some(1);
    }
    let mut crl = CrlSpec::new(&tsa_ca(i).cn);
    crl.number = Some(vec![2]);
    crl.revoked = vec![r];
    w.extra_crls.push(crl.issue(&tsa_ca(i).key));
}

#[given(
    "the TSA CA revoked the timestamp authority's key as compromised, invalid from 1 day after the signing time"
)]
fn compromised_tsa_dated(w: &mut TrustWorld) {
    let i = w.root;
    let mut r = Revoked::of(&tsa_spec(i), SIGNED_AT + 2 * DAY);
    r.reason = Some(1);
    r.invalidity = Some(SIGNED_AT + DAY);
    let mut crl = CrlSpec::new(&tsa_ca(i).cn);
    crl.number = Some(vec![2]);
    crl.revoked = vec![r];
    w.extra_crls.push(crl.issue(&tsa_ca(i).key));
}

#[given("the TSA CA's only CRL, issued 1 day after the signing time, has no next update")]
fn tsa_crl_no_next(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(&tsa_ca(w.root).cn);
    crl.this_update = SIGNED_AT + DAY;
    crl.next_update = None;
    w.only_tsa_crl(&crl);
}

#[given("the TSA CA's only CRL was issued 2 days after now")]
fn tsa_crl_future(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(&tsa_ca(w.root).cn);
    crl.this_update = NOW + 2 * DAY;
    crl.next_update = Some(NOW + 30 * DAY);
    w.only_tsa_crl(&crl);
}

#[given(
    "the issuing CA's CRL number 2, issued 8 days after the signing time, expired 3 days before now"
)]
fn stale_covering(w: &mut TrustWorld) {
    let i = w.root;
    let mut crl = CrlSpec::new(&issuing(i).cn);
    crl.number = Some(vec![2]);
    crl.this_update = SIGNED_AT + 8 * DAY;
    crl.next_update = Some(NOW - 3 * DAY);
    w.extra_crls.push(crl.issue(&issuing(i).key));
}

#[given("the issuing CA's CRL number 3, issued after the signer expired, revokes nothing")]
fn current_after_expiry(w: &mut TrustWorld) {
    let i = w.root;
    let mut crl = CrlSpec::new(&issuing(i).cn);
    crl.number = Some(vec![3]);
    w.extra_crls.push(crl.issue(&issuing(i).key));
}

#[given(
    "the main root's CRL number 2, issued 8 days after the signing time, expired 1 day before now"
)]
fn stale_root_crl(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(ROOT_CN[w.root]);
    crl.number = Some(vec![2]);
    crl.this_update = SIGNED_AT + 8 * DAY;
    crl.next_update = Some(NOW - DAY);
    w.extra_crls.push(crl.issue(&roots()[w.root].key));
}

#[given("the TSA CA revoked the timestamp authority's certificate 1 day after the signing time")]
fn revoked_tsa(w: &mut TrustWorld) {
    revoke_tsa(w, SIGNED_AT + DAY, false);
}

#[given("the TSA CA revoked the timestamp authority's certificate 1 day before the signing time")]
fn revoked_tsa_before(w: &mut TrustWorld) {
    revoke_tsa(w, SIGNED_AT - DAY, false);
}

#[given(
    "the TSA CA revoked the timestamp authority's key as compromised 1 day after the signing time"
)]
fn compromised_tsa(w: &mut TrustWorld) {
    revoke_tsa(w, SIGNED_AT + DAY, true);
}

#[given(
    "the issuing CA's only CRL, issued 8 days after the signing time, expired 1 day before now"
)]
fn stale_issuing_crl(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(&issuing(w.root).cn);
    crl.this_update = SIGNED_AT + 8 * DAY;
    crl.next_update = Some(NOW - DAY);
    w.only_issuing_crl(&crl);
}

#[given("the TSA CA's only CRL, issued 1 day after the signing time, expired 1 day before now")]
fn stale_tsa_crl(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(&tsa_ca(w.root).cn);
    crl.this_update = SIGNED_AT + DAY;
    crl.next_update = Some(NOW - DAY);
    w.only_tsa_crl(&crl);
}

#[given(expr = "the TSA CA's only CRL was issued 1 hour {word} the signing time")]
fn tsa_crl_at(w: &mut TrustWorld, side: String) {
    let mut crl = CrlSpec::new(&tsa_ca(w.root).cn);
    crl.this_update = match side.as_str() {
        "after" => SIGNED_AT + 3600,
        _ => SIGNED_AT - 3600,
    };
    w.only_tsa_crl(&crl);
}

#[then("it gives no warning")]
fn no_warning(w: &mut TrustWorld) {
    assert!(
        accepted(w).warnings().is_empty(),
        "{:?}",
        accepted(w).warnings()
    );
}

#[then(expr = "it gives {int} warnings, one for {string} and one for {string}")]
fn warns_each(w: &mut TrustWorld, n: usize, a: String, b: String) {
    let warnings = accepted(w).warnings();
    assert_eq!(warnings.len(), n, "{warnings:?}");
    for p in [a, b] {
        assert_eq!(
            warnings.iter().filter(|w| w.contains(&p)).count(),
            1,
            "{warnings:?}"
        );
    }
}

#[then(expr = "it warns that {string}")]
fn warns(w: &mut TrustWorld, what: String) {
    let warnings = accepted(w).warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains(&what), "{warnings:?}");
}

#[given("the issuing CA's newest CRL keeps only certificates that expired after it was issued")]
fn keeps_later(w: &mut TrustWorld) {
    let i = w.root;
    let mut crl = CrlSpec::new(&issuing(i).cn);
    crl.number = Some(vec![2]);
    crl.expired_certs_on_crl = true;
    crl.keeps_expired_from = NOW - DAY;
    w.extra_crls.push(crl.issue(&issuing(i).key));
}

#[given(
    "the issuing CA's CRL number 2, issued 8 days after the signing time, revokes the signer's certificate from 1 day before it"
)]
fn older_revocation(w: &mut TrustWorld) {
    let i = w.root;
    let mut crl = CrlSpec::new(&issuing(i).cn);
    crl.number = Some(vec![2]);
    crl.this_update = SIGNED_AT + 8 * DAY;
    crl.revoked = vec![Revoked::of(&w.signer.0, SIGNED_AT - DAY)];
    w.extra_crls.push(crl.issue(&issuing(i).key));
}

#[given(
    "the issuing CA's CRL number 1 revokes the signer's certificate from 1 day before the signing time"
)]
fn same_number(w: &mut TrustWorld) {
    let i = w.root;
    let mut crl = CrlSpec::new(&issuing(i).cn);
    crl.revoked = vec![Revoked::of(&w.signer.0, SIGNED_AT - DAY)];
    w.extra_crls.push(crl.issue(&issuing(i).key));
}

#[given("the manifest bundles no CRLs")]
fn no_crls(w: &mut TrustWorld) {
    w.drop_crls = true;
}

#[given("the trust policy doesn't require CRLs")]
fn no_crl_required(w: &mut TrustWorld) {
    w.policy.set_crl_required(false);
}

#[given("the signer's certificate expired 2 days before now")]
fn expired_2(w: &mut TrustWorld) {
    w.signer.0.not_after = NOW - 2 * DAY;
}

#[given("the issuing CA's newest CRL keeps expired certificates")]
fn keeps_expired(w: &mut TrustWorld) {
    let i = w.root;
    let mut crl = CrlSpec::new(&issuing(i).cn);
    crl.number = Some(vec![2]);
    crl.expired_certs_on_crl = true;
    w.extra_crls.push(crl.issue(&issuing(i).key));
}

#[given("the issuing CA's only CRL was issued 1 day after the signing time")]
fn crl_too_soon(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(&issuing(w.root).cn);
    crl.this_update = SIGNED_AT + DAY;
    w.only_issuing_crl(&crl);
}

#[given("the CRL grace period is 1 hour")]
fn grace(w: &mut TrustWorld) {
    w.policy.set_crl_grace(3600);
}

#[given("the issuing CA's only CRL has a damaged signature")]
fn crl_bad_sig(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(&issuing(w.root).cn);
    crl.bad_signature = true;
    w.only_issuing_crl(&crl);
}

#[given("the issuing CA's only CRL expired 1 day before now")]
fn crl_expired(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(&issuing(w.root).cn);
    crl.this_update = NOW - 31 * DAY;
    crl.next_update = Some(NOW - DAY);
    w.only_issuing_crl(&crl);
}

#[given("the issuing CA's only CRL has no next update")]
fn crl_no_next(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(&issuing(w.root).cn);
    crl.next_update = None;
    w.only_issuing_crl(&crl);
}

#[given(expr = "at most {int} CRLs are considered")]
fn max_crls(w: &mut TrustWorld, n: usize) {
    w.limits.max_crls = n;
}

fn bundle_crl(w: &mut TrustWorld, change: impl FnOnce(&mut CrlSpec)) {
    let i = w.root;
    let mut crl = CrlSpec::new(&issuing(i).cn);
    crl.number = Some(vec![2]);
    change(&mut crl);
    w.extra_crls.push(crl.issue(&issuing(i).key));
}

#[given("the manifest bundles a delta CRL")]
fn delta(w: &mut TrustWorld) {
    bundle_crl(w, |c| {
        c.extra.push(ext("2.5.29.27", true, &[0x02, 0x01, 0x01]))
    });
}

#[given("the manifest bundles a CRL with an issuing distribution point")]
fn idp(w: &mut TrustWorld) {
    bundle_crl(w, |c| c.extra.push(ext("2.5.29.28", true, &[0x30, 0x00])));
}

#[given("the manifest bundles a CRL with an entry for another issuer")]
fn indirect(w: &mut TrustWorld) {
    let mut r = Revoked::of(&w.signer.0, SIGNED_AT + DAY);
    r.extra.push(ext("2.5.29.29", true, &[0x30, 0x00]));
    bundle_crl(w, |c| c.revoked.push(r));
}

#[given("the manifest bundles a CRL without a number")]
fn no_number(w: &mut TrustWorld) {
    bundle_crl(w, |c| c.number = None);
}

#[given("the manifest bundles a version 1 CRL")]
fn crl_v1(w: &mut TrustWorld) {
    bundle_crl(w, |c| c.version = None);
}

#[given("the manifest bundles a CRL with an unknown critical extension")]
fn crl_unknown(w: &mut TrustWorld) {
    bundle_crl(w, |c| c.extra.push(ext("1.2.3.4", true, &[0x05, 0x00])));
}

#[given("the manifest bundles a CRL with an entry with an unknown critical extension")]
fn entry_unknown(w: &mut TrustWorld) {
    let mut r = Revoked::of(&w.signer.0, SIGNED_AT + DAY);
    r.extra.push(ext("1.2.3.4", true, &[0x05, 0x00]));
    bundle_crl(w, |c| c.revoked.push(r));
}

#[given("the manifest bundles a CRL whose outer algorithm is SLH-DSA-SHA2-256s")]
fn crl_outer(w: &mut TrustWorld) {
    bundle_crl(w, |c| {
        c.outer_alg = Some(SignatureAlgorithm::SlhDsaSha2_256s.identifier());
    });
}

#[given("the manifest bundles something that isn't a CRL")]
fn not_a_crl(w: &mut TrustWorld) {
    w.not_a_crl = true;
}

#[given(
    "the issuing CA's only CRL, issued 1 day after the signing time, revokes the signer's certificate from 1 day before it"
)]
fn stale_revocation(w: &mut TrustWorld) {
    let mut crl = CrlSpec::new(&issuing(w.root).cn);
    crl.this_update = SIGNED_AT + DAY;
    crl.revoked = vec![Revoked::of(&w.signer.0, SIGNED_AT - DAY)];
    w.only_issuing_crl(&crl);
}

#[given("the issuing CA's CRL number 2, issued 8 days after the signing time, revokes nothing")]
fn covering_empty(w: &mut TrustWorld) {
    let i = w.root;
    let mut crl = CrlSpec::new(&issuing(i).cn);
    crl.number = Some(vec![2]);
    crl.this_update = SIGNED_AT + 8 * DAY;
    w.extra_crls.push(crl.issue(&issuing(i).key));
}

#[given(
    "the issuing CA's CRL number 3, issued after the signer expired, revokes its key as compromised"
)]
fn compromised_after_expiry(w: &mut TrustWorld) {
    let i = w.root;
    let mut crl = CrlSpec::new(&issuing(i).cn);
    crl.number = Some(vec![3]);
    let mut r = Revoked::of(&w.signer.0, NOW - DAY);
    r.reason = Some(1);
    crl.revoked = vec![r];
    w.extra_crls.push(crl.issue(&issuing(i).key));
}

#[given("a development build with the test roots as developer roots")]
fn dev_roots(w: &mut TrustWorld) {
    w.dev_roots = Some(roots().iter().map(|r| r.der.clone()).collect());
}

#[given("a development build with the issuing CA as a developer root")]
fn dev_root_bad(w: &mut TrustWorld) {
    w.dev_roots = Some(vec![issuing(0).der.clone()]);
}
