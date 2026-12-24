//! BDD acceptance tests for plugin trust. Feature files live in
//! `tests/features/`. Run with `cargo test -p lysis-trust --test bdd`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cucumber::{World, given, then, when};
use der::{Decode, Encode};
use lysis_testkit::{
    CertSpec, Key, NOT_BEFORE, NOW, ROOT_CN, Signer, TEST_PLUGIN, digest, ext, issuing, manifest,
    oid, root_ders, roots, sign,
};
use lysis_trust::algs::{DigestAlgorithm, SignatureAlgorithm, sha256};
use lysis_trust::asn1::{PluginArc, PluginManifest};
use lysis_trust::{AcceptedPlugin, Error, ErrorKind, Roots, TrustLimits, TrustPolicy, accept};
use x509_cert::Certificate;
use x509_cert::ext::pkix::KeyUsages;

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
        }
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

#[given("the signer's certificate starts after now")]
fn not_yet(w: &mut TrustWorld) {
    w.signer.0.not_before = NOW + 1;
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
    let roots = if w.builtin_roots {
        Roots::builtin()
    } else {
        Roots::from_der(&root_ders()).expect("test roots")
    };
    w.result = Some(accept(&der, &roots, &w.policy, &w.limits, now()));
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
