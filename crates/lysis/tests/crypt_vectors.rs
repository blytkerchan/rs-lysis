//! The password encryption building blocks against vectors made by an
//! independent implementation: `tools/crypt-vectors/make_vectors.py`, with
//! pyca/cryptography and Python's own `hmac`.

use lysis::HashAlgorithm;
use lysis::crypt::{self, Aead, ContentKey, EpochContext, SealWriter};
use lysis::der::Encode as _;
use lysis::format::Argon2idParams;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/crypt-vectors.json")).expect("vectors parse")
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("a hex string");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hash(v: &Value) -> HashAlgorithm {
    HashAlgorithm::by_name(v.as_str().expect("a name")).expect("a hash")
}

fn array32(v: &Value) -> [u8; 32] {
    hex(v).try_into().expect("32 octets")
}

/// The same bytes as the script's `pattern(n, seed)`.
fn pattern(n: usize, seed: usize) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from((seed * 31 + i * 7 + (i >> 3)) % 256).expect("a byte"))
        .collect()
}

fn list<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key].as_array().expect("a list")
}

#[test]
fn hkdf_matches() {
    let v = vectors();
    let all = list(&v, "hkdf");
    assert_eq!(all.len(), 6, "every hash");
    for t in all {
        let h = hash(&t["hash"]);
        let prk = crypt::hkdf_extract(h, &hex(&t["salt"]), &hex(&t["ikm"]));
        assert_eq!(prk.bytes(), hex(&t["prk"]), "{h:?} extract");
        let okm = crypt::hkdf_expand(h, prk.bytes(), &hex(&t["info"]), 39).expect("expand");
        assert_eq!(okm.bytes(), hex(&t["okm39"]), "{h:?} expand");
    }
}

#[test]
fn epoch_keys_match() {
    let v = vectors();
    for t in list(&v, "epoch") {
        let h = hash(&t["hash"]);
        let ck = ContentKey::from_bytes(array32(&t["ck"]));
        let keys = crypt::epoch_keys(
            h,
            &ck,
            &array32(&t["ck_salt"]),
            &hex(&t["commitment_context"]),
        )
        .expect("keys");
        assert_eq!(keys.commitment.to_vec(), hex(&t["commitment"]), "{h:?}");
        assert_eq!(keys.blob_master.bytes(), hex(&t["blob_master"]), "{h:?}");
        assert_eq!(
            keys.manifest_master.bytes(),
            hex(&t["manifest_master"]),
            "{h:?}"
        );
        assert_eq!(keys.index_key.bytes(), hex(&t["index_key"]), "{h:?}");
        assert_eq!(keys.chunker_key.bytes(), hex(&t["chunker_key"]), "{h:?}");
        crypt::check_commitment(&keys, &hex(&t["commitment"])).expect("commitment");
    }
}

#[test]
fn password_keks_match() {
    let v = vectors();
    for t in list(&v, "password") {
        let h = hash(&t["hash"]);
        let mut params = Argon2idParams::new(array32(&t["argon2_salt"]));
        params.memory_kib = t["memory_kib"].as_u64().expect("memory");
        params.iterations = t["iterations"].as_u64().expect("iterations");
        params.parallelism = t["parallelism"].as_u64().expect("lanes");
        let p = crypt::argon2id(&hex(&t["password"]), &params).expect("argon2id");
        assert_eq!(p.bytes(), hex(&t["argon2_output"]), "{h:?} Argon2id");
        let kek = crypt::password_kek(h, &p, &array32(&t["kek_salt"]), &hex(&t["kek_context"]))
            .expect("kek");
        assert_eq!(kek.bytes(), hex(&t["kek"]), "{h:?} KEK");
        let ck = ContentKey::from_bytes(array32(&t["ck"]));
        let wrapped = crypt::wrap_key(&kek, &ck).expect("wrap");
        assert_eq!(wrapped.to_vec(), hex(&t["wrapped_key"]), "{h:?} wrap");
        let back = crypt::unwrap_key(&kek, &wrapped).expect("unwrap");
        assert_eq!(back.bytes(), ck.bytes());
    }
}

#[test]
fn record_keys_match() {
    let v = vectors();
    for t in list(&v, "record") {
        let h = hash(&t["hash"]);
        let label = t["label"].as_str().expect("label").as_bytes();
        let k = crypt::record_key(
            h,
            &hex(&t["master"]),
            &array32(&t["salt"]),
            label,
            &hex(&t["aad"]),
        )
        .expect("record key");
        assert_eq!(k.key_bytes().to_vec(), hex(&t["key"]), "{h:?}");
        assert_eq!(k.nonce_prefix().to_vec(), hex(&t["nonce_prefix"]), "{h:?}");
    }
}

#[test]
fn sealed_streams_match() {
    let v = vectors();
    for t in list(&v, "stream") {
        let key = crypt::RecordKey::from_parts(
            array32(&t["key"]),
            hex(&t["nonce_prefix"]).try_into().expect("7 octets"),
        );
        let aad = hex(&t["aad"]);
        let n = usize::try_from(t["plaintext_len"].as_u64().expect("len")).expect("small");
        let seed = usize::try_from(t["plaintext_seed"].as_u64().expect("seed")).expect("small");
        let segment = t["segment_size"].as_u64().expect("segment");
        let mut out = Vec::new();
        let mut w =
            SealWriter::new(&mut out, Aead::Aes256GcmSiv, &key, &aad, segment).expect("writer");
        std::io::Write::write_all(&mut w, &pattern(n, seed)).expect("write");
        w.finish().expect("finish");
        assert_eq!(
            out.len() as u64,
            t["ciphertext_len"].as_u64().expect("len"),
            "{n}"
        );
        assert_eq!(
            out[..out.len().min(48)].to_vec(),
            hex(&t["ciphertext_head"]),
            "{n}"
        );
        let digest = HashAlgorithm::Sha2_256.digest(&out);
        assert_eq!(digest, hex(&t["ciphertext_sha256"]), "{n}");
    }
}

#[test]
fn master_key_keks_match() {
    let v = vectors();
    for t in list(&v, "key") {
        let h = hash(&t["hash"]);
        let header = hex(&t["header"]);
        let label = t["label"].as_str().map(|_| hex(&t["label"]));
        let kek_salt = array32(&t["kek_salt"]);
        let ctx = EpochContext {
            header: &header,
            epoch: t["epoch"].as_u64().expect("epoch"),
            aead: Aead::Aes256GcmSiv,
            hash: h,
        };
        let der = ctx
            .key_kek_context(label.as_deref(), &kek_salt)
            .expect("context");
        assert_eq!(der, hex(&t["kek_context"]), "{h:?} context");
        let kek = crypt::key_kek(h, &hex(&t["master_key"]), &kek_salt, &der).expect("kek");
        assert_eq!(kek.bytes(), hex(&t["kek"]), "{h:?} KEK");
        let ck = ContentKey::from_bytes(array32(&t["ck"]));
        let wrapped = crypt::wrap_key(&kek, &ck).expect("wrap");
        assert_eq!(wrapped.to_vec(), hex(&t["wrapped_key"]), "{h:?} wrap");
    }
}

#[test]
fn contexts_match_an_independent_der_encoder() {
    let v = vectors();
    for c in list(&v, "contexts") {
        let header = hex(&c["header"]);
        let mut params = Argon2idParams::new(array32(&c["argon2_salt"]));
        params.memory_kib = c["memory_kib"].as_u64().expect("memory");
        params.iterations = c["iterations"].as_u64().expect("iterations");
        params.parallelism = c["parallelism"].as_u64().expect("lanes");
        assert_eq!(params.to_der().expect("der"), hex(&c["argon2id_params"]));
        let ctx = EpochContext {
            header: &header,
            epoch: c["epoch"].as_u64().expect("epoch"),
            aead: Aead::Aes256GcmSiv,
            hash: hash(&c["hash"]),
        };
        assert_eq!(
            ctx.commitment_context().expect("commitment"),
            hex(&c["commitment_context"])
        );
        let kek_salt = array32(&c["kek_salt"]);
        assert_eq!(
            ctx.kek_context(&params.identifier(), &kek_salt)
                .expect("kek"),
            hex(&c["kek_context"])
        );
    }
}
