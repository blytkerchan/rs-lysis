//! Password encryption: the key hierarchy, password slots and sealed
//! records of "Encryption" in `docs/design.md`.
//!
//! - Each epoch has a random 32-octet content key (CK). PRK =
//!   HKDF-Extract(`ckSalt`, CK) with the epoch's hash, and from it
//!   HKDF-Expand gives the CK commitment and four subkeys: the blob and
//!   manifest master keys, the index key and the chunker key.
//! - A password slot turns the password into 32 octets with Argon2id, then
//!   into the key-encryption key (KEK) with HKDF, salted with the slot's
//!   `kekSalt` and bound to the slot's `KekContext`, and holds CK wrapped
//!   under the KEK with AES-256 Key Wrap.
//! - Every sealed record has its own key and nonce prefix, from its random
//!   salt and the blob or manifest master key, and is sealed in STREAM
//!   segments with AES-256-GCM-SIV ([`SealWriter`], [`OpenReader`]).
//!
//! No HKDF-Extract here takes an empty salt (Ronald, 2026-12-30). Recipient
//! slots and the other AEADs the format names are not in the code yet.

mod records;
mod stream;

use std::fmt;

use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode as _, Encode as _};
use hmac::{Mac as _, SimpleHmac};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::format::{AlgorithmIdentifier, ArchiveHeader, ID_VLINDER_AES256_GCM_SIV};
use crate::hash::HashAlgorithm;
use crate::{Error, Result};

pub use records::*;
pub use stream::{
    MAX_SEGMENTS, OpenReader, SEGMENT_MAX, SEGMENT_MIN, SealWriter, TAG_LEN, sealed_len,
    segment_count,
};

/// Octets in a content key, a salt and a KEK.
pub const KEY_LEN: usize = 32;
/// Octets in a wrapped content key.
pub const WRAPPED_LEN: usize = 40;

/// Secret octets, wiped when dropped and never shown by `Debug`.
#[derive(Clone)]
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// The octets.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} octets)", self.0.len())
    }
}

/// An epoch's content key.
#[derive(Clone)]
pub struct ContentKey(Zeroizing<[u8; KEY_LEN]>);

impl ContentKey {
    /// A fresh key from the operating system's random generator.
    ///
    /// # Errors
    /// If the generator fails.
    pub fn random() -> Result<Self> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        fill_random(&mut *key)?;
        Ok(Self(key))
    }

    /// A key from known octets, for tests and vectors.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The octets.
    #[must_use]
    pub fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for ContentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContentKey(..)")
    }
}

/// 32 octets from the operating system's random generator.
///
/// # Errors
/// If the generator fails.
pub fn random_salt() -> Result<[u8; KEY_LEN]> {
    let mut salt = [0u8; KEY_LEN];
    fill_random(&mut salt)?;
    Ok(salt)
}

fn fill_random(out: &mut [u8]) -> Result<()> {
    getrandom::fill(out)
        .map_err(|e| Error::Io(std::io::Error::other(format!("the random generator: {e}"))))
}

/// HMAC with one hash: a macro, not a generic function, so each hash's
/// code is written once.
macro_rules! mac {
    ($hash:ty, $key:expr, $data:expr) => {{
        let mut m = <SimpleHmac<$hash> as hmac::KeyInit>::new_from_slice($key)
            .expect("HMAC takes a key of any length");
        for d in $data {
            m.update(d);
        }
        // CtOutput wipes itself; copy out of it without moving it.
        m.finalize().as_bytes().to_vec()
    }};
}

/// HMAC with `hash` over the concatenation of `data`.
#[must_use]
pub fn hmac(hash: HashAlgorithm, key: &[u8], data: &[&[u8]]) -> Secret {
    Secret(Zeroizing::new(match hash {
        HashAlgorithm::Sha2_256 => mac!(sha2::Sha256, key, data),
        HashAlgorithm::Sha2_384 => mac!(sha2::Sha384, key, data),
        HashAlgorithm::Sha2_512 => mac!(sha2::Sha512, key, data),
        HashAlgorithm::Sha3_256 => mac!(sha3::Sha3_256, key, data),
        HashAlgorithm::Sha3_384 => mac!(sha3::Sha3_384, key, data),
        HashAlgorithm::Sha3_512 => mac!(sha3::Sha3_512, key, data),
    }))
}

macro_rules! extract {
    ($hash:ty, $salt:expr, $ikm:expr) => {{
        let (mut prk, _) = hkdf::SimpleHkdf::<$hash>::extract(Some($salt), $ikm);
        let out = prk.to_vec();
        prk.zeroize();
        out
    }};
}

macro_rules! expand {
    ($hash:ty, $prk:expr, $info:expr, $out:expr) => {
        hkdf::SimpleHkdf::<$hash>::from_prk($prk)
            .map_err(|_| Error::Usage("an HKDF PRK must be at least as long as its hash".into()))?
            .expand($info, $out)
    };
}

/// HKDF-Extract (RFC 5869) with `salt`, from the `hkdf` crate.
#[must_use]
pub fn hkdf_extract(hash: HashAlgorithm, salt: &[u8], ikm: &[u8]) -> Secret {
    Secret(Zeroizing::new(match hash {
        HashAlgorithm::Sha2_256 => extract!(sha2::Sha256, salt, ikm),
        HashAlgorithm::Sha2_384 => extract!(sha2::Sha384, salt, ikm),
        HashAlgorithm::Sha2_512 => extract!(sha2::Sha512, salt, ikm),
        HashAlgorithm::Sha3_256 => extract!(sha3::Sha3_256, salt, ikm),
        HashAlgorithm::Sha3_384 => extract!(sha3::Sha3_384, salt, ikm),
        HashAlgorithm::Sha3_512 => extract!(sha3::Sha3_512, salt, ikm),
    }))
}

/// HKDF-Expand (RFC 5869) to `len` octets, from the `hkdf` crate.
///
/// # Errors
/// `Usage` when `len` is more than 255 blocks of the hash, or `prk` is
/// shorter than the hash.
pub fn hkdf_expand(hash: HashAlgorithm, prk: &[u8], info: &[u8], len: usize) -> Result<Secret> {
    // Checked before the buffer is made, so a huge length is an error.
    if len > 255 * hash.output_len() {
        return Err(Error::Usage(
            "HKDF-Expand can't give that many octets".into(),
        ));
    }
    let mut out = Zeroizing::new(vec![0u8; len]);
    match hash {
        HashAlgorithm::Sha2_256 => expand!(sha2::Sha256, prk, info, &mut out),
        HashAlgorithm::Sha2_384 => expand!(sha2::Sha384, prk, info, &mut out),
        HashAlgorithm::Sha2_512 => expand!(sha2::Sha512, prk, info, &mut out),
        HashAlgorithm::Sha3_256 => expand!(sha3::Sha3_256, prk, info, &mut out),
        HashAlgorithm::Sha3_384 => expand!(sha3::Sha3_384, prk, info, &mut out),
        HashAlgorithm::Sha3_512 => expand!(sha3::Sha3_512, prk, info, &mut out),
    }
    .map_err(|_| Error::Usage("HKDF-Expand can't give that many octets".into()))?;
    Ok(Secret(out))
}

/// The AEADs Lysis seals with. The format also names AES-256-GCM and
/// ChaCha20-Poly1305; they are not supported yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Aead {
    /// AES-256-GCM-SIV (RFC 8452), `id-vlinder` .0.1.3.
    Aes256GcmSiv,
}

impl Aead {
    /// The AEAD an epoch names.
    ///
    /// # Errors
    /// `Unsupported` for any other.
    pub fn from_oid(oid: &ObjectIdentifier) -> Result<Self> {
        let not_yet = |name: &str| {
            Err(Error::Unsupported(format!(
                "{name} isn't supported yet; this version seals with AES-256-GCM-SIV"
            )))
        };
        match *oid {
            ID_VLINDER_AES256_GCM_SIV => Ok(Self::Aes256GcmSiv),
            ID_AES256_GCM => not_yet("AES-256-GCM"),
            ID_CHACHA20_POLY1305 => not_yet("ChaCha20-Poly1305"),
            _ => Err(Error::Unsupported(format!("an AEAD {oid}"))),
        }
    }

    /// Its object identifier.
    #[must_use]
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Aes256GcmSiv => ID_VLINDER_AES256_GCM_SIV,
        }
    }
}

/// The keys an epoch's content key gives.
#[derive(Clone, Debug)]
pub struct EpochKeys {
    /// The CK commitment.
    pub commitment: [u8; KEY_LEN],
    /// Each sealed blob's key comes from it and the blob's salt.
    pub blob_master: Secret,
    /// Each sealed manifest's key comes from it and the manifest's salt.
    pub manifest_master: Secret,
    /// The key of the keyed digests, as long as the hash's output.
    pub index_key: Secret,
    /// The key the chunker's gear table comes from.
    pub chunker_key: Secret,
}

/// The keys of an epoch with content key `ck`, its `ck_salt` and the DER
/// of its `CommitmentContext`.
///
/// # Errors
/// Never in practice: every length asked for is within HKDF's.
pub fn epoch_keys(
    hash: HashAlgorithm,
    ck: &ContentKey,
    ck_salt: &[u8; KEY_LEN],
    commitment_context: &[u8],
) -> Result<EpochKeys> {
    let prk = hkdf_extract(hash, ck_salt, ck.bytes());
    let expand = |info: &[&[u8]], len| hkdf_expand(hash, prk.bytes(), &info.concat(), len);
    let commitment = expand(&[b"Lysis CK commitment", commitment_context], KEY_LEN)?;
    Ok(EpochKeys {
        commitment: commitment.bytes().try_into().expect("32 octets"),
        blob_master: expand(&[b"Lysis blob master key"], KEY_LEN)?,
        manifest_master: expand(&[b"Lysis manifest master key"], KEY_LEN)?,
        index_key: expand(&[b"Lysis index key"], hash.output_len())?,
        chunker_key: expand(&[b"Lysis chunker key"], hash.output_len())?,
    })
}

/// Check, in constant time, that `keys` came from the content key that
/// `stored` commits to.
///
/// # Errors
/// `Format` when they don't: a slot gave a key the epoch doesn't commit to,
/// so the archive is refused rather than the next slot tried.
pub fn check_commitment(keys: &EpochKeys, stored: &[u8]) -> Result<()> {
    if bool::from(keys.commitment.ct_eq(stored)) {
        Ok(())
    } else {
        Err(Error::Format(
            "a slot's content key doesn't match the epoch's commitment".into(),
        ))
    }
}

/// What an epoch's keys and slots are bound to.
#[derive(Clone, Copy, Debug)]
pub struct EpochContext<'a> {
    /// The DER `ArchiveHeader`, exactly as encoded in the archive.
    pub header: &'a [u8],
    /// The epoch's number.
    pub epoch: u64,
    /// The epoch's AEAD.
    pub aead: Aead,
    /// The epoch's hash.
    pub hash: HashAlgorithm,
}

impl EpochContext<'_> {
    fn header_any(&self) -> Result<Any> {
        Ok(Any::from_der(self.header)?)
    }

    /// The DER of the epoch's `CommitmentContext`.
    ///
    /// # Errors
    /// If the header isn't DER.
    pub fn commitment_context(&self) -> Result<Vec<u8>> {
        Ok(CommitmentContext {
            header: self.header_any()?,
            epoch: self.epoch,
        }
        .to_der()?)
    }

    /// The DER of a password slot's `KekContext`.
    ///
    /// # Errors
    /// If the header isn't DER.
    pub fn kek_context(&self, kdf: &AlgorithmIdentifier, kek_salt: &[u8]) -> Result<Vec<u8>> {
        Ok(KekContext {
            header: self.header_any()?,
            epoch: self.epoch,
            aead: self.aead.oid(),
            key_wrap: aes256_wrap(),
            hash: self.hash.identifier(),
            slot: KekSlot::Password(PasswordKekSlot {
                kdf: kdf.clone(),
                kek_salt: OctetString::new(kek_salt)?,
            }),
        }
        .to_der()?)
    }

    /// The DER `KekContext` of a master key slot with `label` and
    /// `kek_salt`.
    ///
    /// # Errors
    /// If the header isn't DER.
    pub fn key_kek_context(&self, label: Option<&[u8]>, kek_salt: &[u8]) -> Result<Vec<u8>> {
        Ok(KekContext {
            header: self.header_any()?,
            epoch: self.epoch,
            aead: self.aead.oid(),
            key_wrap: aes256_wrap(),
            hash: self.hash.identifier(),
            slot: KekSlot::Key(KeyKekSlot {
                label: label.map(OctetString::new).transpose()?,
                kek_salt: OctetString::new(kek_salt)?,
            }),
        }
        .to_der()?)
    }
}

/// The keys of `epoch` with content key `ck`, in `ctx`.
///
/// # Errors
/// `Format` when the epoch's CK salt isn't 32 octets.
pub fn epoch_keys_for(
    ctx: &EpochContext<'_>,
    epoch: &KeyEpoch,
    ck: &ContentKey,
) -> Result<EpochKeys> {
    let salt: [u8; KEY_LEN] = epoch
        .ck_salt
        .as_bytes()
        .try_into()
        .map_err(|_| Error::Format("a key epoch's CK salt must be 32 octets".into()))?;
    epoch_keys(ctx.hash, ck, &salt, &ctx.commitment_context()?)
}

/// Argon2id of `password` with `params`, 32 octets.
///
/// # Errors
/// `Usage` when the parameters are out of the Argon2 crate's range.
pub fn argon2id(password: &[u8], params: &Argon2idParams) -> Result<Secret> {
    let n = |v: u64, what: &str| {
        u32::try_from(v).map_err(|_| Error::Usage(format!("Argon2id {what} is too large")))
    };
    let p = argon2::Params::new(
        n(params.memory_kib, "memory")?,
        n(params.iterations, "iterations")?,
        n(params.parallelism, "parallelism")?,
        Some(KEY_LEN),
    )
    .map_err(|e| Error::Usage(format!("Argon2id parameters: {e}")))?;
    // The working memory holds what a guess could be checked against, so it
    // is allocated here, wiped when dropped, and a failed allocation is an
    // error rather than an abort.
    let mut memory: Vec<argon2::Block> = Vec::new();
    memory
        .try_reserve_exact(p.block_count())
        .map_err(|_| Error::Limit("not enough memory for Argon2id".into()))?;
    memory.resize(p.block_count(), argon2::Block::default());
    let mut memory = Zeroizing::new(memory);
    let mut out = Zeroizing::new(vec![0u8; KEY_LEN]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p)
        .hash_password_into_with_memory(password, params.salt.as_bytes(), &mut out, &mut memory[..])
        .map_err(|e| Error::Usage(format!("Argon2id: {e}")))?;
    Ok(Secret(out))
}

/// A password slot's KEK, from Argon2id's output `p`, the slot's
/// `kek_salt` and the DER of its `KekContext`.
///
/// # Errors
/// Never in practice.
pub fn password_kek(
    hash: HashAlgorithm,
    p: &Secret,
    kek_salt: &[u8; KEY_LEN],
    kek_context: &[u8],
) -> Result<Secret> {
    let prk = hkdf_extract(hash, kek_salt, p.bytes());
    hkdf_expand(
        hash,
        prk.bytes(),
        &[b"Lysis password KEK", kek_context].concat(),
        KEY_LEN,
    )
}

/// The KEK of a master key slot: HKDF-Extract with the slot's random
/// `kek_salt` and `master` as the input key, then HKDF-Expand with
/// `"Lysis key KEK"` and the slot's DER `KekContext` as the info, with the
/// epoch's hash. The key is full entropy, so nothing stretches it.
///
/// # Errors
/// If HKDF refuses, which it doesn't for 32 octets.
pub fn key_kek(
    hash: HashAlgorithm,
    master: &[u8],
    kek_salt: &[u8; KEY_LEN],
    kek_context: &[u8],
) -> Result<Secret> {
    let prk = hkdf_extract(hash, kek_salt, master);
    hkdf_expand(
        hash,
        prk.bytes(),
        &[b"Lysis key KEK", kek_context].concat(),
        KEY_LEN,
    )
}

fn key_wrap(kek: &Secret) -> Result<aes_kw::KwAes256> {
    let key: &[u8; KEY_LEN] = kek
        .bytes()
        .try_into()
        .map_err(|_| Error::Usage("a KEK is 32 octets".into()))?;
    Ok(<aes_kw::KwAes256 as aes_gcm_siv::KeyInit>::new(key.into()))
}

/// `ck` wrapped under `kek` with AES-256 Key Wrap (RFC 3394).
///
/// # Errors
/// `Usage` for a KEK that isn't 32 octets.
pub fn wrap_key(kek: &Secret, ck: &ContentKey) -> Result<[u8; WRAPPED_LEN]> {
    let mut out = [0u8; WRAPPED_LEN];
    key_wrap(kek)?
        .wrap_key(ck.bytes(), &mut out)
        .map_err(|e| Error::Usage(format!("AES Key Wrap: {e}")))?;
    Ok(out)
}

/// The content key `wrapped` holds under `kek`, or `None` when the key
/// wrap's check fails: a wrong password, or a slot for someone else.
#[must_use]
pub fn unwrap_key(kek: &Secret, wrapped: &[u8]) -> Option<ContentKey> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    key_wrap(kek).ok()?.unwrap_key(wrapped, &mut *out).ok()?;
    Some(ContentKey(out))
}

/// The key and nonce prefix of one sealed record.
#[derive(Clone, Debug)]
pub struct RecordKey {
    key: Secret,
    nonce_prefix: [u8; 7],
}

impl RecordKey {
    /// A record key from known parts, for tests and vectors.
    #[must_use]
    pub fn from_parts(key: [u8; KEY_LEN], nonce_prefix: [u8; 7]) -> Self {
        Self {
            key: Secret(Zeroizing::new(key.to_vec())),
            nonce_prefix,
        }
    }

    /// The AEAD key: 32 octets.
    ///
    /// # Panics
    /// Never: the key is always 32 octets.
    #[must_use]
    pub fn key_bytes(&self) -> &[u8; KEY_LEN] {
        self.key.bytes().try_into().expect("32 octets")
    }

    /// The nonce prefix: 7 octets.
    #[must_use]
    pub fn nonce_prefix(&self) -> &[u8; 7] {
        &self.nonce_prefix
    }
}

/// A sealed record's key and nonce prefix: HKDF-Extract with the record's
/// `salt` and the `master` key, then HKDF-Expand to 39 octets with `label`
/// (`"Lysis blob"` or `"Lysis manifest"`) and the DER of its associated
/// data.
///
/// # Errors
/// Never in practice.
pub fn record_key(
    hash: HashAlgorithm,
    master: &[u8],
    salt: &[u8; KEY_LEN],
    label: &[u8],
    aad: &[u8],
) -> Result<RecordKey> {
    let prk = hkdf_extract(hash, salt, master);
    let okm = hkdf_expand(hash, prk.bytes(), &[label, aad].concat(), KEY_LEN + 7)?;
    Ok(RecordKey {
        key: Secret(Zeroizing::new(okm.bytes()[..KEY_LEN].to_vec())),
        nonce_prefix: okm.bytes()[KEY_LEN..].try_into().expect("7 octets"),
    })
}

/// The Argon2id profiles a writer can pick (see "Password slots").
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Argon2Profile {
    /// RFC 9106's first option: 2 GiB, 1 pass, 4 lanes. The default.
    #[default]
    Rfc9106HighMemory,
    /// RFC 9106's second option: 64 MiB, 3 passes, 4 lanes.
    Rfc9106Balanced,
    /// OWASP: 19 MiB, 2 passes, 1 lane.
    OwaspMinimum,
    /// OWASP: 46 MiB, 1 pass, 1 lane.
    Owasp46Mib,
    /// OWASP: 12 MiB, 3 passes, 1 lane.
    Owasp12Mib,
}

impl Argon2Profile {
    /// Every profile.
    pub const ALL: [Self; 5] = [
        Self::Rfc9106HighMemory,
        Self::Rfc9106Balanced,
        Self::OwaspMinimum,
        Self::Owasp46Mib,
        Self::Owasp12Mib,
    ];

    /// The name the CLI and the config file use.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rfc9106HighMemory => "rfc9106-high-memory",
            Self::Rfc9106Balanced => "rfc9106-balanced",
            Self::OwaspMinimum => "owasp-minimum",
            Self::Owasp46Mib => "owasp-46mib",
            Self::Owasp12Mib => "owasp-12mib",
        }
    }

    /// The profile of a name.
    ///
    /// # Errors
    /// `Usage` for an unknown name.
    pub fn by_name(name: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.name() == name)
            .ok_or_else(|| Error::Usage(format!("unknown Argon2id profile {name:?}")))
    }

    /// Memory in KiB, passes and lanes.
    #[must_use]
    pub const fn costs(self) -> (u64, u64, u64) {
        match self {
            Self::Rfc9106HighMemory => (1 << 21, 1, 4),
            Self::Rfc9106Balanced => (1 << 16, 3, 4),
            Self::OwaspMinimum => (19_456, 2, 1),
            Self::Owasp46Mib => (47_104, 1, 1),
            Self::Owasp12Mib => (12_288, 3, 1),
        }
    }

    /// Its parameters, with `salt`.
    #[must_use]
    pub fn params(self, salt: [u8; KEY_LEN]) -> Argon2idParams {
        let (memory_kib, iterations, parallelism) = self.costs();
        Argon2idParams {
            memory_kib,
            iterations,
            parallelism,
            ..Argon2idParams::new(salt)
        }
    }
}

/// The limits a reader checks a password slot's parameters against before
/// it derives anything (see "Limits before any work").
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasswordLimits {
    /// `argon2-max-memory`, in KiB: 4 GiB by default.
    pub max_memory_kib: u64,
    /// `argon2-max-iterations`: 16 by default.
    pub max_iterations: u64,
    /// `argon2-max-parallelism`: 64 by default.
    pub max_parallelism: u64,
    /// `argon2-budget`: memory times passes, in KiB, over every slot one
    /// open tries; 64 GiB by default.
    pub budget_kib_iterations: u64,
}

impl Default for PasswordLimits {
    fn default() -> Self {
        Self::from_values(crate::limits::PASSWORD_ALL.map(|s| s.default))
    }
}

impl PasswordLimits {
    /// The limits from values in the order of
    /// [`crate::limits::PASSWORD_ALL`], memory and budget in octets.
    #[must_use]
    pub const fn from_values(v: [u64; crate::limits::PASSWORD_COUNT]) -> Self {
        Self {
            max_memory_kib: v[0] / 1024,
            max_iterations: v[1],
            max_parallelism: v[2],
            budget_kib_iterations: v[3] / 1024,
        }
    }

    /// The limits in the order of [`crate::limits::PASSWORD_ALL`], memory
    /// and budget in octets.
    #[must_use]
    pub const fn values(&self) -> [u64; crate::limits::PASSWORD_COUNT] {
        [
            self.max_memory_kib.saturating_mul(1024),
            self.max_iterations,
            self.max_parallelism,
            self.budget_kib_iterations.saturating_mul(1024),
        ]
    }

    /// Check that every limit is between its floor and its ceiling.
    ///
    /// # Errors
    /// [`Error::Usage`] naming the first limit out of range.
    pub fn check_range(&self) -> Result<()> {
        crate::limits::PASSWORD_ALL
            .iter()
            .zip(self.values())
            .try_for_each(|(spec, v)| crate::limits::check_one(spec, v))
    }

    /// Check `params` against the limits and add their cost to `spent`.
    ///
    /// # Errors
    /// `Limit`, naming the setting, for the first limit they pass.
    pub fn check(&self, params: &Argon2idParams, spent: &mut u64) -> Result<()> {
        let over = |what: &str, v: u64, max: u64| {
            Err(Error::Limit(format!(
                "a password slot's Argon2id {what} is {v}, over {max}"
            )))
        };
        if params.memory_kib > self.max_memory_kib {
            return over(
                "memory (argon2-max-memory, KiB)",
                params.memory_kib,
                self.max_memory_kib,
            );
        }
        if params.iterations > self.max_iterations {
            return over(
                "iterations (argon2-max-iterations)",
                params.iterations,
                self.max_iterations,
            );
        }
        if params.parallelism > self.max_parallelism {
            return over(
                "parallelism (argon2-max-parallelism)",
                params.parallelism,
                self.max_parallelism,
            );
        }
        let total = spent.saturating_add(params.memory_kib.saturating_mul(params.iterations));
        if total > self.budget_kib_iterations {
            return over(
                "cost, with the other slots checked before it, (argon2-budget, KiB-iterations)",
                total,
                self.budget_kib_iterations,
            );
        }
        *spent = total;
        Ok(())
    }
}

/// A password and the Argon2id parameters to make its slot with.
#[derive(Clone)]
pub struct PasswordSpec {
    password: Zeroizing<Vec<u8>>,
    params: Argon2idParams,
}

impl PasswordSpec {
    /// A password with `params`.
    #[must_use]
    pub fn new(password: &[u8], params: Argon2idParams) -> Self {
        Self {
            password: Zeroizing::new(password.to_vec()),
            params,
        }
    }
}

impl PasswordSpec {
    /// A password with `profile`'s costs and a fresh random salt.
    ///
    /// # Errors
    /// If the random generator fails.
    pub fn with_profile(password: &[u8], profile: Argon2Profile) -> Result<Self> {
        Ok(Self::new(password, profile.params(random_salt()?)))
    }

    /// The Argon2id parameters its slot is made with.
    #[must_use]
    pub fn params(&self) -> &Argon2idParams {
        &self.params
    }

    /// The same password and costs with a fresh random salt, so two
    /// epochs never share a slot's salt.
    ///
    /// # Errors
    /// If the random generator fails.
    pub fn fresh(&self) -> Result<Self> {
        let mut params = self.params.clone();
        params.salt = OctetString::new(random_salt()?)?;
        Ok(Self {
            password: self.password.clone(),
            params,
        })
    }
}

impl fmt::Debug for PasswordSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PasswordSpec({:?})", self.params)
    }
}

impl PartialEq for PasswordSpec {
    /// The passwords compare in constant time.
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params && bool::from(self.password.ct_eq(&other.password))
    }
}

impl Eq for PasswordSpec {}

/// A master key the caller holds, of 32 to 64 octets, and the label its
/// slot carries in the clear, if any. It is wiped when dropped, and `Debug`
/// shows only the label.
#[derive(Clone)]
pub struct KeySpec {
    key: Zeroizing<Vec<u8>>,
    label: Option<Vec<u8>>,
}

impl KeySpec {
    /// `key` with `label`.
    ///
    /// # Security
    /// Nothing stretches a master key, so it must be full entropy: from a
    /// random generator, or a KDF over a secret that already is. A key
    /// made from something a person chose or can remember, such as a hash
    /// of a passphrase, can be guessed offline at the speed of HKDF; give
    /// such a secret as a password instead, which Argon2id stretches. The
    /// label is stored in the clear.
    ///
    /// # Errors
    /// `Usage` for a key that isn't 32 to 64 octets, or a label that isn't
    /// 1 to 64 octets.
    pub fn new(key: &[u8], label: Option<&[u8]>) -> Result<Self> {
        if !MASTER_KEY_LEN.contains(&key.len()) {
            return Err(Error::Usage(format!(
                "a master key must be {} to {} octets, not {}",
                MASTER_KEY_LEN.start(),
                MASTER_KEY_LEN.end(),
                key.len()
            )));
        }
        if let Some(l) = label.filter(|l| !LABEL_LEN.contains(&l.len())) {
            return Err(Error::Usage(format!(
                "a master key's label must be {} to {} octets, not {}",
                LABEL_LEN.start(),
                LABEL_LEN.end(),
                l.len()
            )));
        }
        Ok(Self {
            key: Zeroizing::new(key.to_vec()),
            label: label.map(<[u8]>::to_vec),
        })
    }

    /// The label its slot carries, if any.
    #[must_use]
    pub fn label(&self) -> Option<&[u8]> {
        self.label.as_deref()
    }

    /// Whether a reader with this key tries a slot labelled `slot`: every
    /// slot when the key has no label, else only slots with the same one.
    fn fits(&self, slot: Option<&OctetString>) -> bool {
        self.label
            .as_deref()
            .is_none_or(|l| slot.is_some_and(|s| s.as_bytes() == l))
    }
}

impl fmt::Debug for KeySpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySpec")
            .field("label", &self.label.as_deref().map(String::from_utf8_lossy))
            .finish_non_exhaustive()
    }
}

impl PartialEq for KeySpec {
    /// The keys compare in constant time.
    fn eq(&self, other: &Self) -> bool {
        self.label == other.label && bool::from(self.key.ct_eq(&other.key))
    }
}

impl Eq for KeySpec {}

/// What a writer encrypts a new archive with: a password slot for each of
/// `passwords`, held to `limits` as a reader with the same limits holds
/// them, and sealed records in segments of `segment_size` with `aead`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Encryption {
    /// One to sixteen passwords, each with its Argon2id parameters. Their
    /// salts are made afresh for every epoch.
    pub passwords: Vec<PasswordSpec>,
    /// Up to sixteen master keys, each given a slot with a fresh salt.
    pub keys: Vec<KeySpec>,
    /// The limits the epoch must fit, so a reader with them opens it.
    pub limits: PasswordLimits,
    /// The AEAD of the sealed records.
    pub aead: Aead,
    /// Plaintext octets per segment of a sealed record.
    pub segment_size: u64,
}

impl Encryption {
    /// `passwords`, with the default limits, AEAD and segment size.
    #[must_use]
    pub fn new(passwords: Vec<PasswordSpec>) -> Self {
        Self {
            passwords,
            keys: Vec::new(),
            limits: PasswordLimits::default(),
            aead: Aead::Aes256GcmSiv,
            segment_size: SEGMENT_DEFAULT,
        }
    }

    /// `keys` and no password, with the default limits, AEAD and segment
    /// size.
    #[must_use]
    pub fn with_keys(keys: Vec<KeySpec>) -> Self {
        Self {
            keys,
            ..Self::new(Vec::new())
        }
    }

    /// What a reader opens an archive this encrypts with: every password
    /// and key, under the same limits. A password or key already refuses a
    /// plain archive.
    #[must_use]
    pub fn decryption(&self) -> Decryption {
        Decryption {
            passwords: self.passwords.iter().map(|p| p.password.clone()).collect(),
            keys: self.keys.clone(),
            limits: self.limits,
            required: false,
            slot: None,
        }
    }

    /// Check what can be checked before anything is written.
    ///
    /// # Errors
    /// `Usage` for no password or key, more than 16 of either or a segment
    /// size the format doesn't allow; `Limit` when the slots pass `limits`;
    /// what [`Argon2idParams::check`] refuses.
    pub fn check(&self) -> Result<()> {
        check_counts(self.passwords.len(), self.keys.len())?;
        stream::segment_size(self.segment_size, Error::Usage)?;
        let mut budget = PasswordBudget::new(self.limits);
        for p in &self.passwords {
            p.params.check()?;
            budget.charge(&p.params)?;
        }
        Ok(())
    }
}

/// What a reader opens an encrypted archive with, and whether it requires
/// one.
#[derive(Clone, Default)]
pub struct Decryption {
    /// The passwords to try, in order; every slot is tried with each.
    pub passwords: Vec<Zeroizing<Vec<u8>>>,
    /// The limits every slot is checked against before any is tried.
    pub limits: PasswordLimits,
    /// The master keys to try, before any password: they cost no
    /// Argon2id.
    pub keys: Vec<KeySpec>,
    /// Refuse an archive that isn't encrypted, rather than read it.
    pub required: bool,
    /// Try the passwords or keys on this slot alone, counting from 1 over every
    /// slot of the epoch; every slot is still checked first, but only
    /// this one is charged to the budget.
    pub slot: Option<usize>,
}

impl Decryption {
    /// Try `passwords`, with the default limits, not requiring encryption.
    #[must_use]
    pub fn new(passwords: &[&[u8]]) -> Self {
        Self {
            passwords: passwords
                .iter()
                .map(|p| Zeroizing::new(p.to_vec()))
                .collect(),
            ..Self::default()
        }
    }
}

impl fmt::Debug for Decryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decryption")
            .field("passwords", &self.passwords.len())
            .field("keys", &self.keys)
            .field("limits", &self.limits)
            .field("required", &self.required)
            .field("slot", &self.slot)
            .finish()
    }
}

/// What one open may spend on Argon2id, kept across every epoch the open
/// reads. It is neither `Copy` nor `Clone`, so starting again from nothing
/// takes a new one, made on purpose.
#[derive(Debug, Default)]
pub struct PasswordBudget {
    limits: PasswordLimits,
    spent: u64,
}

impl PasswordBudget {
    /// A budget with nothing spent yet, under `limits`.
    #[must_use]
    pub fn new(limits: PasswordLimits) -> Self {
        Self { limits, spent: 0 }
    }

    /// The limits it checks against.
    #[must_use]
    pub fn limits(&self) -> &PasswordLimits {
        &self.limits
    }

    /// Memory times iterations, in KiB, charged so far.
    #[must_use]
    pub fn spent(&self) -> u64 {
        self.spent
    }

    /// Check `params` against the limits and charge their cost.
    ///
    /// # Errors
    /// As [`PasswordLimits::check`].
    pub fn charge(&mut self, params: &Argon2idParams) -> Result<()> {
        self.limits.check(params, &mut self.spent)
    }
}

/// A new epoch in `ctx` with content key `ck` and a password slot for each
/// of `passwords`, with fresh salts. The slots together must fit `limits`,
/// as a reader with the same limits checks them, so that every password
/// opens the epoch it is written to.
///
/// # Errors
/// `Usage` for no passwords or more than 16; `Limit` when the slots pass
/// `limits`; or if the random generator fails, the header isn't DER or the
/// Argon2id parameters are out of range.
pub fn make_epoch(
    ctx: &EpochContext<'_>,
    ck: &ContentKey,
    passwords: &[PasswordSpec],
    limits: &PasswordLimits,
) -> Result<KeyEpoch> {
    make_epoch_with(ctx, ck, passwords, &[], limits)
}

/// How many passwords and master keys an epoch takes: at least one in
/// all, and at most 16 of each.
fn check_counts(passwords: usize, keys: usize) -> Result<()> {
    if passwords + keys == 0 {
        return Err(Error::Usage(
            "an epoch takes at least one password or master key".into(),
        ));
    }
    if passwords > MAX_PASSWORD_SLOTS {
        return Err(Error::Usage(format!(
            "an epoch takes at most {MAX_PASSWORD_SLOTS} passwords"
        )));
    }
    if keys > MAX_KEY_SLOTS {
        return Err(Error::Usage(format!(
            "an epoch takes at most {MAX_KEY_SLOTS} master keys"
        )));
    }
    Ok(())
}

/// As [`make_epoch`], with a master key slot for each of `keys` after the
/// password slots.
///
/// # Errors
/// As [`make_epoch`]; `Usage` for no password or key, or more than 16
/// keys.
pub fn make_epoch_with(
    ctx: &EpochContext<'_>,
    ck: &ContentKey,
    passwords: &[PasswordSpec],
    keys: &[KeySpec],
    limits: &PasswordLimits,
) -> Result<KeyEpoch> {
    check_counts(passwords.len(), keys.len())?;
    let mut budget = PasswordBudget::new(*limits);
    for spec in passwords {
        spec.params.check()?;
        budget.charge(&spec.params)?;
    }
    let header = ArchiveHeader::from_der(ctx.header)?;
    let ck_salt = random_salt()?;
    let epoch_keys = epoch_keys(ctx.hash, ck, &ck_salt, &ctx.commitment_context()?)?;
    let mut slots = Vec::with_capacity(passwords.len() + keys.len());
    for spec in passwords {
        let kek_salt = random_salt()?;
        let kdf = spec.params.identifier();
        let p = argon2id(&spec.password, &spec.params)?;
        let kek = password_kek(ctx.hash, &p, &kek_salt, &ctx.kek_context(&kdf, &kek_salt)?)?;
        slots.push(KeySlot::Password(PasswordSlot {
            kdf,
            kek_salt: OctetString::new(kek_salt)?,
            wrapped_key: OctetString::new(wrap_key(&kek, ck)?)?,
        }));
    }
    for key in keys {
        let kek_salt = random_salt()?;
        let kek = key_kek(
            ctx.hash,
            &key.key,
            &kek_salt,
            &ctx.key_kek_context(key.label(), &kek_salt)?,
        )?;
        slots.push(KeySlot::Key(SymmetricSlot {
            label: key.label().map(OctetString::new).transpose()?,
            kek_salt: OctetString::new(kek_salt)?,
            wrapped_key: OctetString::new(wrap_key(&kek, ck)?)?,
        }));
    }
    let epoch = KeyEpoch {
        epoch: ctx.epoch,
        aead: ctx.aead.oid(),
        key_wrap: aes256_wrap(),
        hash: (ctx.hash != header.digest_algorithm).then(|| ctx.hash.identifier()),
        ck_salt: OctetString::new(ck_salt)?,
        ck_commitment: OctetString::new(epoch_keys.commitment)?,
        slots,
    };
    epoch.check()?;
    Ok(epoch)
}

/// A password slot that passed every check, ready to try.
struct Candidate<'a> {
    index: usize,
    slot: &'a PasswordSlot,
    params: Argon2idParams,
    kek_salt: [u8; KEY_LEN],
}

/// Check every password slot of `epoch` before any is tried: its
/// structure, and the cost of each slot to be tried (all of them, or only
/// `chosen`, counting from 1), charged to `budget`. A slot whose KDF this
/// version doesn't support is passed over, as a recipient slot is.
fn candidates(epoch: &KeyEpoch, chosen: Option<usize>, holds: Holds) -> Result<Candidates<'_>> {
    if let Some(n) = chosen
        && !(1..=epoch.slots.len()).contains(&n)
    {
        let k = epoch.slots.len();
        let plural = if k == 1 { "" } else { "s" };
        return Err(Error::Usage(format!(
            "there is no slot {n}: the archive has {k} slot{plural}, counting from 1"
        )));
    }
    let mut out = Vec::new();
    let mut keys = Vec::new();
    let mut unsupported = None;
    for (i, slot) in epoch.slots.iter().enumerate() {
        let slot = match slot {
            KeySlot::Password(p) => p,
            KeySlot::Key(k) => {
                let kek_salt = check_key_slot(k)?;
                if chosen.is_none_or(|n| n == i + 1) {
                    if chosen.is_some() && !holds.keys {
                        return Err(Error::Usage(format!(
                            "slot {} is a master key slot, and no key was given",
                            i + 1
                        )));
                    }
                    keys.push((k, kek_salt));
                }
                continue;
            }
            KeySlot::Recipient(_) => continue,
        };
        // Lengths first: they don't depend on the KDF, so a slot this
        // version passes over is held to them too.
        let kek_salt: [u8; KEY_LEN] =
            slot.kek_salt.as_bytes().try_into().map_err(|_| {
                Error::Format("a password slot's KEK salt must be 32 octets".into())
            })?;
        if slot.wrapped_key.as_bytes().len() != WRAPPED_LEN {
            return Err(Error::Format(
                "a password slot's wrapped key must be 40 octets".into(),
            ));
        }
        let params = match Argon2idParams::from_identifier(&slot.kdf) {
            Err(Error::Unsupported(m)) => {
                unsupported.get_or_insert(m);
                continue;
            }
            other => other?,
        };
        if chosen.is_some_and(|n| n != i + 1) {
            continue;
        }
        if chosen.is_some() && !holds.passwords {
            return Err(Error::Usage(format!(
                "slot {} is a password slot, and no password was given",
                i + 1
            )));
        }
        out.push(Candidate {
            index: i + 1,
            slot,
            params,
            kek_salt,
        });
    }
    if let (Some(n), true) = (chosen, out.is_empty() && keys.is_empty()) {
        return Err(Error::Usage(format!(
            "slot {n} isn't a password or master key slot this version can try"
        )));
    }
    if out.is_empty() && keys.is_empty() {
        return Err(Error::Unsupported(unsupported.unwrap_or_else(|| {
            "this epoch opens only with a recipient's key, which this version can't use yet".into()
        })));
    }
    Ok(Candidates {
        passwords: out,
        keys,
        unsupported,
    })
}

/// What a reader holds: passwords, master keys, or both.
#[derive(Clone, Copy)]
struct Holds {
    passwords: bool,
    keys: bool,
}

/// The slots one open may try: the password slots that passed every
/// check, the master key slots with their KEK salts, and why a password
/// slot was passed over, if one was.
struct Candidates<'a> {
    passwords: Vec<Candidate<'a>>,
    keys: Vec<(&'a SymmetricSlot, [u8; KEY_LEN])>,
    unsupported: Option<String>,
}

/// A master key slot's lengths, and its KEK salt.
fn check_key_slot(k: &SymmetricSlot) -> Result<[u8; KEY_LEN]> {
    let bad = |m: &str| Error::Format(format!("a master key slot's {m}"));
    if k.wrapped_key.as_bytes().len() != WRAPPED_LEN {
        return Err(bad("wrapped key must be 40 octets"));
    }
    if k.label
        .as_ref()
        .is_some_and(|l| !LABEL_LEN.contains(&l.as_bytes().len()))
    {
        return Err(bad("label must be 1 to 64 octets"));
    }
    k.kek_salt
        .as_bytes()
        .try_into()
        .map_err(|_| bad("KEK salt must be 32 octets"))
}

/// What trying one password slot costs: its number, counting from 1 over
/// every slot of the epoch, and its Argon2id parameters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlotCost {
    /// The slot's number, counting from 1.
    pub slot: usize,
    /// Its Argon2id parameters.
    pub params: Argon2idParams,
}

/// The cost of each password slot of `epoch` that a reader would try: all
/// of them, or only `chosen`. Nothing is derived, and no limit applies.
/// Master key slots cost nothing and aren't listed.
///
/// # Errors
/// As [`open_epoch`] for the structure of the slots and a `chosen` slot.
pub fn slot_costs(epoch: &KeyEpoch, chosen: Option<usize>) -> Result<Vec<SlotCost>> {
    // A master key slot costs nothing, so a chosen one lists no cost.
    let holds = Holds {
        passwords: true,
        keys: true,
    };
    Ok(candidates(epoch, chosen, holds)?
        .passwords
        .into_iter()
        .map(|c| SlotCost {
            slot: c.index,
            params: c.params,
        })
        .collect())
}

/// Open `epoch`, of the archive whose DER header is `header`, with
/// `password`. Every password slot is checked first and its cost charged to
/// `budget` (which the caller keeps across the epochs of one open), and only
/// then are the slots tried in order. Returns the
/// content key and its keys from the first slot that opens, or `None` when
/// none does.
///
/// # Errors
/// What [`KeyEpoch::check`] refuses; `Format` for a header that isn't one,
/// an epoch that spells out the header's hash, a slot out of range, or a
/// content key that doesn't match the commitment; `Limit` when the slots
/// pass the budget's limits; `Unsupported` when no slot is one this version can try.
pub fn open_epoch(
    header: &[u8],
    epoch: &KeyEpoch,
    password: &[u8],
    budget: &mut PasswordBudget,
) -> Result<Option<(ContentKey, EpochKeys)>> {
    open_epoch_with(header, epoch, &[password], None, budget)
}

/// As [`open_epoch`], trying each of `passwords` on every slot, or on the
/// slot `chosen` alone (counting from 1). Every slot tried is charged to
/// `budget` once for each password before any Argon2id runs, so whether
/// the epoch opens doesn't depend on the order of the passwords.
///
/// # Errors
/// As [`open_epoch`]; `Usage` for a `chosen` slot the epoch doesn't have,
/// or one that isn't a password slot this version can try.
pub fn open_epoch_with(
    header: &[u8],
    epoch: &KeyEpoch,
    passwords: &[&[u8]],
    chosen: Option<usize>,
    budget: &mut PasswordBudget,
) -> Result<Option<(ContentKey, EpochKeys)>> {
    open_epoch_keyed(header, epoch, (passwords, &[]), chosen, budget)
}

/// As [`open_epoch_with`], trying each of `keys` on the master key slots
/// first, which costs no Argon2id: a key with a label tries only the slots
/// with that label, one with none tries every key slot. Password slots are
/// charged to `budget` only when passwords are given.
///
/// # Errors
/// As [`open_epoch_with`].
pub fn open_epoch_keyed(
    header: &[u8],
    epoch: &KeyEpoch,
    (passwords, keys): (&[&[u8]], &[KeySpec]),
    chosen: Option<usize>,
    budget: &mut PasswordBudget,
) -> Result<Option<(ContentKey, EpochKeys)>> {
    epoch.check()?;
    if keys.len() > MAX_KEY_SLOTS {
        return Err(Error::Usage(format!(
            "a reader takes at most {MAX_KEY_SLOTS} master keys"
        )));
    }
    let header_hash = ArchiveHeader::from_der(header)?.digest_algorithm;
    let hash = match &epoch.hash {
        None => header_hash,
        Some(id) => {
            let hash = HashAlgorithm::from_identifier(id)?;
            if hash == header_hash {
                return Err(Error::Format(
                    "a key epoch names the header's own hash, which it leaves out".into(),
                ));
            }
            hash
        }
    };
    let ctx = EpochContext {
        header,
        epoch: epoch.epoch,
        aead: Aead::from_oid(&epoch.aead)?,
        hash,
    };
    let holds = Holds {
        passwords: !passwords.is_empty(),
        keys: !keys.is_empty(),
    };
    let all = candidates(epoch, chosen, holds)?;
    // Keys first: they cost no Argon2id, so the password slots' limits and
    // budget don't stand in their way.
    for key in keys {
        for (slot, kek_salt) in all.keys.iter().filter(|(s, _)| key.fits(s.label.as_ref())) {
            let label = slot.label.as_ref().map(OctetString::as_bytes);
            let kek = key_kek(
                hash,
                &key.key,
                kek_salt,
                &ctx.key_kek_context(label, kek_salt)?,
            )?;
            if let Some(ck) = unwrap_key(&kek, slot.wrapped_key.as_bytes()) {
                let keys = epoch_keys_for(&ctx, epoch, &ck)?;
                check_commitment(&keys, epoch.ck_commitment.as_bytes())?;
                return Ok(Some((ck, keys)));
            }
        }
    }
    let candidates = all.passwords;
    if !passwords.is_empty() && candidates.is_empty() {
        // Only key slots, or password slots this version passes over.
        return match (all.unsupported, keys.is_empty()) {
            (Some(m), _) => Err(Error::Unsupported(m)),
            (None, true) => Err(Error::Usage(
                "this archive opens only with a master key".into(),
            )),
            (None, false) => Ok(None),
        };
    }
    if passwords.is_empty() && all.keys.is_empty() {
        return Err(Error::Usage(
            "this archive opens only with a password".into(),
        ));
    }
    // Every slot to be tried is charged for every password before any
    // Argon2id runs, so whether a password opens never depends on where its
    // slot stands or which password comes first.
    for _ in passwords {
        for c in &candidates {
            budget.charge(&c.params)?;
        }
    }
    for password in passwords {
        for c in &candidates {
            let p = argon2id(password, &c.params)?;
            let kek = password_kek(
                hash,
                &p,
                &c.kek_salt,
                &ctx.kek_context(&c.slot.kdf, &c.kek_salt)?,
            )?;
            if let Some(ck) = unwrap_key(&kek, c.slot.wrapped_key.as_bytes()) {
                let keys = epoch_keys_for(&ctx, epoch, &ck)?;
                check_commitment(&keys, epoch.ck_commitment.as_bytes())?;
                return Ok(Some((ck, keys)));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn header(hash: HashAlgorithm) -> Vec<u8> {
        ArchiveHeader {
            version: crate::format::VERSION_V1,
            digest_algorithm: hash,
            created: der::asn1::GeneralizedTime::from_unix_duration(
                std::time::Duration::from_secs(1),
            )
            .expect("time"),
            tool: None,
        }
        .to_der()
        .expect("header")
    }

    fn small() -> Argon2idParams {
        Argon2Profile::Owasp12Mib.params([1u8; 32])
    }

    #[test]
    fn secrets_and_keys_never_show_their_octets() {
        let s = format!("{:?}", hmac(HashAlgorithm::Sha2_256, b"k", &[b"d"]));
        assert_eq!(s, "Secret(32 octets)");
        assert_eq!(
            format!("{:?}", ContentKey::from_bytes([1; 32])),
            "ContentKey(..)"
        );
        let spec = PasswordSpec::new(b"pw", small());
        assert!(!format!("{spec:?}").contains("pw"));
    }

    #[test]
    fn hkdf_expand_stops_at_255_blocks() {
        let h = HashAlgorithm::Sha2_256;
        assert_eq!(
            hkdf_expand(h, &[0; 32], b"", 255 * 32)
                .expect("ok")
                .bytes()
                .len(),
            8160
        );
        assert!(matches!(
            hkdf_expand(h, &[0; 32], b"", 8161),
            Err(Error::Usage(_))
        ));
        for h in HashAlgorithm::ALL {
            let prk = hkdf_extract(h, b"salt", b"ikm");
            assert_eq!(prk.bytes().len(), h.output_len());
            let e = hkdf_expand(h, &prk.bytes()[1..], b"", 16).expect_err("short PRK");
            assert!(e.to_string().contains("at least as long"), "{e}");
        }
    }

    #[test]
    fn profiles_have_names_and_costs() {
        for p in Argon2Profile::ALL {
            assert_eq!(Argon2Profile::by_name(p.name()).expect("known"), p);
            p.params([0; 32]).check().expect("in range");
        }
        assert!(Argon2Profile::by_name("weak").is_err());
        assert_eq!(
            Argon2Profile::default().params([0; 32]),
            Argon2idParams::new([0; 32])
        );
    }

    #[test]
    fn argon2id_refuses_what_it_cant_take() {
        let mut p = small();
        p.memory_kib = u64::from(u32::MAX) + 1;
        assert!(matches!(argon2id(b"pw", &p), Err(Error::Usage(_))));
        let mut q = small();
        q.memory_kib = 8;
        q.parallelism = 1;
        q.iterations = 1;
        // Below the Argon2 crate's own minimum of 8 KiB per lane times 8.
        q.parallelism = 2;
        assert!(argon2id(b"pw", &q).is_err());
    }

    #[test]
    fn a_kek_of_the_wrong_length_wraps_nothing() {
        let short = Secret(Zeroizing::new(vec![0; 16]));
        assert!(wrap_key(&short, &ContentKey::from_bytes([1; 32])).is_err());
        assert!(unwrap_key(&short, &[0; 40]).is_none());
        let kek = Secret(Zeroizing::new(vec![0; 32]));
        assert!(unwrap_key(&kek, &[0; 40]).is_none(), "a failed check");
    }

    #[test]
    fn aeads_are_named_by_oid() {
        assert_eq!(
            Aead::from_oid(&Aead::Aes256GcmSiv.oid()).expect("ok"),
            Aead::Aes256GcmSiv
        );
        for (oid, name) in [
            (ID_AES256_GCM, "AES-256-GCM"),
            (ID_CHACHA20_POLY1305, "ChaCha20"),
        ] {
            let e = Aead::from_oid(&oid).expect_err("not yet");
            assert!(e.to_string().contains(name), "{e}");
        }
    }

    #[test]
    fn limits_name_the_setting_and_add_up_the_budget() {
        let l = PasswordLimits::default();
        let mut spent = 0;
        l.check(&small(), &mut spent).expect("small");
        assert_eq!(spent, 12_288 * 3);
        let tight = PasswordLimits {
            budget_kib_iterations: 12_288 * 5,
            ..l
        };
        let mut spent = 0;
        tight.check(&small(), &mut spent).expect("first");
        let e = tight.check(&small(), &mut spent).expect_err("second");
        assert!(e.to_string().contains("argon2-budget"), "{e}");
    }

    #[test]
    fn an_epoch_with_another_hash_names_it_and_opens() {
        let h = header(HashAlgorithm::Sha2_256);
        let ctx = EpochContext {
            header: &h,
            epoch: 4,
            aead: Aead::Aes256GcmSiv,
            hash: HashAlgorithm::Sha3_512,
        };
        let ck = ContentKey::from_bytes([9; 32]);
        let epoch = make_epoch(
            &ctx,
            &ck,
            &[PasswordSpec::new(b"pw", small())],
            &PasswordLimits::default(),
        )
        .expect("epoch");
        assert_eq!(epoch.hash, Some(HashAlgorithm::Sha3_512.identifier()));
        let (back, keys) = open_epoch(&h, &epoch, b"pw", &mut PasswordBudget::default())
            .expect("opens")
            .expect("a slot");
        assert_eq!(back.bytes(), ck.bytes());
        assert_eq!(keys.index_key.bytes().len(), 64);
        // Same hash as the header: left out.
        let same = EpochContext {
            hash: HashAlgorithm::Sha2_256,
            ..ctx
        };
        let plain = make_epoch(
            &same,
            &ck,
            &[PasswordSpec::new(b"pw", small())],
            &PasswordLimits::default(),
        )
        .expect("epoch");
        assert_eq!(plain.hash, None);
        // Spelling out the header's own hash is refused.
        let redundant = KeyEpoch {
            hash: Some(HashAlgorithm::Sha2_256.identifier()),
            ..plain
        };
        let e = open_epoch(&h, &redundant, b"pw", &mut PasswordBudget::default())
            .expect_err("redundant");
        assert!(e.to_string().contains("header's own hash"), "{e}");
    }

    #[test]
    fn an_epoch_takes_1_to_16_passwords() {
        let h = header(HashAlgorithm::Sha2_256);
        let ctx = EpochContext {
            header: &h,
            epoch: 0,
            aead: Aead::Aes256GcmSiv,
            hash: HashAlgorithm::Sha2_256,
        };
        let ck = ContentKey::from_bytes([9; 32]);
        let mut tiny = small();
        tiny.memory_kib = 8;
        tiny.iterations = 1;
        let many: Vec<PasswordSpec> = (0..17)
            .map(|_| PasswordSpec::new(b"pw", tiny.clone()))
            .collect();
        for (specs, says) in [
            (&many[..0], "at least one password"),
            (&many[..], "at most 16 passwords"),
        ] {
            let e = make_epoch(&ctx, &ck, specs, &PasswordLimits::default()).expect_err("count");
            assert!(e.to_string().contains(says), "{e}");
        }
    }

    #[test]
    fn an_epoch_its_reader_would_refuse_is_not_written() {
        let h = header(HashAlgorithm::Sha2_256);
        let ctx = EpochContext {
            header: &h,
            epoch: 0,
            aead: Aead::Aes256GcmSiv,
            hash: HashAlgorithm::Sha2_256,
        };
        let ck = ContentKey::from_bytes([9; 32]);
        let limits = PasswordLimits {
            budget_kib_iterations: 12_288 * 5,
            ..PasswordLimits::default()
        };
        let two = [
            PasswordSpec::new(b"a", small()),
            PasswordSpec::new(b"b", small()),
        ];
        let e = make_epoch(&ctx, &ck, &two, &limits).expect_err("over budget");
        assert!(e.to_string().contains("argon2-budget"), "{e}");
    }

    #[test]
    fn the_budget_is_kept_across_epochs() {
        let h = header(HashAlgorithm::Sha2_256);
        let ctx = EpochContext {
            header: &h,
            epoch: 0,
            aead: Aead::Aes256GcmSiv,
            hash: HashAlgorithm::Sha2_256,
        };
        let ck = ContentKey::from_bytes([9; 32]);
        let epoch = make_epoch(
            &ctx,
            &ck,
            &[PasswordSpec::new(b"pw", small())],
            &PasswordLimits::default(),
        )
        .expect("epoch");
        let limits = PasswordLimits {
            budget_kib_iterations: 12_288 * 5,
            ..PasswordLimits::default()
        };
        let mut budget = PasswordBudget::new(limits);
        open_epoch(&h, &epoch, b"pw", &mut budget)
            .expect("first")
            .expect("opens");
        assert_eq!(budget.spent(), 12_288 * 3);
        assert_eq!(budget.limits(), &limits);
        let e = open_epoch(&h, &epoch, b"pw", &mut budget).expect_err("second");
        assert!(e.to_string().contains("argon2-budget"), "{e}");
    }

    #[test]
    fn a_chosen_slot_is_the_only_one_tried_and_charged() {
        let h = header(HashAlgorithm::Sha2_256);
        let ctx = EpochContext {
            header: &h,
            epoch: 0,
            aead: Aead::Aes256GcmSiv,
            hash: HashAlgorithm::Sha2_256,
        };
        let ck = ContentKey::from_bytes([9; 32]);
        let mut epoch = make_epoch(
            &ctx,
            &ck,
            &[
                PasswordSpec::new(b"one", small()),
                PasswordSpec::new(b"two", small()),
            ],
            &PasswordLimits::default(),
        )
        .expect("epoch");
        let mut budget = PasswordBudget::default();
        let opened = open_epoch_with(&h, &epoch, &[b"two"], Some(2), &mut budget).expect("slot 2");
        assert!(opened.is_some());
        assert_eq!(budget.spent(), 12_288 * 3);
        let mut budget = PasswordBudget::default();
        assert!(
            open_epoch_with(&h, &epoch, &[b"two"], Some(1), &mut budget)
                .expect("slot 1")
                .is_none()
        );
        for n in [0, 3] {
            let e = open_epoch_with(
                &h,
                &epoch,
                &[b"two"],
                Some(n),
                &mut PasswordBudget::default(),
            )
            .expect_err("no such slot");
            assert!(e.to_string().contains("the archive has 2 slots"), "{e}");
        }
        let costs = slot_costs(&epoch, None).expect("costs");
        assert_eq!(costs.iter().map(|c| c.slot).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(costs[0].params, small_with(&epoch, 0));
        assert_eq!(slot_costs(&epoch, Some(2)).expect("one").len(), 1);
        // A chosen slot that isn't a password slot this version can try.
        epoch.slots[0] = KeySlot::Recipient(Any::from(der::asn1::Null));
        let e = slot_costs(&epoch, Some(1)).expect_err("recipient");
        assert!(
            e.to_string()
                .contains("isn't a password or master key slot"),
            "{e}"
        );
    }

    #[test]
    fn key_specs_hold_their_ranges_and_hide_their_keys() {
        for n in [31, 65] {
            let e = KeySpec::new(&vec![1; n], None).expect_err("length");
            assert!(e.to_string().contains("32 to 64 octets"), "{e}");
        }
        for l in [0, 65] {
            let e = KeySpec::new(&[1; 32], Some(&vec![b'a'; l])).expect_err("label");
            assert!(e.to_string().contains("1 to 64 octets"), "{e}");
        }
        let k = KeySpec::new(&[0xab; 64], Some(b"backup")).expect("key");
        assert_eq!(k.label(), Some(&b"backup"[..]));
        let shown = format!("{k:?}");
        assert!(
            shown.contains("backup") && !shown.contains("171"),
            "{shown}"
        );
        assert_eq!(k, k.clone());
        assert_ne!(k, KeySpec::new(&[0xab; 64], None).expect("key"));
        assert_ne!(k, KeySpec::new(&[0xac; 64], Some(b"backup")).expect("key"));
        let d = Decryption {
            keys: vec![k.clone()],
            ..Decryption::default()
        };
        assert!(format!("{d:?}").contains("backup"));
        let enc = Encryption::with_keys(vec![k.clone()]);
        enc.check().expect("a key alone");
        assert_eq!(enc.decryption().keys, vec![k.clone()]);
        let many = Encryption::with_keys(vec![k; MAX_KEY_SLOTS + 1]);
        assert!(
            many.check()
                .expect_err("17")
                .to_string()
                .contains("at most 16 master keys")
        );
        let none = Encryption::with_keys(Vec::new());
        assert!(
            none.check()
                .expect_err("none")
                .to_string()
                .contains("at least one")
        );
    }

    fn key_epoch(passwords: &[PasswordSpec], keys: &[KeySpec]) -> (Vec<u8>, KeyEpoch) {
        let h = header(HashAlgorithm::Sha2_256);
        let ctx = EpochContext {
            header: &h,
            epoch: 0,
            aead: Aead::Aes256GcmSiv,
            hash: HashAlgorithm::Sha2_256,
        };
        let ck = ContentKey::from_bytes([9; 32]);
        let epoch =
            make_epoch_with(&ctx, &ck, passwords, keys, &PasswordLimits::default()).expect("epoch");
        (h, epoch)
    }

    fn opens(h: &[u8], epoch: &KeyEpoch, keys: &[KeySpec], chosen: Option<usize>) -> bool {
        open_epoch_keyed(
            h,
            epoch,
            (&[], keys),
            chosen,
            &mut PasswordBudget::default(),
        )
        .expect("open")
        .is_some()
    }

    #[test]
    fn master_keys_open_their_slots_by_label() {
        let a = KeySpec::new(&[1; 32], Some(b"a")).expect("key");
        let b = KeySpec::new(&[2; 48], None).expect("key");
        let (h, epoch) = key_epoch(&[], &[a.clone(), b.clone()]);
        assert!(opens(&h, &epoch, std::slice::from_ref(&a), None));
        assert!(opens(&h, &epoch, std::slice::from_ref(&b), None));
        // The right key under another label, or a label no slot has, is
        // never tried; a key with no label tries every key slot.
        let a_other = KeySpec::new(&[1; 32], Some(b"b")).expect("key");
        assert!(!opens(&h, &epoch, &[a_other], None));
        let a_bare = KeySpec::new(&[1; 32], None).expect("key");
        assert!(opens(&h, &epoch, std::slice::from_ref(&a_bare), None));
        let b_labelled = KeySpec::new(&[2; 48], Some(b"a")).expect("key");
        assert!(!opens(&h, &epoch, &[b_labelled], None));
        // A chosen slot tries that slot alone.
        assert!(opens(&h, &epoch, std::slice::from_ref(&a_bare), Some(1)));
        assert!(!opens(&h, &epoch, &[a_bare], Some(2)));
        assert!(opens(&h, &epoch, std::slice::from_ref(&b), Some(2)));
        // A wrong key opens nothing; key slots cost nothing.
        let wrong = KeySpec::new(&[3; 32], None).expect("key");
        let mut budget = PasswordBudget::default();
        let opened =
            open_epoch_keyed(&h, &epoch, (&[], &[wrong]), None, &mut budget).expect("open");
        assert!(opened.is_none());
        assert_eq!(budget.spent(), 0);
        // Their costs list no slot to charge.
        assert!(slot_costs(&epoch, None).expect("costs").is_empty());
    }

    #[test]
    fn a_key_skips_password_slots_past_the_limits() {
        let k = KeySpec::new(&[7; 32], None).expect("key");
        let (h, epoch) = key_epoch(
            &[PasswordSpec::new(b"pw", small())],
            std::slice::from_ref(&k),
        );
        let tight = PasswordLimits {
            budget_kib_iterations: 1024,
            ..PasswordLimits::default()
        };
        let mut budget = PasswordBudget::new(tight);
        assert!(
            open_epoch_keyed(
                &h,
                &epoch,
                (&[], std::slice::from_ref(&k)),
                None,
                &mut budget
            )
            .expect("a key alone")
            .is_some()
        );
        assert_eq!(budget.spent(), 0);
        // With a password beside it, the key still goes first, before any
        // password slot is charged.
        let mut budget = PasswordBudget::new(tight);
        assert!(
            open_epoch_keyed(
                &h,
                &epoch,
                (&[b"no"], std::slice::from_ref(&k)),
                None,
                &mut budget
            )
            .expect("key first")
            .is_some()
        );
        assert_eq!(budget.spent(), 0);
        // A wrong key with a password: the password slots are charged then.
        let wrong = KeySpec::new(&[8; 32], None).expect("key");
        let mut budget = PasswordBudget::new(tight);
        let e = open_epoch_keyed(
            &h,
            &epoch,
            (&[b"pw"], std::slice::from_ref(&wrong)),
            None,
            &mut budget,
        )
        .expect_err("over budget");
        assert!(matches!(e, Error::Limit(_)), "{e}");
        let mut budget = PasswordBudget::default();
        assert!(
            open_epoch_keyed(&h, &epoch, (&[b"pw"], &[wrong]), None, &mut budget)
                .expect("password")
                .is_some()
        );
        assert_eq!(budget.spent(), 12_288 * 3, "one charge per password slot");
        // The password still opens it alone.
        assert!(
            open_epoch(&h, &epoch, b"pw", &mut PasswordBudget::default())
                .expect("password")
                .is_some()
        );
    }

    #[test]
    fn key_slots_are_held_to_their_lengths() {
        let k = KeySpec::new(&[7; 32], None).expect("key");
        let (h, epoch) = key_epoch(&[], std::slice::from_ref(&k));
        type Change = fn(&mut SymmetricSlot);
        let cases: [(Change, &str); 6] = [
            (
                |s| s.wrapped_key = OctetString::new([0; 39]).expect("o"),
                "wrapped key",
            ),
            (
                |s| s.wrapped_key = OctetString::new([0; 41]).expect("o"),
                "wrapped key",
            ),
            (
                |s| s.kek_salt = OctetString::new([0; 31]).expect("o"),
                "KEK salt",
            ),
            (
                |s| s.kek_salt = OctetString::new([0; 33]).expect("o"),
                "KEK salt",
            ),
            (
                |s| s.label = Some(OctetString::new([]).expect("o")),
                "label",
            ),
            (
                |s| s.label = Some(OctetString::new([b'a'; 65]).expect("o")),
                "label",
            ),
        ];
        for (change, want) in cases {
            let mut e = epoch.clone();
            let KeySlot::Key(s) = &mut e.slots[0] else {
                unreachable!("a key slot")
            };
            change(s);
            let err = open_epoch_keyed(
                &h,
                &e,
                (&[], std::slice::from_ref(&k)),
                None,
                &mut PasswordBudget::default(),
            )
            .expect_err(want);
            assert!(
                matches!(err, Error::Format(ref m) if m.contains(want)),
                "{err}"
            );
        }
        // Beside a recipient slot this version can't use, a key slot still
        // opens; recipient slots alone are unsupported.
        let mut mixed = epoch.clone();
        mixed
            .slots
            .insert(0, KeySlot::Recipient(Any::from(der::asn1::Null)));
        assert!(opens(&h, &mixed, std::slice::from_ref(&k), None));
        let e = open_epoch_keyed(
            &h,
            &mixed,
            (&[], &[k]),
            Some(1),
            &mut PasswordBudget::default(),
        )
        .expect_err("recipient chosen");
        assert!(
            e.to_string()
                .contains("isn't a password or master key slot"),
            "{e}"
        );
    }

    #[test]
    fn a_reader_hears_which_kind_of_slot_an_archive_takes() {
        let k = KeySpec::new(&[7; 32], None).expect("key");
        let (h, keyed) = key_epoch(&[], std::slice::from_ref(&k));
        let (_, mixed) = key_epoch(
            &[PasswordSpec::new(b"pw", small())],
            std::slice::from_ref(&k),
        );
        let pw_only = |e: &KeyEpoch, chosen| {
            open_epoch_keyed(
                &h,
                e,
                (&[b"pw"], &[]),
                chosen,
                &mut PasswordBudget::default(),
            )
        };
        let key_only = |e: &KeyEpoch, chosen| {
            open_epoch_keyed(
                &h,
                e,
                (&[], std::slice::from_ref(&k)),
                chosen,
                &mut PasswordBudget::default(),
            )
        };
        let says = |r: Result<Option<(ContentKey, EpochKeys)>>, want: &str| {
            let e = r.expect_err(want);
            assert!(e.to_string().contains(want), "{e}");
        };
        says(pw_only(&keyed, None), "opens only with a master key");
        says(
            pw_only(&mixed, Some(2)),
            "slot 2 is a master key slot, and no key was given",
        );
        says(
            key_only(&mixed, Some(1)),
            "slot 1 is a password slot, and no password was given",
        );
        let (_, passwords) = key_epoch(&[PasswordSpec::new(b"pw", small())], &[]);
        says(key_only(&passwords, None), "opens only with a password");
        // A password slot this version passes over says why, beside a key
        // slot no key opened.
        let mut other = mixed.clone();
        let KeySlot::Password(p) = &mut other.slots[0] else {
            unreachable!("a password slot")
        };
        p.kdf.algorithm = records::ID_PBKDF2;
        says(pw_only(&other, None), "PBKDF2");
        let wrong = KeySpec::new(&[8; 32], None).expect("key");
        says(
            open_epoch_keyed(
                &h,
                &other,
                (&[b"pw"], &[wrong]),
                None,
                &mut PasswordBudget::default(),
            ),
            "PBKDF2",
        );
        // With only keys, a password slot passed over adds nothing.
        assert!(
            open_epoch_keyed(
                &h,
                &other,
                (&[], &[KeySpec::new(&[8; 32], None).expect("key")]),
                None,
                &mut PasswordBudget::default()
            )
            .expect("keys only")
            .is_none()
        );
        // A reader takes at most 16 keys.
        says(
            open_epoch_keyed(
                &h,
                &keyed,
                (&[], &vec![k.clone(); MAX_KEY_SLOTS + 1]),
                None,
                &mut PasswordBudget::default(),
            ),
            "at most 16 master keys",
        );
        // A chosen key slot lists no cost.
        assert!(slot_costs(&mixed, Some(2)).expect("costs").is_empty());
    }

    fn small_with(epoch: &KeyEpoch, i: usize) -> Argon2idParams {
        let KeySlot::Password(p) = &epoch.slots[i] else {
            unreachable!("a password slot")
        };
        Argon2idParams::from_identifier(&p.kdf).expect("params")
    }

    #[test]
    fn password_limits_have_ranges() {
        let d = PasswordLimits::default();
        assert_eq!(PasswordLimits::from_values(d.values()), d);
        d.check_range().expect("defaults");
        let low = PasswordLimits {
            max_memory_kib: 1024,
            ..d
        };
        let e = low.check_range().expect_err("low").to_string();
        assert!(
            e.contains("argon2-max-memory") && e.contains("floor"),
            "{e}"
        );
        let high = PasswordLimits {
            max_parallelism: 256,
            ..d
        };
        let e = high.check_range().expect_err("high").to_string();
        assert!(
            e.contains("argon2-max-parallelism") && e.contains("ceiling"),
            "{e}"
        );
    }

    #[test]
    fn a_slot_with_an_unsupported_kdf_is_passed_over() {
        let h = header(HashAlgorithm::Sha2_256);
        let ctx = EpochContext {
            header: &h,
            epoch: 0,
            aead: Aead::Aes256GcmSiv,
            hash: HashAlgorithm::Sha2_256,
        };
        let ck = ContentKey::from_bytes([9; 32]);
        let mut epoch = make_epoch(
            &ctx,
            &ck,
            &[PasswordSpec::new(b"pw", small())],
            &PasswordLimits::default(),
        )
        .expect("epoch");
        let KeySlot::Password(mut other) = epoch.slots[0].clone() else {
            unreachable!("a password slot")
        };
        other.kdf.algorithm = records::ID_PBKDF2;
        epoch.slots = vec![KeySlot::Password(other)];
        let e =
            open_epoch(&h, &epoch, b"pw", &mut PasswordBudget::default()).expect_err("only PBKDF2");
        assert!(e.to_string().contains("PBKDF2"), "{e}");
        let e = slot_costs(&epoch, Some(1)).expect_err("PBKDF2 chosen");
        assert!(
            e.to_string()
                .contains("isn't a password or master key slot"),
            "{e}"
        );
    }

    #[test]
    fn an_epoch_of_recipient_slots_needs_a_key() {
        let h = header(HashAlgorithm::Sha2_256);
        let ctx = EpochContext {
            header: &h,
            epoch: 0,
            aead: Aead::Aes256GcmSiv,
            hash: HashAlgorithm::Sha2_256,
        };
        let ck = ContentKey::from_bytes([9; 32]);
        let mut epoch = make_epoch(
            &ctx,
            &ck,
            &[PasswordSpec::new(b"pw", small())],
            &PasswordLimits::default(),
        )
        .expect("epoch");
        epoch.slots = vec![KeySlot::Recipient(Any::from(der::asn1::Null))];
        let e = open_epoch(&h, &epoch, b"pw", &mut PasswordBudget::default()).expect_err("no slot");
        assert!(e.to_string().contains("only with a recipient's key"), "{e}");
    }

    #[test]
    fn a_slot_out_of_range_is_refused_before_its_kdf_runs() {
        let h = header(HashAlgorithm::Sha2_256);
        let ctx = EpochContext {
            header: &h,
            epoch: 0,
            aead: Aead::Aes256GcmSiv,
            hash: HashAlgorithm::Sha2_256,
        };
        let ck = ContentKey::from_bytes([9; 32]);
        let mut epoch = make_epoch(
            &ctx,
            &ck,
            &[PasswordSpec::new(b"pw", small())],
            &PasswordLimits::default(),
        )
        .expect("epoch");
        let good = PasswordSlot {
            kdf: small().identifier(),
            kek_salt: OctetString::new([1u8; 32]).expect("salt"),
            wrapped_key: OctetString::new([2u8; 40]).expect("wrapped"),
        };
        for (slot, want) in [
            (
                PasswordSlot {
                    kek_salt: OctetString::new([1u8; 31]).expect("salt"),
                    ..good.clone()
                },
                "KEK salt",
            ),
            (
                PasswordSlot {
                    wrapped_key: OctetString::new([2u8; 39]).expect("wrapped"),
                    ..good
                },
                "wrapped key",
            ),
        ] {
            epoch.slots = vec![KeySlot::Password(slot)];
            let e = open_epoch(&h, &epoch, b"pw", &mut PasswordBudget::default()).expect_err("bad");
            assert!(e.to_string().contains(want), "{e}");
        }
        let short = KeyEpoch {
            ck_salt: OctetString::new([0u8; 8]).expect("salt"),
            ..epoch
        };
        assert!(epoch_keys_for(&ctx, &short, &ck).is_err());
    }

    #[test]
    fn segment_counts_follow_the_framing() {
        assert_eq!(segment_count(16, 4096).expect("empty"), 1);
        assert_eq!(segment_count(4112, 4096).expect("one full"), 1);
        assert_eq!(segment_count(4129, 4096).expect("one and one"), 2);
        for bad in [0, 15, 4112 + 16, 4112 + 3] {
            assert!(segment_count(bad, 4096).is_err(), "{bad}");
        }
        assert!(segment_count(16, 100).is_err());
        assert_eq!(sealed_len(0, 4096), Some(16));
        assert_eq!(sealed_len(0, 100), None);
        assert_eq!(sealed_len(u64::MAX, SEGMENT_MAX), None);
        assert_eq!(
            sealed_len(MAX_SEGMENTS * 4096, 4096),
            Some(MAX_SEGMENTS * 4112)
        );
        assert_eq!(sealed_len(MAX_SEGMENTS * 4096 + 1, 4096), None);
    }

    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("full"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_writer_that_failed_refuses_to_go_on() {
        let key = RecordKey::from_parts([1; 32], [2; 7]);
        let mut sink = Broken;
        let mut w = SealWriter::new(&mut sink, Aead::Aes256GcmSiv, &key, b"a", 4096).expect("w");
        std::io::Write::write_all(&mut w, &[0; 4096]).expect("buffered");
        let e = std::io::Write::write(&mut w, &[0]).expect_err("sink");
        assert_eq!(e.to_string(), "full");
        let e = std::io::Write::write(&mut w, &[0]).expect_err("poisoned");
        assert!(e.to_string().contains("earlier error"), "{e}");
        let e = w.finish().expect_err("poisoned");
        assert!(e.to_string().contains("earlier error"), "{e}");
    }

    #[test]
    fn a_reader_that_failed_refuses_to_go_on() {
        let key = RecordKey::from_parts([1; 32], [2; 7]);
        let mut sealed = Vec::new();
        let mut w = SealWriter::new(&mut sealed, Aead::Aes256GcmSiv, &key, b"a", 4096).expect("w");
        std::io::Write::write_all(&mut w, &[7; 9000]).expect("write");
        w.finish().expect("finish");
        sealed[5000] ^= 1;
        let len = sealed.len() as u64;
        let mut src = std::io::Cursor::new(sealed);
        let mut r =
            OpenReader::new(&mut src, Aead::Aes256GcmSiv, &key, b"a", 4096, len).expect("r");
        let mut buf = [0u8; 4096];
        std::io::Read::read_exact(&mut r, &mut buf).expect("first segment");
        let e = std::io::Read::read(&mut r, &mut buf).expect_err("second");
        assert!(e.to_string().contains("failed its check"), "{e}");
        // Every later read says the first error again, and releases
        // nothing.
        let e = std::io::Read::read(&mut r, &mut buf).expect_err("poisoned");
        assert!(e.to_string().contains("segment 1 failed its check"), "{e}");
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_writer_takes_its_input_in_any_pieces() {
        let key = RecordKey::from_parts([1; 32], [2; 7]);
        let data: Vec<u8> = (0..9000u32).map(|i| i as u8).collect();
        let whole = {
            let mut out = Vec::new();
            let mut w = SealWriter::new(&mut out, Aead::Aes256GcmSiv, &key, b"a", 4096).expect("w");
            std::io::Write::write_all(&mut w, &data).expect("write");
            std::io::Write::flush(&mut w).expect("flush");
            w.finish().expect("finish");
            out
        };
        let mut out = Vec::new();
        let mut w = SealWriter::new(&mut out, Aead::Aes256GcmSiv, &key, b"a", 4096).expect("w");
        for piece in data.chunks(7) {
            std::io::Write::write_all(&mut w, piece).expect("write");
        }
        assert_eq!(std::io::Write::write(&mut w, &[]).expect("nothing"), 0);
        w.finish().expect("finish");
        assert_eq!(out, whole);
        let mut src = std::io::Cursor::new(&out[..]);
        let mut r = OpenReader::new(
            &mut src,
            Aead::Aes256GcmSiv,
            &key,
            b"a",
            4096,
            out.len() as u64,
        )
        .expect("reader");
        let mut back = Vec::new();
        std::io::Read::read_to_end(&mut r, &mut back).expect("read");
        assert_eq!(back, data);
        // A source shorter than the length it was opened with.
        let mut short = std::io::Cursor::new(&out[..100]);
        let mut r = OpenReader::new(
            &mut short,
            Aead::Aes256GcmSiv,
            &key,
            b"a",
            4096,
            out.len() as u64,
        )
        .expect("reader");
        assert!(std::io::Read::read_to_end(&mut r, &mut Vec::new()).is_err());
    }

    #[test]
    fn password_specs_compare_their_passwords_and_costs() {
        let a = PasswordSpec::with_profile(b"a", Argon2Profile::Owasp12Mib).expect("a");
        assert_eq!(a, a.clone());
        let b = PasswordSpec::new(b"b", a.params().clone());
        assert_ne!(a, b);
        let fresh = a.fresh().expect("fresh");
        assert_ne!(a, fresh, "a fresh spec has a new salt");
        assert!(!format!("{:?}", Decryption::new(&[b"secret"])).contains("secret"));
    }
}
