//! The ASN.1 types for password encryption (see "Encryption" and the ASN.1
//! module in `docs/design.md`). Re-exported from [`crate::format`].
//!
//! Recipient slots are not in the code yet: a [`KeySlot::Recipient`] is kept
//! as it was read, so a reader can skip it and a later version can add it
//! without changing the format.

use der::asn1::ContextSpecific;
use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{
    Decode, DecodeValue, Encode, EncodeValue, FixedTag, Header, Length, Reader, Sequence, Tag,
    Writer,
};
use lysis_der::{choice_number, decode_explicit, explicit, non_default, read_default};

use crate::format::{AlgorithmIdentifier, CodecInfo, Digest, ID_VLINDER_ARGON2ID};

/// `id-aes256-wrap` (RFC 3394, RFC 3565): how every slot wraps the content
/// key. Its parameters are absent.
pub const ID_AES256_WRAP: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.45");
/// `id-aes256-GCM`: named by the format, not supported yet.
pub const ID_AES256_GCM: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.46");
/// `id-alg-AEADChaCha20Poly1305` (RFC 8103): named by the format, not
/// supported yet.
pub const ID_CHACHA20_POLY1305: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.3.18");
/// `id-PBKDF2` (RFC 8018): named by the format, not supported yet.
pub const ID_PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");

/// The Argon2id defaults: RFC 9106's first recommended option, Lysis's
/// default profile.
pub const ARGON2_DEFAULT_MEMORY_KIB: u64 = 1 << 21;
/// Default Argon2id iterations.
pub const ARGON2_DEFAULT_ITERATIONS: u64 = 1;
/// Default Argon2id lanes.
pub const ARGON2_DEFAULT_PARALLELISM: u64 = 4;
/// Argon2 version 1.3, the only one Lysis writes or reads.
pub const ARGON2_VERSION: u64 = 0x13;
/// The default segment size of a sealed record: 1 MiB of plaintext.
pub const SEGMENT_DEFAULT: u64 = 1 << 20;

fn octets(bytes: &[u8]) -> OctetString {
    OctetString::new(bytes).expect("a short value fits an OCTET STRING")
}

/// `Argon2idParams`: the salt, and the costs where they differ from the
/// defaults.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Argon2idParams {
    /// 32 random octets.
    pub salt: OctetString,
    /// Memory, in KiB.
    pub memory_kib: u64,
    /// Passes over the memory.
    pub iterations: u64,
    /// Lanes.
    pub parallelism: u64,
    /// Argon2's version: 0x13.
    pub version: u64,
}

impl Argon2idParams {
    /// The defaults, with `salt`.
    #[must_use]
    pub fn new(salt: [u8; 32]) -> Self {
        Self {
            salt: octets(&salt),
            memory_kib: ARGON2_DEFAULT_MEMORY_KIB,
            iterations: ARGON2_DEFAULT_ITERATIONS,
            parallelism: ARGON2_DEFAULT_PARALLELISM,
            version: ARGON2_VERSION,
        }
    }

    /// As a slot's `kdf`: `id-vlinder-argon2id` with these parameters.
    ///
    /// # Panics
    /// Never: the parameters always encode.
    #[must_use]
    pub fn identifier(&self) -> AlgorithmIdentifier {
        let der = self.to_der().expect("Argon2id parameters encode");
        AlgorithmIdentifier {
            algorithm: ID_VLINDER_ARGON2ID,
            parameters: Some(Any::from_der(&der).expect("they decode as ANY")),
        }
    }

    /// The parameters of a slot's `kdf`.
    ///
    /// # Errors
    /// `Unsupported` for PBKDF2 or another KDF, `Format` for Argon2id with
    /// parameters that don't decode or break the format's ranges.
    pub fn from_identifier(kdf: &AlgorithmIdentifier) -> crate::Result<Self> {
        if kdf.algorithm == ID_PBKDF2 {
            return Err(crate::Error::Unsupported(
                "PBKDF2 password slots aren't supported yet".into(),
            ));
        }
        if kdf.algorithm != ID_VLINDER_ARGON2ID {
            return Err(crate::Error::Unsupported(format!(
                "a password slot's KDF {}",
                kdf.algorithm
            )));
        }
        let any = kdf
            .parameters
            .as_ref()
            .ok_or_else(|| crate::Error::Format("an Argon2id slot has no parameters".into()))?;
        let params = Self::from_der(&any.to_der()?)?;
        params.check()?;
        Ok(params)
    }

    /// Check the format's ranges: a 32-octet salt, at least 8 KiB of
    /// memory and 8 KiB per lane, at least one pass, 1 to 2^24 - 1 lanes and
    /// version 0x13.
    ///
    /// # Errors
    /// `Format` naming the first value out of range.
    pub fn check(&self) -> crate::Result<()> {
        let bad = |m: &str| Err(crate::Error::Format(format!("an Argon2id slot's {m}")));
        if self.salt.as_bytes().len() != 32 {
            return bad("salt must be 32 octets");
        }
        if !(1..=16_777_215).contains(&self.parallelism) {
            return bad("parallelism must be 1 to 16777215");
        }
        if self.memory_kib < 8 * self.parallelism {
            return bad("memory must be at least 8 KiB per lane");
        }
        if self.iterations < 1 {
            return bad("iterations must be at least 1");
        }
        if self.version != ARGON2_VERSION {
            return bad("version must be 0x13");
        }
        Ok(())
    }

    fn fields(&self) -> [Option<ContextSpecific<u64>>; 4] {
        [
            non_default(0, self.memory_kib, ARGON2_DEFAULT_MEMORY_KIB),
            non_default(1, self.iterations, ARGON2_DEFAULT_ITERATIONS),
            non_default(2, self.parallelism, ARGON2_DEFAULT_PARALLELISM),
            non_default(3, self.version, ARGON2_VERSION),
        ]
    }
}

impl FixedTag for Argon2idParams {
    const TAG: Tag = Tag::Sequence;
}

impl EncodeValue for Argon2idParams {
    fn value_len(&self) -> der::Result<Length> {
        self.fields()
            .iter()
            .try_fold(self.salt.encoded_len()?, |n, f| n + f.encoded_len()?)
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        self.salt.encode(writer)?;
        self.fields().iter().try_for_each(|f| f.encode(writer))
    }
}

impl<'a> DecodeValue<'a> for Argon2idParams {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        Ok(Self {
            salt: OctetString::decode(reader)?,
            memory_kib: read_default(reader, 0, ARGON2_DEFAULT_MEMORY_KIB)?,
            iterations: read_default(reader, 1, ARGON2_DEFAULT_ITERATIONS)?,
            parallelism: read_default(reader, 2, ARGON2_DEFAULT_PARALLELISM)?,
            version: read_default(reader, 3, ARGON2_VERSION)?,
        })
    }
}

/// `PasswordSlot`: the KDF and its parameters, the HKDF salt that turns its
/// output into the KEK, and the content key wrapped under the KEK.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PasswordSlot {
    /// `id-vlinder-argon2id` with [`Argon2idParams`].
    pub kdf: AlgorithmIdentifier,
    /// 32 random octets: the HKDF-Extract salt for the KEK.
    pub kek_salt: OctetString,
    /// AES-256 Key Wrap of the content key: 40 octets.
    pub wrapped_key: OctetString,
}

/// `SymmetricSlot`: the content key wrapped under a KEK derived from a
/// master key the caller holds, with an optional label in the clear.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SymmetricSlot {
    /// 1 to 64 octets the caller chose, so a reader can pick its slot.
    #[asn1(context_specific = "0", optional = "true")]
    pub label: Option<OctetString>,
    /// 32 random octets: the HKDF-Extract salt for the KEK.
    pub kek_salt: OctetString,
    /// AES-256 Key Wrap of the content key: 40 octets.
    pub wrapped_key: OctetString,
}

/// `KeySlot`: who can open the content key. The module uses EXPLICIT tags,
/// so each choice is its value wrapped in `[n]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeySlot {
    /// A recipient slot, kept as it was read: this version can't open it.
    Recipient(Any),
    /// A password slot.
    Password(PasswordSlot),
    /// A master key slot.
    Key(SymmetricSlot),
}

impl Encode for KeySlot {
    fn encoded_len(&self) -> der::Result<Length> {
        match self {
            Self::Recipient(a) => explicit(0, a).encoded_len(),
            Self::Password(p) => explicit(1, p).encoded_len(),
            Self::Key(k) => explicit(2, k).encoded_len(),
        }
    }

    fn encode(&self, writer: &mut impl Writer) -> der::Result<()> {
        match self {
            Self::Recipient(a) => explicit(0, a).encode(writer),
            Self::Password(p) => explicit(1, p).encode(writer),
            Self::Key(k) => explicit(2, k).encode(writer),
        }
    }
}

impl<'a> Decode<'a> for KeySlot {
    type Error = der::Error;

    fn decode<R: Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        match choice_number(reader, &[0, 1, 2])? {
            0 => Ok(Self::Recipient(decode_explicit(reader)?)),
            1 => Ok(Self::Password(decode_explicit(reader)?)),
            _ => Ok(Self::Key(decode_explicit(reader)?)),
        }
    }
}

/// The most slots an epoch has.
pub const MAX_SLOTS: usize = 256;
/// The most password slots an epoch has.
pub const MAX_PASSWORD_SLOTS: usize = 16;
/// The most master key slots an epoch has.
pub const MAX_KEY_SLOTS: usize = 16;
/// The shortest and longest master key.
pub const MASTER_KEY_LEN: std::ops::RangeInclusive<usize> = 32..=64;
/// The shortest and longest master key slot label.
pub const LABEL_LEN: std::ops::RangeInclusive<usize> = 1..=64;

/// `KeyEpoch`: one content key and the slots that open it.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct KeyEpoch {
    /// The epoch's number.
    pub epoch: u64,
    /// The AEAD of the epoch's sealed records.
    pub aead: ObjectIdentifier,
    /// How every slot wraps the content key: `id-aes256-wrap`.
    pub key_wrap: AlgorithmIdentifier,
    /// The epoch's hash; absent means the header's.
    #[asn1(context_specific = "0", optional = "true")]
    pub hash: Option<AlgorithmIdentifier>,
    /// 32 random octets: PRK = HKDF-Extract(`ck_salt`, CK).
    pub ck_salt: OctetString,
    /// The CK commitment: 32 octets.
    pub ck_commitment: OctetString,
    /// 1 to 256 slots, at most 16 of them password slots and 16 of them
    /// master key slots.
    pub slots: Vec<KeySlot>,
}

impl KeyEpoch {
    /// Check what a reader checks before trying any slot: the AEAD, the key
    /// wrap, the salt and commitment lengths and the slot counts. The
    /// slots' own parameters are checked when they are tried.
    ///
    /// # Errors
    /// `Unsupported` for an AEAD other than AES-256-GCM-SIV, `Format` for
    /// anything else out of range.
    pub fn check(&self) -> crate::Result<()> {
        crate::crypt::Aead::from_oid(&self.aead)?;
        if self.key_wrap.algorithm != ID_AES256_WRAP || self.key_wrap.parameters.is_some() {
            return Err(crate::Error::Unsupported(format!(
                "a key wrap other than AES-256 Key Wrap ({})",
                self.key_wrap.algorithm
            )));
        }
        let bad = |m: &str| Err(crate::Error::Format(format!("a key epoch's {m}")));
        if self.ck_salt.as_bytes().len() != 32 {
            return bad("CK salt must be 32 octets");
        }
        if self.ck_commitment.as_bytes().len() != 32 {
            return bad("CK commitment must be 32 octets");
        }
        if !(1..=MAX_SLOTS).contains(&self.slots.len()) {
            return bad("slots must number 1 to 256");
        }
        let passwords = self
            .slots
            .iter()
            .filter(|s| matches!(s, KeySlot::Password(_)))
            .count();
        if passwords > MAX_PASSWORD_SLOTS {
            return bad("password slots must number at most 16");
        }
        let keys = self
            .slots
            .iter()
            .filter(|s| matches!(s, KeySlot::Key(_)))
            .count();
        if keys > MAX_KEY_SLOTS {
            return bad("master key slots must number at most 16");
        }
        Ok(())
    }
}

/// The key wrap every slot uses, as the epoch names it.
#[must_use]
pub fn aes256_wrap() -> AlgorithmIdentifier {
    AlgorithmIdentifier {
        algorithm: ID_AES256_WRAP,
        parameters: None,
    }
}

/// `Sealing`: how a blob's payload is sealed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sealing {
    /// The epoch whose keys seal it.
    pub epoch: u64,
    /// 32 random octets: with the blob master key, the record's key.
    pub salt: OctetString,
    /// Plaintext octets per segment.
    pub segment_size: u64,
}

impl FixedTag for Sealing {
    const TAG: Tag = Tag::Sequence;
}

impl EncodeValue for Sealing {
    fn value_len(&self) -> der::Result<Length> {
        self.epoch.encoded_len()?
            + self.salt.encoded_len()?
            + non_default(0, self.segment_size, SEGMENT_DEFAULT).encoded_len()?
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        self.epoch.encode(writer)?;
        self.salt.encode(writer)?;
        non_default(0, self.segment_size, SEGMENT_DEFAULT).encode(writer)
    }
}

impl<'a> DecodeValue<'a> for Sealing {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        Ok(Self {
            epoch: u64::decode(reader)?,
            salt: OctetString::decode(reader)?,
            segment_size: read_default(reader, 0, SEGMENT_DEFAULT)?,
        })
    }
}

/// `Sealed`: a sealed manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sealed {
    /// The epoch whose keys seal it.
    pub epoch: u64,
    /// The offset of the epoch's `KeyEpoch` record.
    pub key_epoch_offset: u64,
    /// 32 random octets: with the manifest master key, the record's key.
    pub salt: OctetString,
    /// Plaintext octets per segment.
    pub segment_size: u64,
    /// The offset of the manifest before this one, in the clear so a
    /// reader finds it, and its digest, before decrypting; the associated
    /// data binds both.
    pub previous_offset: Option<u64>,
    /// The STREAM segments, each with its tag.
    pub ciphertext: OctetString,
}

impl FixedTag for Sealed {
    const TAG: Tag = Tag::Sequence;
}

impl EncodeValue for Sealed {
    fn value_len(&self) -> der::Result<Length> {
        self.epoch.encoded_len()?
            + self.key_epoch_offset.encoded_len()?
            + self.salt.encoded_len()?
            + non_default(0, self.segment_size, SEGMENT_DEFAULT).encoded_len()?
            + self
                .previous_offset
                .as_ref()
                .map(|p| explicit(1, p))
                .encoded_len()?
            + self.ciphertext.encoded_len()?
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        self.epoch.encode(writer)?;
        self.key_epoch_offset.encode(writer)?;
        self.salt.encode(writer)?;
        non_default(0, self.segment_size, SEGMENT_DEFAULT).encode(writer)?;
        self.previous_offset
            .as_ref()
            .map(|p| explicit(1, p))
            .encode(writer)?;
        self.ciphertext.encode(writer)
    }
}

impl<'a> DecodeValue<'a> for Sealed {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        Ok(Self {
            epoch: u64::decode(reader)?,
            key_epoch_offset: u64::decode(reader)?,
            salt: OctetString::decode(reader)?,
            segment_size: read_default(reader, 0, SEGMENT_DEFAULT)?,
            previous_offset: reader.context_specific(der::TagNumber(1), der::TagMode::Explicit)?,
            ciphertext: OctetString::decode(reader)?,
        })
    }
}

/// The password part of a `KekContext`'s slot.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PasswordKekSlot {
    /// The slot's KDF, its salt included.
    pub kdf: AlgorithmIdentifier,
    /// The slot's KEK salt.
    pub kek_salt: OctetString,
}

/// The master key part of a `KekContext`'s slot.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct KeyKekSlot {
    /// The slot's label, if it has one.
    #[asn1(context_specific = "0", optional = "true")]
    pub label: Option<OctetString>,
    /// The slot's KEK salt.
    pub kek_salt: OctetString,
}

/// The slot part of a `KekContext`. Recipient slots come with the KEM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KekSlot {
    /// A password slot, under `[1] EXPLICIT`.
    Password(PasswordKekSlot),
    /// A master key slot, under `[2] EXPLICIT`.
    Key(KeyKekSlot),
}

impl Encode for KekSlot {
    fn encoded_len(&self) -> der::Result<Length> {
        match self {
            Self::Password(p) => explicit(1, p).encoded_len(),
            Self::Key(k) => explicit(2, k).encoded_len(),
        }
    }

    fn encode(&self, writer: &mut impl Writer) -> der::Result<()> {
        match self {
            Self::Password(p) => explicit(1, p).encode(writer),
            Self::Key(k) => explicit(2, k).encode(writer),
        }
    }
}

impl<'a> Decode<'a> for KekSlot {
    type Error = der::Error;

    fn decode<R: Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        if choice_number(reader, &[1, 2])? == 1 {
            Ok(Self::Password(decode_explicit(reader)?))
        } else {
            Ok(Self::Key(decode_explicit(reader)?))
        }
    }
}

/// `KekContext`, never stored: what a KEK is bound to.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct KekContext {
    /// The DER `ArchiveHeader`, exactly as encoded in the archive.
    pub header: Any,
    /// The epoch's number.
    pub epoch: u64,
    /// The epoch's AEAD.
    pub aead: ObjectIdentifier,
    /// The epoch's key wrap.
    pub key_wrap: AlgorithmIdentifier,
    /// The epoch's hash, always written out.
    pub hash: AlgorithmIdentifier,
    /// The slot's public parameters.
    pub slot: KekSlot,
}

/// `CommitmentContext`, never stored: what the CK commitment is bound to.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CommitmentContext {
    /// The DER `ArchiveHeader`, exactly as encoded in the archive.
    pub header: Any,
    /// The epoch's number.
    pub epoch: u64,
}

/// `BlobAad`, never stored: the associated data of a sealed blob.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct BlobAad {
    /// 1, the blob's record tag.
    pub record_type: u64,
    /// The digest of the DER `ArchiveHeader`.
    pub header_digest: Digest,
    /// The epoch's number.
    pub epoch: u64,
    /// The blob's key.
    pub key: Digest,
    /// The blob's codec.
    pub codec: CodecInfo,
    /// The blob's decoded size.
    pub decoded_size: u64,
    /// The segment size, always written out.
    pub segment_size: u64,
}

/// The previous manifest, in a `ManifestAad`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PreviousRecord {
    /// Its offset.
    pub offset: u64,
    /// The digest of the whole record.
    pub digest: Digest,
}

/// `ManifestAad`, never stored: the associated data of a sealed manifest.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct ManifestAad {
    /// 5, the sealed manifest's record tag.
    pub record_type: u64,
    /// The digest of the DER `ArchiveHeader`.
    pub header_digest: Digest,
    /// The offset of the epoch's `KeyEpoch` record.
    pub key_epoch_offset: u64,
    /// The digest of that record.
    pub key_epoch_digest: Digest,
    /// The epoch's number.
    pub epoch: u64,
    /// The segment size, always written out.
    pub segment_size: u64,
    /// This sealed manifest record's offset.
    pub offset: u64,
    /// The previous manifest, when there is one.
    #[asn1(context_specific = "0", optional = "true")]
    pub previous: Option<PreviousRecord>,
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::format::Codec;
    use crate::hash::HashAlgorithm;

    fn params() -> Argon2idParams {
        Argon2idParams::new([5u8; 32])
    }

    fn format_message(r: crate::Result<()>) -> String {
        match r {
            Err(crate::Error::Format(m)) => m,
            other => panic!("not a format error: {other:?}"),
        }
    }

    #[test]
    fn argon2_params_keep_the_format_ranges() {
        params().check().expect("the defaults");
        type Change = fn(&mut Argon2idParams);
        let cases: [(Change, &str); 5] = [
            (|p| p.salt = octets(&[1; 16]), "salt"),
            (|p| p.parallelism = 0, "parallelism"),
            (|p| p.memory_kib = 31, "per lane"),
            (|p| p.iterations = 0, "iterations"),
            (|p| p.version = 0x10, "version"),
        ];
        for (change, want) in cases {
            let mut p = params();
            change(&mut p);
            let m = format_message(p.check());
            assert!(m.contains(want), "{m}");
        }
    }

    #[test]
    fn argon2_defaults_are_left_out_and_refused_when_spelled_out() {
        let der = params().to_der().expect("der");
        assert_eq!(der.len(), 36, "only the salt");
        let mut p = params();
        p.memory_kib = 12_288;
        p.iterations = 3;
        p.parallelism = 1;
        p.version = 0x10;
        let back = Argon2idParams::from_der(&p.to_der().expect("der")).expect("decode");
        assert_eq!(back, p);
        // [0] INTEGER 2097152, the default, spelled out.
        let mut spelled = vec![0x30, 0x29, 0x04, 0x20];
        spelled.extend([5u8; 32]);
        spelled.extend([0xa0, 0x05, 0x02, 0x03, 0x20, 0x00, 0x00]);
        assert!(Argon2idParams::from_der(&spelled).is_err());
    }

    #[test]
    fn a_kdf_is_argon2id_with_parameters() {
        let id = params().identifier();
        assert_eq!(Argon2idParams::from_identifier(&id).expect("ok"), params());
        let none = AlgorithmIdentifier {
            parameters: None,
            ..id.clone()
        };
        assert!(matches!(
            Argon2idParams::from_identifier(&none),
            Err(crate::Error::Format(_))
        ));
        let other = AlgorithmIdentifier {
            algorithm: ObjectIdentifier::new_unwrap("1.2.3"),
            ..id.clone()
        };
        assert!(matches!(
            Argon2idParams::from_identifier(&other),
            Err(crate::Error::Unsupported(_))
        ));
        let mut bad = params();
        bad.iterations = 0;
        assert!(Argon2idParams::from_identifier(&bad.identifier()).is_err());
    }

    fn slot() -> KeySlot {
        KeySlot::Password(PasswordSlot {
            kdf: params().identifier(),
            kek_salt: octets(&[1; 32]),
            wrapped_key: octets(&[2; 40]),
        })
    }

    fn epoch() -> KeyEpoch {
        KeyEpoch {
            epoch: 0,
            aead: crate::format::ID_VLINDER_AES256_GCM_SIV,
            key_wrap: aes256_wrap(),
            hash: None,
            ck_salt: octets(&[3; 32]),
            ck_commitment: octets(&[4; 32]),
            slots: vec![slot()],
        }
    }

    #[test]
    fn an_epoch_checks_its_wrap_salts_and_slot_counts() {
        epoch().check().expect("valid");
        let wrap = KeyEpoch {
            key_wrap: AlgorithmIdentifier {
                algorithm: ObjectIdentifier::new_unwrap("1.2.3"),
                parameters: None,
            },
            ..epoch()
        };
        assert!(matches!(wrap.check(), Err(crate::Error::Unsupported(_))));
        let params_present = KeyEpoch {
            key_wrap: AlgorithmIdentifier {
                parameters: Some(Any::from(der::asn1::Null)),
                ..aes256_wrap()
            },
            ..epoch()
        };
        assert!(params_present.check().is_err());
        let salt = KeyEpoch {
            ck_salt: octets(&[3; 31]),
            ..epoch()
        };
        assert!(format_message(salt.check()).contains("CK salt"));
        let commitment = KeyEpoch {
            ck_commitment: octets(&[3; 33]),
            ..epoch()
        };
        assert!(format_message(commitment.check()).contains("commitment"));
        let many = KeyEpoch {
            slots: vec![slot(); 17],
            ..epoch()
        };
        assert!(format_message(many.check()).contains("at most 16"));
        let recipients = KeyEpoch {
            slots: vec![KeySlot::Recipient(Any::from(der::asn1::Null)); 257],
            ..epoch()
        };
        assert!(format_message(recipients.check()).contains("1 to 256"));
    }

    #[test]
    fn slots_round_trip_with_explicit_tags() {
        let recipient = KeySlot::Recipient(Any::from(der::asn1::Null));
        let e = KeyEpoch {
            slots: vec![slot(), recipient],
            hash: Some(HashAlgorithm::Sha3_256.identifier()),
            ..epoch()
        };
        let der = e.to_der().expect("der");
        assert_eq!(KeyEpoch::from_der(&der).expect("decode"), e);
        // [1] EXPLICIT: A1, then the slot's own SEQUENCE.
        let s = slot().to_der().expect("der");
        assert_eq!(&s[..2], &[0xa1, 0x81], "a long length follows the tag");
        assert_eq!(s[3], 0x30);
        // A primitive [1], or [2], is refused.
        let mut wrong = s.clone();
        wrong[0] = 0x81;
        assert!(KeySlot::from_der(&wrong).is_err());
        wrong[0] = 0xa2;
        assert!(KeySlot::from_der(&wrong).is_err());
    }

    fn key_slot(label: Option<&[u8]>) -> KeySlot {
        KeySlot::Key(SymmetricSlot {
            label: label.map(octets),
            kek_salt: octets(&[4; 32]),
            wrapped_key: octets(&[5; 40]),
        })
    }

    #[test]
    fn master_key_slots_round_trip_and_count() {
        let e = KeyEpoch {
            slots: vec![slot(), key_slot(None), key_slot(Some(b"backup"))],
            ..epoch()
        };
        let der = e.to_der().expect("der");
        assert_eq!(KeyEpoch::from_der(&der).expect("decode"), e);
        // [2] EXPLICIT, then the SEQUENCE; the label is [0] EXPLICIT.
        let s = key_slot(Some(b"b")).to_der().expect("der");
        assert_eq!((s[0], s[2]), (0xa2, 0x30));
        assert_eq!(&s[4..9], &[0xa0, 3, 0x04, 1, b'b']);
        let unlabelled = key_slot(None).to_der().expect("der");
        assert_eq!(unlabelled[4], 0x04, "no label: the salt comes first");
        // Sixteen key slots beside sixteen password slots, but no more.
        let full = KeyEpoch {
            slots: [vec![slot(); 16], vec![key_slot(None); 16]].concat(),
            ..epoch()
        };
        full.check().expect("16 of each");
        let many = KeyEpoch {
            slots: vec![key_slot(None); MAX_KEY_SLOTS + 1],
            ..epoch()
        };
        assert!(format_message(many.check()).contains("master key slots must number at most 16"));
        // The key arm of a KekContext round-trips, with and without a label.
        for label in [None, Some(octets(b"x"))] {
            let k = KekContext {
                header: Any::from(der::asn1::Null),
                epoch: 3,
                aead: crate::format::ID_VLINDER_AES256_GCM_SIV,
                key_wrap: aes256_wrap(),
                hash: HashAlgorithm::Sha2_256.identifier(),
                slot: KekSlot::Key(KeyKekSlot {
                    label,
                    kek_salt: octets(&[1; 32]),
                }),
            };
            let der = k.to_der().expect("der");
            assert_eq!(KekContext::from_der(&der).expect("decode"), k);
        }
    }

    #[test]
    fn sealing_and_sealed_leave_the_default_segment_out() {
        let s = Sealing {
            epoch: 2,
            salt: octets(&[6; 32]),
            segment_size: SEGMENT_DEFAULT,
        };
        let der = s.to_der().expect("der");
        assert_eq!(Sealing::from_der(&der).expect("decode"), s);
        let other = Sealing {
            segment_size: 4096,
            ..s.clone()
        };
        let der2 = other.to_der().expect("der");
        assert!(der2.len() > der.len());
        assert_eq!(Sealing::from_der(&der2).expect("decode"), other);
        let sealed = Sealed {
            epoch: 1,
            key_epoch_offset: 99,
            salt: octets(&[7; 32]),
            segment_size: 8192,
            previous_offset: None,
            ciphertext: octets(&[8; 20]),
        };
        let der3 = sealed.to_der().expect("der");
        assert_eq!(Sealed::from_der(&der3).expect("decode"), sealed);
        let after = Sealed {
            previous_offset: Some(1234),
            ..sealed.clone()
        };
        let der4 = after.to_der().expect("der");
        assert!(der4.len() > der3.len());
        assert_eq!(Sealed::from_der(&der4).expect("decode"), after);
        let default = Sealed {
            segment_size: SEGMENT_DEFAULT,
            ..sealed
        };
        assert_eq!(
            Sealed::from_der(&default.to_der().expect("der")).expect("decode"),
            default
        );
    }

    #[test]
    fn contexts_and_associated_data_encode() {
        let header = Any::from(der::asn1::Null);
        let k = KekContext {
            header: header.clone(),
            epoch: 0,
            aead: crate::format::ID_VLINDER_AES256_GCM_SIV,
            key_wrap: aes256_wrap(),
            hash: HashAlgorithm::Sha2_256.identifier(),
            slot: KekSlot::Password(PasswordKekSlot {
                kdf: params().identifier(),
                kek_salt: octets(&[1; 32]),
            }),
        };
        let der = k.to_der().expect("der");
        assert_eq!(KekContext::from_der(&der).expect("decode"), k);
        let key = crate::format::Digest::of(HashAlgorithm::Sha2_256, b"k");
        let blob = BlobAad {
            record_type: 1,
            header_digest: key.clone(),
            epoch: 0,
            key: key.clone(),
            codec: CodecInfo::builtin(Codec::Stored, "lysis".into(), None),
            decoded_size: 3,
            segment_size: SEGMENT_DEFAULT,
        };
        assert_eq!(
            BlobAad::from_der(&blob.to_der().expect("der")).expect("decode"),
            blob
        );
        let manifest = ManifestAad {
            record_type: 5,
            header_digest: key.clone(),
            key_epoch_offset: 10,
            key_epoch_digest: key.clone(),
            epoch: 0,
            segment_size: SEGMENT_DEFAULT,
            offset: 200,
            previous: Some(PreviousRecord {
                offset: 100,
                digest: key,
            }),
        };
        assert_eq!(
            ManifestAad::from_der(&manifest.to_der().expect("der")).expect("decode"),
            manifest
        );
        let c = CommitmentContext { header, epoch: 3 };
        assert_eq!(
            CommitmentContext::from_der(&c.to_der().expect("der")).expect("decode"),
            c
        );
    }
}
