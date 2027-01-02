//! The ASN.1 types of the `Lysis-Format-1` module (see `docs/design.md`).
//! The encryption records are in [`crate::crypt`] and re-exported here.
//!
//! Types with a `DEFAULT` field are encoded by hand, because DER requires the
//! default to be left out and a reader to reject it when it is spelled out.

use der::asn1::{Any, GeneralizedTime, ObjectIdentifier, OctetString};
use der::{
    Decode, DecodeValue, Encode, EncodeValue, Enumerated, FixedTag, Header, Length, Reader,
    Sequence, Tag, TagMode, TagNumber, Tagged, Writer,
};

use crate::hash::HashAlgorithm;

pub use lysis_der::Time;

pub use crate::crypt::{
    Argon2idParams, BlobAad, CommitmentContext, KekContext, KekSlot, KeyEpoch, KeySlot,
    ManifestAad, PasswordKekSlot, PasswordSlot, PreviousRecord, Sealed, Sealing,
};

/// Vlinder Software's IANA Private Enterprise Number arc.
pub const ID_VLINDER: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974");
/// The Lysis arc: `id-vlinder` .1 (general) .0 (file formats) .1.
pub const ID_LYSIS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1");
/// Vlinder's plugins: `id-lysis` .2. Under each plugin's own arc, `.1`
/// holds its codecs and `.2` its prep steps.
pub const ID_LYSIS_PLUGIN: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2");
/// Lysis file types: `id-lysis` .0.
pub const ID_LYSIS_FILE_FORMAT: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.0");
/// The archive format, in the header and the trailer: `id-lysis-fileFormat` .1.
pub const ID_LYSIS_ARCHIVE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.0.1");
/// Public key files (`.lyspub`): `id-lysis-fileFormat` .2.
pub const ID_LYSIS_PUBLIC_KEY: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.0.2");
/// Private key files (`.lyskey`): `id-lysis-fileFormat` .3.
pub const ID_LYSIS_PRIVATE_KEY: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.0.3");
/// The PQT KEM: `id-vlinder` .0 (security) .1 (algorithms) .1.
pub const ID_VLINDER_PQT_KEM: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.0.1.1");
/// Argon2id: `id-vlinder` .0.1.2.
pub const ID_VLINDER_ARGON2ID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.0.1.2");
/// AES-256-GCM-SIV: `id-vlinder` .0.1.3.
pub const ID_VLINDER_AES256_GCM_SIV: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.0.1.3");

/// Format version 1, encoded as 0 as in X.509.
pub const VERSION_V1: u32 = 0;

/// `AlgorithmIdentifier` as in RFC 5280, section 4.1.1.2.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct AlgorithmIdentifier {
    /// The algorithm.
    pub algorithm: ObjectIdentifier,
    /// Its parameters, absent for every hash Lysis uses.
    #[asn1(optional = "true")]
    pub parameters: Option<Any>,
}

/// A digest that names its own algorithm, in the style of PKCS #1 `DigestInfo`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Digest {
    /// The hash (or, in an encrypted epoch, its HMAC form).
    pub algorithm: AlgorithmIdentifier,
    /// The digest bytes: 32, 48 or 64 octets.
    pub digest: OctetString,
}

impl Digest {
    /// Hash `data` with `hash` and wrap the result.
    ///
    /// # Panics
    /// Never: digests are at most 64 octets.
    #[must_use]
    pub fn of(hash: HashAlgorithm, data: &[u8]) -> Self {
        Self::from_bytes(hash, hash.digest(data))
    }

    /// Wrap digest bytes made with `hash`.
    ///
    /// # Panics
    /// Never: digests are at most 64 octets.
    #[must_use]
    pub fn from_bytes(hash: HashAlgorithm, bytes: Vec<u8>) -> Self {
        Self {
            algorithm: hash.identifier(),
            digest: OctetString::new(bytes).expect("digest fits an OCTET STRING"),
        }
    }

    /// The digest bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.digest.as_bytes()
    }

    /// Check that this is a plain digest with a supported hash and the
    /// length that hash gives, and return the hash. Content and blob digests
    /// may each use any supported hash.
    ///
    /// # Errors
    /// `Unsupported` for an unknown hash, `Format` when parameters are
    /// present or the length is wrong.
    pub fn check_plain(&self, what: &str) -> crate::Result<HashAlgorithm> {
        let hash = HashAlgorithm::from_identifier(&self.algorithm)?;
        if self.bytes().len() != hash.output_len() {
            return crate::error::format_err(format!("{what} has the wrong length"));
        }
        Ok(hash)
    }

    /// Check that this is a plain digest made with `hash`, the header's
    /// hash. Digests of structures (the trailer's manifest digest and the
    /// manifest's header digest) always use it.
    ///
    /// # Errors
    /// As [`Digest::check_plain`], and `Format` when the hash isn't `hash`.
    pub fn check(&self, hash: HashAlgorithm, what: &str) -> crate::Result<()> {
        if self.check_plain(what)? != hash {
            return crate::error::format_err(format!("{what} must use the header's hash"));
        }
        Ok(())
    }

    /// The DER encoding, which is how digests are ordered and compared:
    /// as whole values, algorithm included, so digests with the same octets
    /// under different hashes never match.
    ///
    /// # Panics
    /// Never: a digest always encodes.
    #[must_use]
    pub fn der_key(&self) -> Vec<u8> {
        self.to_der().expect("a digest encodes")
    }
}

/// The archive header, always the first record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveHeader {
    /// Format version; 0 means v1.
    pub version: u32,
    /// The archive's hash. SHA-2-256 is the default and is not encoded.
    pub digest_algorithm: HashAlgorithm,
    /// When the archive was created.
    pub created: GeneralizedTime,
    /// The writing tool, e.g. "lysis 0.1.0". Informational only.
    pub tool: Option<String>,
}

impl FixedTag for ArchiveHeader {
    const TAG: Tag = Tag::Sequence;
}

impl ArchiveHeader {
    fn version_field(&self) -> Option<der::asn1::ContextSpecific<u64>> {
        lysis_der::non_default(0, u64::from(self.version), u64::from(VERSION_V1))
    }

    fn digest_field(&self) -> Option<AlgorithmIdentifier> {
        (self.digest_algorithm != HashAlgorithm::default())
            .then(|| self.digest_algorithm.identifier())
    }
}

impl EncodeValue for ArchiveHeader {
    fn value_len(&self) -> der::Result<Length> {
        ID_LYSIS_ARCHIVE.encoded_len()?
            + self.version_field().encoded_len()?
            + self.digest_field().encoded_len()?
            + self.created.encoded_len()?
            + self.tool.encoded_len()?
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        ID_LYSIS_ARCHIVE.encode(writer)?;
        self.version_field().encode(writer)?;
        self.digest_field().encode(writer)?;
        self.created.encode(writer)?;
        self.tool.encode(writer)
    }
}

impl<'a> DecodeValue<'a> for ArchiveHeader {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        let format_id = ObjectIdentifier::decode(reader)?;
        if format_id != ID_LYSIS_ARCHIVE {
            return Err(der::ErrorKind::Value {
                tag: Tag::ObjectIdentifier,
            }
            .into());
        }
        let version = u32::try_from(lysis_der::read_default(reader, 0, u64::from(VERSION_V1))?)
            .map_err(|_| der::Error::from(der::ErrorKind::Value { tag: Tag::Integer }))?;
        let digest_algorithm = match Option::<AlgorithmIdentifier>::decode(reader)? {
            None => HashAlgorithm::default(),
            Some(id) => {
                let hash = HashAlgorithm::from_identifier(&id).map_err(|_| {
                    der::Error::from(der::ErrorKind::OidUnknown { oid: id.algorithm })
                })?;
                if hash == HashAlgorithm::default() {
                    return Err(der::ErrorKind::Noncanonical { tag: Tag::Sequence }.into());
                }
                hash
            }
        };
        let created = GeneralizedTime::decode(reader)?;
        let tool = Option::<String>::decode(reader)?;
        Ok(Self {
            version,
            digest_algorithm,
            created,
            tool,
        })
    }
}

/// Read only the format version from the DER of an archive header, so that
/// a header from a newer version, which may have fields this one doesn't
/// know, is reported as needing a newer reader.
///
/// # Errors
/// If the DER doesn't start like an archive header.
pub fn peek_version(der_bytes: &[u8]) -> crate::Result<u64> {
    let mut reader = der::SliceReader::new(der_bytes)?;
    let header = Header::decode(&mut reader)?;
    header.tag().assert_eq(Tag::Sequence)?;
    let format_id = ObjectIdentifier::decode(&mut reader)?;
    if format_id != ID_LYSIS_ARCHIVE {
        return crate::error::format_err("the header doesn't name a Lysis archive");
    }
    // Read as wide as an INTEGER Lysis can hold, so any newer version, however
    // large, is reported as one.
    Ok(reader
        .context_specific::<u64>(TagNumber(0), TagMode::Explicit)?
        .unwrap_or(u64::from(VERSION_V1)))
}

/// The built-in codecs this version writes and reads. The `Codec`
/// `ENUMERATED` also reserves 3 (OpenZL, now the `lysis-openzl` plugin) and
/// 4 (cmix); neither is ever written, and a reader refuses both.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Enumerated)]
#[repr(u32)]
pub enum Codec {
    /// Not compressed.
    Stored = 0,
    /// zstd.
    Zstd = 1,
    /// xz (LZMA2).
    Xz = 2,
}

/// The reserved built-in value OpenZL had before it became a plugin.
pub const CODEC_OPENZL_RESERVED: u32 = 3;
/// The reserved built-in value for cmix.
pub const CODEC_CMIX_RESERVED: u32 = 4;

/// Which step made something: a built-in value, or the index of its entry in
/// the manifest's `transformsUsed` table. `CodecId` and `PrepId` share it:
/// `CHOICE { builtin ENUMERATED, plugin TransformIndex }`, where the
/// built-in keeps the `ENUMERATED` encoding (tag 10) archives already use and
/// a plugin index is an `INTEGER` (tag 2).
///
/// A built-in value this version doesn't know decodes as
/// [`StepId::Builtin`] with that value, and an alternative it doesn't know
/// (the CHOICE is extensible) or a built-in value above `u32` as
/// [`StepId::Other`], so a reader can say it needs a newer lysis instead of
/// failing with a DER error, and still read the files that don't use it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StepId {
    /// A built-in step, by its `ENUMERATED` value.
    Builtin(u32),
    /// An index into `transformsUsed`.
    Plugin(u64),
    /// A step id of a kind this version doesn't know, kept as it was read
    /// so an append writes it back unchanged.
    Other(Any),
}

impl StepId {
    /// The built-in codec, if this is one this version knows.
    #[must_use]
    pub fn codec(&self) -> Option<Codec> {
        match self {
            Self::Builtin(0) => Some(Codec::Stored),
            Self::Builtin(1) => Some(Codec::Zstd),
            Self::Builtin(2) => Some(Codec::Xz),
            _ => None,
        }
    }
}

impl From<Codec> for StepId {
    fn from(c: Codec) -> Self {
        Self::Builtin(c as u32)
    }
}

impl PartialEq<Codec> for StepId {
    fn eq(&self, other: &Codec) -> bool {
        self.codec() == Some(*other)
    }
}

impl<'a> Decode<'a> for StepId {
    type Error = der::Error;

    fn decode<R: Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        let any = Any::decode(reader)?;
        match any.tag() {
            // An INTEGER index must be a valid TransformIndex: a negative one
            // is damage, not something newer.
            Tag::Integer => Ok(Self::Plugin(any.decode_as::<u64>()?)),
            // Above u32, so above any value this version knows.
            Tag::Enumerated => {
                Ok(lysis_der::decode_enumerated(&any)?.map_or(Self::Other(any), Self::Builtin))
            }
            _ => Ok(Self::Other(any)),
        }
    }
}

impl Encode for StepId {
    fn encoded_len(&self) -> der::Result<Length> {
        match self {
            Self::Builtin(v) => lysis_der::enumerated_len(*v),
            Self::Plugin(i) => i.encoded_len(),
            Self::Other(a) => a.encoded_len(),
        }
    }

    fn encode(&self, writer: &mut impl Writer) -> der::Result<()> {
        match self {
            Self::Builtin(v) => lysis_der::encode_enumerated(*v, writer),
            Self::Plugin(i) => i.encode(writer),
            Self::Other(a) => a.encode(writer),
        }
    }
}

/// The codec plus the exact implementation and its parameters.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CodecInfo {
    /// The codec: a built-in, or a plugin step's index in `transformsUsed`.
    pub codec: StepId,
    /// Library and exact version: required for a built-in, absent for a
    /// plugin step, whose `impl` is in its `transformsUsed` entry.
    #[asn1(optional = "true")]
    pub implementation: Option<String>,
    /// Codec parameters, e.g. level and window log.
    #[asn1(optional = "true")]
    pub params: Option<OctetString>,
}

impl CodecInfo {
    /// A built-in codec's entry, with its `impl` string.
    #[must_use]
    pub fn builtin(codec: Codec, implementation: String, params: Option<OctetString>) -> Self {
        Self {
            codec: codec.into(),
            implementation: Some(implementation),
            params,
        }
    }
}

/// The built-in prep values. All three are reserved and never written:
/// preflate is the `lysis-preflate` plugin, and `inflateOnly` waits for the
/// PDF scanner. A reader refuses them.
pub const PREP_RESERVED: [u32; 3] = [1, 2, 3];

/// One preparation step.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PrepStep {
    /// What kind of step: a built-in, or a plugin step's index.
    pub kind: StepId,
    /// Crate and exact version: required for a built-in, absent for a
    /// plugin step.
    #[asn1(optional = "true")]
    pub implementation: Option<String>,
    /// Whether the step restores the original byte for byte.
    pub reversible: bool,
    /// The size after this step, in the forward direction; the last step's
    /// equals the content's `prepped_size`.
    pub output_size: u64,
    /// Step parameters.
    #[asn1(optional = "true")]
    pub params: Option<OctetString>,
}

/// One entry of the manifest's `transformsUsed` table: a plugin step that
/// some blob or content uses.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TransformUse {
    /// The step's id, under `{ pluginId 1 }` (a codec) or `{ pluginId 2 }`
    /// (a prep step).
    pub id: ObjectIdentifier,
    /// The version of the format the plugin wrote; this, not the plugin's
    /// version, decides which plugin can read it.
    pub format_version: u64,
    /// The plugin's name and version, then the library's; printable ASCII,
    /// for people only.
    pub implementation: String,
}

/// How to rebuild one distinct original file.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Content {
    /// Digest of the original; the whole-file dedup key.
    pub original_digest: Digest,
    /// Size of the original in bytes.
    pub original_size: u64,
    /// Preparation steps, in the order applied.
    pub prep: Vec<PrepStep>,
    /// Blob keys whose decoded bytes, concatenated, are the prepped stream.
    pub parts: Vec<Digest>,
    /// Digest of the restored file, when a prep step is not byte-exact.
    #[asn1(context_specific = "0", optional = "true")]
    pub restored_digest: Option<Digest>,
    /// Size of the prepped stream; present whenever `prep` isn't empty.
    #[asn1(context_specific = "1", optional = "true")]
    pub prepped_size: Option<u64>,
}

/// One path in the archive.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct FileEntry {
    /// Relative, '/'-separated, normalised path.
    pub path: String,
    /// `original_digest` of a `Content` in the same manifest.
    pub content: Digest,
    /// Modification time, to the nanosecond.
    #[asn1(optional = "true")]
    pub modified: Option<Time>,
    /// The POSIX mode's low 12 bits: permissions, set-id and sticky.
    #[asn1(optional = "true")]
    pub mode: Option<u32>,
    /// The rest of what a faithful restore needs.
    #[asn1(context_specific = "0", optional = "true")]
    pub meta: Option<EntryMetadata>,
    /// Files that were one file on disk share this number, from 1 up:
    /// extract makes the later ones hard links to the first.
    #[asn1(context_specific = "1", optional = "true")]
    pub link_group: Option<u64>,
}

/// A folder with nothing under it, kept so that extract gives back the
/// same tree. No file or other folder entry may lie under it.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct FolderEntry {
    /// Relative, '/'-separated, normalised path, by the file path rules.
    pub path: String,
    /// Modification time, to the nanosecond.
    #[asn1(optional = "true")]
    pub modified: Option<Time>,
    /// The POSIX mode's low 12 bits: permissions, set-id and sticky.
    #[asn1(optional = "true")]
    pub mode: Option<u32>,
    /// The rest of what a faithful restore needs.
    #[asn1(context_specific = "0", optional = "true")]
    pub meta: Option<EntryMetadata>,
}

/// A symbolic link, stored as its target text and never followed. Its
/// target must resolve inside the archive; nothing may lie under it.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct LinkEntry {
    /// Relative, '/'-separated, normalised path, by the file path rules.
    pub path: String,
    /// The target as the link holds it: relative, '/'-separated, NFC.
    pub target: String,
    /// Modification time of the link itself, to the nanosecond.
    #[asn1(optional = "true")]
    pub modified: Option<Time>,
    /// The rest of what a faithful restore needs, of the link itself.
    #[asn1(context_specific = "0", optional = "true")]
    pub meta: Option<EntryMetadata>,
}

/// What a faithful restore needs beside a path's modification time and
/// mode; every field is there only when the system recorded it.
#[derive(Clone, Debug, Default, Eq, PartialEq, Sequence)]
pub struct EntryMetadata {
    /// Last access time.
    #[asn1(context_specific = "0", optional = "true")]
    pub accessed: Option<Time>,
    /// Creation (birth) time.
    #[asn1(context_specific = "1", optional = "true")]
    pub created: Option<Time>,
    /// Last status change time (ctime): recorded, never restored.
    #[asn1(context_specific = "2", optional = "true")]
    pub changed: Option<Time>,
    /// The owner.
    #[asn1(context_specific = "3", optional = "true")]
    pub owner: Option<Principal>,
    /// The group.
    #[asn1(context_specific = "4", optional = "true")]
    pub group: Option<Principal>,
    /// Windows' file attributes that a program can set: read-only (0x1),
    /// hidden (0x2), system (0x4) and archive (0x20).
    #[asn1(context_specific = "5", optional = "true")]
    pub win_attributes: Option<u32>,
    /// Extended attributes, sorted by name and unique. POSIX ACLs travel as
    /// theirs (`system.posix_acl_access`, `system.posix_acl_default`).
    #[asn1(context_specific = "6", optional = "true")]
    pub xattrs: Option<Vec<ExtendedAttribute>>,
    /// A Windows security descriptor, self-relative: owner, group and
    /// access list.
    #[asn1(context_specific = "7", optional = "true")]
    pub win_security: Option<OctetString>,
    /// Alternate data streams (NTFS, ReFS), sorted by name and unique
    /// whatever their case, each naming a content of the manifest.
    #[asn1(context_specific = "8", optional = "true")]
    pub streams: Option<Vec<NamedStream>>,
}

/// One alternate data stream: its name, without the `:` or the `:$DATA`
/// type, and the content it holds.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct NamedStream {
    /// 1 to 255 UTF-16 units, no control character, `:`, `/` or `\\`.
    pub name: String,
    /// The digest of its content, which the manifest lists.
    pub content: Digest,
}

/// One extended attribute: its name, with its namespace (such as
/// `user.mime_type`), and its value.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct ExtendedAttribute {
    /// 1 to 255 octets, no NUL.
    pub name: String,
    /// Its value, up to `max-xattr-size` octets.
    pub value: OctetString,
}

/// A user or a group: its numeric id, its name, or both.
#[derive(Clone, Debug, Default, Eq, PartialEq, Sequence)]
pub struct Principal {
    /// The uid or gid.
    #[asn1(optional = "true")]
    pub id: Option<u64>,
    /// The name, 1 to 256 octets.
    #[asn1(optional = "true")]
    pub name: Option<String>,
}

/// Where a blob record sits in the file.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct BlobLocation {
    /// The blob's key.
    pub key: Digest,
    /// Byte offset of the blob record.
    pub offset: u64,
}

/// How chunk boundaries were found.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Enumerated)]
#[repr(u32)]
pub enum ChunkingAlgorithm {
    /// FastCDC, 2020 variant.
    FastCdc2020 = 1,
    /// FastCDC, 2020 variant, over a gear table derived with HKDF from an
    /// encrypted epoch's chunker key.
    FastCdc2020Keyed = 2,
}

/// Chunking parameters, for appends that must cut chunks the same way.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct ChunkingParams {
    /// The algorithm.
    pub algorithm: ChunkingAlgorithm,
    /// Crate and exact version.
    pub implementation: String,
    /// Files smaller than this are one chunk.
    pub threshold: u64,
    /// Minimum chunk size.
    pub min_size: u64,
    /// Average chunk size.
    pub avg_size: u64,
    /// Maximum chunk size.
    pub max_size: u64,
}

impl ChunkingParams {
    /// Whether the sizes satisfy `1 <= min <= avg <= max`.
    #[must_use]
    pub fn sizes_ok(&self) -> bool {
        self.min_size >= 1 && self.min_size <= self.avg_size && self.avg_size <= self.max_size
    }
}

/// One append's delta: the blobs, contents and files it adds or replaces,
/// and the paths it removes, over the tree its `previous` manifest leaves.
/// The first manifest is a delta over an empty archive.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Manifest {
    /// Digest of the DER `ArchiveHeader` (the value inside its record),
    /// with the header's hash. Binds the header to every manifest.
    pub header_digest: Digest,
    /// Offset of the manifest this delta applies to. Required in every
    /// manifest after the first.
    #[asn1(context_specific = "0", optional = "true")]
    pub previous: Option<u64>,
    /// Chunking parameters, if anything was chunked.
    #[asn1(context_specific = "1", optional = "true")]
    pub chunking: Option<ChunkingParams>,
    /// Blob locations, sorted by the DER of their key.
    pub blobs: Vec<BlobLocation>,
    /// Contents, sorted by the DER of their original digest.
    pub contents: Vec<Content>,
    /// Files, sorted by path.
    pub files: Vec<FileEntry>,
    /// The plugin steps the contents use; blobs and prep steps name them by
    /// index. Each append keeps the previous table and adds at the end.
    #[asn1(context_specific = "4", optional = "true")]
    pub transforms_used: Option<Vec<TransformUse>>,
    /// The folders this delta adds or replaces, empty or not, sorted by
    /// path, with no duplicates. A folder is empty when no entry lies
    /// under it.
    #[asn1(context_specific = "5", optional = "true")]
    pub folders: Option<Vec<FolderEntry>>,
    /// The paths of files, empty folders and links this delta takes away
    /// from the tree before it, sorted and unique; each must be there, and
    /// none may also be added here.
    #[asn1(context_specific = "6", optional = "true")]
    pub removed: Option<Vec<String>>,
    /// The digest of the previous manifest record (its tag, length and
    /// value, with the header's hash), the one `previous` points at; there
    /// exactly when `previous` is. It binds the whole chain to the newest
    /// manifest, and so to the trailer.
    #[asn1(context_specific = "7", optional = "true")]
    pub previous_digest: Option<Digest>,
    /// The symbolic links this delta adds or replaces, sorted by path, with
    /// no duplicates.
    #[asn1(context_specific = "8", optional = "true")]
    pub links: Option<Vec<LinkEntry>>,
}

/// The last record: where the newest manifest is. A reader finds it from the
/// file's last two octets, which are the content of `trailer_length`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Trailer {
    /// `id-lysis-archive` again: the trailer's magic number.
    pub format_id: ObjectIdentifier,
    /// Big-endian u64 offset of the manifest record.
    pub manifest_offset: OctetString,
    /// Digest of the manifest record's bytes.
    pub manifest_digest: Digest,
    /// Big-endian CRC-32 (IEEE) of the DER of the three fields above.
    pub check: OctetString,
    /// Big-endian u16 length of the whole trailer record, tag and length
    /// octets included. Always the file's last two octets.
    pub trailer_length: OctetString,
}

impl Trailer {
    /// The CRC-32 the `check` field must hold.
    ///
    /// # Errors
    /// If DER encoding fails.
    pub fn compute_check(&self) -> der::Result<[u8; 4]> {
        let mut v = Vec::new();
        self.format_id.encode_to_vec(&mut v)?;
        self.manifest_offset.encode_to_vec(&mut v)?;
        self.manifest_digest.encode_to_vec(&mut v)?;
        Ok(crc32fast::hash(&v).to_be_bytes())
    }

    /// The complete trailer record for a manifest at `offset`.
    ///
    /// # Errors
    /// If DER encoding fails, or the digest is so long that the trailer
    /// wouldn't fit its two-octet length.
    ///
    /// # Panics
    /// Never: the fixed-size fields always fit.
    pub fn record(offset: u64, manifest_digest: Digest) -> crate::Result<Vec<u8>> {
        let mut t = Self {
            format_id: ID_LYSIS_ARCHIVE,
            manifest_offset: OctetString::new(offset.to_be_bytes().to_vec())
                .expect("eight octets fit"),
            manifest_digest,
            check: OctetString::new(vec![0; 4]).expect("four octets fit"),
            trailer_length: OctetString::new(vec![0; 2]).expect("two octets fit"),
        };
        t.check = OctetString::new(t.compute_check()?.to_vec()).expect("four octets fit");
        // The record's length doesn't depend on the value of trailer_length.
        let len = encode_record(RecordKind::Trailer, &t)?.len();
        let len = u16::try_from(len)
            .map_err(|_| crate::Error::Usage("the trailer would exceed 64 KiB".into()))?;
        t.trailer_length = OctetString::new(len.to_be_bytes().to_vec()).expect("two octets fit");
        Ok(encode_record(RecordKind::Trailer, &t)?)
    }

    /// The manifest offset.
    ///
    /// # Errors
    /// `Format` when the offset isn't eight octets.
    pub fn offset(&self) -> crate::Result<u64> {
        let bytes: [u8; 8] = self
            .manifest_offset
            .as_bytes()
            .try_into()
            .map_err(|_| crate::Error::Format("trailer offset is not eight octets".into()))?;
        Ok(u64::from_be_bytes(bytes))
    }
}

/// Context-specific tags of the `LysisRecord` CHOICE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordKind {
    /// `[0] ArchiveHeader`.
    ArchiveHeader = 0,
    /// `[1] Blob`.
    Blob = 1,
    /// `[2] Manifest`.
    Manifest = 2,
    /// `[3] Trailer`.
    Trailer = 3,
    /// `[4] KeyEpoch` (encryption).
    KeyEpoch = 4,
    /// `[5] Sealed` manifest (encryption).
    SealedManifest = 5,
}

impl RecordKind {
    /// The identifier octet: context-specific, constructed, tag number.
    #[must_use]
    pub const fn tag_byte(self) -> u8 {
        0xA0 | self as u8
    }

    /// The kind for an identifier octet.
    #[must_use]
    pub const fn from_tag_byte(b: u8) -> Option<Self> {
        Some(match b {
            0xA0 => Self::ArchiveHeader,
            0xA1 => Self::Blob,
            0xA2 => Self::Manifest,
            0xA3 => Self::Trailer,
            0xA4 => Self::KeyEpoch,
            0xA5 => Self::SealedManifest,
            _ => return None,
        })
    }
}

/// Encode a DER length, in its shortest form.
pub use lysis_der::encode_length;

/// Wrap the DER encoding of a record's value in its `LysisRecord` tag.
#[must_use]
pub fn wrap_record(kind: RecordKind, inner: &[u8]) -> Vec<u8> {
    lysis_der::wrap(kind.tag_byte(), inner)
}

/// Encode a value as a complete record.
///
/// # Errors
/// If DER encoding fails.
pub fn encode_record(kind: RecordKind, value: &impl Encode) -> der::Result<Vec<u8>> {
    Ok(wrap_record(kind, &value.to_der()?))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use der::asn1::ContextSpecificRef;

    fn nanos(n: u32) -> Time {
        Time::from_unix_duration(std::time::Duration::new(1_766_102_400, n)).expect("time")
    }

    fn time() -> GeneralizedTime {
        GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(1_766_102_400))
            .expect("valid time")
    }

    fn header(hash: HashAlgorithm) -> ArchiveHeader {
        ArchiveHeader {
            version: VERSION_V1,
            digest_algorithm: hash,
            created: time(),
            tool: Some("lysis test".into()),
        }
    }

    #[test]
    fn the_oids_sit_under_the_vlinder_arc() {
        assert_eq!(ID_LYSIS.to_string(), "1.3.6.1.4.1.49974.1.0.1");
        assert_eq!(ID_LYSIS_ARCHIVE.to_string(), "1.3.6.1.4.1.49974.1.0.1.0.1");
        assert_eq!(
            ID_LYSIS_PUBLIC_KEY.to_string(),
            "1.3.6.1.4.1.49974.1.0.1.0.2"
        );
        assert_eq!(
            ID_LYSIS_PRIVATE_KEY.to_string(),
            "1.3.6.1.4.1.49974.1.0.1.0.3"
        );
        assert!(ID_LYSIS_ARCHIVE.starts_with(ID_LYSIS_FILE_FORMAT));
        assert!(ID_LYSIS_FILE_FORMAT.starts_with(ID_LYSIS));
        assert_eq!(ID_VLINDER_PQT_KEM.to_string(), "1.3.6.1.4.1.49974.0.1.1");
        assert_eq!(ID_VLINDER_ARGON2ID.to_string(), "1.3.6.1.4.1.49974.0.1.2");
        assert_eq!(
            ID_VLINDER_AES256_GCM_SIV.to_string(),
            "1.3.6.1.4.1.49974.0.1.3"
        );
        assert!(ID_LYSIS.starts_with(ID_VLINDER));
    }

    #[test]
    fn a_v1_sha2_256_header_leaves_out_version_and_hash() {
        let der = header(HashAlgorithm::Sha2_256).to_der().expect("encodes");
        let back = ArchiveHeader::from_der(&der).expect("decodes");
        assert_eq!(back, header(HashAlgorithm::Sha2_256));
        // SEQUENCE { OID, GeneralizedTime, UTF8String }: no [0], no AlgorithmIdentifier.
        let fields: Vec<Any> = Vec::<Any>::from_der(&der).expect("SEQUENCE OF ANY");
        let tags: Vec<Tag> = fields.iter().map(der::Tagged::tag).collect();
        assert_eq!(
            tags,
            [Tag::ObjectIdentifier, Tag::GeneralizedTime, Tag::Utf8String]
        );
    }

    #[test]
    fn another_hash_is_written_and_read_back() {
        let h = header(HashAlgorithm::Sha3_512);
        let der = h.to_der().expect("encodes");
        assert_eq!(ArchiveHeader::from_der(&der).expect("decodes"), h);
    }

    #[test]
    fn a_spelled_out_default_hash_is_rejected() {
        let mut v = Vec::new();
        ID_LYSIS_ARCHIVE.encode_to_vec(&mut v).expect("oid");
        HashAlgorithm::Sha2_256
            .identifier()
            .encode_to_vec(&mut v)
            .expect("alg");
        time().encode_to_vec(&mut v).expect("time");
        let mut der = vec![0x30];
        der.extend(encode_length(v.len() as u64));
        der.extend(v);
        assert!(ArchiveHeader::from_der(&der).is_err());
    }

    #[test]
    fn a_spelled_out_v1_is_rejected() {
        let mut v = Vec::new();
        ID_LYSIS_ARCHIVE.encode_to_vec(&mut v).expect("oid");
        ContextSpecificRef {
            tag_number: TagNumber(0),
            tag_mode: TagMode::Explicit,
            value: &VERSION_V1,
        }
        .encode_to_vec(&mut v)
        .expect("version");
        time().encode_to_vec(&mut v).expect("time");
        let mut der = vec![0x30];
        der.extend(encode_length(v.len() as u64));
        der.extend(v);
        assert!(ArchiveHeader::from_der(&der).is_err());
    }

    #[test]
    fn a_header_with_another_format_id_is_rejected() {
        let mut der = header(HashAlgorithm::Sha2_256).to_der().expect("encodes");
        // Change the last arc of id-lysis-archive (…0.1) to …0.2, the public key file.
        let oid = ID_LYSIS_ARCHIVE.as_bytes();
        let pos = der
            .windows(oid.len())
            .position(|w| w == oid)
            .expect("oid present");
        der[pos + oid.len() - 1] = 2;
        assert!(ArchiveHeader::from_der(&der).is_err());
    }

    #[test]
    fn lengths_use_the_shortest_form() {
        assert_eq!(encode_length(0), [0]);
        assert_eq!(encode_length(127), [127]);
        assert_eq!(encode_length(128), [0x81, 0x80]);
        assert_eq!(encode_length(256), [0x82, 1, 0]);
        assert_eq!(encode_length(u64::MAX).len(), 9);
    }

    #[test]
    fn the_trailer_has_a_fixed_size_per_hash() {
        for hash in HashAlgorithm::ALL {
            let ea = Trailer::record(0, Digest::of(hash, b"a")).expect("encodes");
            let eb = Trailer::record(u64::MAX, Digest::of(hash, b"b")).expect("encodes");
            assert_eq!(ea.len(), eb.len(), "{hash:?}");
        }
    }

    #[test]
    fn the_last_two_octets_are_the_trailer_length() {
        for hash in HashAlgorithm::ALL {
            let rec = Trailer::record(1234, Digest::of(hash, b"m")).expect("encodes");
            let n = u16::from_be_bytes([rec[rec.len() - 2], rec[rec.len() - 1]]);
            assert_eq!(usize::from(n), rec.len(), "{hash:?}");
        }
    }

    #[test]
    fn the_check_covers_the_offset() {
        let rec = Trailer::record(1234, Digest::of(HashAlgorithm::Sha2_256, b"m")).expect("rec");
        let t = Trailer::from_der(&rec[2..]).expect("decodes");
        assert_eq!(t.check.as_bytes(), t.compute_check().expect("crc"));
        let mut other = t.clone();
        other.manifest_offset = OctetString::new(1235_u64.to_be_bytes().to_vec()).expect("8");
        assert_ne!(
            other.compute_check().expect("crc"),
            t.compute_check().expect("crc")
        );
    }

    #[test]
    fn a_manifest_round_trips() {
        let hash = HashAlgorithm::Sha2_256;
        let key = Digest::of(hash, b"chunk");
        let m = Manifest {
            header_digest: Digest::of(hash, b"header"),
            previous: Some(42),
            chunking: Some(ChunkingParams {
                algorithm: ChunkingAlgorithm::FastCdc2020,
                implementation: "fastcdc 5.0.0".into(),
                threshold: 4 << 20,
                min_size: 256 << 10,
                avg_size: 1 << 20,
                max_size: 4 << 20,
            }),
            blobs: vec![BlobLocation {
                key: key.clone(),
                offset: 100,
            }],
            contents: vec![Content {
                original_digest: key.clone(),
                original_size: 5,
                prep: vec![
                    PrepStep {
                        kind: StepId::Builtin(1),
                        implementation: Some("preflate-rs 0.7.6".into()),
                        reversible: true,
                        output_size: 9,
                        params: None,
                    },
                    PrepStep {
                        kind: StepId::Plugin(1),
                        implementation: None,
                        reversible: false,
                        output_size: 7,
                        params: Some(OctetString::new(vec![1]).expect("octets")),
                    },
                ],
                parts: vec![key.clone()],
                restored_digest: Some(key.clone()),
                prepped_size: Some(7),
            }],
            files: vec![FileEntry {
                path: "a.txt".into(),
                content: key,
                modified: Some(nanos(5)),
                mode: Some(0o4644),
                meta: Some(EntryMetadata {
                    accessed: Some(nanos(123_456_789)),
                    created: Some(nanos(0)),
                    changed: Some(nanos(1)),
                    owner: Some(Principal {
                        id: Some(1000),
                        name: Some("ron".into()),
                    }),
                    group: Some(Principal {
                        id: Some(100),
                        name: None,
                    }),
                    win_attributes: Some(0x22),
                    xattrs: Some(vec![ExtendedAttribute {
                        name: "user.mime_type".into(),
                        value: OctetString::new(b"text/plain".to_vec()).expect("octets"),
                    }]),
                    win_security: Some(OctetString::new(vec![1, 0, 0, 0x80]).expect("octets")),
                    streams: Some(vec![NamedStream {
                        name: "Zone.Identifier".into(),
                        content: Digest::of(hash, b"[ZoneTransfer]"),
                    }]),
                }),
                link_group: None,
            }],
            transforms_used: Some(vec![TransformUse {
                id: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.1.2.1"),
                format_version: 1,
                implementation: "lysis-preflate 0.1.0; preflate-rs 0.7.6".into(),
            }]),
            folders: Some(vec![FolderEntry {
                meta: None,
                path: "e".into(),
                modified: None,
                mode: Some(0o755),
            }]),
            removed: Some(vec!["gone.txt".into()]),
            previous_digest: Some(Digest::of(hash, b"previous manifest")),
            links: Some(vec![LinkEntry {
                meta: None,
                path: "l".into(),
                target: "e".into(),
                modified: None,
            }]),
        };
        let der = m.to_der().expect("encodes");
        assert_eq!(Manifest::from_der(&der).expect("decodes"), m);
    }

    #[test]
    fn a_header_with_a_later_version_decodes_its_version() {
        let mut h = header(HashAlgorithm::Sha2_256);
        h.version = 2;
        let back = ArchiveHeader::from_der(&h.to_der().expect("der")).expect("decode");
        assert_eq!(back.version, 2);
        assert_eq!(peek_version(&h.to_der().expect("der")).expect("peek"), 2);
        // A version past u32 is still read as a version.
        let mut v = Vec::new();
        ID_LYSIS_ARCHIVE.encode_to_vec(&mut v).expect("oid");
        lysis_der::non_default(0, 1 << 40, 0)
            .encode_to_vec(&mut v)
            .expect("version");
        let big = lysis_der::wrap(0x30, &v);
        assert_eq!(peek_version(&big).expect("peek"), 1 << 40);
    }

    #[test]
    fn unknown_enumerated_values_are_refused() {
        let unknown = [0x0a, 0x01, 0x63];
        assert!(Codec::from_der(&unknown).is_err());
        // A step id decodes any built-in value, so a reader can say which
        // one it doesn't know instead of failing in DER.
        assert_eq!(
            StepId::from_der(&unknown).expect("id"),
            StepId::Builtin(0x63)
        );
        assert_eq!(StepId::Builtin(0x63).codec(), None);
        assert_eq!(StepId::Plugin(0).codec(), None);
        // Another alternative, or a built-in above u32, is kept as it was
        // read, for a newer lysis; a negative or malformed one is an error.
        for other in [
            &[0x04, 0x00][..],
            &[0x80, 0x01, 0x77],
            &[0x0a, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00],
        ] {
            let id = StepId::from_der(other).expect("kept");
            assert!(matches!(id, StepId::Other(_)), "{other:?}");
            assert_eq!(id.to_der().expect("der"), other);
            assert_eq!(id.codec(), None);
        }
        for bad in [
            &[0x0a, 0x01, 0xff][..],
            &[0x0a, 0x02, 0x00, 0x01],
            &[0x0a, 0x00],
            &[0x02, 0x01, 0xff],
            &[0x30, 0x01],
        ] {
            assert!(StepId::from_der(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            StepId::from_der(&[0x0a, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff]).expect("max"),
            StepId::Builtin(u32::MAX)
        );
        assert_eq!(
            StepId::from_der(&[0x02, 0x01, 0x07]).expect("index"),
            StepId::Plugin(7)
        );
        assert_eq!(StepId::Plugin(7).to_der().expect("der"), [0x02, 0x01, 0x07]);
        assert_eq!(
            StepId::from(Codec::Xz).to_der().expect("der"),
            [0x0a, 0x01, 0x02]
        );
        assert!(ChunkingAlgorithm::from_der(&unknown).is_err());
        assert_eq!(
            Codec::from_der(&[0x0a, 0x01, 0x01]).expect("zstd"),
            Codec::Zstd
        );
    }

    #[test]
    fn chunking_sizes_must_be_ordered() {
        let p = |min, avg, max| ChunkingParams {
            algorithm: ChunkingAlgorithm::FastCdc2020,
            implementation: "x".into(),
            threshold: 1,
            min_size: min,
            avg_size: avg,
            max_size: max,
        };
        assert!(p(1, 2, 3).sizes_ok());
        assert!(!p(0, 2, 3).sizes_ok());
        assert!(!p(3, 2, 3).sizes_ok());
        assert!(!p(1, 4, 3).sizes_ok());
    }

    #[test]
    fn a_trailer_checks_its_offset_width() {
        let d = Digest::of(HashAlgorithm::Sha2_256, b"m");
        let rec = Trailer::record(7, d).expect("record");
        let mut t = Trailer::from_der(&rec[2..]).expect("decode");
        assert_eq!(t.offset().expect("offset"), 7);
        t.manifest_offset = OctetString::new(vec![0; 4]).expect("octets");
        assert!(t.offset().is_err());
    }

    #[test]
    fn a_trailer_too_large_for_its_length_field_is_refused() {
        let d = Digest::from_bytes(HashAlgorithm::Sha2_256, vec![0; 70_000]);
        assert!(Trailer::record(0, d).is_err());
    }

    #[test]
    fn record_kinds_round_trip_through_their_tag_bytes() {
        for k in [
            RecordKind::ArchiveHeader,
            RecordKind::Blob,
            RecordKind::Manifest,
            RecordKind::Trailer,
            RecordKind::KeyEpoch,
            RecordKind::SealedManifest,
        ] {
            assert_eq!(RecordKind::from_tag_byte(k.tag_byte()), Some(k));
        }
        assert_eq!(RecordKind::from_tag_byte(0xA6), None);
    }

    #[test]
    fn peek_version_wants_an_archive_header() {
        assert!(peek_version(&[0x04, 0x00]).is_err());
        let mut der_bytes = header(HashAlgorithm::Sha2_256).to_der().expect("der");
        let oid = ID_LYSIS_ARCHIVE.as_bytes();
        let at = der_bytes
            .windows(oid.len())
            .position(|w| w == oid)
            .expect("oid");
        der_bytes[at + oid.len() - 1] = 0x03;
        assert!(peek_version(&der_bytes).is_err());
    }
}
