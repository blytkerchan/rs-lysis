//! Writing and reading the record sequence of a Lysis file: header, blobs,
//! manifest and trailer, with appends that add a new manifest and trailer.

use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom, Write};

use der::asn1::OctetString;
use der::{Decode, Encode, Reader, SliceReader};

use crate::crypt::{
    Aead, BlobAad, Decryption, EpochContext, EpochKeys, KeyEpoch, ManifestAad, OpenReader,
    PasswordBudget, PreviousRecord, Sealed, Sealing, record_key,
};
use crate::error::{Error, Result, format_err};
use crate::format::{
    ArchiveHeader, BlobLocation, Codec, CodecInfo, Content, Digest, EntryMetadata, FileEntry,
    FolderEntry, ID_LYSIS_ARCHIVE, LinkEntry, Manifest, RecordKind, StepId, Trailer, TransformUse,
    encode_length, encode_record, wrap_record,
};
use crate::hash::Digester;
use crate::hash::HashAlgorithm;
use crate::links::{LinkProblem, PathTree, Resolver};

use crate::limits::{self, ReaderLimits};

/// Largest part of a blob record before its payload that the writer
/// produces: the default reader limit, so a default reader can read it.
const MAX_BLOB_PREFIX: u64 = limits::MAX_BLOB_PREFIX.default;
/// Largest manifest record the writer produces, for the same reason.
const MAX_MANIFEST_RECORD: u64 = limits::MAX_MANIFEST.default;
/// Most records `walk_records` lists before it gives up: the default
/// `max-records`.
#[allow(clippy::cast_possible_truncation)]
pub const MAX_WALK_RECORDS: usize = limits::MAX_RECORDS.default as usize;
/// Copy buffer size.
const BUF: usize = 64 * 1024;

/// What the archive code reads from. The logic takes it as a trait object,
/// so it is compiled once and runs the same for every stream type; the
/// generic public functions are thin wrappers.
trait ReadSeek: Read + Seek {}
impl<T: Read + Seek + ?Sized> ReadSeek for T {}

/// What the archive code writes to, as a trait object (see [`ReadSeek`]).
trait WriteSeek: Write + Seek {}
impl<T: Write + Seek + ?Sized> WriteSeek for T {}

/// One record's position in the file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordSpan {
    /// Which record.
    pub kind: RecordKind,
    /// Offset of its first byte.
    pub offset: u64,
    /// Total length including tag and length octets.
    pub len: u64,
}

/// Where the trailer is and what it says, read from the end of the file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrailerInfo {
    /// Offset of the trailer record.
    pub trailer_offset: u64,
    /// Length of the trailer record.
    pub trailer_len: u64,
    /// Offset of the newest manifest record.
    pub manifest_offset: u64,
    /// Digest of the manifest record.
    pub manifest_digest: Digest,
}

/// Largest trailer record a reader accepts.
const MAX_TRAILER_RECORD: u64 = 1024;

fn no_trailer<T>() -> Result<T> {
    format_err("no valid trailer at the end of the file: truncated, or not a Lysis archive")
}

/// Read only the trailer: its length from the file's last two octets, then
/// the record itself. Nothing else in the file is read.
///
/// # Errors
/// `Format` when the end of the file isn't a Lysis trailer (a truncated file
/// ends up here), `DigestMismatch` when the trailer's checksum is wrong.
pub fn read_trailer(r: &mut (impl Read + Seek)) -> Result<TrailerInfo> {
    read_trailer_dyn(r)
}

fn read_trailer_dyn(r: &mut dyn ReadSeek) -> Result<TrailerInfo> {
    let end = r.seek(SeekFrom::End(0))?;
    if end < 2 {
        return no_trailer();
    }
    r.seek(SeekFrom::End(-2))?;
    let mut len = [0u8; 2];
    r.read_exact(&mut len)?;
    let n = u64::from(u16::from_be_bytes(len));
    if !(4..=MAX_TRAILER_RECORD).contains(&n) || n > end {
        return no_trailer();
    }
    let trailer_offset = end - n;
    r.seek(SeekFrom::Start(trailer_offset))?;
    let mut rec = vec![0u8; usize::try_from(n).expect("at most 1024")];
    r.read_exact(&mut rec)?;
    let t = parse_trailer_record(&rec)?;
    let manifest_offset = t.offset()?;
    if manifest_offset >= trailer_offset {
        return format_err("trailer points past itself");
    }
    Ok(TrailerInfo {
        trailer_offset,
        trailer_len: n,
        manifest_offset,
        manifest_digest: t.manifest_digest,
    })
}

/// Decode a complete trailer record and check its framing, magic number,
/// length field and CRC. The caller has bounded `rec` to
/// [`MAX_TRAILER_RECORD`] octets.
///
/// # Errors
/// `Format` when the bytes aren't a Lysis trailer, `DigestMismatch` when the
/// CRC is wrong.
fn parse_trailer_record(rec: &[u8]) -> Result<Trailer> {
    let n = rec.len() as u64;
    let Ok(Some((kind, hdr, body))) = read_record_header(&mut &rec[..]) else {
        return no_trailer();
    };
    if kind != RecordKind::Trailer || hdr.checked_add(body) != Some(n) {
        return no_trailer();
    }
    let Ok(t) = Trailer::from_der(&rec[usize::try_from(hdr).expect("small")..]) else {
        return no_trailer();
    };
    let len = u16::try_from(n)
        .expect("at most MAX_TRAILER_RECORD")
        .to_be_bytes();
    if t.format_id != ID_LYSIS_ARCHIVE || t.trailer_length.as_bytes() != len {
        return no_trailer();
    }
    if t.check.as_bytes() != t.compute_check()? {
        return Err(Error::DigestMismatch("trailer checksum".into()));
    }
    Ok(t)
}

/// A blob's payload, read straight from the archive. A plain payload is
/// hashed as it is read, and its bytes are unverified until
/// [`PayloadReader::finish`] returns `Ok`. A sealed payload is opened
/// segment by segment, and no octet of a segment is given out before its tag
/// is checked; its payload digest is left to [`ContainerReader::check_payload`].
pub struct PayloadReader<'a> {
    inner: Payload<'a>,
}

enum Payload<'a> {
    Plain {
        inner: &'a mut dyn ReadSeek,
        left: u64,
        hasher: Box<crate::hash::Hasher>,
        want: Vec<u8>,
    },
    Sealed(Box<OpenReader<'a>>),
}

impl std::fmt::Debug for PayloadReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            Payload::Plain { left, .. } => f
                .debug_struct("PayloadReader")
                .field("left", left)
                .finish_non_exhaustive(),
            Payload::Sealed(_) => f.write_str("PayloadReader(sealed)"),
        }
    }
}

impl Read for PayloadReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (inner, left, hasher) = match &mut self.inner {
            Payload::Sealed(open) => return open.read(buf),
            Payload::Plain {
                inner,
                left,
                hasher,
                ..
            } => (inner, left, hasher),
        };
        let n = usize::try_from(*left).map_or(buf.len(), |l| l.min(buf.len()));
        let n = inner.read(&mut buf[..n])?;
        if n == 0 && *left > 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the payload ends early",
            ));
        }
        hasher.update(&buf[..n]);
        *left -= n as u64;
        Ok(n)
    }
}

impl PayloadReader<'_> {
    /// Read whatever the caller left unread, then check the payload digest
    /// of a plain payload, or every remaining segment's tag of a sealed one.
    ///
    /// # Errors
    /// [`Error::DigestMismatch`] when a plain payload doesn't match its
    /// digest; an I/O error when a sealed segment fails its check.
    pub fn finish(mut self) -> Result<()> {
        io::copy(&mut self, &mut io::sink())?;
        if let Payload::Plain { hasher, want, .. } = self.inner
            && hasher.finalize() != want
        {
            return Err(Error::DigestMismatch("blob payload".into()));
        }
        Ok(())
    }
}

/// What a blob record says about its payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobInfo {
    /// The blob's key.
    pub key: Digest,
    /// The codec that made the payload.
    pub codec: CodecInfo,
    /// Size of the decoded bytes.
    pub decoded_size: u64,
    /// Digest of the payload.
    pub payload_digest: Digest,
    /// Offset of the first payload byte.
    pub payload_offset: u64,
    /// Payload length.
    pub payload_len: u64,
    /// How the payload is sealed, when it is: then `payload_digest` covers
    /// the sealed octets and the key is keyed.
    pub sealing: Option<Sealing>,
}

/// Read a record's identifier and length octets from a stream.
/// Returns the kind, the header length and the content length.
fn read_record_header(r: &mut dyn Read) -> Result<Option<(RecordKind, u64, u64)>> {
    let mut tag = [0u8; 1];
    if r.read(&mut tag)? == 0 {
        return Ok(None);
    }
    let kind = RecordKind::from_tag_byte(tag[0])
        .ok_or_else(|| Error::Format(format!("unknown record tag 0x{:02x}", tag[0])))?;
    let (len, len_octets) = read_length(r)?;
    Ok(Some((kind, 1 + len_octets, len)))
}

/// Read a DER length, rejecting non-minimal forms.
fn read_length(r: &mut dyn Read) -> Result<(u64, u64)> {
    Ok(lysis_der::read_length(r)?)
}

/// List the records of a file from the start, checking only their framing.
///
/// # Errors
/// If the file can't be read or a record's framing is broken.
pub fn walk_records(r: &mut (impl Read + Seek)) -> Result<Vec<RecordSpan>> {
    walk_records_up_to(r, MAX_WALK_RECORDS)
}

fn walk_records_up_to(r: &mut dyn ReadSeek, max: usize) -> Result<Vec<RecordSpan>> {
    let end = r.seek(SeekFrom::End(0))?;
    let mut offset = r.seek(SeekFrom::Start(0))?;
    let mut spans = Vec::new();
    while let Some((kind, hdr, len)) = read_record_header(r)? {
        if spans.len() == max {
            return format_err(format!("more than {max} records"));
        }
        let total = hdr
            .checked_add(len)
            .filter(|t| offset.checked_add(*t).is_some_and(|e| e <= end))
            .ok_or_else(|| Error::Format(format!("record at {offset} runs past the end")))?;
        spans.push(RecordSpan {
            kind,
            offset,
            len: total,
        });
        offset += total;
        r.seek(SeekFrom::Start(offset))?;
    }
    Ok(spans)
}

/// Read the identifier and length octets of the record of `kind` at
/// `offset`. Returns the header length and the content length.
fn read_record_head_at(r: &mut dyn ReadSeek, offset: u64, kind: RecordKind) -> Result<(u64, u64)> {
    r.seek(SeekFrom::Start(offset))?;
    let (found, hdr, len) = read_record_header(r)?
        .ok_or_else(|| Error::Format(format!("no record at offset {offset}")))?;
    if found != kind {
        return format_err(format!(
            "expected {kind:?} at offset {offset}, found {found:?}"
        ));
    }
    Ok((hdr, len))
}

/// Read `len` content octets from the current position. The caller has
/// already checked `len` against the file and a size limit, so this only
/// allocates what the file can hold.
fn read_value(r: &mut dyn Read, len: u64) -> Result<Vec<u8>> {
    let mut value =
        vec![0u8; usize::try_from(len).map_err(|_| Error::Format("record too large".into()))?];
    r.read_exact(&mut value)?;
    Ok(value)
}

/// Check a path from a manifest or a caller: relative, `/`-separated, no
/// empty, `.` or `..` component, no backslash, colon or control character,
/// and in Unicode NFC.
///
/// # Errors
/// [`Error::Format`] naming the path and the reason.
pub fn check_path(path: &str) -> Result<()> {
    let why = if path.is_empty() {
        Some("it is empty")
    } else if path.starts_with('/') {
        Some("it is absolute")
    } else if path
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        Some("it has an empty, '.' or '..' component")
    } else if path.contains(['\\', ':']) {
        Some("it has a backslash or a colon")
    } else if path.chars().any(char::is_control) {
        Some("it has a control character")
    } else if !unicode_normalization::is_nfc(path) {
        Some("it is not in Unicode NFC")
    } else {
        None
    };
    match why {
        Some(why) => format_err(format!("unsafe path {path:?}: {why}")),
        None => Ok(()),
    }
}

/// Check that a list of DER keys is strictly increasing.
fn sorted_unique(keys: &[Vec<u8>]) -> bool {
    keys.windows(2).all(|w| w[0] < w[1])
}

/// Check a manifest's own rules: its header digest, the order of its lists,
/// the form of every digest, and that every reference resolves. Digests are
/// compared as whole values (the DER of the `Digest`), so the same octets
/// under two hashes never match.
/// Check a content or blob digest: plain, with any supported hash, in a
/// plain manifest; keyed, with the epoch's HMAC, in a sealed one.
fn check_content_digest(d: &Digest, keyed: Option<&Digester>, what: &str) -> Result<()> {
    match keyed {
        None => d.check_plain(what).map(|_| ()),
        Some(k) if d.algorithm == k.identifier() && d.bytes().len() == k.hash().output_len() => {
            Ok(())
        }
        Some(_) => format_err(format!("{what} must be keyed with its epoch's hash")),
    }
}

/// Check one manifest on its own, as a delta: its lists sorted and unique,
/// every digest of the right kind, every path well formed. What it refers
/// to is checked against the chain when it is applied ([`Tree::apply`]).
fn check_manifest(
    m: &Manifest,
    hash: HashAlgorithm,
    header_digest: &Digest,
    keyed: Option<&Digester>,
    limits: MetaLimits,
) -> Result<()> {
    // Only an encrypted archive cuts with an epoch's own gear tables, and it
    // never cuts with the public ones.
    if let Some(c) = &m.chunking
        && (c.algorithm == crate::format::ChunkingAlgorithm::FastCdc2020Keyed) != keyed.is_some()
    {
        return format_err("a manifest's chunker doesn't match whether it is sealed");
    }
    m.header_digest
        .check(hash, "the manifest's header digest")?;
    if m.header_digest != *header_digest {
        return Err(Error::DigestMismatch("the manifest's header digest".into()));
    }
    check_previous_pair(m, hash)?;
    let blob_keys: Vec<Vec<u8>> = m.blobs.iter().map(|b| b.key.der_key()).collect();
    if !sorted_unique(&blob_keys) {
        return format_err("manifest blobs are not sorted and unique");
    }
    let content_keys: Vec<Vec<u8>> = m
        .contents
        .iter()
        .map(|c| c.original_digest.der_key())
        .collect();
    if !sorted_unique(&content_keys) {
        return format_err("manifest contents are not sorted and unique");
    }
    for w in m.files.windows(2) {
        if w[0].path.as_bytes() >= w[1].path.as_bytes() {
            return format_err("manifest files are not sorted and unique");
        }
    }
    for b in &m.blobs {
        check_content_digest(&b.key, keyed, "a blob key")?;
    }
    for c in &m.contents {
        check_content_digest(&c.original_digest, keyed, "a content digest")?;
        for p in &c.parts {
            check_content_digest(p, keyed, "a content part")?;
        }
        if let Some(r) = &c.restored_digest {
            check_content_digest(r, keyed, "a restored digest")?;
        }
    }
    if m.chunking.as_ref().is_some_and(|c| !c.sizes_ok()) {
        return format_err("chunking sizes must satisfy 1 <= min <= avg <= max");
    }
    crate::steps::check_table(m.transforms_used.as_deref())?;
    for c in &m.contents {
        if c.parts.is_empty() && c.original_size != 0 {
            return format_err("a non-empty content has no parts");
        }
        crate::steps::check_content_prep(c).map_err(Error::Format)?;
    }
    for f in &m.files {
        check_path(&f.path)?;
        check_content_digest(&f.content, keyed, "a file entry")?;
        check_meta(&f.path, f.mode, f.meta.as_ref(), limits)?;
        check_stream_digests(f.meta.as_ref(), keyed)?;
        if f.link_group == Some(0) {
            return format_err(format!("the link group of {:?} is 0", f.path));
        }
    }
    if let Some(folders) = &m.folders {
        if folders.is_empty() {
            return format_err("a manifest's folders, when present, are not empty");
        }
        for w in folders.windows(2) {
            if w[0].path.as_bytes() >= w[1].path.as_bytes() {
                return format_err("a manifest's folders are not sorted and unique");
            }
        }
        for f in folders {
            check_path(&f.path)?;
            check_meta(&f.path, f.mode, f.meta.as_ref(), limits)?;
            check_stream_digests(f.meta.as_ref(), keyed)?;
        }
    }
    if let Some(links) = &m.links {
        if links.is_empty() {
            return format_err("a manifest's links, when present, are not empty");
        }
        for w in links.windows(2) {
            if w[0].path.as_bytes() >= w[1].path.as_bytes() {
                return format_err("a manifest's links are not sorted and unique");
            }
        }
        for l in links {
            check_path(&l.path)?;
            crate::links::check_target(&l.target)?;
            check_meta(&l.path, None, l.meta.as_ref(), limits)?;
            if l.meta.as_ref().is_some_and(|m| m.streams.is_some()) {
                return format_err(format!("{:?}: a link has no streams", l.path));
            }
            if l.meta.as_ref().is_some_and(|m| m.win_security.is_some()) {
                return format_err(format!(
                    "{:?}: a link has no security descriptor (Windows would apply it to what the link points to)",
                    l.path
                ));
            }
        }
    }
    if let Some(removed) = &m.removed {
        if removed.is_empty() {
            return format_err("a manifest's removed paths, when present, are not empty");
        }
        for w in removed.windows(2) {
            if w[0].as_bytes() >= w[1].as_bytes() {
                return format_err("a manifest's removed paths are not sorted and unique");
            }
        }
        for r in removed {
            check_path(r)?;
        }
    }
    Ok(())
}

/// What one append changed, as a reader rebuilt it from its delta: the
/// paths it added, replaced and removed, each in path order. An entry a
/// delta lists again unchanged counts as none of these.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Delta {
    /// Where the delta's manifest record starts.
    pub offset: u64,
    /// Paths the tree didn't hold before.
    pub added: Vec<String>,
    /// Paths whose entry changed.
    pub replaced: Vec<String>,
    /// Paths taken away.
    pub removed: Vec<String>,
}

/// The tree a chain of deltas builds, oldest first.
#[derive(Debug, Default)]
struct Tree {
    blobs: BTreeMap<Vec<u8>, BlobLocation>,
    contents: BTreeMap<Vec<u8>, Content>,
    files: BTreeMap<String, FileEntry>,
    folders: BTreeMap<String, crate::format::FolderEntry>,
    links: BTreeMap<String, LinkEntry>,
    /// The newest chunking parameters any delta records.
    chunking: Option<crate::format::ChunkingParams>,
}

/// On a system that folds case, or that refuses some names, refuse the
/// rename to `new` that extract here would refuse: a rename is mostly for
/// fixing a name this system can't take.
/// Only the moved paths are checked, so names that already collide
/// elsewhere in the archive can be fixed one rename at a time.
#[cfg(any(windows, target_os = "macos"))]
fn check_rename_here(
    paths: &[&str],
    folders: &[&str],
    moved: &[(String, String)],
    new: &str,
) -> Result<()> {
    let targets: std::collections::BTreeSet<&str> = moved.iter().map(|(_, t)| t.as_str()).collect();
    let others: Vec<&str> = paths
        .iter()
        .copied()
        .filter(|p| !targets.contains(p))
        .collect();
    for t in &targets {
        let mut pair = vec![*t];
        let folded = t.to_lowercase();
        pair.extend(others.iter().copied().filter(|o| {
            let o = o.to_lowercase();
            o == folded
                || o.strip_prefix(folded.as_str())
                    .is_some_and(|r| r.starts_with('/'))
                || folded
                    .strip_prefix(o.as_str())
                    .is_some_and(|r| r.starts_with('/'))
        }));
        crate::files::collisions(&pair, folders, true)?;
    }
    if cfg!(windows)
        && let Some(bad) = new.split('/').find(|c| crate::files::windows_refuses(c))
    {
        return Err(Error::Usage(format!(
            "Windows can't create a file named {bad:?}"
        )));
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
#[allow(clippy::unnecessary_wraps)]
const fn check_rename_here(
    _paths: &[&str],
    _folders: &[&str],
    _moved: &[(String, String)],
    _new: &str,
) -> Result<()> {
    Ok(())
}

/// The paths of the file at `path` and of every file under the folder
/// `path`, in order: none when `files` holds neither. The paths under it
/// share the prefix `path/`, so they lie together from there.
fn tree_at<T>(files: &BTreeMap<String, T>, path: &str) -> Vec<String> {
    let under = format!("{path}/");
    files
        .get_key_value(path)
        .map(|(k, _)| k.clone())
        .into_iter()
        .chain(
            files
                .range(under.clone()..)
                .take_while(|(k, _)| k.starts_with(&under))
                .map(|(k, _)| k.clone()),
        )
        .collect()
}

/// What of `meta` a delta compares: all but the access and change times,
/// which move when a file is only read (the append's own hashing does
/// it) or its link count changes, so an append that compared them would
/// list every entry again.
fn lasting(meta: Option<&EntryMetadata>) -> Option<EntryMetadata> {
    let m = EntryMetadata {
        accessed: None,
        changed: None,
        ..meta?.clone()
    };
    (m != EntryMetadata::default()).then_some(m)
}

/// Whether a delta can leave out `new` because the base lists `base`.
fn same_file(base: &FileEntry, new: &FileEntry) -> bool {
    base.content == new.content
        && base.link_group == new.link_group
        && base.modified == new.modified
        && base.mode == new.mode
        && lasting(base.meta.as_ref()) == lasting(new.meta.as_ref())
}

/// Every link group among `files`, with its paths, in their order.
fn groups_of(files: &BTreeMap<String, FileEntry>) -> BTreeMap<u64, Vec<String>> {
    let mut groups: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for f in files.values() {
        if let Some(g) = f.link_group {
            groups.entry(g).or_default().push(f.path.clone());
        }
    }
    groups
}

/// The first link group number after `max`, the largest in use, if any.
///
/// # Errors
/// `Usage` when `max` is the largest number there is.
pub fn next_group_after(max: Option<u64>) -> Result<u64> {
    max.map_or(Some(1), |g| g.checked_add(1))
        .ok_or_else(|| Error::Usage("the archive uses every link group number".into()))
}

/// Refuse a link group whose files aren't one file: every file of a
/// group must name the same content, with the same lasting metadata.
fn check_link_groups(files: &[&FileEntry]) -> Result<()> {
    let mut first: BTreeMap<u64, &FileEntry> = BTreeMap::new();
    for &f in files {
        let Some(g) = f.link_group else { continue };
        let Some(one) = first.get(&g) else {
            first.insert(g, f);
            continue;
        };
        if one.content != f.content {
            return format_err(format!(
                "a link group joins files with different contents: {:?} and {:?}",
                one.path, f.path
            ));
        }
        if one.modified != f.modified
            || one.mode != f.mode
            || lasting(one.meta.as_ref()) != lasting(f.meta.as_ref())
        {
            return format_err(format!(
                "a link group joins files with different metadata: {:?} and {:?}",
                one.path, f.path
            ));
        }
    }
    Ok(())
}

/// Whether a delta can leave out `new` because the base lists `base`.
fn same_folder(base: &FolderEntry, new: &FolderEntry) -> bool {
    base.modified == new.modified
        && base.mode == new.mode
        && lasting(base.meta.as_ref()) == lasting(new.meta.as_ref())
}

/// Whether a delta can leave out `new` because the base lists `base`.
fn same_link(base: &LinkEntry, new: &LinkEntry) -> bool {
    base.target == new.target
        && base.modified == new.modified
        && lasting(base.meta.as_ref()) == lasting(new.meta.as_ref())
}

/// Refuse the mode and metadata of the entry at `path` when the writer
/// couldn't have written them: a mode past 12 bits, metadata with nothing
/// in it, Windows attributes a program can't set, or a bad owner or group
/// name.
fn check_meta(
    path: &str,
    mode: Option<u32>,
    meta: Option<&EntryMetadata>,
    limits: MetaLimits,
) -> Result<()> {
    if mode.is_some_and(|m| m > 0o7777) {
        return format_err(format!("the mode of {path:?} has more than 12 bits"));
    }
    let Some(meta) = meta else {
        return Ok(());
    };
    if *meta == EntryMetadata::default() {
        return format_err(format!("the metadata of {path:?} is there but empty"));
    }
    if meta
        .win_attributes
        .is_some_and(|a| a & !crate::files::WIN_ATTRIBUTES != 0)
    {
        return format_err(format!(
            "the Windows attributes of {path:?} aren't ones a program can set"
        ));
    }
    if let Some(why) = [&meta.owner, &meta.group]
        .into_iter()
        .flatten()
        .find_map(principal_problem)
    {
        return format_err(format!("{path:?}: {why}"));
    }
    if let Some(list) = &meta.xattrs {
        check_xattrs(path, list, limits)?;
    }
    if let Some(list) = &meta.streams {
        check_streams(path, list, limits)?;
    }
    if let Some(sd) = &meta.win_security {
        if sd.as_bytes().len() as u64 > limits.max_xattr_size {
            return format_err(format!(
                "the security descriptor of {path:?} is past max-xattr-size ({} octets)",
                limits.max_xattr_size
            ));
        }
        if let Some(why) = crate::winsd::problem(sd.as_bytes()) {
            return format_err(format!("the security descriptor of {path:?}: {why}"));
        }
    }
    Ok(())
}

/// Refuse a stream content digest a writer of this archive couldn't have
/// made, as a file's.
fn check_stream_digests(meta: Option<&EntryMetadata>, keyed: Option<&Digester>) -> Result<()> {
    meta.and_then(|m| m.streams.as_ref())
        .into_iter()
        .flatten()
        .try_for_each(|s| check_content_digest(&s.content, keyed, "a stream"))
}

/// The reader limits a manifest's metadata is held to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MetaLimits {
    /// See [`crate::limits::MAX_XATTR_SIZE`].
    pub max_xattr_size: u64,
    /// See [`crate::limits::MAX_XATTRS`].
    pub max_xattrs: u64,
    /// See [`crate::limits::MAX_STREAMS`].
    pub max_streams: u64,
}

impl MetaLimits {
    /// The limits `limits` sets.
    pub(crate) const fn of(limits: &ReaderLimits) -> Self {
        Self {
            max_xattr_size: limits.max_xattr_size,
            max_xattrs: limits.max_xattrs,
            max_streams: limits.max_streams,
        }
    }
}

/// Refuse an entry's alternate data streams when a writer couldn't have
/// written them: an empty list, one past `max-streams`, a malformed name,
/// or names out of order or the same but for case.
fn check_streams(
    path: &str,
    list: &[crate::format::NamedStream],
    limits: MetaLimits,
) -> Result<()> {
    if list.is_empty() {
        return format_err(format!("the streams of {path:?} are there but empty"));
    }
    if list.len() as u64 > limits.max_streams {
        return format_err(format!(
            "{path:?} has more than max-streams ({}) streams",
            limits.max_streams
        ));
    }
    if let Some(why) = list.iter().find_map(|s| stream_name_problem(&s.name)) {
        return format_err(format!("a stream name of {path:?}: {why}"));
    }
    for w in list.windows(2) {
        if same_stream(&w[0].name, &w[1].name) {
            return format_err(format!(
                "{path:?} names the same stream twice, {:?} and {:?}",
                w[0].name, w[1].name
            ));
        }
        if w[0].name >= w[1].name {
            return format_err(format!("the streams of {path:?} are not in order"));
        }
    }
    // Names the same but for case need not be next to each other.
    let mut names: Vec<Vec<u16>> = list.iter().map(|s| folded(&s.name)).collect();
    names.sort();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return format_err(format!("{path:?} names the same stream twice"));
    }
    Ok(())
}

/// The longest alternate data stream name, in UTF-16 units, as NTFS's.
pub const MAX_STREAM_NAME: usize = 255;

/// What is wrong with an alternate data stream's name, in words: empty,
/// longer than [`MAX_STREAM_NAME`] UTF-16 units, or holding a NUL, a colon,
/// a slash, a backslash or another control character.
pub(crate) fn stream_name_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        Some("its stream name is empty".into())
    } else if name.encode_utf16().count() > MAX_STREAM_NAME {
        Some(format!(
            "its stream name is longer than NTFS's {MAX_STREAM_NAME} UTF-16 units"
        ))
    } else if name
        .chars()
        .any(|c| c.is_control() || matches!(c, ':' | '/' | '\\'))
    {
        Some(format!(
            "its stream name {name:?} holds a control character, a colon, a slash or a backslash"
        ))
    } else {
        None
    }
}

/// Whether two stream names name the same stream, as NTFS compares them:
/// whatever their case.
pub(crate) fn same_stream(a: &str, b: &str) -> bool {
    folded(a) == folded(b)
}

/// `name` as NTFS compares it: each UTF-16 unit in its simple upper case
/// where that is one unit too, as NTFS's upcase table maps it, and any
/// other unit as it is.
fn folded(name: &str) -> Vec<u16> {
    name.encode_utf16()
        .map(|unit| {
            // A surrogate is no char, and stays as it is.
            char::from_u32(unit.into())
                .and_then(simple_upper)
                .and_then(|u| u16::try_from(u32::from(u)).ok())
                .unwrap_or(unit)
        })
        .collect()
}

/// `c`'s upper case, when that is one char.
fn simple_upper(c: char) -> Option<char> {
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) => Some(u),
        _ => None,
    }
}

/// Refuse an entry's extended attributes when a writer couldn't have
/// written them: an empty list, one past `max-xattrs`, names out of order
/// or repeated or malformed, or a value past `max-xattr-size`.
fn check_xattrs(
    path: &str,
    list: &[crate::format::ExtendedAttribute],
    limits: MetaLimits,
) -> Result<()> {
    if list.is_empty() {
        return format_err(format!(
            "the extended attributes of {path:?} are there but empty"
        ));
    }
    if list.len() as u64 > limits.max_xattrs {
        return format_err(format!(
            "{path:?} has more than max-xattrs ({}) extended attributes",
            limits.max_xattrs
        ));
    }
    if list
        .windows(2)
        .any(|w| w[0].name.as_bytes() >= w[1].name.as_bytes())
    {
        return format_err(format!(
            "the extended attributes of {path:?} are not sorted and unique"
        ));
    }
    for x in list {
        if let Some(why) = xattr_name_problem(&x.name) {
            return format_err(format!("an extended attribute of {path:?}: {why}"));
        }
        if x.value.as_bytes().len() as u64 > limits.max_xattr_size {
            return format_err(format!(
                "the extended attribute {:?} of {path:?} is past max-xattr-size ({} octets)",
                x.name, limits.max_xattr_size
            ));
        }
    }
    Ok(())
}

/// The longest extended attribute name, in octets, as Linux's.
pub const MAX_XATTR_NAME: usize = 255;

/// What is wrong with an extended attribute's name, in words: empty,
/// longer than [`MAX_XATTR_NAME`] octets, or holding a NUL or another
/// control character, which could rewrite a terminal a note is shown on.
pub(crate) fn xattr_name_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        Some("its name is empty".into())
    } else if name.len() > MAX_XATTR_NAME {
        Some(format!("its name is longer than {MAX_XATTR_NAME} octets"))
    } else if name.contains('\0') {
        Some("its name holds a NUL".into())
    } else if name.chars().any(char::is_control) {
        Some("its name has a control character".into())
    } else {
        None
    }
}

/// What is wrong with an owner or group, in words: neither an id nor a
/// name, or a name that is empty,
/// longer than [`crate::archive::MAX_PRINCIPAL_NAME`] octets or holds a
/// control character.
pub(crate) fn principal_problem(p: &crate::format::Principal) -> Option<String> {
    if p.id.is_none() && p.name.is_none() {
        return Some("an owner or group has neither an id nor a name".into());
    }
    if p.id.is_some_and(|id| id >= u64::from(u32::MAX)) {
        return Some(format!(
            "an owner or group id is past {}, which no system gives out",
            u32::MAX - 1
        ));
    }
    let name = p.name.as_deref()?;
    if name.is_empty() {
        Some("an owner or group name is empty".into())
    } else if name.len() > crate::archive::MAX_PRINCIPAL_NAME {
        Some(format!(
            "an owner or group name is longer than {} octets",
            crate::archive::MAX_PRINCIPAL_NAME
        ))
    } else if name.chars().any(char::is_control) {
        Some(format!(
            "the owner or group name {name:?} has a control character"
        ))
    } else {
        None
    }
}

/// The folders `path` lies in, nearest first.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(i, _)| &path[..i]).rev()
}

/// Refuse `links` when any of them doesn't resolve inside the archive, as a
/// writer must before it writes them.
fn check_links(links: &BTreeMap<String, LinkEntry>, max: u64) -> Result<()> {
    let tree = PathTree::new(links.values(), [], []);
    match Resolver::new(&tree, max).first_problem() {
        Some((p, e)) => Err(Error::Usage(e.describe(&p, max))),
        None => Ok(()),
    }
}

/// A folder entry under `path`, where a file goes, as a problem to name.
fn folder_under<T>(folders: &BTreeMap<String, T>, path: &str) -> Option<String> {
    tree_at(folders, path)
        .into_iter()
        .find(|f| f != path)
        .map(|f| format!("both a file {path:?} and {f:?} under it"))
}

/// What is wrong with `path`, an entry just added among `files`, `folders`
/// and `links`: anything under a file or a link, or a file or a link at
/// one of the path's folders. A folder entry may have anything under it.
fn leaf_problem<T, U, V>(
    files: &BTreeMap<String, T>,
    folders: &BTreeMap<String, U>,
    links: &BTreeMap<String, V>,
    path: &str,
) -> Option<String> {
    let under = format!("{path}/");
    let first = |keys: &mut dyn Iterator<Item = &String>| {
        keys.next().filter(|k| k.starts_with(&under)).cloned()
    };
    let leaf = files.contains_key(path) || links.contains_key(path);
    let below = leaf
        .then(|| {
            first(&mut files.range(under.clone()..).map(|(k, _)| k))
                .or_else(|| first(&mut folders.range(under.clone()..).map(|(k, _)| k)))
                .or_else(|| first(&mut links.range(under.clone()..).map(|(k, _)| k)))
        })
        .flatten();
    if let Some(other) = below {
        return Some(if links.contains_key(path) {
            format!("{other:?} under the link {path:?}")
        } else {
            format!("both a file {path:?} and {other:?} under it")
        });
    }
    ancestors(path).find_map(|folder| {
        if links.contains_key(folder) {
            Some(format!("{path:?} under the link {folder:?}"))
        } else {
            files
                .contains_key(folder)
                .then(|| format!("both a file {folder:?} and {path:?} under it"))
        }
    })
}

/// Refuse `path` in `files` when a file holds a folder of its own path: a
/// file at one of its folders, or a file under it, since extract could make
/// only one of the two.
fn file_and_folder<T>(files: &BTreeMap<String, T>, path: &str) -> Option<String> {
    let under = format!("{path}/");
    if let Some((other, _)) = files.range(under.clone()..).next()
        && other.starts_with(&under)
    {
        return Some(format!("both a file {path:?} and {other:?} under it"));
    }
    let mut at = path.len();
    while let Some(i) = path[..at].rfind('/') {
        let folder = &path[..i];
        if files.contains_key(folder) {
            return Some(format!("both a file {folder:?} and {path:?} under it"));
        }
        at = i;
    }
    None
}

impl Tree {
    /// Refuse a stream of the entry at `path` whose content the tree
    /// doesn't list.
    fn check_streams_listed(&self, path: &str, meta: Option<&EntryMetadata>) -> Result<()> {
        let listed =
            |s: &crate::format::NamedStream| self.contents.contains_key(&s.content.der_key());
        match meta.and_then(|m| m.streams.as_ref()) {
            Some(list) if !list.iter().all(listed) => format_err(format!(
                "a stream of {path:?} refers to a content the archive doesn't list"
            )),
            _ => Ok(()),
        }
    }

    /// Apply the delta `m`, whose record starts at `offset`, after
    /// [`check_manifest`] passed it: take its removed paths away, then add
    /// its blobs, contents and files. A blob or content the tree holds may
    /// be listed again only unchanged; every content's parts and every
    /// file's content must be in the tree once the delta is applied, and no
    /// path it adds may be a file under another file or over a path under it.
    fn apply(&mut self, m: Manifest, offset: u64) -> Result<Delta> {
        let mut delta = Delta {
            offset,
            ..Delta::default()
        };
        let folders = m.folders.unwrap_or_default();
        let links = m.links.unwrap_or_default();
        let has = |list: &[&str], p: &str| list.binary_search(&p).is_ok();
        let file_paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
        let folder_paths: Vec<&str> = folders.iter().map(|f| f.path.as_str()).collect();
        let link_paths: Vec<&str> = links.iter().map(|l| l.path.as_str()).collect();
        // An entry takes the place of whatever had its path, but one delta
        // can't list a path as two kinds.
        for (a, b, what) in [
            (&file_paths, &folder_paths, "a file and a folder"),
            (&file_paths, &link_paths, "a file and a link"),
            (&folder_paths, &link_paths, "a folder and a link"),
        ] {
            if let Some(p) = a.iter().find(|p| has(b, p)) {
                return format_err(format!("the manifest at {offset} lists both {what} {p:?}"));
            }
        }
        for p in m.removed.unwrap_or_default() {
            if has(&file_paths, &p) || has(&folder_paths, &p) || has(&link_paths, &p) {
                return format_err(format!(
                    "the manifest at {offset} both adds and removes {p:?}"
                ));
            }
            if self.files.remove(&p).is_none()
                && self.folders.remove(&p).is_none()
                && self.links.remove(&p).is_none()
            {
                return format_err(format!(
                    "the manifest at {offset} removes a path the archive doesn't hold: {p:?}"
                ));
            }
            delta.removed.push(p);
        }
        for b in m.blobs {
            match self.blobs.entry(b.key.der_key()) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(b);
                }
                std::collections::btree_map::Entry::Occupied(e) if e.get().offset == b.offset => {}
                std::collections::btree_map::Entry::Occupied(_) => {
                    return format_err(format!(
                        "the manifest at {offset} lists a blob again at another offset"
                    ));
                }
            }
        }
        for c in m.contents {
            match self.contents.entry(c.original_digest.der_key()) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    if c.parts
                        .iter()
                        .any(|p| !self.blobs.contains_key(&p.der_key()))
                    {
                        return format_err(format!(
                            "a content in the manifest at {offset} refers to a blob the archive doesn't list"
                        ));
                    }
                    e.insert(c);
                }
                std::collections::btree_map::Entry::Occupied(e) if *e.get() == c => {}
                std::collections::btree_map::Entry::Occupied(_) => {
                    return format_err(format!(
                        "the manifest at {offset} lists a content again, changed"
                    ));
                }
            }
        }
        for f in m.files {
            if !self.contents.contains_key(&f.content.der_key()) {
                return format_err(format!(
                    "file {:?} refers to a content the archive doesn't list",
                    f.path
                ));
            }
            self.check_streams_listed(&f.path, f.meta.as_ref())?;
            let path = f.path.clone();
            let was_other =
                self.folders.remove(&path).is_some() | self.links.remove(&path).is_some();
            match self.files.insert(f.path.clone(), f) {
                None if was_other => delta.replaced.push(path),
                None => delta.added.push(path),
                Some(old) if self.files.get(&path) == Some(&old) => {}
                Some(_) => delta.replaced.push(path),
            }
        }
        for f in folders {
            self.check_streams_listed(&f.path, f.meta.as_ref())?;
            let path = f.path.clone();
            let was_other = self.files.remove(&path).is_some() | self.links.remove(&path).is_some();
            match self.folders.insert(f.path.clone(), f) {
                None if was_other => delta.replaced.push(path),
                None => delta.added.push(path),
                Some(old) if self.folders.get(&path) == Some(&old) => {}
                Some(_) => delta.replaced.push(path),
            }
        }
        for l in links {
            let path = l.path.clone();
            let was_other =
                self.files.remove(&path).is_some() | self.folders.remove(&path).is_some();
            match self.links.insert(l.path.clone(), l) {
                None if was_other => delta.replaced.push(path),
                None => delta.added.push(path),
                Some(old) if self.links.get(&path) == Some(&old) => {}
                Some(_) => delta.replaced.push(path),
            }
        }
        delta.replaced.sort();
        delta.added.sort();
        if let Some(e) = delta
            .added
            .iter()
            .chain(&delta.replaced)
            .find_map(|p| leaf_problem(&self.files, &self.folders, &self.links, p))
        {
            return format_err(format!("the manifest at {offset} leaves {e}"));
        }
        if m.chunking.is_some() {
            self.chunking = m.chunking;
        }
        Ok(delta)
    }

    /// The tree as one manifest, with the newest delta's own fields.
    fn manifest(self, newest: &Manifest) -> Manifest {
        Manifest {
            header_digest: newest.header_digest.clone(),
            previous: newest.previous,
            chunking: self.chunking,
            blobs: self.blobs.into_values().collect(),
            contents: self.contents.into_values().collect(),
            files: self.files.into_values().collect(),
            transforms_used: newest.transforms_used.clone(),
            folders: (!self.folders.is_empty()).then(|| self.folders.into_values().collect()),
            removed: None,
            previous_digest: newest.previous_digest.clone(),
            links: (!self.links.is_empty()).then(|| self.links.into_values().collect()),
        }
    }
}

/// Check a manifest's `previous`: the record at `offset` must be a plain
/// manifest record, at or after `lo`, followed by a trailer that points back
/// at it, both ending before `hi` (the newest manifest). Reads at most the
/// two record headers and the trailer. Returns the manifest record's header
/// length, its value's length and the digest its trailer gives for it.
fn check_previous(
    r: &mut dyn ReadSeek,
    offset: u64,
    (lo, hi): (u64, u64),
    sealed: bool,
) -> Result<(u64, u64, Digest, u64)> {
    if offset < lo || offset >= hi {
        return format_err("the previous manifest's offset is out of bounds");
    }
    r.seek(SeekFrom::Start(offset))?;
    let mut tag = [0u8; 1];
    r.read_exact(&mut tag)?;
    let kind = if sealed {
        RecordKind::SealedManifest
    } else {
        RecordKind::Manifest
    };
    if tag[0] == RecordKind::SealedManifest.tag_byte() && !sealed {
        return format_err("a plain manifest can't follow a sealed one");
    }
    if tag[0] == RecordKind::Manifest.tag_byte() && sealed {
        return format_err("a sealed manifest can't follow a plain one");
    }
    let (hdr, len) = read_record_head_at(r, offset, kind)?;
    let mend = offset
        .checked_add(hdr)
        .and_then(|e| e.checked_add(len))
        .filter(|e| *e < hi)
        .ok_or_else(|| Error::Format("the previous manifest runs into the newest one".into()))?;
    let no_trailer = || Error::Format("the previous manifest isn't followed by its trailer".into());
    let (thdr, tlen) =
        read_record_head_at(r, mend, RecordKind::Trailer).map_err(|_| no_trailer())?;
    let total = thdr
        .checked_add(tlen)
        .filter(|t| *t <= MAX_TRAILER_RECORD && mend + t <= hi)
        .ok_or_else(no_trailer)?;
    r.seek(SeekFrom::Start(mend))?;
    let t = parse_trailer_record(&read_value(r, total)?)?;
    if t.offset()? != offset {
        return format_err("the trailer after the previous manifest doesn't point at it");
    }
    Ok((hdr, len, t.manifest_digest, mend + total))
}

/// Check that nothing but blob records lies from `from` to `to`: that the
/// manifest whose trailer ends at `from` is the one just before the manifest
/// at `to`, or, from the end of the header, that a manifest with no
/// `previous` is the first. Reads each record's tag and length in turn and
/// skips its value without reading it, through the reader's own buffer, so
/// it costs a few octets per blob. Adds the records it reads to `records`,
/// which may not pass `max`. In a sealed archive, a key epoch record other
/// than `key_epoch` is a second epoch, which this version doesn't read.
fn check_between(
    r: &mut dyn ReadSeek,
    (from, to): (u64, u64),
    records: &mut usize,
    max: usize,
    (sealed, key_epoch): (bool, Option<u64>),
) -> Result<()> {
    let mut offset = from;
    r.seek(SeekFrom::Start(offset))?;
    while offset < to {
        *records += 1;
        if *records > max {
            return format_err(format!("more than {max} records"));
        }
        let (kind, hdr, len) = read_record_header(r)?
            .ok_or_else(|| Error::Format(format!("no record at offset {offset}")))?;
        let end = hdr
            .checked_add(len)
            .and_then(|t| offset.checked_add(t))
            .filter(|e| *e <= to)
            .ok_or_else(|| {
                Error::Format(format!("record at {offset} runs past the next manifest"))
            })?;
        match kind {
            RecordKind::Blob => {}
            RecordKind::KeyEpoch if key_epoch == Some(offset) => {}
            RecordKind::KeyEpoch if sealed => {
                return Err(Error::Unsupported(
                    "an encrypted archive with more than one key epoch".into(),
                ));
            }
            RecordKind::KeyEpoch => {
                return format_err(format!("a key epoch record at {offset} is out of place"));
            }
            _ => {
                return format_err(
                    "a manifest doesn't point at the manifest before it: a later one lies between",
                );
            }
        }
        // Within the file, so it fits; the reader keeps its buffer.
        r.seek_relative(i64::try_from(len).unwrap_or(i64::MAX))?;
        offset = end;
    }
    Ok(())
}

/// Readers count the chain's manifests: an append to a chain of `manifests`
/// must leave it within `most`.
fn check_appendable(manifests: u64, most: u64) -> Result<()> {
    if manifests >= most {
        return Err(Error::Usage(format!(
            "the archive has {most} manifests, a reader's default max-manifests: it takes no more appends"
        )));
    }
    Ok(())
}

/// An append's open error: a password given for a plain archive says what
/// the append would do.
fn append_open_error(e: Error) -> Error {
    match e {
        Error::Usage(m) if m == PLAIN_WITH_PASSWORD || m == PLAIN_WITH_KEY => Error::Usage(
            "an encrypted append to a plain archive would leave its earlier files in the clear"
                .into(),
        ),
        e => e,
    }
}

/// A manifest's `previous` and `previousDigest` come together: both or
/// neither, the digest with the header's hash.
fn check_previous_pair(m: &Manifest, hash: HashAlgorithm) -> Result<()> {
    match (m.previous, &m.previous_digest) {
        (None, None) => Ok(()),
        (Some(_), Some(d)) => d.check(hash, "the manifest's previous digest"),
        (Some(_), None) => format_err("a manifest names a previous manifest but not its digest"),
        (None, Some(_)) => format_err("a manifest has a previous digest but no previous manifest"),
    }
}

/// Check a manifest's `previousDigest` against the digest of the manifest
/// record its `previous` points at, as that record's trailer gives it or as
/// computed from the record.
fn check_previous_digest(want: Option<&Digest>, previous: &[u8]) -> Result<()> {
    if want.map(Digest::bytes) != Some(previous) {
        return Err(Error::DigestMismatch(
            "the previous manifest's digest doesn't match the record it names".into(),
        ));
    }
    Ok(())
}

/// The record at `offset`, which must end by `end`, and the length of
/// its identifier and length octets. Leaves the stream after them.
fn span_at(inner: &mut dyn ReadSeek, offset: u64, end: u64) -> Result<(RecordSpan, u64)> {
    inner.seek(SeekFrom::Start(offset))?;
    let (kind, hdr, len) = read_record_header(inner)?
        .ok_or_else(|| Error::Format(format!("no record at offset {offset}")))?;
    let total = hdr
        .checked_add(len)
        .filter(|t| offset.checked_add(*t).is_some_and(|e| e <= end))
        .ok_or_else(|| Error::Format(format!("record at {offset} runs past the end")))?;
    Ok((
        RecordSpan {
            kind,
            offset,
            len: total,
        },
        hdr,
    ))
}

/// The digest of a record, from its kind and value, without copying the
/// value into a buffer with its tag and length.
fn record_digest(hash: HashAlgorithm, kind: RecordKind, value: &[u8]) -> Vec<u8> {
    let mut h = hash.hasher();
    h.update(&[kind.tag_byte()]);
    h.update(&encode_length(value.len() as u64));
    h.update(value);
    h.finalize()
}

/// The `KeyEpoch` record `sealed` names, between the header's end and the
/// sealed manifest at `offset`: the record, its value and where it starts
/// and ends.
fn read_key_epoch(
    inner: &mut dyn ReadSeek,
    sealed: &Sealed,
    (header_end, offset): (u64, u64),
    limits: &ReaderLimits,
) -> Result<(KeyEpoch, Vec<u8>, (u64, u64))> {
    let at = sealed.key_epoch_offset;
    if at < header_end || at >= offset {
        return format_err("a sealed manifest's key epoch offset is out of bounds");
    }
    let (khdr, klen) = read_record_head_at(inner, at, RecordKind::KeyEpoch)?;
    if klen > limits.max_key_epoch {
        return Err(Error::Limit(format!(
            "a key epoch of {klen} octets, over max-key-epoch's {}",
            limits.max_key_epoch
        )));
    }
    let end = at
        .checked_add(khdr)
        .and_then(|e| e.checked_add(klen))
        .filter(|e| *e <= offset)
        .ok_or_else(|| Error::Format("the key epoch runs into the manifest".into()))?;
    let kvalue = read_value(inner, klen)?;
    let epoch = KeyEpoch::from_der(&kvalue)?;
    if epoch.epoch != sealed.epoch {
        return format_err("a sealed manifest names another epoch than its key epoch record");
    }
    Ok((epoch, kvalue, (at, end)))
}

/// What trying the password slots of the archive in `inner` would cost,
/// read before anything is derived, so a caller can say how much memory
/// opening it needs: every password slot, or only `chosen` (counting from
/// 1). `None` for a plain archive. Nothing here is checked against its
/// digests or opened; [`ContainerReader::open_decrypting`] does that.
///
/// # Errors
/// When the header, the trailer, the newest manifest's record or the key
/// epoch can't be read, are past `limits`, or are malformed; as
/// [`crate::crypt::slot_costs`].
pub fn slot_costs<R: Read + Seek>(
    mut inner: R,
    limits: &ReaderLimits,
    chosen: Option<usize>,
) -> Result<Option<Vec<crate::crypt::SlotCost>>> {
    peek_slot_costs(&mut inner, limits, chosen)
}

fn peek_slot_costs(
    inner: &mut dyn ReadSeek,
    limits: &ReaderLimits,
    chosen: Option<usize>,
) -> Result<Option<Vec<crate::crypt::SlotCost>>> {
    limits.check()?;
    let end = inner.seek(SeekFrom::End(0))?;
    let (hhdr, hlen) = read_record_head_at(inner, 0, RecordKind::ArchiveHeader)?;
    if hlen > limits.max_header || hhdr + hlen > end {
        return format_err("the header record is too large or runs past the end");
    }
    let header_end = hhdr + hlen;
    let trailer = read_trailer_dyn(inner)?;
    let offset = trailer.manifest_offset;
    if offset < header_end {
        return format_err("the trailer points outside the file's records");
    }
    inner.seek(SeekFrom::Start(offset))?;
    let mut tag = [0u8; 1];
    inner.read_exact(&mut tag)?;
    if tag[0] != RecordKind::SealedManifest.tag_byte() {
        return Ok(None);
    }
    // Framed as the open frames it, before its length is trusted: the
    // record ends where the trailer starts, inside the file.
    let (mhdr, mlen) = read_record_head_at(inner, offset, RecordKind::SealedManifest)?;
    if mhdr.checked_add(mlen) != Some(trailer.trailer_offset - offset) {
        return format_err("the manifest doesn't end where the trailer starts");
    }
    if mlen > max_sealed_manifest(limits.max_manifest) {
        return format_err("the manifest is too large");
    }
    let sealed = Sealed::from_der(&read_value(inner, mlen)?)?;
    let (epoch, _, _) = read_key_epoch(inner, &sealed, (header_end, offset), limits)?;
    crate::crypt::slot_costs(&epoch, chosen).map(Some)
}

/// Open the sealed manifest whose record value is `value`: read its epoch's
/// `KeyEpoch` record, open a slot with one of the passwords, and open the
/// sealed manifest under the epoch's keys. `header` is the header's DER,
/// its digest, where it ends, and where the sealed manifest starts.
fn open_sealed_manifest(
    inner: &mut dyn ReadSeek,
    value: &[u8],
    (header, header_digest, header_end, offset): (&[u8], &Digest, u64, u64),
    limits: &ReaderLimits,
    dec: &Decryption,
) -> Result<OpenedManifest> {
    let sealed = Sealed::from_der(value)?;
    check_sealing(&Sealing {
        epoch: sealed.epoch,
        salt: sealed.salt.clone(),
        segment_size: sealed.segment_size,
    })?;
    let (epoch, kvalue, (at, end)) = read_key_epoch(inner, &sealed, (header_end, offset), limits)?;
    let mut budget = PasswordBudget::new(dec.limits);
    let passwords: Vec<&[u8]> = dec.passwords.iter().map(|p| p.as_slice()).collect();
    let opened = crate::crypt::open_epoch_keyed(
        header,
        &epoch,
        (&passwords, &dec.keys),
        dec.slot,
        &mut budget,
    )?;
    let (_, keys) = opened.ok_or_else(|| {
        Error::Usage(if dec.keys.is_empty() {
            "no password given opens this archive".into()
        } else {
            "no key or password given opens this archive".into()
        })
    })?;
    let hash = header_hash_or(&epoch, header)?;
    let header_hash = header_digest.check_plain("the header digest")?;
    let state = OpenState {
        epoch: epoch.epoch,
        aead: Aead::from_oid(&epoch.aead)?,
        hash,
        digester: Digester::keyed(hash, keys.index_key.bytes()),
        keys,
        key_epoch: (at, end),
        key_epoch_digest: Digest::from_bytes(
            header_hash,
            record_digest(header_hash, RecordKind::KeyEpoch, &kvalue),
        ),
        segment: sealed.segment_size,
        header_digest: header_digest.clone(),
    };
    // The associated data names the manifest before this one, which the
    // sealed record names in the clear, and its digest, from its trailer.
    let previous = match sealed.previous_offset {
        None => None,
        Some(at) => {
            let (_, _, digest, _) = check_previous(inner, at, (header_end, offset), true)?;
            Some(PreviousRecord { offset: at, digest })
        }
    };
    let manifest = state.unseal(&sealed, offset, previous, limits.max_manifest)?;
    Ok(OpenedManifest { manifest, state })
}

impl OpenState {
    /// Open `sealed`, the sealed manifest at `offset`, under this epoch's
    /// keys, with associated data that names `previous`, which the
    /// manifest must name too. A record that names another manifest in the
    /// clear than `previous` fails the AEAD check, as the associated data
    /// differs.
    fn unseal(
        &self,
        sealed: &Sealed,
        offset: u64,
        previous: Option<PreviousRecord>,
        max_manifest: u64,
    ) -> Result<Manifest> {
        if sealed.epoch != self.epoch
            || sealed.key_epoch_offset != self.key_epoch.0
            || offset < self.key_epoch.1
        {
            return format_err(format!(
                "the sealed manifest at {offset} names another epoch than the archive's"
            ));
        }
        // Open and the table of plugin steps take `previous` from the clear
        // offset, so they agree with it; the chain check walks forward and
        // passes the manifest it walked past.
        if sealed.previous_offset != previous.as_ref().map(|p| p.offset) {
            return format_err(format!(
                "the sealed manifest at {offset} names another manifest before it"
            ));
        }
        check_sealing(&Sealing {
            epoch: sealed.epoch,
            salt: sealed.salt.clone(),
            segment_size: sealed.segment_size,
        })?;
        let aad = ManifestAad {
            record_type: 5,
            header_digest: self.header_digest.clone(),
            key_epoch_offset: self.key_epoch.0,
            key_epoch_digest: self.key_epoch_digest.clone(),
            epoch: self.epoch,
            segment_size: sealed.segment_size,
            offset,
            previous: previous.clone(),
        }
        .to_der()?;
        let salt: [u8; 32] = sealed
            .salt
            .as_bytes()
            .try_into()
            .expect("checked: 32 octets");
        let key = record_key(
            self.hash,
            self.keys.manifest_master.bytes(),
            &salt,
            b"Lysis manifest",
            &aad,
        )?;
        let ct = sealed.ciphertext.as_bytes();
        let mut src = ct;
        let mut open = OpenReader::new(
            &mut src,
            self.aead,
            &key,
            &aad,
            sealed.segment_size,
            ct.len() as u64,
        )?;
        let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(ct.len()));
        open.read_to_end(&mut plain)?;
        if plain.len() as u64 > max_packed_manifest(max_manifest) {
            return format_err("the manifest is too large");
        }
        let der = unpack_der(&plain, max_manifest)?;
        let m = Manifest::from_der(&der)?;
        if m.previous != previous.as_ref().map(|p| p.offset)
            || m.previous_digest.as_ref() != previous.as_ref().map(|p| &p.digest)
        {
            return format_err("a sealed manifest's previous manifest isn't the one before it");
        }
        Ok(m)
    }
}

/// The hash an epoch uses: its own, or the header's when it names none.
fn header_hash_or(epoch: &KeyEpoch, header: &[u8]) -> Result<HashAlgorithm> {
    match &epoch.hash {
        Some(id) => HashAlgorithm::from_identifier(id),
        None => Ok(ArchiveHeader::from_der(header)?.digest_algorithm),
    }
}

/// Reads an existing archive.
#[derive(Debug)]
pub struct ContainerReader<R> {
    inner: R,
    state: ReaderState,
}

/// What a reader knows once the archive is open. Its methods hold the logic
/// and take the stream as a trait object.
#[derive(Debug)]
struct ReaderState {
    header: ArchiveHeader,
    /// Digest of the DER header, with the header's hash.
    header_digest: Digest,
    /// Offset of the first record after the header.
    header_end: u64,
    /// The tree the whole chain of deltas builds, as one manifest.
    manifest: Manifest,
    /// The newest manifest, the delta the trailer points at, as stored.
    newest: Manifest,
    /// What each manifest of the chain changed, oldest first.
    history: Vec<Delta>,
    /// The DER sizes of every manifest of the chain, together.
    manifests_total: u64,
    manifest_offset: u64,
    /// The newest manifest's digest, as the trailer gave it and as checked.
    manifest_digest: Digest,
    /// Blob offsets by the DER of their key.
    blob_index: BTreeMap<Vec<u8>, u64>,
    /// For each blob's offset, how many plugin steps the chain's table held
    /// after the delta that lists it: its codec's index must be below.
    blob_steps: BTreeMap<u64, u64>,
    max_manifest: u64,
    /// Most manifests the chain may have.
    max_manifests: u64,
    /// See [`crate::limits::MAX_LINK_HOPS`].
    max_link_hops: u64,
    /// The limits on each entry's metadata.
    meta_limits: MetaLimits,
    /// Most records [`ReaderState::check_chain`] walks before it gives up.
    max_records: usize,
    max_blob_prefix: u64,
    /// The plugin steps of the whole chain, oldest manifest's first, joined
    /// when the archive is opened.
    chain_table: Vec<TransformUse>,
    /// Most entries the chain's table may have.
    max_plugin_steps: u64,
    /// The keys of an encrypted archive, once a password has opened it.
    sealed: Option<OpenState>,
}

/// What opening an encrypted archive with no password says.
const ENCRYPTED_NEEDS_PASSWORD: &str = "this archive is encrypted: give its password";

/// What opening a plain archive with a password says.
const PLAIN_WITH_PASSWORD: &str = "this archive isn't encrypted, but a password was given for it";

/// What opening a plain archive with a master key says.
const PLAIN_WITH_KEY: &str = "this archive isn't encrypted, but a key was given for it";

/// What a reader holds of an encrypted archive's one epoch.
#[derive(Debug)]
struct OpenState {
    epoch: u64,
    aead: Aead,
    /// The epoch's hash.
    hash: HashAlgorithm,
    keys: EpochKeys,
    /// HMAC with the epoch's hash under its index key.
    digester: Digester,
    /// Where the epoch's `KeyEpoch` record starts and ends.
    key_epoch: (u64, u64),
    /// That record's digest, for each sealed manifest's associated data.
    key_epoch_digest: Digest,
    /// The newest sealed manifest's segment size, which an append keeps.
    segment: u64,
    /// The header's digest.
    header_digest: Digest,
}

/// What a sealed manifest gives a reader: the manifest and the epoch it
/// opened.
struct OpenedManifest {
    manifest: Manifest,
    state: OpenState,
}

/// Room for a sealed manifest's tags over the plaintext limit: 16 octets in
/// every 4 KiB segment at most, and its fields. The plaintext is the
/// manifest's zstd frame, so it is held to [`max_packed_manifest`].
fn max_sealed_manifest(max_manifest: u64) -> u64 {
    let packed = max_packed_manifest(max_manifest);
    packed.saturating_add(packed / 256).saturating_add(1024)
}

/// The largest zstd frame of a manifest that decodes to at most
/// `max_manifest` octets: zstd's own bound on how much a frame can grow
/// its input, with room to spare.
fn max_packed_manifest(max_manifest: u64) -> u64 {
    max_manifest
        .saturating_add(max_manifest / 128)
        .saturating_add(64)
}

/// An older manifest too large for what is left of max-manifest, named by
/// its offset.
fn named_at(e: Error, offset: u64) -> Error {
    match e {
        Error::Format(m) if m == "the manifest is too large" => Error::Format(format!(
            "the manifests are too large: together they pass max-manifest, \
             and the manifest at {offset} is too large for what is left"
        )),
        other => other,
    }
}

/// The zstd level a writer compresses its manifests at, unless told
/// otherwise.
pub const MANIFEST_ZSTD_LEVEL: u32 = 19;

/// The manifest's DER as one zstd frame at `level`: what a manifest
/// record holds, before it is sealed in an encrypted archive.
///
/// # Errors
///
/// When the manifest doesn't encode or zstd fails.
pub fn pack_manifest(manifest: &Manifest, level: u32) -> Result<Vec<u8>> {
    let der = zeroize::Zeroizing::new(manifest.to_der()?);
    let level = i32::try_from(level).unwrap_or(i32::MAX);
    Ok(zstd::bulk::compress(&der, level)?)
}

/// A manifest record, holding the manifest's zstd frame at the default
/// level, as a plain archive's writer writes it.
///
/// # Errors
///
/// When the manifest doesn't encode or zstd fails.
pub fn manifest_record(manifest: &Manifest) -> Result<Vec<u8>> {
    plain_manifest_record(&pack_manifest(manifest, MANIFEST_ZSTD_LEVEL)?)
}

/// A plain manifest record holding `frame`, a manifest's zstd frame, as
/// an OCTET STRING, so the record stays DER.
fn plain_manifest_record(frame: &[u8]) -> Result<Vec<u8>> {
    Ok(crate::format::wrap_record(
        RecordKind::Manifest,
        &der::asn1::OctetStringRef::new(frame)?.to_der()?,
    ))
}

/// The zstd frame a plain manifest record's value holds.
///
/// # Errors
///
/// When the value isn't one OCTET STRING.
pub fn manifest_frame(value: &[u8]) -> Result<&[u8]> {
    <&der::asn1::OctetStringRef>::from_der(value)
        .map(der::asn1::OctetStringRef::as_bytes)
        .map_err(|_| Error::Format("the manifest doesn't decode".into()))
}

/// The manifest in a plain manifest record's value: one OCTET STRING
/// holding one zstd frame that may decode to at most `max` octets of DER,
/// with a window no larger than that needs. Nothing may follow the frame.
///
/// # Errors
///
/// When the frame doesn't decode, decodes past `max`, has octets after it
/// or holds no manifest.
pub fn unpack_manifest(value: &[u8], max: u64) -> Result<Manifest> {
    let der = unpack_der(manifest_frame(value)?, max)?;
    Ok(Manifest::from_der(&der)?)
}

/// The DER in `packed`; see [`unpack_manifest`]. The frame must say how
/// much it holds, at most `max` octets, and take no more room than zstd
/// needs for that much (so it can't be padded out), and nothing may
/// follow it. It is decoded in one pass into a buffer of exactly that
/// size, which is wiped when dropped, so no copy of it is left behind in
/// this crate's memory (zstd's own context buffers aren't wiped).
fn unpack_der(packed: &[u8], max: u64) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let undecodable = || Error::Format("the manifest doesn't decode".into());
    let Ok(Some(size)) = zstd::zstd_safe::get_frame_content_size(packed) else {
        return format_err("the manifest's zstd frame doesn't say how large it is");
    };
    // DER can't say a length past u32::MAX.
    if size > max.min(u64::from(u32::MAX)) {
        return format_err("the manifest is too large");
    }
    match zstd::zstd_safe::find_frame_compressed_size(packed) {
        Ok(n) if n == packed.len() => {}
        Ok(_) => return format_err("octets after the manifest's zstd frame"),
        Err(_) => return Err(undecodable()),
    }
    if packed.len() as u64 > max_packed_manifest(size) {
        return format_err("the manifest's zstd frame is larger than it needs to be");
    }
    // Decoded in one pass into a buffer of the frame's own size, so no
    // window is held beside it; zstd refuses a frame that decodes to any
    // other size. At most u32::MAX, so it fits a usize wherever lysis runs.
    let mut der = zeroize::Zeroizing::new(Vec::with_capacity(
        usize::try_from(size).unwrap_or(usize::MAX),
    ));
    zstd::bulk::Decompressor::new()
        .and_then(|mut dec| dec.decompress_to_buffer(packed, &mut *der))
        .map_err(|_| undecodable())?;
    Ok(der)
}

/// How many octets the manifest's DER takes, tag and length included:
/// what it counts toward max-manifest.
fn der_len(manifest: &Manifest) -> Result<u64> {
    Ok(u64::from(u32::from(manifest.encoded_len()?)))
}

impl ReaderState {
    fn open(inner: &mut dyn ReadSeek, limits: &ReaderLimits, dec: &Decryption) -> Result<Self> {
        limits.check()?;
        let max_manifest = limits.max_manifest;
        let end = inner.seek(SeekFrom::End(0))?;
        let (hhdr, hlen) = read_record_head_at(inner, 0, RecordKind::ArchiveHeader)?;
        if hlen > limits.max_header || hhdr + hlen > end {
            return format_err("the header record is too large or runs past the end");
        }
        let value = read_value(inner, hlen)?;
        let header_end = hhdr + hlen;
        let version = crate::format::peek_version(&value)?;
        if version != u64::from(crate::format::VERSION_V1) {
            return Err(Error::Unsupported(format!("format version {version}")));
        }
        let header = ArchiveHeader::from_der(&value).map_err(|e| match e.kind() {
            der::ErrorKind::OidUnknown { oid } => {
                Error::Unsupported(format!("hash algorithm {oid}"))
            }
            _ => Error::Der(e),
        })?;
        let hash = header.digest_algorithm;
        let header_digest = Digest::of(hash, &value);
        let trailer = read_trailer_dyn(inner)?;
        trailer
            .manifest_digest
            .check(hash, "the trailer's manifest digest")?;
        let manifest_offset = trailer.manifest_offset;
        let tstart = trailer.trailer_offset;
        if manifest_offset < header_end {
            return format_err("the trailer points outside the file's records");
        }
        inner.seek(SeekFrom::Start(manifest_offset))?;
        let mut tag = [0u8; 1];
        inner.read_exact(&mut tag)?;
        let kind = if tag[0] == RecordKind::SealedManifest.tag_byte() {
            RecordKind::SealedManifest
        } else {
            RecordKind::Manifest
        };
        let (mhdr, mlen) = read_record_head_at(inner, manifest_offset, kind)?;
        if mhdr.checked_add(mlen) != Some(tstart - manifest_offset) {
            return format_err("the manifest doesn't end where the trailer starts");
        }
        let most = match kind {
            RecordKind::SealedManifest => max_sealed_manifest(max_manifest),
            _ => max_packed_manifest(max_manifest),
        };
        if mlen > most {
            return format_err("the manifest is too large");
        }
        if kind == RecordKind::SealedManifest && dec.passwords.is_empty() && dec.keys.is_empty() {
            return Err(Error::Usage(ENCRYPTED_NEEDS_PASSWORD.into()));
        }
        // A reader given a password never reads a plain archive in its
        // place: whoever could swap the file could write a plain one.
        if kind == RecordKind::Manifest && dec.required {
            return Err(Error::Usage(
                "this archive isn't encrypted, and encryption is required".into(),
            ));
        }
        if kind == RecordKind::Manifest && !dec.passwords.is_empty() {
            return Err(Error::Usage(PLAIN_WITH_PASSWORD.into()));
        }
        if kind == RecordKind::Manifest && !dec.keys.is_empty() {
            return Err(Error::Usage(PLAIN_WITH_KEY.into()));
        }
        let mvalue = read_value(inner, mlen)?;
        if record_digest(hash, kind, &mvalue) != trailer.manifest_digest.bytes() {
            return Err(Error::DigestMismatch("manifest".into()));
        }
        let (manifest, sealed) = if kind == RecordKind::SealedManifest {
            let opened = open_sealed_manifest(
                inner,
                &mvalue,
                (&value, &header_digest, header_end, manifest_offset),
                limits,
                dec,
            )?;
            (opened.manifest, Some(opened.state))
        } else {
            (unpack_manifest(&mvalue, max_manifest)?, None)
        };
        let newest_len = der_len(&manifest)?;
        check_manifest(
            &manifest,
            hash,
            &header_digest,
            sealed.as_ref().map(|s| &s.digester),
            MetaLimits::of(limits),
        )?;
        if let Some(s) = &sealed
            && manifest.blobs.iter().any(|b| b.offset < s.key_epoch.1)
        {
            return format_err("a sealed blob lies before its epoch's key epoch record");
        }
        if manifest
            .blobs
            .iter()
            .any(|b| b.offset < header_end || b.offset >= manifest_offset)
        {
            return format_err("a blob offset points outside the records before the manifest");
        }
        let mut state = Self {
            header,
            header_digest,
            header_end,
            // Filled in by load_chain.
            manifest: Manifest {
                header_digest: manifest.header_digest.clone(),
                previous: None,
                chunking: None,
                blobs: Vec::new(),
                contents: Vec::new(),
                files: Vec::new(),
                transforms_used: None,
                folders: None,
                removed: None,
                previous_digest: None,
                links: None,
            },
            newest: manifest,
            history: Vec::new(),
            manifests_total: 0,
            manifest_offset,
            manifest_digest: trailer.manifest_digest,
            blob_index: BTreeMap::new(),
            blob_steps: BTreeMap::new(),
            max_manifest,
            max_manifests: limits.max_manifests,
            max_link_hops: limits.max_link_hops,
            meta_limits: MetaLimits::of(limits),
            max_records: usize::try_from(limits.max_records).unwrap_or(usize::MAX),
            max_blob_prefix: limits.max_blob_prefix,
            chain_table: Vec::new(),
            max_plugin_steps: limits.max_plugin_steps,
            sealed,
        };
        state.load_chain(inner, newest_len)?;
        Ok(state)
    }

    /// Read every manifest of the chain back along `previous`, as
    /// [`Self::read_chain`] does, and apply the deltas in order, oldest
    /// first, into the tree `manifest` holds. Every manifest's size counts
    /// toward one `max-manifest`, the newest's (`newest_len` octets)
    /// included, and every blob a delta lists must lie between the header
    /// (or, sealed, the key epoch record) and that delta's own manifest.
    fn load_chain(&mut self, inner: &mut dyn ReadSeek, newest_len: u64) -> Result<()> {
        let (older, total) = self.read_chain(inner, newest_len)?;
        self.manifests_total = total;
        let lo = self
            .sealed
            .as_ref()
            .map_or(self.header_end, |s| s.key_epoch.1);
        let mut tree = Tree::default();
        let mut tables = Vec::with_capacity(older.len() + 1);
        let mut history = Vec::with_capacity(older.len() + 1);
        let mut steps = 0u64;
        let mut blob_steps = BTreeMap::new();
        // Contents naming an index only a later delta's table holds; an
        // index past the whole table is refused where it is used.
        let mut early = Vec::new();
        for (offset, mut m) in older
            .into_iter()
            .chain(std::iter::once((self.manifest_offset, self.newest.clone())))
        {
            if m.blobs.iter().any(|b| b.offset < lo || b.offset >= offset) {
                return format_err(format!(
                    "the manifest at {offset} lists a blob outside the records before it"
                ));
            }
            // An index counts in the table as it stands after this delta, so
            // a later append can't change what an earlier one meant.
            let table = m.transforms_used.take().unwrap_or_default();
            steps += table.len() as u64;
            early.extend(
                m.contents
                    .iter()
                    .flat_map(|c| &c.prep)
                    .filter_map(|p| match p.kind {
                        StepId::Plugin(i) if i >= steps => Some((offset, i)),
                        _ => None,
                    }),
            );
            // A blob listed again keeps the table of the delta that first
            // listed it.
            for b in &m.blobs {
                blob_steps.entry(b.offset).or_insert(steps);
            }
            tables.push(table);
            history.push(tree.apply(m, offset)?);
        }
        if let Some((offset, i)) = early.into_iter().find(|(_, i)| *i < steps) {
            return format_err(format!(
                "a content in the manifest at {offset} names plugin step {i}, which only a later append's table holds"
            ));
        }
        self.chain_table = crate::steps::join_tables(tables, self.max_plugin_steps)?;
        check_link_groups(&tree.files.values().collect::<Vec<_>>())?;
        // Links are checked once the whole chain is applied: a later delta
        // can rename one, or give another its way.
        let paths = PathTree::new(tree.links.values(), [], []);
        if let Some((p, e)) = Resolver::new(&paths, self.max_link_hops).first_problem() {
            return format_err(e.describe(&p, self.max_link_hops));
        }
        self.manifest = tree.manifest(&self.newest);
        self.history = history;
        self.blob_index = self
            .manifest
            .blobs
            .iter()
            .map(|b| (b.key.der_key(), b.offset))
            .collect();
        self.blob_steps = blob_steps;
        Ok(())
    }

    /// The table of plugin steps that indexes count in: every manifest's
    /// own table, oldest first, joined when the archive was opened.
    fn chain_table(&self) -> &[TransformUse] {
        &self.chain_table
    }

    /// Read every manifest older than the newest back along `previous`,
    /// checking each against its trailer's digest, the digest the manifest
    /// after it names, the header, and that only blob records lie between
    /// two manifests; the first must have only blobs (and, sealed, the key
    /// epoch record) before it. Reads at most `max-records` records. Gives
    /// the manifests oldest first, with their offsets, and the sum of their
    /// stored sizes.
    fn read_chain(
        &self,
        inner: &mut dyn ReadSeek,
        newest_len: u64,
    ) -> Result<(Vec<(u64, Manifest)>, u64)> {
        let sealed = self.sealed.as_ref();
        let key_epoch = sealed.map(|s| s.key_epoch.0);
        let hash = self.header.digest_algorithm;
        let mut count = self.newest.transforms_used.as_ref().map_or(0, Vec::len) as u64;
        let mut manifests = Vec::new();
        let mut total = newest_len;
        let most = match sealed {
            Some(_) => max_sealed_manifest(self.max_manifest),
            None => max_packed_manifest(self.max_manifest),
        };
        let mut previous = self.newest.previous;
        let mut want = self.newest.previous_digest.clone();
        let mut hi = self.manifest_offset;
        // Every record the walk reads counts once: the newest manifest and
        // its trailer, each older manifest and trailer, and the blobs.
        let mut records = 2usize;
        while let Some(offset) = previous {
            records += 2;
            if records > self.max_records {
                return format_err(format!("more than {} records", self.max_records));
            }
            // The newest and every older one read so far, and this one.
            if manifests.len() as u64 + 2 > self.max_manifests {
                return Err(Error::Limit(format!(
                    "more than {} manifests: the chain passes max-manifests",
                    self.max_manifests
                )));
            }
            let (hdr, len, digest, tend) =
                check_previous(inner, offset, (self.header_end, hi), sealed.is_some())?;
            check_between(
                inner,
                (tend, hi),
                &mut records,
                self.max_records,
                (sealed.is_some(), None),
            )?;
            digest.check(hash, "a trailer's manifest digest")?;
            if len > most {
                return format_err(format!("the manifest at {offset} is too large"));
            }
            // What is left of max-manifest for this one to decode to, so
            // the manifests held never pass it.
            let room = self.max_manifest.saturating_sub(total);
            inner.seek(SeekFrom::Start(offset + hdr))?;
            let value = read_value(inner, len)?;
            let kind = if sealed.is_some() {
                RecordKind::SealedManifest
            } else {
                RecordKind::Manifest
            };
            let actual = record_digest(hash, kind, &value);
            if actual != digest.bytes() {
                return Err(Error::DigestMismatch(format!("the manifest at {offset}")));
            }
            check_previous_digest(want.as_ref(), &actual)?;
            let m = match sealed {
                // Its associated data names the manifest before it: the
                // offset is in the clear, the digest in that one's trailer.
                Some(st) => {
                    let sm = Sealed::from_der(&value)?;
                    let before = match sm.previous_offset {
                        None => None,
                        Some(at) => {
                            let (_, _, d, _) =
                                check_previous(inner, at, (self.header_end, offset), true)?;
                            Some(PreviousRecord {
                                offset: at,
                                digest: d,
                            })
                        }
                    };
                    let m = st
                        .unseal(&sm, offset, before, room)
                        .map_err(|e| named_at(e, offset))?;
                    check_manifest(
                        &m,
                        hash,
                        &self.header_digest,
                        Some(&st.digester),
                        self.meta_limits,
                    )?;
                    m
                }
                None => unpack_manifest(&value, room).map_err(|e| named_at(e, offset))?,
            };
            // Within max-manifest, as it decoded within what was left.
            total = total.saturating_add(der_len(&m)?);
            if m.header_digest != self.header_digest {
                return Err(Error::DigestMismatch(format!(
                    "the header digest of the manifest at {offset}"
                )));
            }
            check_previous_pair(&m, hash)?;
            if sealed.is_none() {
                check_manifest(&m, hash, &self.header_digest, None, self.meta_limits)?;
            }
            count += m.transforms_used.as_ref().map_or(0, Vec::len) as u64;
            crate::steps::check_count(count, self.max_plugin_steps)?;
            previous = m.previous;
            want = m.previous_digest.clone();
            manifests.push((offset, m));
            hi = offset;
        }
        // The first manifest of the chain must be the file's first: only
        // blobs before it. This anchors every hop at the file's real
        // records, so no manifest hidden in a blob's value can stand in.
        check_between(
            inner,
            (self.header_end, hi),
            &mut records,
            self.max_records,
            (sealed.is_some(), key_epoch),
        )?;
        manifests.reverse();
        Ok((manifests, total))
    }

    /// Walk every record and check the whole chain of manifests: the file is
    /// the header and then groups of blobs, a manifest and its trailer; every
    /// blob record is well formed; each older trailer points at its manifest
    /// and digests it; every manifest passes the same checks as the newest,
    /// and each blob it lists is a blob record before it holding that key;
    /// the first manifest has no `previous` and every later one points at
    /// the manifest just before it. The header and the newest manifest must
    /// be the ones `open` read. Returns the manifests' offsets, oldest first.
    ///
    /// The walk keeps one entry per blob record (its offset and key), not
    /// one per record, and stops after `max_records` records.
    fn check_chain(&self, inner: &mut dyn ReadSeek) -> Result<Vec<u64>> {
        self.walk_chain(inner).map(|(manifests, _)| manifests)
    }

    /// Walk every record, as [`Self::check_chain`] says, and give the
    /// manifests' offsets and the chain's joined table of plugin steps.
    fn walk_chain(&self, inner: &mut dyn ReadSeek) -> Result<(Vec<u64>, Vec<TransformUse>)> {
        let end = inner.seek(SeekFrom::End(0))?;
        let (hhdr, hlen) = read_record_head_at(inner, 0, RecordKind::ArchiveHeader)?;
        if hhdr.checked_add(hlen) != Some(self.header_end) {
            return format_err("the header changed since the archive was opened");
        }
        let mut blobs: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut manifests: Vec<u64> = Vec::new();
        let mut tables: Vec<Vec<TransformUse>> = Vec::new();
        let mut steps = 0u64;
        // The newest manifest checked so far, and its digest.
        let mut last: Option<(u64, Digest)> = None;
        let mut offset = self.header_end;
        let mut records = 1usize;
        let mut last_was_group = false;
        let mut saw_key_epoch = false;
        while offset < end {
            if records >= self.max_records {
                return format_err(format!("more than {} records", self.max_records));
            }
            let (span, hdr) = span_at(inner, offset, end)?;
            records += 1;
            last_was_group = false;
            match span.kind {
                RecordKind::Blob => {
                    let buf = read_value(inner, (span.len - hdr).min(self.max_blob_prefix))?;
                    let info = parse_blob_prefix(&buf, span.len - hdr)?;
                    // Once anything is sealed, every blob is, in the
                    // epoch whose key epoch record came before it.
                    match (&self.sealed, &info.sealing) {
                        (None, None) => {}
                        (Some(s), Some(b)) if b.epoch == s.epoch && saw_key_epoch => {}
                        _ => {
                            return format_err(format!(
                                "the blob at {offset} isn't sealed the way the archive is"
                            ));
                        }
                    }
                    blobs.insert(offset, info.key.der_key());
                }
                RecordKind::KeyEpoch => match &self.sealed {
                    Some(s) if s.key_epoch == (offset, offset + span.len) => saw_key_epoch = true,
                    Some(_) => {
                        return Err(Error::Unsupported(
                            "an encrypted archive with more than one key epoch".into(),
                        ));
                    }
                    None => {
                        return format_err(format!(
                            "a key epoch record at {offset} in a plain archive"
                        ));
                    }
                },
                RecordKind::Manifest | RecordKind::SealedManifest => {
                    let sealed = span.kind == RecordKind::SealedManifest;
                    if sealed != self.sealed.is_some() {
                        return format_err(format!(
                            "the manifest at {offset} isn't sealed the way the newest one is"
                        ));
                    }
                    let trailer = span_at(inner, offset + span.len, end)
                        .ok()
                        .map(|(t, _)| t)
                        .filter(|t| t.kind == RecordKind::Trailer)
                        .ok_or_else(|| {
                            Error::Format(format!(
                                "the manifest at {offset} isn't followed by its trailer"
                            ))
                        })?;
                    records += 1;
                    let (table, digest) =
                        self.check_group(inner, (span, hdr), trailer, &blobs, last.as_ref())?;
                    last = Some((offset, digest));
                    steps += table.len() as u64;
                    crate::steps::check_count(steps, self.max_plugin_steps)?;
                    tables.push(table);
                    manifests.push(offset);
                    last_was_group = true;
                    offset = trailer.offset + trailer.len;
                    continue;
                }
                RecordKind::Trailer | RecordKind::ArchiveHeader => {
                    return format_err(format!(
                        "a {:?} record at {offset} is out of place",
                        span.kind
                    ));
                }
            }
            offset += span.len;
        }
        if manifests.last() != Some(&self.manifest_offset) || !last_was_group {
            return format_err("the archive doesn't end with the newest manifest and its trailer");
        }
        let table = crate::steps::join_tables(tables, self.max_plugin_steps)?;
        Ok((manifests, table))
    }

    /// Check one manifest and the trailer after it, for [`Self::check_chain`].
    /// `blobs` maps each blob record before it to the DER of its key.
    /// Returns the manifest's own table of plugin steps.
    fn check_group(
        &self,
        inner: &mut dyn ReadSeek,
        (manifest, hdr): (RecordSpan, u64),
        trailer: RecordSpan,
        blobs: &BTreeMap<u64, Vec<u8>>,
        before: Option<&(u64, Digest)>,
    ) -> Result<(Vec<TransformUse>, Digest)> {
        let hash = self.header.digest_algorithm;
        let offset = manifest.offset;
        if trailer.len > MAX_TRAILER_RECORD {
            return format_err(format!("the trailer at {} is too large", trailer.offset));
        }
        inner.seek(SeekFrom::Start(trailer.offset))?;
        let t = parse_trailer_record(&read_value(inner, trailer.len)?)?;
        if t.offset()? != offset {
            return format_err(format!(
                "the trailer at {} doesn't point at its manifest",
                trailer.offset
            ));
        }
        t.manifest_digest
            .check(hash, "a trailer's manifest digest")?;
        let decoded;
        let m = if offset == self.manifest_offset {
            // Already decoded and checked by `open`; make sure it is the same.
            if t.manifest_digest != self.manifest_digest {
                return format_err("the newest manifest changed since the archive was opened");
            }
            &self.newest
        } else {
            let mlen = manifest.len - hdr;
            let most = match &self.sealed {
                Some(_) => max_sealed_manifest(self.max_manifest),
                None => max_packed_manifest(self.max_manifest),
            };
            if mlen > most {
                return format_err("the manifest is too large");
            }
            inner.seek(SeekFrom::Start(offset + hdr))?;
            let mvalue = read_value(inner, mlen)?;
            if record_digest(hash, manifest.kind, &mvalue) != t.manifest_digest.bytes() {
                return Err(Error::DigestMismatch(format!("the manifest at {offset}")));
            }
            decoded = match &self.sealed {
                Some(s) => {
                    let previous = before.map(|(o, d)| PreviousRecord {
                        offset: *o,
                        digest: d.clone(),
                    });
                    s.unseal(
                        &Sealed::from_der(&mvalue)?,
                        offset,
                        previous,
                        self.max_manifest,
                    )?
                }
                None => unpack_manifest(&mvalue, self.max_manifest)?,
            };
            check_manifest(
                &decoded,
                hash,
                &self.header_digest,
                self.sealed.as_ref().map(|s| &s.digester),
                self.meta_limits,
            )?;
            &decoded
        };
        for b in &m.blobs {
            match blobs.get(&b.offset) {
                None => {
                    return format_err(format!(
                        "the manifest at {offset} lists a blob that isn't a blob record before it"
                    ));
                }
                Some(key) if *key != b.key.der_key() => {
                    return format_err(format!(
                        "the blob record at {} holds another key than the manifest at {offset} lists",
                        b.offset
                    ));
                }
                Some(_) => {}
            }
        }
        let table = m.transforms_used.clone().unwrap_or_default();
        let digest = t.manifest_digest;
        match (before, m.previous) {
            (None, None) => Ok((table, digest)),
            (Some(_), None) => format_err(format!(
                "the manifest at {offset} has no previous manifest, but isn't the first"
            )),
            (None, Some(_)) => format_err(format!(
                "the first manifest, at {offset}, names a previous manifest"
            )),
            (Some((want, _)), Some(got)) if *want != got => format_err(format!(
                "the manifest at {offset} doesn't point at the manifest before it"
            )),
            (Some((_, d)), Some(_)) => {
                check_previous_digest(m.previous_digest.as_ref(), d.bytes())?;
                Ok((table, digest))
            }
        }
    }

    /// Read a blob record's fields, up to its payload.
    ///
    /// # Errors
    /// If the key isn't in the manifest or the record is malformed.
    fn blob_info(&self, inner: &mut dyn ReadSeek, key: &Digest) -> Result<BlobInfo> {
        let offset = *self
            .blob_index
            .get(&key.der_key())
            .ok_or_else(|| Error::Usage("no blob with that key in the archive".into()))?;
        let (rhdr, rlen) = read_record_head_at(inner, offset, RecordKind::Blob)?;
        if offset.saturating_add(rhdr).saturating_add(rlen) > self.manifest_offset {
            return format_err(format!("the blob at {offset} runs into the manifest"));
        }
        let take = rlen.min(self.max_blob_prefix);
        let buf = read_value(inner, take)?;
        let mut info = parse_blob_prefix(&buf, rlen)?;
        if info.key != *key {
            return format_err("blob record's key doesn't match the manifest");
        }
        // An index past the whole table is refused where it is resolved.
        if let StepId::Plugin(i) = info.codec.codec
            && i >= self.blob_steps.get(&offset).copied().unwrap_or(0)
            && i < self.chain_table.len() as u64
        {
            return format_err(format!(
                "the blob at {offset} names plugin step {i}, which only a later append's table holds"
            ));
        }
        match (&self.sealed, &info.sealing) {
            (None, None) => {}
            (Some(s), Some(b)) if b.epoch == s.epoch => {}
            (Some(_), Some(_)) => return format_err("a sealed blob names another epoch"),
            (Some(_), None) => {
                return format_err("a sealed manifest lists a blob that isn't sealed");
            }
            (None, Some(_)) => return format_err("a plain manifest lists a sealed blob"),
        }
        info.payload_offset += offset + rhdr;
        Ok(info)
    }

    /// Copy a blob's payload to `out`, checking its payload digest.
    ///
    /// The bytes go to `out` as they are read, before the digest is checked:
    /// treat them as unverified until this returns `Ok`. For a stored blob
    /// the payload digest is the blob key, so `Ok` ties the bytes to the
    /// manifest. For other codecs the caller must check the decoded bytes
    /// against the key.
    ///
    /// # Errors
    /// If reading fails or the payload digest doesn't match.
    /// A reader over a blob's payload that hashes it as it goes.
    fn open_payload<'a>(
        &self,
        inner: &'a mut dyn ReadSeek,
        key: &Digest,
    ) -> Result<(BlobInfo, PayloadReader<'a>)> {
        let info = self.blob_info(inner, key)?;
        inner.seek(SeekFrom::Start(info.payload_offset))?;
        if let (Some(s), Some(sealing)) = (&self.sealed, &info.sealing) {
            let aad = BlobAad {
                record_type: 1,
                header_digest: self.header_digest.clone(),
                epoch: s.epoch,
                key: info.key.clone(),
                codec: info.codec.clone(),
                decoded_size: info.decoded_size,
                segment_size: sealing.segment_size,
            }
            .to_der()?;
            let salt: [u8; 32] = sealing
                .salt
                .as_bytes()
                .try_into()
                .expect("checked: 32 octets");
            let rk = record_key(
                s.hash,
                s.keys.blob_master.bytes(),
                &salt,
                b"Lysis blob",
                &aad,
            )?;
            let open = OpenReader::new(
                inner,
                s.aead,
                &rk,
                &aad,
                sealing.segment_size,
                info.payload_len,
            )?;
            return Ok((
                info,
                PayloadReader {
                    inner: Payload::Sealed(Box::new(open)),
                },
            ));
        }
        let hasher = info
            .payload_digest
            .check_plain("a payload digest")?
            .hasher();
        let reader = PayloadReader {
            inner: Payload::Plain {
                inner,
                left: info.payload_len,
                hasher: Box::new(hasher),
                want: info.payload_digest.bytes().to_vec(),
            },
        };
        Ok((info, reader))
    }

    /// `read_payload` hands out a payload's octets as they are, so it
    /// refuses an encrypted archive, whose payloads are sealed.
    fn refuse_sealed_read(&self) -> Result<()> {
        if self.sealed.is_some() {
            return Err(Error::Usage(
                "a sealed payload is read with open_payload, which checks its tags".into(),
            ));
        }
        Ok(())
    }

    fn read_payload(
        &self,
        inner: &mut dyn ReadSeek,
        key: &Digest,
        out: &mut dyn Write,
    ) -> Result<BlobInfo> {
        let info = self.blob_info(inner, key)?;
        inner.seek(SeekFrom::Start(info.payload_offset))?;
        let mut hasher = info
            .payload_digest
            .check_plain("a payload digest")?
            .hasher();
        let mut left = info.payload_len;
        let mut buf = vec![0u8; BUF];
        while left > 0 {
            let n = usize::try_from(left.min(BUF as u64)).expect("at most BUF");
            inner.read_exact(&mut buf[..n])?;
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            left -= n as u64;
        }
        if hasher.finalize() != info.payload_digest.bytes() {
            return Err(Error::DigestMismatch("blob payload".into()));
        }
        Ok(info)
    }
}

impl<R: Read + Seek> ContainerReader<R> {
    /// Open an archive: read the header, find the trailer, check and read
    /// the newest manifest.
    ///
    /// This reads the header, the trailer and the newest manifest only. It
    /// checks that `previous`, when present, points at a manifest record
    /// before the newest one, but it can't tell whether a manifest without
    /// `previous` is really the first: [`Self::check_chain`] walks every
    /// record to check that.
    ///
    /// # Errors
    /// If the file isn't a valid Lysis archive this version can read.
    pub fn open(inner: R) -> Result<Self> {
        Self::open_with_limits(inner, &ReaderLimits::default())
    }

    /// Open an archive as [`Self::open`] does, with the given limits.
    ///
    /// # Errors
    /// As [`Self::open`], and [`Error::Usage`] when a limit is above its
    /// ceiling.
    pub fn open_with_limits(inner: R, limits: &ReaderLimits) -> Result<Self> {
        Self::open_decrypting(inner, limits, &Decryption::default())
    }

    /// Open an archive as [`Self::open_with_limits`] does, decrypting an
    /// encrypted one with one of `dec`'s passwords, and refusing a plain one
    /// when `dec` requires encryption.
    ///
    /// # Errors
    /// As [`Self::open_with_limits`]; [`Error::Usage`] for an encrypted
    /// archive with no password given, one that no password given opens, or
    /// a plain one when encryption is required; [`Error::Limit`] when its
    /// slots pass `dec`'s limits.
    pub fn open_decrypting(mut inner: R, limits: &ReaderLimits, dec: &Decryption) -> Result<Self> {
        let state = ReaderState::open(&mut inner, limits, dec)?;
        Ok(Self { inner, state })
    }

    /// Whether the archive is encrypted.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.state.sealed.is_some()
    }

    /// How the archive's content and blob digests are made: keyed with the
    /// epoch's index key in an encrypted archive, `None` in a plain one,
    /// where each digest names its own hash.
    #[must_use]
    pub fn digester(&self) -> Option<&Digester> {
        self.state.sealed.as_ref().map(|s| &s.digester)
    }

    /// Read a blob's whole payload and check it against its payload digest,
    /// sealed or not.
    ///
    /// # Errors
    /// [`Error::DigestMismatch`] when it doesn't match, or if it can't be
    /// read.
    pub fn check_payload(&mut self, key: &Digest) -> Result<BlobInfo> {
        self.state
            .read_payload(&mut self.inner, key, &mut io::sink())
    }

    #[cfg(test)]
    fn open_limited(inner: R, max_manifest: u64) -> Result<Self> {
        Self::open_with_limits(
            inner,
            &ReaderLimits {
                max_manifest,
                ..ReaderLimits::default()
            },
        )
    }

    /// The archive header.
    #[must_use]
    pub fn header(&self) -> &ArchiveHeader {
        &self.state.header
    }

    /// The digest of the DER header, with the header's hash, as every
    /// manifest records it.
    #[must_use]
    pub fn header_digest(&self) -> &Digest {
        &self.state.header_digest
    }

    /// The archive's tree: every manifest of the chain applied in order, as
    /// one manifest. Its `previous`, `previous_digest` and table of plugin
    /// steps are the newest delta's own; [`Self::transforms`] gives the
    /// chain's whole table. No record holds it: a digest or signature
    /// covers the stored records, so check [`Self::newest_delta`] instead.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.state.manifest
    }

    /// The `max-link-hops` this reader was opened with.
    #[must_use]
    pub const fn max_link_hops(&self) -> u64 {
        self.state.max_link_hops
    }

    /// The newest manifest, as stored: the delta the newest append wrote.
    #[must_use]
    pub fn newest_delta(&self) -> &Manifest {
        &self.state.newest
    }

    /// What each manifest of the chain changed, oldest first.
    #[must_use]
    pub fn history(&self) -> &[Delta] {
        &self.state.history
    }

    /// Offset of the newest manifest record.
    #[must_use]
    pub fn manifest_offset(&self) -> u64 {
        self.state.manifest_offset
    }

    /// Give back the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Walk every record and check the whole chain of manifests, as
    /// `lysis verify` does. It reads every record header and every manifest
    /// (each up to the manifest size limit), but no payload. Returns the
    /// manifests' offsets, oldest first.
    ///
    /// # Errors
    /// If the records aren't the header followed by groups of blobs, a
    /// manifest and its trailer; if an older trailer or manifest is damaged
    /// or breaks a manifest rule; or if a manifest after the first lacks
    /// `previous` or doesn't point at the manifest just before it.
    pub fn check_chain(&mut self) -> Result<Vec<u64>> {
        self.state.check_chain(&mut self.inner)
    }

    /// The table of plugin steps that blobs and prep steps index into: the
    /// tables of every manifest in the chain, oldest first, joined when the
    /// archive was opened. Each index is also below the table as it stood at
    /// the delta that lists it.
    ///
    /// # Errors
    /// None since the table is joined at open; kept for callers.
    pub fn transforms(&mut self) -> Result<&[TransformUse]> {
        Ok(self.state.chain_table())
    }

    /// Read a blob record's fields, up to its payload.
    ///
    /// # Errors
    /// If the key isn't in the manifest or the record is malformed.
    pub fn blob_info(&mut self, key: &Digest) -> Result<BlobInfo> {
        self.state.blob_info(&mut self.inner, key)
    }

    /// Copy a blob's payload to `out`, checking its payload digest.
    ///
    /// The bytes go to `out` as they are read, before the digest is checked:
    /// treat them as unverified until this returns `Ok`. For a stored blob
    /// the payload digest is the blob key, so `Ok` ties the bytes to the
    /// manifest. For other codecs the caller must check the decoded bytes
    /// against the key. A sealed payload is read with [`Self::open_payload`],
    /// which checks its tags, and its digest with [`Self::check_payload`].
    ///
    /// # Errors
    /// If reading fails or the payload digest doesn't match; [`Error::Usage`]
    /// in an encrypted archive, whose payloads are sealed.
    pub fn read_payload(&mut self, key: &Digest, out: &mut impl Write) -> Result<BlobInfo> {
        self.state.refuse_sealed_read()?;
        self.state.read_payload(&mut self.inner, key, out)
    }

    /// A reader over a blob's payload, straight from the archive, and the
    /// blob's fields. The bytes are unverified until the reader's `finish`
    /// returns `Ok`; a decoder may read them first, as long as nothing it
    /// produces is trusted before then.
    ///
    /// # Errors
    /// If the key isn't in the manifest or the record is malformed.
    pub fn open_payload(&mut self, key: &Digest) -> Result<(BlobInfo, PayloadReader<'_>)> {
        self.state.open_payload(&mut self.inner, key)
    }
}

/// Writes a new archive, or appends to an existing one.
#[derive(Debug)]
pub struct ContainerWriter<W> {
    out: W,
    state: WriterState,
}

/// What a writer keeps between records. Its methods hold the logic and take
/// the stream as a trait object.
#[derive(Debug)]
struct WriterState {
    pos: u64,
    /// The header's hash: used for the digests of structures, and the
    /// default for callers.
    hash: HashAlgorithm,
    header_digest: Digest,
    previous: Option<u64>,
    /// The digest of the manifest record at `previous`.
    previous_digest: Option<Digest>,
    chunking: Option<crate::format::ChunkingParams>,
    /// Maps keyed by the DER of the digest.
    blobs: BTreeMap<Vec<u8>, BlobLocation>,
    contents: BTreeMap<Vec<u8>, Content>,
    /// How many parts `contents` lists, all told.
    parts: u64,
    files: BTreeMap<String, FileEntry>,
    folders: BTreeMap<String, FolderEntry>,
    links: BTreeMap<String, LinkEntry>,
    /// The most links a link may go through; see
    /// [`ContainerWriter::set_max_link_hops`].
    max_link_hops: u64,
    /// Set while a record is half written; a failure leaves it set.
    failed: bool,
    /// Largest manifest this writer produces, by its DER.
    max_manifest: u64,
    /// The zstd level its manifest is compressed at.
    manifest_level: u32,
    /// For an append, what the reader knew of the archive (its lists moved
    /// into the maps above), to resolve the plugin steps of what it reuses.
    prior: Option<Box<ReaderState>>,
    /// For an append, what the tree held before it: the delta it writes is
    /// what changed since.
    base: Option<Base>,
    /// The plugin steps this manifest adds to the chain's table.
    new_steps: Vec<TransformUse>,
    /// The epoch every record is sealed in, when the archive is encrypted.
    seal: Option<SealState>,
}

/// What an append's tree held before it: the keys of its blobs and
/// contents, which an append can only add to, and its files.
#[derive(Debug)]
struct Base {
    blobs: std::collections::BTreeSet<Vec<u8>>,
    contents: std::collections::BTreeSet<Vec<u8>>,
    files: BTreeMap<String, FileEntry>,
    folders: BTreeMap<String, FolderEntry>,
    links: BTreeMap<String, LinkEntry>,
    /// The DER sizes of the chain's manifests, together.
    manifests_total: u64,
}

/// What an encrypting writer keeps of its epoch.
#[derive(Debug)]
struct SealState {
    epoch: u64,
    aead: Aead,
    hash: HashAlgorithm,
    segment: u64,
    keys: EpochKeys,
    digester: Digester,
    /// The `KeyEpoch` record's offset and digest, for the manifest's
    /// associated data.
    key_epoch: (u64, Digest),
}

/// A writer that hashes what goes through it and counts it, and passes it
/// on to `out` when there is one.
struct HashSink<'a> {
    out: Option<&'a mut dyn Write>,
    hasher: crate::hash::Hasher,
    len: u64,
}

impl Write for HashSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(out) = self.out.as_mut() {
            out.write_all(buf)?;
        }
        self.hasher.update(buf);
        self.len += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.as_mut().map_or(Ok(()), |o| o.flush())
    }
}

impl WriterState {
    fn usable(&self) -> Result<()> {
        if self.failed {
            return Err(Error::Usage(
                "the writer failed earlier; the archive is incomplete".into(),
            ));
        }
        Ok(())
    }

    fn create(out: &mut dyn WriteSeek, header: &ArchiveHeader) -> Result<Self> {
        if out.stream_position()? != 0 {
            return Err(Error::Usage("a new archive must start at offset 0".into()));
        }
        if header.version != crate::format::VERSION_V1 {
            return Err(Error::Usage("only format v1 can be written".into()));
        }
        let value = header.to_der()?;
        let rec = wrap_record(RecordKind::ArchiveHeader, &value);
        out.write_all(&rec)?;
        Ok(Self {
            pos: rec.len() as u64,
            hash: header.digest_algorithm,
            header_digest: Digest::of(header.digest_algorithm, &value),
            previous: None,
            previous_digest: None,
            chunking: None,
            blobs: BTreeMap::new(),
            contents: BTreeMap::new(),
            parts: 0,
            files: BTreeMap::new(),
            folders: BTreeMap::new(),
            links: BTreeMap::new(),
            max_link_hops: crate::limits::MAX_LINK_HOPS.default,
            failed: false,
            max_manifest: MAX_MANIFEST_RECORD,
            manifest_level: MANIFEST_ZSTD_LEVEL,
            prior: None,
            base: None,
            new_steps: Vec::new(),
            seal: None,
        })
    }

    /// Start an encrypted archive's one epoch, right after its header: a
    /// fresh content key, a password slot for each of `enc`'s passwords
    /// with fresh salts, and its `KeyEpoch` record.
    fn start_epoch(
        &mut self,
        out: &mut dyn Write,
        header: &ArchiveHeader,
        enc: &crate::crypt::Encryption,
    ) -> Result<()> {
        enc.check()?;
        let value = header.to_der()?;
        let ctx = EpochContext {
            header: &value,
            epoch: 0,
            aead: enc.aead,
            hash: header.digest_algorithm,
        };
        let ck = crate::crypt::ContentKey::random()?;
        let specs = enc
            .passwords
            .iter()
            .map(crate::crypt::PasswordSpec::fresh)
            .collect::<Result<Vec<_>>>()?;
        let epoch = crate::crypt::make_epoch_with(&ctx, &ck, &specs, &enc.keys, &enc.limits)?;
        let keys = crate::crypt::epoch_keys_for(&ctx, &epoch, &ck)?;
        let rec = encode_record(RecordKind::KeyEpoch, &epoch)?;
        let offset = self.pos;
        self.failed = true;
        out.write_all(&rec)?;
        self.pos += rec.len() as u64;
        self.failed = false;
        self.seal = Some(SealState {
            epoch: 0,
            aead: enc.aead,
            hash: ctx.hash,
            segment: enc.segment_size,
            digester: Digester::keyed(ctx.hash, keys.index_key.bytes()),
            keys,
            key_epoch: (offset, Digest::of(self.hash, &rec)),
        });
        Ok(())
    }

    /// How this writer's content and blob digests must be made.
    fn digester(&self) -> Digester {
        self.seal
            .as_ref()
            .map_or(Digester::Plain(self.hash), |s| s.digester.clone())
    }

    /// Check a content or blob digest a caller gives: keyed with the
    /// epoch's HMAC when the archive is encrypted, plain otherwise.
    fn check_digest(&self, d: &Digest, what: &str) -> Result<()> {
        check_content_digest(d, self.seal.as_ref().map(|s| &s.digester), what)
            .map_err(|e| Error::Usage(e.to_string()))
    }

    fn has_blob(&self, key: &Digest) -> bool {
        self.blobs.contains_key(&key.der_key())
    }

    fn has_content(&self, original_digest: &Digest) -> bool {
        self.contents.contains_key(&original_digest.der_key())
    }

    fn write_blob(
        &mut self,
        out: &mut dyn Write,
        key: Digest,
        codec: CodecInfo,
        decoded_size: u64,
        payload: &mut dyn ReadSeek,
    ) -> Result<u64> {
        self.usable()?;
        crate::steps::check_written_codec(&codec)?;
        if self.seal.is_some() {
            return self.write_sealed_blob(out, key, codec, decoded_size, payload);
        }
        let key_hash = key.check_plain("the blob key")?;
        if self.has_blob(&key) {
            return Err(Error::Usage(
                "a blob with that key is already in the archive".into(),
            ));
        }
        let start = payload.stream_position()?;
        let mut hasher = key_hash.hasher();
        let mut buf = vec![0u8; BUF];
        let mut payload_len = 0u64;
        loop {
            let n = payload.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            payload_len += n as u64;
        }
        let payload_digest = Digest::from_bytes(key_hash, hasher.finalize());
        if codec.codec == Codec::Stored && (payload_digest != key || decoded_size != payload_len) {
            return Err(Error::Usage(
                "the key doesn't match the stored payload".into(),
            ));
        }

        let mut prefix = Vec::new();
        key.encode_to_vec(&mut prefix)?;
        codec.encode_to_vec(&mut prefix)?;
        decoded_size.encode_to_vec(&mut prefix)?;
        payload_digest.encode_to_vec(&mut prefix)?;
        prefix.push(0x04);
        prefix.extend(encode_length(payload_len));
        let seq_len = prefix.len() as u64 + payload_len;
        let mut seq_hdr = vec![0x30];
        seq_hdr.extend(encode_length(seq_len));
        let rec_len = seq_hdr.len() as u64 + seq_len;
        if (seq_hdr.len() + prefix.len()) as u64 > MAX_BLOB_PREFIX {
            return Err(Error::Usage(
                "the blob's fields before its payload are too large".into(),
            ));
        }
        let mut rec_hdr = vec![RecordKind::Blob.tag_byte()];
        rec_hdr.extend(encode_length(rec_len));

        let offset = self.pos;
        self.failed = true;
        out.write_all(&rec_hdr)?;
        out.write_all(&seq_hdr)?;
        out.write_all(&prefix)?;
        payload.seek(SeekFrom::Start(start))?;
        let mut hasher = key_hash.hasher();
        let copied = copy_hashed(payload, out, &mut hasher, &mut buf)?;
        if copied != payload_len || hasher.finalize() != payload_digest.bytes() {
            return Err(Error::Io(io::Error::other(
                "payload changed while it was written",
            )));
        }
        self.pos += rec_hdr.len() as u64 + rec_len;
        self.failed = false;
        self.blobs
            .insert(key.der_key(), BlobLocation { key, offset });
        Ok(offset)
    }

    /// Write a blob whose payload is sealed: the codec's output, sealed in
    /// segments under a key of its own, with the payload digest over the
    /// sealed octets. AES-256-GCM-SIV is deterministic, so the payload is
    /// sealed once to digest it and again to write it, and the two must
    /// match.
    fn write_sealed_blob(
        &mut self,
        out: &mut dyn Write,
        key: Digest,
        codec: CodecInfo,
        decoded_size: u64,
        payload: &mut dyn ReadSeek,
    ) -> Result<u64> {
        let seal = self.seal.as_ref().expect("called only when sealing");
        check_content_digest(&key, Some(&seal.digester), "the blob key")
            .map_err(|e| Error::Usage(e.to_string()))?;
        if self.has_blob(&key) {
            return Err(Error::Usage(
                "a blob with that key is already in the archive".into(),
            ));
        }
        let start = payload.stream_position()?;
        let plain_len = payload
            .seek(SeekFrom::End(0))?
            .checked_sub(start)
            .ok_or_else(|| Error::Usage("the payload starts past its end".into()))?;
        if codec.codec == Codec::Stored {
            if decoded_size != plain_len {
                return Err(Error::Usage(
                    "the size doesn't match the stored payload".into(),
                ));
            }
            let mut plain = HashSink {
                out: None,
                hasher: seal.digester.hasher(),
                len: 0,
            };
            payload.seek(SeekFrom::Start(start))?;
            io::copy(&mut io::Read::take(&mut *payload, plain_len), &mut plain)?;
            if plain.len != plain_len || seal.digester.wrap(plain.hasher.finalize()) != key {
                return Err(Error::Usage(
                    "the blob key doesn't match the stored payload".into(),
                ));
            }
        }
        let sealed_len = crate::crypt::sealed_len(plain_len, seal.segment)
            .ok_or_else(|| Error::Usage("the payload is too large to seal".into()))?;
        let sealing = Sealing {
            epoch: seal.epoch,
            salt: OctetString::new(crate::crypt::random_salt()?)?,
            segment_size: seal.segment,
        };
        let aad = BlobAad {
            record_type: 1,
            header_digest: self.header_digest.clone(),
            epoch: seal.epoch,
            key: key.clone(),
            codec: codec.clone(),
            decoded_size,
            segment_size: seal.segment,
        }
        .to_der()?;
        let salt: [u8; 32] = sealing.salt.as_bytes().try_into().expect("32 octets");
        let rk = record_key(
            seal.hash,
            seal.keys.blob_master.bytes(),
            &salt,
            b"Lysis blob",
            &aad,
        )?;
        let seal_into = |sink: &mut dyn Write, payload: &mut dyn ReadSeek| -> Result<()> {
            payload.seek(SeekFrom::Start(start))?;
            let mut w = crate::crypt::SealWriter::new(sink, seal.aead, &rk, &aad, seal.segment)?;
            io::copy(payload, &mut w)?;
            w.finish()?;
            Ok(())
        };
        let mut digest = HashSink {
            out: None,
            hasher: seal.hash.hasher(),
            len: 0,
        };
        seal_into(&mut digest, payload)?;
        if digest.len != sealed_len {
            return Err(Error::Io(io::Error::other(
                "payload changed while it was sealed",
            )));
        }
        let payload_digest = Digest::from_bytes(seal.hash, digest.hasher.finalize());

        let mut prefix = Vec::new();
        key.encode_to_vec(&mut prefix)?;
        lysis_der::explicit(0, &sealing).encode_to_vec(&mut prefix)?;
        codec.encode_to_vec(&mut prefix)?;
        decoded_size.encode_to_vec(&mut prefix)?;
        payload_digest.encode_to_vec(&mut prefix)?;
        prefix.push(0x04);
        prefix.extend(encode_length(sealed_len));
        let seq_len = prefix.len() as u64 + sealed_len;
        let mut seq_hdr = vec![0x30];
        seq_hdr.extend(encode_length(seq_len));
        let rec_len = seq_hdr.len() as u64 + seq_len;
        if (seq_hdr.len() + prefix.len()) as u64 > MAX_BLOB_PREFIX {
            return Err(Error::Usage(
                "the blob's fields before its payload are too large".into(),
            ));
        }
        let mut rec_hdr = vec![RecordKind::Blob.tag_byte()];
        rec_hdr.extend(encode_length(rec_len));

        let offset = self.pos;
        self.failed = true;
        out.write_all(&rec_hdr)?;
        out.write_all(&seq_hdr)?;
        out.write_all(&prefix)?;
        let mut written = HashSink {
            out: Some(out),
            hasher: seal.hash.hasher(),
            len: 0,
        };
        seal_into(&mut written, payload)?;
        if written.len != sealed_len || written.hasher.finalize() != payload_digest.bytes() {
            return Err(Error::Io(io::Error::other(
                "payload changed while it was written",
            )));
        }
        self.pos += rec_hdr.len() as u64 + rec_len;
        self.failed = false;
        self.blobs
            .insert(key.der_key(), BlobLocation { key, offset });
        Ok(offset)
    }

    fn add_content(&mut self, content: Content) -> Result<()> {
        self.usable()?;
        crate::steps::check_content_prep(&content).map_err(Error::Usage)?;
        crate::steps::check_written_prep(&content)?;
        if content.parts.is_empty() && content.original_size != 0 {
            return Err(Error::Usage("a non-empty content needs parts".into()));
        }
        self.check_digest(&content.original_digest, "the content digest")?;
        for p in &content.parts {
            self.check_digest(p, "a content part")?;
            if !self.has_blob(p) {
                return Err(Error::Usage(
                    "a content part is not a blob in the archive".into(),
                ));
            }
        }
        if let Some(r) = &content.restored_digest {
            self.check_digest(r, "the restored digest")?;
        }
        let k = content.original_digest.der_key();
        if self.contents.contains_key(&k) {
            return Err(Error::Usage(
                "that content is already in the archive".into(),
            ));
        }
        self.parts += content.parts.len() as u64;
        self.contents.insert(k, content);
        Ok(())
    }

    /// The link at one of `path`'s folders, as a problem to name.
    fn under_link(&self, path: &str) -> Option<String> {
        ancestors(path)
            .find(|a| self.links.contains_key(*a))
            .map(|l| format!("{path:?} would be under the link {l:?}"))
    }

    /// Refuse an entry at `path` with a stream whose content the archive
    /// doesn't hold.
    fn streams_held(&self, path: &str, meta: Option<&EntryMetadata>) -> Result<()> {
        for s in meta.and_then(|m| m.streams.as_ref()).into_iter().flatten() {
            self.check_digest(&s.content, "a stream's content digest")?;
            if !self.has_content(&s.content) {
                return Err(Error::Usage(format!(
                    "no content for the stream {:?} of {path:?}",
                    s.name
                )));
            }
        }
        Ok(())
    }

    fn add_file(&mut self, entry: FileEntry) -> Result<()> {
        self.usable()?;
        check_path(&entry.path).map_err(|e| Error::Usage(e.to_string()))?;
        self.check_digest(&entry.content, "the file's content digest")?;
        if !self.has_content(&entry.content) {
            return Err(Error::Usage(format!("no content for {:?}", entry.path)));
        }
        self.streams_held(&entry.path, entry.meta.as_ref())?;
        if let Some(e) = self.under_link(&entry.path) {
            return Err(Error::Usage(e));
        }
        if !self.files.contains_key(&entry.path)
            && let Some(e) = file_and_folder(&self.files, &entry.path)
        {
            return Err(Error::Usage(format!("the archive would have {e}")));
        }
        if let Some(e) = folder_under(&self.folders, &entry.path) {
            return Err(Error::Usage(format!("the archive would have {e}")));
        }
        if let Some(l) = tree_at(&self.links, &entry.path)
            .into_iter()
            .find(|l| *l != entry.path)
        {
            return Err(Error::Usage(format!(
                "the archive would have both a file {:?} and the link {l:?} under it",
                entry.path
            )));
        }
        // A file where a folder or a link was takes its place.
        self.folders.remove(&entry.path);
        self.links.remove(&entry.path);
        self.files.insert(entry.path.clone(), entry);
        Ok(())
    }

    fn add_folder(&mut self, entry: FolderEntry) -> Result<()> {
        self.streams_held(&entry.path, entry.meta.as_ref())?;
        self.usable()?;
        check_path(&entry.path).map_err(|e| Error::Usage(e.to_string()))?;
        let path = entry.path.as_str();
        // Only a folder has things under it: a file or a link there now
        // has nothing under it, so the folder takes its place.
        if let Some(e) = self.under_link(path) {
            return Err(Error::Usage(e));
        }
        if let Some(file) = ancestors(path).find(|a| self.files.contains_key(*a)) {
            return Err(Error::Usage(format!(
                "the archive would have both a file {file:?} and {path:?} under it"
            )));
        }
        self.files.remove(path);
        self.links.remove(path);
        self.folders.insert(entry.path.clone(), entry);
        Ok(())
    }

    fn add_link(&mut self, entry: LinkEntry) -> Result<()> {
        self.usable()?;
        check_path(&entry.path).map_err(|e| Error::Usage(e.to_string()))?;
        if let Some(why) = crate::links::target_problem(&entry.target) {
            return Err(Error::Usage(why));
        }
        let path = entry.path.as_str();
        let under = |p: &String| p.as_str() != path;
        if let Some(other) = tree_at(&self.files, path)
            .into_iter()
            .chain(tree_at(&self.folders, path))
            .chain(tree_at(&self.links, path))
            .find(under)
        {
            return Err(Error::Usage(format!(
                "{other:?} would be under the link {path:?}"
            )));
        }
        if let Some(e) = self.under_link(path) {
            return Err(Error::Usage(e));
        }
        if let Some(file) = ancestors(path).find(|a| self.files.contains_key(*a)) {
            return Err(Error::Usage(format!(
                "the archive would have both a file {file:?} and {path:?} under it"
            )));
        }
        // A link where a file or a folder was takes its place.
        self.files.remove(path);
        self.folders.remove(path);
        self.links.insert(entry.path.clone(), entry);
        Ok(())
    }

    fn remove(&mut self, path: &str) -> Result<()> {
        self.usable()?;
        // Taking a link away never makes another lead out: a target only
        // climbs before its first name, so it dangles at worst.
        if self.links.remove(path).is_none()
            && self.files.remove(path).is_none()
            && self.folders.remove(path).is_none()
        {
            return Err(Error::Usage(format!("{path:?} isn't in the archive")));
        }
        Ok(())
    }

    fn remove_tree(&mut self, path: &str) -> Result<Vec<String>> {
        self.usable()?;
        check_path(path).map_err(|e| Error::Usage(e.to_string()))?;
        let files = tree_at(&self.files, path);
        let folders = tree_at(&self.folders, path);
        let links = tree_at(&self.links, path);
        if files.is_empty() && folders.is_empty() && links.is_empty() {
            return Err(Error::Usage(format!("{path:?} isn't in the archive")));
        }
        for p in &links {
            self.links.remove(p);
        }
        for p in &files {
            self.files.remove(p);
        }
        for p in &folders {
            self.folders.remove(p);
        }
        let mut gone = files;
        gone.extend(folders);
        gone.extend(links);
        gone.sort();
        Ok(gone)
    }

    fn keep_folder(&mut self, entry: FolderEntry) -> Result<bool> {
        self.usable()?;
        check_path(&entry.path).map_err(|e| Error::Usage(e.to_string()))?;
        let path = entry.path.as_str();
        if self.files.contains_key(path)
            || self.folders.contains_key(path)
            || self.links.contains_key(path)
        {
            return Ok(false);
        }
        self.add_folder(entry)?;
        Ok(true)
    }

    /// Add `entry` unless it needs none: nothing of it is recorded, it has
    /// no entry yet, and the entries under it make it anyway.
    fn add_folder_if_needed(&mut self, entry: FolderEntry) -> Result<()> {
        let bare = entry.modified.is_none() && entry.mode.is_none() && entry.meta.is_none();
        if bare && !self.is_folder(&entry.path) && self.holds_under(&entry.path) {
            return Ok(());
        }
        self.add_folder(entry)
    }

    fn holds_under(&self, path: &str) -> bool {
        let under = format!("{path}/");
        let first = |keys: &mut dyn Iterator<Item = &String>| {
            keys.next().is_some_and(|k| k.starts_with(&under))
        };
        first(&mut self.files.range(under.clone()..).map(|(k, _)| k))
            || first(&mut self.folders.range(under.clone()..).map(|(k, _)| k))
            || first(&mut self.links.range(under.clone()..).map(|(k, _)| k))
    }

    fn rename(&mut self, old: &str, new: &str) -> Result<Vec<(String, String)>> {
        self.usable()?;
        for p in [old, new] {
            check_path(p).map_err(|e| Error::Usage(e.to_string()))?;
        }
        if new == old || new.starts_with(&format!("{old}/")) {
            return Err(Error::Usage(format!(
                "{old:?} can't be renamed into itself, as {new:?}"
            )));
        }
        let to = |p: &str| format!("{new}{}", &p[old.len()..]);
        let file_moves = tree_at(&self.files, old);
        let folder_moves = tree_at(&self.folders, old);
        let link_moves = tree_at(&self.links, old);
        if file_moves.is_empty() && folder_moves.is_empty() && link_moves.is_empty() {
            return Err(Error::Usage(format!("{old:?} isn't in the archive")));
        }
        // Build the result aside, so a refused rename changes nothing.
        let mut files = self.files.clone();
        let mut folders = self.folders.clone();
        let mut links = self.links.clone();
        let file_entries: Vec<FileEntry> = file_moves
            .iter()
            .map(|p| files.remove(p).expect("listed"))
            .collect();
        let folder_entries: Vec<FolderEntry> = folder_moves
            .iter()
            .map(|p| folders.remove(p).expect("listed"))
            .collect();
        let link_entries: Vec<LinkEntry> = link_moves
            .iter()
            .map(|p| links.remove(p).expect("listed"))
            .collect();
        if !tree_at(&files, new).is_empty()
            || !tree_at(&folders, new).is_empty()
            || !tree_at(&links, new).is_empty()
        {
            return Err(Error::Usage(format!(
                "{new:?} already exists in the archive"
            )));
        }
        let mut moves =
            Vec::with_capacity(file_moves.len() + folder_moves.len() + link_moves.len());
        for (from, mut entry) in file_moves.into_iter().zip(file_entries) {
            entry.path = to(&from);
            check_path(&entry.path).map_err(|e| Error::Usage(e.to_string()))?;
            moves.push((from, entry.path.clone()));
            files.insert(entry.path.clone(), entry);
        }
        for (from, mut entry) in folder_moves.into_iter().zip(folder_entries) {
            entry.path = to(&from);
            check_path(&entry.path).map_err(|e| Error::Usage(e.to_string()))?;
            moves.push((from, entry.path.clone()));
            folders.insert(entry.path.clone(), entry);
        }
        // A link keeps its target text, so where it leads may change.
        for (from, mut entry) in link_moves.into_iter().zip(link_entries) {
            entry.path = to(&from);
            check_path(&entry.path).map_err(|e| Error::Usage(e.to_string()))?;
            moves.push((from, entry.path.clone()));
            links.insert(entry.path.clone(), entry);
        }
        moves.sort();
        for (_, to) in &moves {
            if let Some(e) = leaf_problem(&files, &folders, &links, to) {
                return Err(Error::Usage(format!("the archive would have {e}")));
            }
        }
        check_links(&links, self.max_link_hops)?;
        let all: Vec<&str> = files
            .keys()
            .chain(folders.keys())
            .chain(links.keys())
            .map(String::as_str)
            .collect();
        let folder_list: Vec<&str> = folders.keys().map(String::as_str).collect();
        check_rename_here(&all, &folder_list, &moves, new)?;
        self.files = files;
        self.folders = folders;
        self.links = links;
        Ok(moves)
    }

    fn is_folder(&self, path: &str) -> bool {
        self.folders.contains_key(path)
    }

    /// Take away every link that doesn't resolve inside the archive; gives
    /// each with its problem, in path order. A link that went through one
    /// of them has the same problem, so none is left that leads out.
    fn drop_bad_links(&mut self) -> Vec<(String, LinkProblem)> {
        let bad = self.link_problems();
        for (p, _) in &bad {
            self.links.remove(p);
        }
        bad
    }

    /// Each link that doesn't resolve inside the archive as it stands,
    /// with its problem, in path order.
    fn link_problems(&self) -> Vec<(String, LinkProblem)> {
        let tree = PathTree::new(self.links.values(), [], []);
        Resolver::new(&tree, self.max_link_hops).problems()
    }

    /// The links that resolve inside the archive but to nothing it holds.
    fn dangling_links(&self) -> Vec<String> {
        let tree = PathTree::new(
            self.links.values(),
            self.files.keys().map(String::as_str),
            self.folders.keys().map(String::as_str),
        );
        let mut r = Resolver::new(&tree, self.max_link_hops);
        self.links
            .keys()
            .filter(|p| r.resolve(p).is_ok_and(|to| tree.dangles(&to)))
            .cloned()
            .collect()
    }

    /// The paths of every file, empty folder and link in the archive, in
    /// order.
    fn paths(&self) -> impl Iterator<Item = &str> {
        let mut all: Vec<&str> = self
            .files
            .keys()
            .chain(self.folders.keys())
            .chain(self.links.keys())
            .map(String::as_str)
            .collect();
        all.sort_unstable();
        all.into_iter()
    }

    fn finish(self, out: &mut dyn Write) -> Result<()> {
        self.usable()?;
        // The writer never leaves what its reader would refuse.
        check_link_groups(&self.files.values().collect::<Vec<_>>())
            .map_err(|e| Error::Usage(e.to_string()))?;
        if self.chunking.as_ref().is_some_and(|c| !c.sizes_ok()) {
            return Err(Error::Usage(
                "chunking sizes must satisfy 1 <= min <= avg <= max".into(),
            ));
        }
        // No link the archive holds may lead out of it.
        check_links(&self.links, self.max_link_hops)?;
        // A delta: only what changed since the tree before this append.
        let (blobs, contents, files, folders, links, removed, total) = match &self.base {
            None => (
                self.blobs.into_values().collect(),
                self.contents.into_values().collect(),
                self.files.into_values().collect(),
                self.folders.into_values().collect::<Vec<_>>(),
                self.links.into_values().collect::<Vec<_>>(),
                None,
                0,
            ),
            Some(base) => {
                // A path that is now another kind is replaced, not removed.
                let kept = |p: &&String| {
                    self.files.contains_key(*p)
                        || self.folders.contains_key(*p)
                        || self.links.contains_key(*p)
                };
                let mut removed: Vec<String> = base
                    .files
                    .keys()
                    .chain(base.folders.keys())
                    .chain(base.links.keys())
                    .filter(|p| !kept(p))
                    .cloned()
                    .collect();
                removed.sort();
                (
                    self.blobs
                        .into_iter()
                        .filter(|(k, _)| !base.blobs.contains(k))
                        .map(|(_, b)| b)
                        .collect(),
                    self.contents
                        .into_iter()
                        .filter(|(k, _)| !base.contents.contains(k))
                        .map(|(_, c)| c)
                        .collect(),
                    self.files
                        .into_iter()
                        .filter(|(p, f)| !base.files.get(p).is_some_and(|b| same_file(b, f)))
                        .map(|(_, f)| f)
                        .collect(),
                    self.folders
                        .into_iter()
                        .filter(|(p, f)| !base.folders.get(p).is_some_and(|b| same_folder(b, f)))
                        .map(|(_, f)| f)
                        .collect(),
                    self.links
                        .into_iter()
                        .filter(|(p, l)| !base.links.get(p).is_some_and(|b| same_link(b, l)))
                        .map(|(_, l)| l)
                        .collect(),
                    (!removed.is_empty()).then_some(removed),
                    base.manifests_total,
                )
            }
        };
        let manifest = Manifest {
            header_digest: self.header_digest.clone(),
            previous: self.previous,
            chunking: self.chunking,
            blobs,
            contents,
            files,
            // Only the steps this manifest adds: an index counts across the
            // chain.
            transforms_used: (!self.new_steps.is_empty()).then_some(self.new_steps),
            folders: (!folders.is_empty()).then_some(folders),
            removed,
            previous_digest: self.previous_digest,
            links: (!links.is_empty()).then_some(links),
        };
        let manifest_offset = self.pos;
        // Readers count each manifest, and the chain's together, by its
        // DER, which is what the frame decodes to.
        let der = der_len(&manifest)?;
        if der > self.max_manifest {
            return Err(Error::Usage("the manifest is too large".into()));
        }
        if total.saturating_add(der) > self.max_manifest {
            return Err(Error::Usage(
                "the manifests would be too large together for a reader's default max-manifest"
                    .into(),
            ));
        }
        let packed = zeroize::Zeroizing::new(pack_manifest(&manifest, self.manifest_level)?);
        let rec = match &self.seal {
            None => plain_manifest_record(&packed)?,
            Some(seal) => {
                let plain = packed;
                let salt = crate::crypt::random_salt()?;
                let aad = ManifestAad {
                    record_type: 5,
                    header_digest: self.header_digest.clone(),
                    key_epoch_offset: seal.key_epoch.0,
                    key_epoch_digest: seal.key_epoch.1.clone(),
                    epoch: seal.epoch,
                    segment_size: seal.segment,
                    offset: manifest_offset,
                    previous: manifest
                        .previous
                        .zip(manifest.previous_digest.clone())
                        .map(|(offset, digest)| PreviousRecord { offset, digest }),
                }
                .to_der()?;
                let rk = record_key(
                    seal.hash,
                    seal.keys.manifest_master.bytes(),
                    &salt,
                    b"Lysis manifest",
                    &aad,
                )?;
                let mut ct = Vec::new();
                let mut w =
                    crate::crypt::SealWriter::new(&mut ct, seal.aead, &rk, &aad, seal.segment)?;
                w.write_all(&plain)?;
                w.finish()?;
                let sealed = Sealed {
                    epoch: seal.epoch,
                    key_epoch_offset: seal.key_epoch.0,
                    salt: OctetString::new(salt)?,
                    segment_size: seal.segment,
                    previous_offset: manifest.previous,
                    ciphertext: OctetString::new(ct)?,
                };
                encode_record(RecordKind::SealedManifest, &sealed)?
            }
        };
        // zstd's own bound keeps the frame within max_packed_manifest of
        // the DER, and sealing within max_sealed_manifest of that, so the
        // record fits what a reader allows for it.
        out.write_all(&rec)?;
        let trec = Trailer::record(manifest_offset, Digest::of(self.hash, &rec))?;
        out.write_all(&trec)?;
        out.flush()?;
        Ok(())
    }

    fn for_append(mut reader: ReaderState, pos: u64) -> Self {
        let seal = reader.sealed.as_ref().map(|s| SealState {
            epoch: s.epoch,
            aead: s.aead,
            hash: s.hash,
            segment: s.segment,
            keys: s.keys.clone(),
            digester: s.digester.clone(),
            key_epoch: (s.key_epoch.0, s.key_epoch_digest.clone()),
        });
        let m = Manifest {
            blobs: std::mem::take(&mut reader.manifest.blobs),
            contents: std::mem::take(&mut reader.manifest.contents),
            files: std::mem::take(&mut reader.manifest.files),
            folders: reader.manifest.folders.take(),
            links: reader.manifest.links.take(),
            ..reader.manifest.clone()
        };
        let links: BTreeMap<String, LinkEntry> = m
            .links
            .iter()
            .flatten()
            .map(|l| (l.path.clone(), l.clone()))
            .collect();
        let folders: BTreeMap<String, FolderEntry> = m
            .folders
            .iter()
            .flatten()
            .map(|f| (f.path.clone(), f.clone()))
            .collect();
        let base = Base {
            blobs: m.blobs.iter().map(|b| b.key.der_key()).collect(),
            contents: m
                .contents
                .iter()
                .map(|c| c.original_digest.der_key())
                .collect(),
            files: m
                .files
                .iter()
                .map(|f| (f.path.clone(), f.clone()))
                .collect(),
            folders: folders.clone(),
            links: links.clone(),
            manifests_total: reader.manifests_total,
        };
        Self {
            pos,
            hash: reader.header.digest_algorithm,
            header_digest: reader.header_digest.clone(),
            previous: Some(reader.manifest_offset),
            previous_digest: Some(reader.manifest_digest.clone()),
            chunking: m.chunking.clone(),
            blobs: m.blobs.into_iter().map(|b| (b.key.der_key(), b)).collect(),
            parts: m.contents.iter().map(|c| c.parts.len() as u64).sum(),
            contents: m
                .contents
                .into_iter()
                .map(|c| (c.original_digest.der_key(), c))
                .collect(),
            files: m.files.into_iter().map(|f| (f.path.clone(), f)).collect(),
            folders,
            links,
            max_link_hops: reader.max_link_hops,
            failed: false,
            max_manifest: MAX_MANIFEST_RECORD,
            manifest_level: MANIFEST_ZSTD_LEVEL,
            prior: Some(Box::new(reader)),
            base: Some(base),
            new_steps: Vec::new(),
            seal,
        }
    }

    /// Before an append reuses a content or a blob, resolve every plugin
    /// step it names against the chain's table (an empty one for a new
    /// archive), so the new file never points at a damaged index or role.
    /// Built-in steps need no table. Leaves `inner` where it was.
    fn check_reuse(&mut self, inner: &mut dyn ReadSeek, key: &Digest, content: bool) -> Result<()> {
        let pos = inner.stream_position()?;
        let r = self.resolve_reuse(inner, key, content);
        inner.seek(SeekFrom::Start(pos))?;
        r
    }

    /// The plugin codec the blob with key `key` was made with, when the
    /// chain wrote it with one: blobs this writer writes are built-ins.
    /// Leaves `inner` where it was.
    fn blob_plugin_codec(
        &mut self,
        inner: &mut dyn ReadSeek,
        key: &Digest,
    ) -> Result<Option<TransformUse>> {
        let Some(prior) = self.prior.as_mut() else {
            return Ok(None);
        };
        if !prior.blob_index.contains_key(&key.der_key()) {
            return Ok(None);
        }
        let pos = inner.stream_position()?;
        let r = (|| {
            let StepId::Plugin(i) = prior.blob_info(inner, key)?.codec.codec else {
                return Ok(None);
            };
            crate::steps::resolve(prior.chain_table(), i, crate::steps::Role::Codec)
                .map(|t| Some(t.clone()))
        })();
        inner.seek(SeekFrom::Start(pos))?;
        r
    }

    /// The index of `step` in the chain's table: its entry if the chain or
    /// this manifest lists it already, otherwise a new entry in this
    /// manifest.
    fn step_index(&mut self, step: &TransformUse) -> Result<u64> {
        self.usable()?;
        crate::steps::check_table(Some(std::slice::from_ref(step)))
            .map_err(|e| Error::Usage(format!("a plugin step a writer can't record: {e}")))?;
        let old = self.prior.as_ref().map_or(&[][..], |p| p.chain_table());
        if let Some(i) = old.iter().position(|t| t == step) {
            return Ok(i as u64);
        }
        let before = old.len() as u64;
        if let Some(i) = self.new_steps.iter().position(|t| t == step) {
            return Ok(before + i as u64);
        }
        // An append carries every content of the chain over. Before the
        // table first grows, none may name an index past it, or that index
        // would come to mean the new step.
        if self.new_steps.is_empty()
            && let Some(i) = self
                .contents
                .values()
                .flat_map(|c| &c.prep)
                .filter_map(|p| match p.kind {
                    StepId::Plugin(i) => Some(i),
                    _ => None,
                })
                .find(|i| *i >= before)
        {
            return format_err(format!(
                "a content already in the archive refers to plugin step {i}, but the archive lists {before}"
            ));
        }
        let count = before + self.new_steps.len() as u64 + 1;
        crate::steps::check_count(
            count,
            crate::limits::ReaderLimits::default().max_plugin_steps,
        )?;
        self.new_steps.push(step.clone());
        Ok(count - 1)
    }

    fn resolve_reuse(
        &mut self,
        inner: &mut dyn ReadSeek,
        key: &Digest,
        content: bool,
    ) -> Result<()> {
        use crate::steps::{Role, resolve};
        let (prep, parts) = if content {
            let c = self
                .contents
                .get(&key.der_key())
                .ok_or_else(|| Error::Usage("no such content in the archive".into()))?;
            let prep: Vec<u64> = c
                .prep
                .iter()
                .filter_map(|s| match s.kind {
                    StepId::Plugin(i) => Some(i),
                    _ => None,
                })
                .collect();
            (prep, c.parts.clone())
        } else {
            (Vec::new(), vec![key.clone()])
        };
        // The chain's table, then the steps this manifest adds: a content
        // written earlier in this run may use those.
        let Some(prior) = self.prior.as_mut() else {
            for i in prep {
                resolve(&self.new_steps, i, Role::Prep)?;
            }
            return Ok(());
        };
        if !prep.is_empty() {
            let mut table = prior.chain_table().to_vec();
            table.extend(self.new_steps.iter().cloned());
            for i in prep {
                resolve(&table, i, Role::Prep)?;
            }
        }
        for part in &parts {
            if prior.blob_index.contains_key(&part.der_key())
                && let StepId::Plugin(i) = prior.blob_info(inner, part)?.codec.codec
            {
                resolve(prior.chain_table(), i, Role::Codec)?;
            }
        }
        Ok(())
    }
}

impl<W: Write + Seek> ContainerWriter<W> {
    /// Start a new archive at the current position of `out`, which must be 0.
    ///
    /// # Errors
    /// If `out` isn't at its start or writing fails.
    pub fn create(mut out: W, header: &ArchiveHeader) -> Result<Self> {
        let state = WriterState::create(&mut out, header)?;
        Ok(Self { out, state })
    }

    /// Start a new encrypted archive at the current position of `out`,
    /// which must be 0: its header, then its one epoch's `KeyEpoch` record,
    /// with a password slot for each of `enc`'s passwords. Every blob and
    /// the manifest are then sealed, and every content and blob digest must
    /// be made with [`Self::digester`].
    ///
    /// # Errors
    /// As [`Self::create`]; what [`crate::crypt::Encryption::check`]
    /// refuses; if the random generator fails.
    pub fn create_encrypted(
        mut out: W,
        header: &ArchiveHeader,
        enc: &crate::crypt::Encryption,
    ) -> Result<Self> {
        let mut state = WriterState::create(&mut out, header)?;
        state.start_epoch(&mut out, header, enc)?;
        Ok(Self { out, state })
    }

    /// How this writer's content and blob digests must be made: keyed in an
    /// encrypted archive, plain with the header's hash otherwise. A plain
    /// archive also takes digests with other hashes.
    #[must_use]
    pub fn digester(&self) -> Digester {
        self.state.digester()
    }

    /// Whether the archive this writer writes is encrypted.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.state.seal.is_some()
    }

    /// The gear tables streams are cut with: the epoch's own, from its
    /// chunker key, in an encrypted archive; `fastcdc`'s otherwise.
    ///
    /// # Errors
    /// If the tables can't be derived, which no supported hash refuses.
    pub(crate) fn gear(&self) -> Result<crate::chunk::Gear> {
        match &self.state.seal {
            Some(s) => crate::chunk::Gear::keyed(s.hash, s.keys.chunker_key.bytes()),
            None => Ok(crate::chunk::Gear::plain()),
        }
    }

    /// The header's hash. Structure digests use it; it is also the natural
    /// default for new keys, though each blob, content and file digest may
    /// use any supported hash.
    #[must_use]
    pub fn hash(&self) -> HashAlgorithm {
        self.state.hash
    }

    /// Whether a blob with this key (hash and octets) is already in the
    /// archive.
    #[must_use]
    pub fn has_blob(&self, key: &Digest) -> bool {
        self.state.has_blob(key)
    }

    /// Whether a content with this original digest (hash and octets) is
    /// already in the archive.
    #[must_use]
    pub fn has_content(&self, original_digest: &Digest) -> bool {
        self.state.has_content(original_digest)
    }

    /// Set the chunking parameters recorded in the manifest.
    pub fn set_chunking(&mut self, chunking: Option<crate::format::ChunkingParams>) {
        self.state.chunking = chunking;
    }

    /// How many entries the manifest will hold that grow with chunking:
    /// its blobs and the parts its contents list, the chain's and this
    /// run's.
    #[must_use]
    pub fn entries(&self) -> u64 {
        self.state.blobs.len() as u64 + self.state.parts
    }

    /// The chunking parameters the manifest will record: on an append, the
    /// chain's own until they are set.
    #[must_use]
    pub fn chunking(&self) -> Option<&crate::format::ChunkingParams> {
        self.state.chunking.as_ref()
    }

    /// Write a blob whose payload is read from `payload` (from its current
    /// position to its end). The payload is read twice: once for its digest,
    /// which precedes it in the record, and once to copy it. The payload
    /// digest uses the key's hash.
    ///
    /// # Errors
    /// If the key is already present or isn't a well-formed digest, or I/O
    /// fails.
    pub fn write_blob(
        &mut self,
        key: Digest,
        codec: CodecInfo,
        decoded_size: u64,
        payload: &mut (impl Read + Seek),
    ) -> Result<u64> {
        self.state
            .write_blob(&mut self.out, key, codec, decoded_size, payload)
    }

    /// Record how to rebuild a content. Every part must already be a blob.
    ///
    /// # Errors
    /// If a part is missing, a digest is malformed, or the content is
    /// already present.
    pub fn add_content(&mut self, content: Content) -> Result<()> {
        self.state.add_content(content)
    }

    /// Add or replace the entry for a path. Its content must be present.
    ///
    /// # Errors
    /// If the content isn't in the archive.
    pub fn add_file(&mut self, entry: FileEntry) -> Result<()> {
        self.state.add_file(entry)
    }

    /// Take the file, empty folder or link at `path` away: an append's delta
    /// lists it in `removed`, unless the same append adds it back. A link
    /// that went through a link taken away is left dangling.
    ///
    /// # Errors
    /// [`Error::Usage`] when nothing has that path, or the writer failed.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.state.remove(path)
    }

    /// Take away the file or empty folder at `path`, or everything under the
    /// folder `path`, and give their paths.
    ///
    /// # Errors
    /// [`Error::Usage`] when `path` is no valid path or holds nothing.
    pub fn remove_tree(&mut self, path: &str) -> Result<Vec<String>> {
        self.state.remove_tree(path)
    }

    /// Add a folder, empty or not, or replace its entry. A file or link at
    /// its path is replaced.
    ///
    /// # Errors
    /// [`Error::Usage`] when the path is invalid or lies under a file or a
    /// link.
    pub fn add_folder(&mut self, entry: FolderEntry) -> Result<()> {
        self.state.add_folder(entry)
    }

    /// Add the folder `entry` only when the archive lists nothing at its
    /// path, as after removing a folder's last file; says whether it added
    /// the entry.
    ///
    /// # Errors
    /// [`Error::Usage`] when the path is invalid or under a file or a link.
    pub fn keep_folder(&mut self, entry: FolderEntry) -> Result<bool> {
        self.state.keep_folder(entry)
    }

    /// Whether `path` is a folder entry in the archive as this writer has
    /// it.
    #[must_use]
    pub fn is_folder(&self, path: &str) -> bool {
        self.state.is_folder(path)
    }

    /// Whether the archive as this writer has it lists anything under
    /// `path`.
    #[must_use]
    pub fn holds_under(&self, path: &str) -> bool {
        self.state.holds_under(path)
    }

    /// Add the folder `entry`, as [`Self::add_folder`] does, unless it
    /// needs no entry: nothing of it is recorded, it has none yet, and the
    /// entries under it make it anyway.
    ///
    /// # Errors
    /// As [`Self::add_folder`].
    pub fn add_folder_if_needed(&mut self, entry: FolderEntry) -> Result<()> {
        self.state.add_folder_if_needed(entry)
    }

    /// Add a symbolic link, kept as its target text. A file, folder or link
    /// already at the path is replaced. Where the link leads is checked
    /// when the archive is finished, once every link is in.
    ///
    /// # Errors
    /// [`Error::Usage`] when the path or the target is malformed, or the
    /// path has anything under it or lies under a file or a link.
    pub fn add_link(&mut self, entry: LinkEntry) -> Result<()> {
        self.state.add_link(entry)
    }

    /// Each link that doesn't resolve inside the archive as it stands,
    /// with its problem, in path order: those [`Self::finish`] would
    /// refuse.
    #[must_use]
    pub fn link_problems(&self) -> Vec<(String, LinkProblem)> {
        self.state.link_problems()
    }

    /// The links that resolve inside the archive but to nothing it holds.
    #[must_use]
    pub fn dangling_links(&self) -> Vec<String> {
        self.state.dangling_links()
    }

    /// Take away every link that doesn't resolve inside the archive, so
    /// that [`Self::finish`] can write the rest; gives each with its
    /// problem.
    pub fn drop_bad_links(&mut self) -> Vec<(String, LinkProblem)> {
        self.state.drop_bad_links()
    }

    /// One more than the largest link group number the archive, as this
    /// writer has it, uses: the first a new group may take.
    ///
    /// # Errors
    /// `Usage` when the archive already uses the largest number there is.
    pub fn next_link_group(&self) -> Result<u64> {
        next_group_after(self.state.files.values().filter_map(|f| f.link_group).max())
    }

    /// The link group of the file at `path`, when it has one.
    #[must_use]
    pub fn link_group_of(&self, path: &str) -> Option<u64> {
        self.state.files.get(path)?.link_group
    }

    /// Every link group the archive, as this writer has it, holds, with
    /// the paths in it, sorted.
    #[must_use]
    pub fn link_groups(&self) -> BTreeMap<u64, Vec<String>> {
        groups_of(&self.state.files)
    }

    /// Set the most links a link may go through on the way to its target:
    /// the reader's `max-link-hops` for an append, its default for a new
    /// archive, until set.
    pub const fn set_max_link_hops(&mut self, max: u64) {
        self.state.max_link_hops = max;
    }

    /// Set the zstd level the manifest is compressed at, checked with the
    /// other codec settings; [`MANIFEST_ZSTD_LEVEL`] until set.
    pub const fn set_manifest_zstd_level(&mut self, level: u32) {
        self.state.manifest_level = level;
    }

    /// Rename the file at `old`, or the folder `old` with every file under
    /// it, to `new`: each keeps its content, so nothing is stored again.
    /// Gives each old path with its new one. A refused rename changes
    /// nothing.
    ///
    /// # Errors
    /// [`Error::Usage`] when either path is invalid, `old` holds no file,
    /// `new` is `old` or under it, `new` already holds a file or a folder,
    /// or the result would have a file that is also a folder; on Windows
    /// and macOS also two names that differ only by case, and on Windows a
    /// name it can't create.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<Vec<(String, String)>> {
        self.state.rename(old, new)
    }

    /// The paths of every file and empty folder in the archive as this
    /// writer has it, in order.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.state.paths()
    }

    /// Write the manifest (for an append, the delta: what it adds, replaces
    /// or removes) and the trailer, and return the writer.
    ///
    /// # Errors
    /// If writing fails, or the chain's manifests together would pass a
    /// reader's default `max-manifest`.
    pub fn finish(self) -> Result<W> {
        let Self { mut out, state } = self;
        state.finish(&mut out)?;
        Ok(out)
    }
}

impl<F: Read + Write + Seek> ContainerWriter<F> {
    /// Open an existing archive for appending. New blobs, a new manifest
    /// (a delta over the tree the chain builds, with `previous` set) and a
    /// new trailer go after the old trailer; nothing already written changes.
    ///
    /// Before anything is written, the archive is opened as a reader opens
    /// it, reading every manifest of the chain once and checking every hop,
    /// and an archive with a reader's default `max-manifests` is refused.
    ///
    /// # Errors
    /// If the archive can't be read, or its chain of manifests is broken.
    pub fn append(file: F) -> Result<Self> {
        Self::append_decrypting(file, &Decryption::default())
    }

    /// Open an archive to add to it as [`Self::append`] does, opening an
    /// encrypted one with one of `dec`'s passwords or keys. The append goes on in
    /// the archive's epoch: its blobs and its manifest are sealed under the
    /// same keys, and its digests keyed the same way.
    ///
    /// # Errors
    /// As [`Self::append`] and [`ContainerReader::open_decrypting`];
    /// [`Error::Usage`] when `dec` holds a password or a key and the
    /// archive is plain, since the append would leave the earlier files in the clear.
    pub fn append_decrypting(mut file: F, dec: &Decryption) -> Result<Self> {
        // Opening reads the whole chain back to the first manifest, checking
        // every hop, so an append never extends a chain that is already broken.
        let limits = ReaderLimits::default();
        let reader = ReaderState::open(&mut file, &limits, dec).map_err(append_open_error)?;
        check_appendable(reader.history.len() as u64, limits.max_manifests)?;
        let pos = file.seek(SeekFrom::End(0))?;
        let state = WriterState::for_append(reader, pos);
        Ok(Self { out: file, state })
    }

    /// Check, before reusing the content (`content`) or blob with this key,
    /// that every plugin step it names resolves in the chain's table.
    ///
    /// # Errors
    /// [`Error::Format`] for an index past the table or a role that doesn't
    /// match, or if the archive can't be read.
    pub fn check_reuse(&mut self, key: &Digest, content: bool) -> Result<()> {
        self.state.check_reuse(&mut self.out, key, content)
    }

    /// The plugin codec the blob with key `key` was made with, if it was
    /// made with one: so an append that reuses it knows what reading it
    /// back needs.
    ///
    /// # Errors
    /// If the archive can't be read, or the blob's index or role is damaged.
    pub fn blob_plugin_codec(&mut self, key: &Digest) -> Result<Option<TransformUse>> {
        self.state.blob_plugin_codec(&mut self.out, key)
    }

    /// The index a blob or content uses for the plugin step `step`: its
    /// entry in the chain's table, or a new entry in this manifest's.
    ///
    /// # Errors
    /// [`Error::Usage`] for a step a reader would refuse, [`Error::Limit`]
    /// past the default `max-plugin-steps`, or if the archive can't be read.
    pub fn step_index(&mut self, step: &TransformUse) -> Result<u64> {
        self.state.step_index(step)
    }
}

/// Read a DER identifier octet and length from `buf` at `pos`, allowing
/// lengths beyond what `der` handles (blob payloads can exceed 4 GiB).
/// Returns the tag octet, the header length and the content length.
fn tlv_header(buf: &[u8], pos: usize) -> Result<(u8, u64, u64)> {
    Ok(lysis_der::tlv_header(buf, pos)?)
}

/// Parse a blob record's value up to its payload. `buf` holds the first
/// octets of the value (at most the `max-blob-prefix` limit); `rlen` is the whole
/// value's length. The returned `payload_offset` is relative to the value.
fn parse_blob_prefix(buf: &[u8], rlen: u64) -> Result<BlobInfo> {
    let (tag, seq_hdr, seq_len) = tlv_header(buf, 0)?;
    if tag != 0x30 {
        return format_err("a blob record must hold a SEQUENCE");
    }
    if seq_hdr.checked_add(seq_len) != Some(rlen) {
        return format_err("blob SEQUENCE length doesn't match its record");
    }
    let start = usize::try_from(seq_hdr).expect("at most 10");
    let mut rd = SliceReader::new(&buf[start..])?;
    let key = Digest::decode(&mut rd)?;
    let sealing = rd.context_specific::<Sealing>(der::TagNumber(0), der::TagMode::Explicit)?;
    let codec = CodecInfo::decode(&mut rd)?;
    let decoded_size = u64::decode(&mut rd)?;
    let payload_digest = Digest::decode(&mut rd)?;
    let at = start + usize::try_from(u32::from(rd.position())).expect("fits");
    let (tag, os_hdr, payload_len) = tlv_header(buf, at)?;
    if tag != 0x04 {
        return format_err("a blob's payload must be an OCTET STRING");
    }
    let payload_rel = at as u64 + os_hdr;
    if payload_rel.checked_add(payload_len) != Some(rlen) {
        return format_err("blob payload is not the last field of its record");
    }
    let key_hash = match &sealing {
        None => key.check_plain("a blob key")?,
        Some(s) => {
            let h = HashAlgorithm::from_hmac_identifier(&key.algorithm)
                .filter(|h| key.bytes().len() == h.output_len())
                .ok_or_else(|| Error::Format("a sealed blob's key must be keyed".into()))?;
            check_sealing(s)?;
            // The framing must fit, and a stored payload is its plaintext
            // sealed.
            crate::crypt::segment_count(payload_len, s.segment_size)?;
            if codec.codec == Codec::Stored
                && crate::crypt::sealed_len(decoded_size, s.segment_size) != Some(payload_len)
            {
                return format_err("a sealed stored blob's size doesn't match its payload");
            }
            h
        }
    };
    if payload_digest.check_plain("a payload digest")? != key_hash {
        return format_err("a blob's payload digest must use its key's hash");
    }
    if sealing.is_none()
        && codec.codec == Codec::Stored
        && (payload_digest != key || decoded_size != payload_len)
    {
        return format_err("a stored blob's payload doesn't match its key");
    }
    Ok(BlobInfo {
        key,
        codec,
        decoded_size,
        payload_digest,
        payload_offset: payload_rel,
        payload_len,
        sealing,
    })
}

/// A sealing's own rules: a 32-octet salt and a segment size the format
/// allows.
fn check_sealing(s: &Sealing) -> Result<()> {
    if s.salt.as_bytes().len() != 32 {
        return format_err("a sealed record's salt must be 32 octets");
    }
    crate::crypt::segment_count(crate::crypt::TAG_LEN, s.segment_size)?;
    Ok(())
}

fn copy_hashed(
    from: &mut dyn Read,
    to: &mut dyn Write,
    hasher: &mut crate::hash::Hasher,
    buf: &mut [u8],
) -> Result<u64> {
    let mut n_total = 0u64;
    loop {
        let n = from.read(buf)?;
        if n == 0 {
            return Ok(n_total);
        }
        hasher.update(&buf[..n]);
        to.write_all(&buf[..n])?;
        n_total += n as u64;
    }
}

/// Make an `OctetString` from bytes. Used by callers that build records.
///
/// # Errors
/// If the bytes are too long for DER (more than 256 MiB).
pub fn octets(bytes: Vec<u8>) -> Result<OctetString> {
    Ok(OctetString::new(bytes)?)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::Cursor;

    use der::asn1::GeneralizedTime;

    use super::*;
    use crate::format::{Codec, StepId, VERSION_V1};

    fn header(hash: HashAlgorithm) -> ArchiveHeader {
        ArchiveHeader {
            version: VERSION_V1,
            digest_algorithm: hash,
            created: GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(
                1_766_102_400,
            ))
            .expect("valid time"),
            tool: Some(crate::version_line()),
        }
    }

    fn stored() -> CodecInfo {
        CodecInfo {
            codec: Codec::Stored.into(),
            implementation: Some("lysis".into()),
            params: None,
        }
    }

    /// Store `data` as one stored blob plus a content and a file entry.
    #[test]
    fn stream_names_compare_as_ntfs_compares_them() {
        assert!(same_stream("Notes", "NOTES"));
        assert!(same_stream("\u{e9}t\u{e9}", "\u{c9}T\u{c9}"));
        // One unit to one unit only, as NTFS's upcase table maps them.
        assert!(!same_stream("\u{212a}", "k"));
        assert!(!same_stream("\u{df}", "\u{1e9e}"));
        assert!(!same_stream("\u{1f600}", "\u{1f601}"));
        assert!(stream_name_problem(&"\u{1f600}".repeat(128)).is_some());
        assert!(stream_name_problem(&"\u{e9}".repeat(255)).is_none());
    }

    #[test]
    fn the_writer_refuses_a_link_group_its_reader_would() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        add_stored(&mut w, "a", b"one");
        add_stored(&mut w, "b", b"two");
        assert_eq!(w.next_link_group().expect("first"), 1);
        for p in ["a", "b"] {
            let mut f = w.state.files[p].clone();
            f.link_group = Some(4);
            w.add_file(f).expect("file");
        }
        assert_eq!(w.link_group_of("a"), Some(4));
        assert_eq!(w.link_group_of("c"), None);
        assert_eq!(w.link_groups()[&4], ["a", "b"]);
        assert_eq!(w.next_link_group().expect("next"), 5);
        let e = w.finish().expect_err("refused").to_string();
        assert!(e.contains("different contents"), "{e}");
    }

    #[test]
    fn streams_a_writer_couldnt_have_written_are_refused() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        add_stored(&mut w, "a", b"one");
        let missing = w.digester().digest(b"two");
        let s = |name: &str| crate::format::NamedStream {
            name: name.into(),
            content: missing.clone(),
        };
        let limits = MetaLimits::of(&crate::limits::ReaderLimits::default());
        assert!(check_streams("a", &[], limits).is_err());
        assert!(check_streams("a", &[s("A"), s("B")], limits).is_ok());
        // In order as bytes, yet "A" and "a" are one stream to NTFS.
        let e = check_streams("a", &[s("A"), s("B"), s("a")], limits)
            .expect_err("same stream")
            .to_string();
        assert!(e.contains("twice"), "{e}");
        let mut f = w.state.files["a"].clone();
        f.meta = Some(EntryMetadata {
            streams: Some(vec![s("s")]),
            ..EntryMetadata::default()
        });
        let e = w.add_file(f).expect_err("no content").to_string();
        assert!(e.contains("no content for the stream"), "{e}");
    }

    fn add_stored(w: &mut ContainerWriter<Cursor<Vec<u8>>>, path: &str, data: &[u8]) {
        let key = w.digester().digest(data);
        if !w.has_blob(&key) {
            w.write_blob(
                key.clone(),
                stored(),
                data.len() as u64,
                &mut Cursor::new(data),
            )
            .expect("blob");
        }
        if !w.has_content(&key) {
            w.add_content(Content {
                original_digest: key.clone(),
                original_size: data.len() as u64,
                prep: vec![],
                parts: vec![key.clone()],
                restored_digest: None,
                prepped_size: None,
            })
            .expect("content");
        }
        w.add_file(FileEntry {
            meta: None,
            path: path.into(),
            content: key,
            modified: None,
            mode: None,
            link_group: None,
        })
        .expect("file");
    }

    fn read_file(r: &mut ContainerReader<Cursor<Vec<u8>>>, path: &str) -> Vec<u8> {
        let f = r
            .manifest()
            .files
            .iter()
            .find(|f| f.path == path)
            .expect("file listed")
            .clone();
        let c = r
            .manifest()
            .contents
            .iter()
            .find(|c| c.original_digest == f.content)
            .expect("content listed")
            .clone();
        let mut out = Vec::new();
        for p in &c.parts {
            r.read_payload(p, &mut out).expect("payload");
        }
        out
    }

    fn sample(hash: HashAlgorithm) -> Vec<u8> {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(hash)).expect("create");
        add_stored(&mut w, "b.txt", b"hello");
        add_stored(&mut w, "a.txt", b"world");
        add_stored(&mut w, "copy-of-b.txt", b"hello");
        w.finish().expect("finish").into_inner()
    }

    #[test]
    fn an_archive_reads_back_for_every_hash() {
        for hash in HashAlgorithm::ALL {
            let mut r = ContainerReader::open(Cursor::new(sample(hash))).expect("open");
            assert_eq!(r.header().digest_algorithm, hash);
            assert_eq!(read_file(&mut r, "a.txt"), b"world");
            assert_eq!(read_file(&mut r, "b.txt"), b"hello");
            assert_eq!(read_file(&mut r, "copy-of-b.txt"), b"hello");
        }
    }

    #[test]
    fn identical_files_share_one_blob_and_one_content() {
        let r = ContainerReader::open(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("open");
        assert_eq!(r.manifest().files.len(), 3);
        assert_eq!(r.manifest().contents.len(), 2);
        assert_eq!(r.manifest().blobs.len(), 2);
    }

    #[test]
    fn the_manifest_lists_are_sorted() {
        let r = ContainerReader::open(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("open");
        let paths: Vec<_> = r.manifest().files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["a.txt", "b.txt", "copy-of-b.txt"]);
    }

    #[test]
    fn the_records_come_in_the_documented_order() {
        let spans = walk_records(&mut Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("walk");
        let kinds: Vec<_> = spans.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            [
                RecordKind::ArchiveHeader,
                RecordKind::Blob,
                RecordKind::Blob,
                RecordKind::Manifest,
                RecordKind::Trailer
            ]
        );
    }

    #[test]
    fn an_append_keeps_old_files_and_links_the_old_manifest() {
        let first = sample(HashAlgorithm::Sha2_256);
        let old = ContainerReader::open(Cursor::new(first.clone())).expect("open");
        let old_manifest = old.manifest_offset();
        let mut cur = Cursor::new(first.clone());
        cur.seek(SeekFrom::End(0)).expect("seek");
        let mut w = ContainerWriter::append(cur).expect("append");
        add_stored(&mut w, "c.txt", b"new");
        add_stored(&mut w, "again-a.txt", b"world");
        let second = w.finish().expect("finish").into_inner();
        assert_eq!(&second[..first.len()], &first[..], "old bytes unchanged");
        let mut r = ContainerReader::open(Cursor::new(second.clone())).expect("open");
        assert_eq!(r.manifest().previous, Some(old_manifest));
        assert_eq!(read_file(&mut r, "a.txt"), b"world");
        assert_eq!(read_file(&mut r, "c.txt"), b"new");
        assert_eq!(read_file(&mut r, "again-a.txt"), b"world");
        assert_eq!(
            r.manifest().blobs.len(),
            3,
            "the repeated content was not stored again"
        );
        let kinds: Vec<_> = walk_records(&mut Cursor::new(second))
            .expect("walk")
            .into_iter()
            .map(|s| s.kind)
            .collect();
        assert_eq!(
            kinds.iter().filter(|k| **k == RecordKind::Trailer).count(),
            2
        );
    }

    #[test]
    fn a_corrupted_payload_is_detected() {
        let mut bytes = sample(HashAlgorithm::Sha2_256);
        let pos = bytes
            .windows(5)
            .position(|w| w == b"world")
            .expect("payload");
        bytes[pos] ^= 1;
        let mut r = ContainerReader::open(Cursor::new(bytes)).expect("open");
        let key = Digest::of(HashAlgorithm::Sha2_256, b"world");
        assert!(matches!(
            r.read_payload(&key, &mut Vec::new()),
            Err(Error::DigestMismatch(_))
        ));
    }

    #[test]
    fn a_manifest_frame_is_held_to_its_rules() {
        let der: Vec<u8> = (0..600u32).flat_map(|i| (i % 7).to_be_bytes()).collect();
        let frame = zstd::bulk::compress(&der, 3).expect("zstd");
        let err =
            |packed: &[u8], max: u64| unpack_der(packed, max).expect_err("refused").to_string();
        assert_eq!(
            &*unpack_der(&frame, der.len() as u64).expect("decodes"),
            &der
        );
        assert!(err(&frame, der.len() as u64 - 1).contains("too large"));
        // No content size in the frame.
        let mut c = zstd::bulk::Compressor::new(3).expect("zstd");
        c.include_contentsize(false).expect("size");
        let sizeless = c.compress(&der).expect("zstd");
        assert!(err(&sizeless, 1 << 20).contains("doesn't say how large it is"));
        // A second frame, or a skippable one, after it.
        let two = [frame.clone(), frame.clone()].concat();
        assert!(err(&two, 1 << 20).contains("octets after"));
        let skippable = [&frame[..], &[0x50, 0x2a, 0x4d, 0x18, 1, 0, 0, 0, 9]].concat();
        assert!(err(&skippable, 1 << 20).contains("octets after"));
        // Cut short.
        assert!(err(&frame[..frame.len() - 2], 1 << 20).contains("doesn't decode"));
        // Padded out with empty raw blocks: a single-segment frame of the
        // DER, 600 empty blocks, then the DER as the last block.
        let mut padded = vec![0x28, 0xb5, 0x2f, 0xfd, 0x60];
        padded.extend(u16::try_from(der.len() - 256).expect("small").to_le_bytes());
        for _ in 0..600 {
            padded.extend([0, 0, 0]);
        }
        let last = (u32::try_from(der.len()).expect("small") << 3) | 1;
        padded.extend(&last.to_le_bytes()[..3]);
        padded.extend(&der);
        assert!(err(&padded, 1 << 20).contains("larger than it needs to be"));
        // Another error about an older manifest is passed on as it is.
        let other = named_at(Error::Format("octets after".into()), 7).to_string();
        assert!(
            other.contains("octets after") && !other.contains(" 7 "),
            "{other}"
        );
        let over = named_at(Error::Format("the manifest is too large".into()), 7).to_string();
        assert!(over.contains("the manifest at 7 is too large"), "{over}");
        // The record's wrapper must be one OCTET STRING.
        assert!(
            unpack_manifest(&der, 1 << 20)
                .expect_err("not octets")
                .to_string()
                .contains("doesn't decode")
        );
    }

    #[test]
    fn the_writer_compresses_its_manifest_at_its_level() {
        let frame_at = |level| {
            let mut w =
                ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                    .expect("create");
            w.set_manifest_zstd_level(level);
            for i in 0..40 {
                add_stored(&mut w, &format!("photos/IMG_{i:04}.jpg"), b"x");
            }
            let bytes = w.finish().expect("finish").into_inner();
            let t = read_trailer(&mut Cursor::new(&bytes[..])).expect("trailer");
            bytes[usize::try_from(t.manifest_offset).expect("s")
                ..usize::try_from(t.trailer_offset).expect("s")]
                .to_vec()
        };
        assert_ne!(frame_at(1), frame_at(19));
    }

    #[test]
    fn a_corrupted_manifest_is_detected() {
        let mut bytes = sample(HashAlgorithm::Sha2_256);
        let t = read_trailer(&mut Cursor::new(&bytes[..])).expect("trailer");
        // An octet inside the manifest's frame.
        let pos = usize::try_from((t.manifest_offset + t.trailer_offset) / 2).expect("small");
        bytes[pos] ^= 1;
        assert!(matches!(
            ContainerReader::open(Cursor::new(bytes)),
            Err(Error::DigestMismatch(_))
        ));
    }

    #[test]
    fn a_truncated_archive_is_rejected() {
        let bytes = sample(HashAlgorithm::Sha2_256);
        assert!(ContainerReader::open(Cursor::new(bytes[..bytes.len() - 1].to_vec())).is_err());
    }

    #[test]
    fn a_file_without_a_header_is_rejected() {
        assert!(ContainerReader::open(Cursor::new(b"PK\x03\x04 not lysis".to_vec())).is_err());
    }

    #[test]
    fn a_non_minimal_length_is_rejected() {
        assert!(read_length(&mut Cursor::new([0x81, 0x05])).is_err());
        assert!(read_length(&mut Cursor::new([0x82, 0x00, 0x90])).is_err());
        assert!(read_length(&mut Cursor::new([0x80])).is_err());
        assert_eq!(
            read_length(&mut Cursor::new([0x81, 0x80])).expect("ok"),
            (0x80, 2)
        );
    }

    #[test]
    fn a_blob_may_use_another_hash_than_the_header() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let key = Digest::of(HashAlgorithm::Sha3_256, b"x");
        w.write_blob(key.clone(), stored(), 1, &mut Cursor::new(b"x"))
            .expect("another hash is fine");
        // Same octets, other algorithm: a different key.
        let same_octets = Digest::from_bytes(HashAlgorithm::Sha2_256, key.bytes().to_vec());
        assert!(w.has_blob(&key));
        assert!(!w.has_blob(&same_octets));
        let mut r = ContainerReader::open(Cursor::new(w.finish().expect("finish").into_inner()))
            .expect("open");
        let mut out = Vec::new();
        let info = r.read_payload(&key, &mut out).expect("payload");
        assert_eq!(out, b"x");
        assert_eq!(info.payload_digest, key);
        assert!(r.blob_info(&same_octets).is_err());
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let key = Digest::from_bytes(HashAlgorithm::Sha3_256, vec![0; 31]);
        let err = w
            .write_blob(key, stored(), 1, &mut Cursor::new(b"x"))
            .expect_err("wrong length");
        assert!(err.to_string().contains("wrong length"), "{err}");
    }

    #[test]
    fn a_content_needs_its_blobs_and_a_file_needs_its_content() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let key = Digest::of(HashAlgorithm::Sha2_256, b"x");
        assert!(
            w.add_file(FileEntry {
                meta: None,
                path: "x".into(),
                content: key.clone(),
                modified: None,
                mode: None,
                link_group: None,
            })
            .is_err()
        );
        assert!(
            w.add_content(Content {
                original_digest: key.clone(),
                original_size: 1,
                prep: vec![],
                parts: vec![key],
                restored_digest: None,
                prepped_size: None,
            })
            .is_err()
        );
    }

    #[test]
    fn an_empty_archive_is_valid() {
        let w = ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
            .expect("create");
        let bytes = w.finish().expect("finish").into_inner();
        let r = ContainerReader::open(Cursor::new(bytes)).expect("open");
        assert!(r.manifest().files.is_empty());
    }

    /// Replace the newest manifest of `bytes` by `f(manifest)`, with a new
    /// trailer, as a hostile writer could.
    fn with_manifest(bytes: &[u8], f: impl FnOnce(&mut Manifest)) -> Vec<u8> {
        let r = ContainerReader::open(Cursor::new(bytes.to_vec())).expect("open");
        let offset = r.manifest_offset();
        let hash = r.header().digest_algorithm;
        // The newest manifest as stored: the delta, not the merged view.
        let mut m = r.state.newest.clone();
        f(&mut m);
        if m.previous.is_some() && m.previous_digest.is_none() {
            // A digest of the right form, so the checks behind it are reached.
            m.previous_digest = Some(Digest::of(hash, b"not the previous manifest"));
        }
        let rec = manifest_record(&m).expect("manifest");
        let mut out = bytes[..usize::try_from(offset).expect("small")].to_vec();
        out.extend(&rec);
        out.extend(Trailer::record(offset, Digest::of(hash, &rec)).expect("trailer"));
        out
    }

    /// Rewrite the manifest at `offset` (an older one) with `f`, and move
    /// every record after it to match: later manifests get their blob and
    /// `previous` offsets moved, and each trailer is made again. Their
    /// `previousDigest` is left as it was, as a writer that didn't know
    /// would leave it.
    fn patch_older(bytes: &[u8], offset: u64, f: impl FnOnce(&mut Manifest)) -> Vec<u8> {
        let spans = walk_records(&mut Cursor::new(bytes)).expect("walk");
        let value_of = |s: &RecordSpan| {
            let rec = &bytes[usize::try_from(s.offset).expect("s")
                ..usize::try_from(s.offset + s.len).expect("s")];
            let h = if rec[1] < 0x80 {
                2
            } else {
                2 + usize::from(rec[1] & 0x7f)
            };
            rec[h..].to_vec()
        };
        let mut f = Some(f);
        let mut out = Vec::new();
        let mut moved = BTreeMap::new();
        let mut last = None;
        for s in &spans {
            let at = out.len() as u64;
            moved.insert(s.offset, at);
            match s.kind {
                RecordKind::Manifest if s.offset >= offset => {
                    let mut m = unpack_manifest(&value_of(s), 1 << 30).expect("manifest");
                    if s.offset == offset {
                        (f.take().expect("once"))(&mut m);
                    }
                    for b in &mut m.blobs {
                        b.offset = moved[&b.offset];
                    }
                    m.previous = m.previous.map(|p| moved[&p]);
                    let hash = m.header_digest.check_plain("h").expect("plain");
                    let rec = manifest_record(&m).expect("manifest");
                    last = Some((at, Digest::of(hash, &rec)));
                    out.extend(&rec);
                }
                RecordKind::Trailer if s.offset > offset => {
                    let (mo, d) = last.take().expect("a manifest before");
                    out.extend(Trailer::record(mo, d).expect("trailer"));
                }
                _ => out.extend(
                    &bytes[usize::try_from(s.offset).expect("s")
                        ..usize::try_from(s.offset + s.len).expect("s")],
                ),
            }
        }
        out
    }

    /// Give the newest manifest the digest of whatever record its
    /// `previous` names now, and reseal it, without opening the archive: what
    /// someone who rewrites the archive can do.
    fn relink(bytes: &[u8]) -> Vec<u8> {
        let t = read_trailer(&mut Cursor::new(bytes)).expect("trailer");
        let at = usize::try_from(t.manifest_offset).expect("small");
        let end = usize::try_from(t.trailer_offset).expect("small");
        let mut cur = Cursor::new(bytes);
        let (hdr, _) =
            read_record_head_at(&mut cur, t.manifest_offset, RecordKind::Manifest).expect("head");
        let mut m = unpack_manifest(&bytes[at + hdr as usize..end], 1 << 30).expect("manifest");
        let hash = m.header_digest.check_plain("h").expect("plain");
        let prev = m.previous.expect("previous");
        let (phdr, plen) =
            read_record_head_at(&mut cur, prev, RecordKind::Manifest).expect("previous head");
        let p = usize::try_from(prev).expect("small");
        let pend = p + usize::try_from(phdr + plen).expect("small");
        m.previous_digest = Some(Digest::of(hash, &bytes[p..pend]));
        let rec = manifest_record(&m).expect("manifest");
        let mut out = bytes[..at].to_vec();
        out.extend(&rec);
        out.extend(Trailer::record(t.manifest_offset, Digest::of(hash, &rec)).expect("trailer"));
        out
    }

    fn step(n: u32) -> TransformUse {
        TransformUse {
            id: format!("1.3.6.1.4.1.49974.1.0.1.2.2.1.{n}")
                .parse()
                .expect("oid"),
            format_version: 1,
            implementation: "lysis-test 1".into(),
        }
    }

    #[test]
    fn the_table_of_plugin_steps_counts_across_the_chain() {
        // The older manifest is the larger one, for the size limit below.
        let long = |n| TransformUse {
            implementation: "x".repeat(120),
            ..step(n)
        };
        let first = with_manifest(&sample(HashAlgorithm::Sha2_256), |m| {
            m.transforms_used = Some((1..=8).map(long).collect());
        });
        let mut w = ContainerWriter::append(Cursor::new(first)).expect("append");
        add_stored(&mut w, "z.txt", b"z");
        let second = w.finish().expect("finish").into_inner();
        let second = with_manifest(&second, |m| m.transforms_used = Some(vec![step(9)]));
        let mut r = ContainerReader::open(Cursor::new(second.clone())).expect("open");
        let older = r.manifest().previous.expect("previous");
        let mut want: Vec<_> = (1..=8).map(long).collect();
        want.push(step(9));
        assert_eq!(r.transforms().expect("table"), want);
        assert_eq!(r.transforms().expect("read once").len(), 9);
        r.check_chain().expect("chain");

        // Opening reads the whole chain, so its limits are met at open.
        let walk = |bytes: &[u8], limits: &ReaderLimits| {
            ContainerReader::open_with_limits(Cursor::new(bytes.to_vec()), limits)
                .and_then(|mut r| r.transforms().map(<[_]>::len))
                .map_err(|e| e.to_string())
        };
        let mut longer = second.clone();
        for name in ["y.txt", "x.txt"] {
            let mut w = ContainerWriter::append(Cursor::new(longer)).expect("append");
            add_stored(&mut w, name, name.as_bytes());
            longer = w.finish().expect("finish").into_inner();
        }
        // The walk counts every record but the header, once.
        let records = |b: &[u8]| walk_records(&mut Cursor::new(b)).expect("walk").len() as u64 - 1;
        let limit = |n| ReaderLimits {
            max_records: n,
            ..ReaderLimits::default()
        };
        let n = records(&second);
        assert_eq!(walk(&second, &limit(n)), Ok(9));
        assert!(
            walk(&second, &limit(n - 1))
                .expect_err("one too many")
                .contains(&format!("more than {}", n - 1))
        );
        assert!(
            walk(&longer, &limit(n))
                .expect_err("hops")
                .contains(&format!("more than {n}"))
        );
        assert_eq!(walk(&longer, &ReaderLimits::default()), Ok(9));
        assert!(r.manifest().to_der().expect("der").len() < 1000);
        let small = ReaderLimits {
            max_manifest: 1024,
            ..ReaderLimits::default()
        };
        assert!(
            walk(&second, &small)
                .expect_err("big")
                .contains("too large")
        );

        let mut damaged = second.clone();
        damaged[usize::try_from(older).expect("small") + 40] ^= 1;
        assert!(
            walk(&damaged, &ReaderLimits::default())
                .expect_err("damaged")
                .contains("digest mismatch")
        );
        let unlinked = patch_older(&second, older, |m| {
            m.transforms_used.as_mut().expect("table")[0].format_version = 2;
        });
        assert!(open_err(unlinked).contains("previous manifest's digest"));
        let other_header = relink(&patch_older(&second, older, |m| {
            let mut d = m.header_digest.digest.as_bytes().to_vec();
            d[0] ^= 1;
            m.header_digest.digest = OctetString::new(d).expect("octets");
        }));
        let err = walk(&other_header, &ReaderLimits::default()).expect_err("header");
        assert!(err.contains("header digest"), "{err}");
        let format_0 = relink(&patch_older(&second, older, |m| {
            m.transforms_used.as_mut().expect("table")[0].format_version = 0;
        }));
        assert!(
            walk(&format_0, &ReaderLimits::default())
                .expect_err("format 0")
                .contains("format version 0")
        );
        let twice = relink(&patch_older(&second, older, |m| {
            let t = m.transforms_used.as_mut().expect("table");
            t[1] = t[0].clone();
        }));
        assert!(
            walk(&twice, &ReaderLimits::default())
                .expect_err("twice")
                .contains("twice")
        );

        // max-plugin-steps bounds the table, while walking and in verify.
        let steps_limit = |n| ReaderLimits {
            max_plugin_steps: n,
            ..ReaderLimits::default()
        };
        assert!(
            walk(&second, &steps_limit(8))
                .expect_err("steps")
                .contains("max-plugin-steps")
        );
        assert!(
            walk(&second, &steps_limit(1))
                .expect_err("steps")
                .contains("max-plugin-steps")
        );
        assert_eq!(walk(&second, &steps_limit(9)), Ok(9));

        // An older trailer must use the header's hash.
        let mut other_hash = second.clone();
        let mut cur = Cursor::new(&second[..]);
        let (hdr, len) = read_record_head_at(&mut cur, older, RecordKind::Manifest).expect("head");
        let end = usize::try_from(older + hdr + len).expect("small");
        let rec = &second[usize::try_from(older).expect("small")..end];
        // The right octets under another hash's name are caught at open.
        let named_wrong = Digest::from_bytes(
            HashAlgorithm::Sha3_256,
            Digest::of(HashAlgorithm::Sha2_256, rec).bytes().to_vec(),
        );
        let trailer = Trailer::record(older, named_wrong).expect("t");
        other_hash[end..end + trailer.len()].copy_from_slice(&trailer);
        let err = open_err(other_hash);
        assert!(err.contains("header's hash"), "{err}");
    }

    /// Rewrite every manifest and trailer of `bytes` in file order, moving
    /// blob offsets and `previous` to where the rewritten records land and
    /// setting each `previousDigest` to the record before it; then `edit`
    /// changes the manifest at that index (0 is the oldest) before it is
    /// sealed. What someone who rewrites the whole file can do.
    fn rechain(bytes: &[u8], edit: impl Fn(usize, &mut Manifest, &[(u64, Digest)])) -> Vec<u8> {
        let spans = walk_records(&mut Cursor::new(bytes)).expect("walk");
        let mut out = Vec::new();
        let mut moved = BTreeMap::new();
        let mut prev: Option<(u64, Digest)> = None;
        let mut history: Vec<(u64, Digest)> = Vec::new();
        let mut at = 0u64;
        let mut n = 0;
        for s in &spans {
            let start = usize::try_from(s.offset).expect("small");
            let rec = &bytes[start..start + usize::try_from(s.len).expect("small")];
            match s.kind {
                RecordKind::Manifest => {
                    let hdr = if rec[1] < 0x80 {
                        2
                    } else {
                        2 + usize::from(rec[1] & 0x7f)
                    };
                    let mut m = unpack_manifest(&rec[hdr..], 1 << 30).expect("manifest");
                    let hash = m.header_digest.check_plain("h").expect("plain");
                    for b in &mut m.blobs {
                        b.offset = moved[&b.offset];
                    }
                    m.previous = prev.as_ref().map(|p| p.0);
                    m.previous_digest = prev.as_ref().map(|p| p.1.clone());
                    edit(n, &mut m, &history);
                    n += 1;
                    let new = manifest_record(&m).expect("manifest");
                    at = out.len() as u64;
                    prev = Some((at, Digest::of(hash, &new)));
                    history.extend(prev.clone());
                    out.extend(new);
                }
                RecordKind::Trailer => {
                    let d = prev.as_ref().expect("a manifest").1.clone();
                    out.extend(Trailer::record(at, d).expect("trailer"));
                }
                _ => {
                    moved.insert(s.offset, out.len() as u64);
                    out.extend(rec);
                }
            }
        }
        out
    }

    #[test]
    fn opening_reads_every_record_up_to_the_limit() {
        let mut w =
            ContainerWriter::append(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("append");
        for name in ["b", "c", "d", "e"] {
            add_stored(&mut w, name, name.as_bytes());
        }
        let bytes = w.finish().expect("finish").into_inner();
        let limits = |n| ReaderLimits {
            max_records: n,
            ..ReaderLimits::default()
        };
        // Every record but the header counts.
        let n = walk_records(&mut Cursor::new(bytes.clone()))
            .expect("walk")
            .len()
            - 1;
        let e =
            ContainerReader::open_with_limits(Cursor::new(bytes.clone()), &limits(n as u64 - 1))
                .expect_err("one too many")
                .to_string();
        assert!(e.contains(&format!("more than {} records", n - 1)), "{e}");
        ContainerReader::open_with_limits(Cursor::new(bytes), &limits(n as u64)).expect("all");
    }

    #[test]
    fn every_hop_of_a_longer_chain_is_bound() {
        let mut bytes = sample(HashAlgorithm::Sha2_256);
        for name in ["b.txt", "c.txt", "d.txt"] {
            let mut w = ContainerWriter::append(Cursor::new(bytes)).expect("append");
            add_stored(&mut w, name, name.as_bytes());
            bytes = w.finish().expect("finish").into_inner();
        }
        // rechain with no edit gives the same file back.
        assert_eq!(rechain(&bytes, |_, _, _| {}), bytes);
        // Opening reads every manifest of the chain, so it finds each.
        let check = |b: Vec<u8>, want: &str| {
            let err = open_err(b);
            assert!(err.contains(want), "open: {err}");
        };
        // The second manifest names a wrong digest of the first, and every
        // newer manifest is relinked over it.
        check(
            rechain(&bytes, |i, m, _| {
                if i == 1 {
                    m.previous_digest = Some(Digest::of(HashAlgorithm::Sha2_256, b"not it"));
                }
            }),
            "previous manifest's digest",
        );
        // An older manifest with a previous manifest but no digest of it.
        check(
            rechain(&bytes, |i, m, _| {
                if i == 2 {
                    m.previous_digest = None;
                }
            }),
            "not its digest",
        );
        // An append refuses to extend either chain.
        let broken = rechain(&bytes, |i, m, _| {
            if i == 1 {
                m.previous_digest = Some(Digest::of(HashAlgorithm::Sha2_256, b"not it"));
            }
        });
        let err = ContainerWriter::append(Cursor::new(broken))
            .expect_err("broken")
            .to_string();
        assert!(err.contains("previous manifest's digest"), "{err}");
        // An older manifest that skips an append, with every newer one
        // relinked over it.
        check(
            rechain(&bytes, |i, m, h| {
                if i == 2 {
                    m.previous = Some(h[0].0);
                    m.previous_digest = Some(h[0].1.clone());
                }
            }),
            "doesn't point at the manifest before it",
        );
        // An older manifest with no previous manifest at all, as if it were
        // the first: the walk finds the manifests before it.
        let unlinked = rechain(&bytes, |i, m, _| {
            if i == 2 {
                m.previous = None;
                m.previous_digest = None;
            }
        });
        check(unlinked, "a later one lies between");
        // A key epoch record in the newest append: not yet read here.
        let spans = walk_records(&mut Cursor::new(&bytes[..])).expect("walk");
        let last_trailer = spans
            .iter()
            .rev()
            .filter(|s| s.kind == RecordKind::Trailer)
            .nth(1)
            .expect("trailer");
        let at = usize::try_from(last_trailer.offset + last_trailer.len).expect("small");
        let mut epoch = bytes[..at].to_vec();
        epoch.extend([RecordKind::KeyEpoch.tag_byte(), 0]);
        epoch.extend(&bytes[at..]);
        let e = ContainerReader::open(Cursor::new(rechain(&epoch, |_, _, _| {})))
            .map(|_| ())
            .expect_err("epoch")
            .to_string();
        assert!(e.contains("out of place"), "{e}");
        // A trailer two hops back that names another hash for the right
        // octets passes open, and is caught by the walk.
        let spans = walk_records(&mut Cursor::new(&bytes[..])).expect("walk");
        let manifests: Vec<_> = spans
            .iter()
            .filter(|s| s.kind == RecordKind::Manifest)
            .collect();
        let m2 = manifests[1];
        let start = usize::try_from(m2.offset).expect("small");
        let end = start + usize::try_from(m2.len).expect("small");
        let wrong = Digest::from_bytes(
            HashAlgorithm::Sha3_256,
            Digest::of(HashAlgorithm::Sha2_256, &bytes[start..end])
                .bytes()
                .to_vec(),
        );
        let trailer = Trailer::record(m2.offset, wrong).expect("t");
        let mut named = bytes.clone();
        named[end..end + trailer.len()].copy_from_slice(&trailer);
        check(named, "trailer's manifest digest");
    }

    #[test]
    fn a_new_archive_never_reuses_a_dangling_plugin_step() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let key = Digest::of(HashAlgorithm::Sha2_256, b"prepped");
        w.write_blob(key.clone(), stored(), 7, &mut Cursor::new(b"prepped"))
            .expect("blob");
        w.add_content(Content {
            original_digest: key.clone(),
            original_size: 7,
            prep: vec![crate::format::PrepStep {
                kind: StepId::Plugin(0),
                implementation: None,
                reversible: true,
                output_size: 7,
                params: None,
            }],
            parts: vec![key.clone()],
            restored_digest: None,
            prepped_size: Some(7),
        })
        .expect("content");
        assert!(w.check_reuse(&key, false).is_ok(), "a blob of its own");
        let err = w.check_reuse(&key, true).expect_err("dangling").to_string();
        assert!(err.contains("archive lists 0"), "{err}");
        let other = Digest::of(HashAlgorithm::Sha2_256, b"other");
        assert!(w.check_reuse(&other, true).is_err());
        let plain = Digest::of(HashAlgorithm::Sha2_256, b"plain");
        w.write_blob(plain.clone(), stored(), 5, &mut Cursor::new(b"plain"))
            .expect("blob");
        w.add_content(Content {
            original_digest: plain.clone(),
            original_size: 5,
            prep: vec![],
            parts: vec![plain.clone()],
            restored_digest: None,
            prepped_size: None,
        })
        .expect("content");
        assert!(w.check_reuse(&plain, true).is_ok());
    }

    fn open_err(bytes: Vec<u8>) -> String {
        ContainerReader::open(Cursor::new(bytes))
            .expect_err("should be refused")
            .to_string()
    }

    #[test]
    fn paths_are_checked() {
        for ok in ["a", "a/b.txt", "\u{e9}t\u{e9}/x", ".hidden", "a..b"] {
            check_path(ok).expect(ok);
        }
        for bad in [
            "", "/a", "a//b", "a/", "./a", "a/./b", "..", "a/../b", "a\\b", "c:/x", "a:b",
            "a\u{7}b", "a\u{0}b", "e\u{301}",
        ] {
            let err = check_path(bad).expect_err(bad).to_string();
            assert!(err.contains("unsafe path"), "{err}");
        }
    }

    #[test]
    fn a_manifest_with_an_unsafe_path_is_refused() {
        let bytes = with_manifest(&sample(HashAlgorithm::Sha2_256), |m| {
            m.files[0].path = "a\u{1b}[31m".into();
        });
        let err = open_err(bytes);
        assert!(err.contains("unsafe path \"a\\u{1b}[31m\""), "{err}");
    }

    #[test]
    fn manifest_pointers_must_stay_inside_the_file() {
        let base = sample(HashAlgorithm::Sha2_256);
        let moffset = ContainerReader::open(Cursor::new(base.clone()))
            .expect("open")
            .manifest_offset();
        type Mutation = Box<dyn FnOnce(&mut Manifest)>;
        let cases: Vec<(Mutation, &str)> = vec![
            (Box::new(|m| m.blobs[0].offset = 0), "blob offset"),
            (
                Box::new(move |m| m.blobs[0].offset = moffset),
                "blob offset",
            ),
            (Box::new(|m| m.previous = Some(u64::MAX)), "previous"),
            (
                Box::new(|m| m.previous = Some(m.blobs[0].offset)),
                "expected Manifest",
            ),
            (
                Box::new(|m| {
                    m.chunking = Some(crate::format::ChunkingParams {
                        algorithm: crate::format::ChunkingAlgorithm::FastCdc2020,
                        implementation: "x".into(),
                        threshold: 1,
                        min_size: 0,
                        avg_size: 1,
                        max_size: 2,
                    });
                }),
                "chunking",
            ),
            (Box::new(|m| m.contents[0].parts.clear()), "no parts"),
        ];
        for (f, want) in cases {
            let err = open_err(with_manifest(&base, f));
            assert!(err.contains(want), "wanted {want:?}, got {err}");
        }
    }

    #[test]
    fn a_trailer_pointing_into_the_header_is_refused() {
        let bytes = sample(HashAlgorithm::Sha2_256);
        let r = ContainerReader::open(Cursor::new(bytes.clone())).expect("open");
        let moffset = usize::try_from(r.manifest_offset()).expect("small");
        let tstart = read_trailer(&mut Cursor::new(bytes.clone()))
            .expect("trailer")
            .trailer_offset;
        let mut out = bytes[..usize::try_from(tstart).expect("small")].to_vec();
        let digest = Digest::of(HashAlgorithm::Sha2_256, &bytes[moffset..]);
        out.extend(Trailer::record(1, digest).expect("trailer"));
        assert!(open_err(out).contains("outside"));
    }

    /// The DER of `h`'s SEQUENCE with `extra` appended inside it, as a
    /// record.
    fn header_record_with(h: &ArchiveHeader, extra: &[u8]) -> Vec<u8> {
        let der_bytes = h.to_der().expect("der");
        let (_, hdr, _) = tlv_header(&der_bytes, 0).expect("tlv");
        let mut body = der_bytes[usize::try_from(hdr).expect("s")..].to_vec();
        body.extend(extra);
        let mut seq = vec![0x30];
        seq.extend(encode_length(body.len() as u64));
        seq.extend(body);
        wrap_record(RecordKind::ArchiveHeader, &seq)
    }

    #[test]
    fn a_newer_header_needs_a_newer_reader() {
        let mut h = header(HashAlgorithm::Sha2_256);
        h.version = 1;
        let rec = header_record_with(&h, &[0x02, 0x01, 0x05]);
        assert!(matches!(
            ContainerReader::open(Cursor::new(rec)),
            Err(Error::Unsupported(m)) if m.contains("version 1")
        ));
    }

    #[test]
    fn an_unknown_hash_needs_a_newer_reader() {
        let rec = header_record_with(&header(HashAlgorithm::Sha2_384), &[]);
        let sha384 = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        ];
        let at = rec
            .windows(sha384.len())
            .position(|w| w == sha384)
            .expect("oid present");
        let mut rec = rec;
        rec[at + sha384.len() - 1] = 0x63;
        assert!(matches!(
            ContainerReader::open(Cursor::new(rec)),
            Err(Error::Unsupported(m)) if m.contains("hash algorithm")
        ));
    }

    #[test]
    fn a_header_for_another_file_type_is_refused() {
        let mut rec = header_record_with(&header(HashAlgorithm::Sha2_256), &[]);
        let oid = crate::format::ID_LYSIS_ARCHIVE.as_bytes();
        let at = rec
            .windows(oid.len())
            .position(|w| w == oid)
            .expect("oid present");
        rec[at + oid.len() - 1] = 0x02;
        assert!(open_err(rec).contains("doesn't name a Lysis archive"));
    }

    fn blob_prefix(codec: CodecInfo, key: &Digest, pd: &Digest, payload_len: u64) -> Vec<u8> {
        let mut prefix = Vec::new();
        key.encode_to_vec(&mut prefix).expect("key");
        codec.encode_to_vec(&mut prefix).expect("codec");
        5u64.encode_to_vec(&mut prefix).expect("size");
        pd.encode_to_vec(&mut prefix).expect("digest");
        prefix.push(0x04);
        prefix.extend(encode_length(payload_len));
        let mut buf = vec![0x30];
        buf.extend(encode_length(prefix.len() as u64 + payload_len));
        buf.extend(prefix);
        buf
    }

    #[test]
    fn a_blob_beyond_4_gib_parses() {
        let h = HashAlgorithm::Sha2_256;
        let key = Digest::of(h, b"k");
        let zstd = CodecInfo {
            codec: Codec::Zstd.into(),
            implementation: Some("zstd".into()),
            params: None,
        };
        let len = 5u64 << 30;
        let buf = blob_prefix(zstd, &key, &key, len);
        let rlen = buf.len() as u64 + len;
        let info = parse_blob_prefix(&buf, rlen).expect("parse");
        assert_eq!(info.payload_len, len);
        assert_eq!(info.payload_offset, buf.len() as u64);
        assert!(parse_blob_prefix(&buf, rlen + 1).is_err());
    }

    #[test]
    fn malformed_blob_prefixes_are_refused() {
        let h = HashAlgorithm::Sha2_256;
        let key = Digest::of(h, b"hello");
        let other = Digest::of(h, b"other");
        let good = blob_prefix(stored(), &key, &key, 5);
        let rlen = good.len() as u64 + 5;
        parse_blob_prefix(&good, rlen).expect("a well-formed stored blob parses");
        let mut not_seq = good.clone();
        not_seq[0] = 0x31;
        assert!(parse_blob_prefix(&not_seq, rlen).is_err());
        assert!(parse_blob_prefix(&[], rlen).is_err());
        let wrong = blob_prefix(stored(), &key, &other, 5);
        let err = parse_blob_prefix(&wrong, wrong.len() as u64 + 5)
            .expect_err("mismatch")
            .to_string();
        assert!(err.contains("doesn't match its key"), "{err}");
        let mut not_os = good.clone();
        let at = not_os.len() - 2;
        not_os[at] = 0x03;
        assert!(parse_blob_prefix(&not_os, rlen).is_err());
    }

    #[test]
    fn oversized_blob_fields_are_refused_before_writing() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let codec = CodecInfo {
            codec: Codec::Zstd.into(),
            implementation: Some("zstd".into()),
            params: Some(octets(vec![0; 70_000]).expect("octets")),
        };
        let key = Digest::of(HashAlgorithm::Sha2_256, b"x");
        let err = w
            .write_blob(key, codec, 1, &mut Cursor::new(b"y"))
            .expect_err("too large")
            .to_string();
        assert!(err.contains("too large"), "{err}");
        add_stored(&mut w, "still-usable", b"ok");
    }

    #[test]
    fn the_writer_checks_chunking_and_empty_contents() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let key = Digest::of(HashAlgorithm::Sha2_256, b"");
        assert!(
            w.add_content(Content {
                original_digest: key,
                original_size: 3,
                prep: vec![],
                parts: vec![],
                restored_digest: None,
                prepped_size: None,
            })
            .is_err()
        );
        w.set_chunking(Some(crate::format::ChunkingParams {
            algorithm: crate::format::ChunkingAlgorithm::FastCdc2020,
            implementation: "x".into(),
            threshold: 1,
            min_size: 4,
            avg_size: 2,
            max_size: 8,
        }));
        assert!(w.finish().is_err());
    }

    #[test]
    fn walking_stops_at_the_record_limit() {
        let bytes = sample(HashAlgorithm::Sha2_256);
        let n = walk_records(&mut Cursor::new(bytes.clone()))
            .expect("walk")
            .len();
        assert!(walk_records_up_to(&mut Cursor::new(bytes.clone()), n).is_ok());
        let err = walk_records_up_to(&mut Cursor::new(bytes), n - 1).expect_err("limit");
        assert!(err.to_string().contains("more than"));
    }

    #[test]
    fn lengths_longer_than_eight_octets_are_refused() {
        assert!(read_length(&mut Cursor::new([0x89, 1, 1, 1, 1, 1, 1, 1, 1, 1])).is_err());
    }

    #[test]
    fn an_empty_file_is_refused() {
        assert!(open_err(Vec::new()).contains("no record at offset 0"));
    }

    #[test]
    fn manifest_lists_must_be_sorted_and_consistent() {
        let base = sample(HashAlgorithm::Sha2_256);
        let h = HashAlgorithm::Sha2_256;
        type Mutation = Box<dyn FnOnce(&mut Manifest)>;
        let cases: Vec<(Mutation, &str)> = vec![
            (Box::new(|m| m.blobs.swap(0, 1)), "blobs are not sorted"),
            (
                Box::new(|m| m.contents.swap(0, 1)),
                "contents are not sorted",
            ),
            (Box::new(|m| m.files.swap(0, 1)), "files are not sorted"),
            (
                Box::new(move |m| m.contents[0].parts[0] = Digest::of(h, b"nowhere")),
                "refers to a blob",
            ),
            (
                Box::new(move |m| m.files[0].content = Digest::of(h, b"nothing")),
                "refers to a content",
            ),
            (
                Box::new(move |m| {
                    m.contents[0].restored_digest = Some(Digest::from_bytes(h, vec![0; 3]));
                }),
                "wrong length",
            ),
        ];
        for (f, want) in cases {
            let err = open_err(with_manifest(&base, f));
            assert!(err.contains(want), "wanted {want:?}, got {err}");
        }
        let ok = with_manifest(&base, move |m| {
            m.contents[0].restored_digest = Some(Digest::of(h, b"restored"));
        });
        ContainerReader::open(Cursor::new(ok)).expect("a restored digest is fine");
    }

    #[test]
    fn a_header_that_runs_past_the_end_or_is_too_large_is_refused() {
        let rec = header_record_with(&header(HashAlgorithm::Sha2_256), &[]);
        let mut past = rec.clone();
        past[1] += 1;
        assert!(open_err(past).contains("header record"));
        let mut huge = vec![0xa0, 0x83, 0x10, 0x00, 0x00];
        huge.extend(&rec[2..]);
        assert!(open_err(huge).contains("header record"));
    }

    #[test]
    fn a_malformed_header_is_a_der_error() {
        let mut rec = header_record_with(&header(HashAlgorithm::Sha2_256), &[]);
        let at = rec
            .iter()
            .position(|b| *b == 0x18)
            .expect("GeneralizedTime");
        rec[at] = 0x17;
        assert!(matches!(
            ContainerReader::open(Cursor::new(rec)),
            Err(Error::Der(_))
        ));
    }

    #[test]
    fn a_file_with_only_a_header_is_refused() {
        let mut h = header(HashAlgorithm::Sha3_512);
        h.tool = None;
        let rec = encode_record(RecordKind::ArchiveHeader, &h).expect("header");
        assert!(open_err(rec).contains("no valid trailer"));
    }

    #[test]
    fn a_trailer_with_the_wrong_length_is_refused() {
        let mut bytes = sample(HashAlgorithm::Sha2_256);
        let tstart = read_trailer(&mut Cursor::new(bytes.clone()))
            .expect("trailer")
            .trailer_offset;
        let at = usize::try_from(tstart).expect("small") + 1;
        bytes[at] -= 1;
        assert!(open_err(bytes).contains("no valid trailer"));
    }

    #[test]
    fn a_trailer_pointing_at_itself_is_refused() {
        let bytes = sample(HashAlgorithm::Sha2_256);
        let tstart = read_trailer(&mut Cursor::new(bytes.clone()))
            .expect("trailer")
            .trailer_offset;
        let mut out = bytes[..usize::try_from(tstart).expect("small")].to_vec();
        out.extend(Trailer::record(tstart, Digest::of(HashAlgorithm::Sha2_256, b"x")).expect("t"));
        assert!(open_err(out).contains("past itself"));
    }

    #[test]
    fn a_manifest_over_the_limit_is_refused_by_reader_and_writer() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        for i in 0..30 {
            add_stored(&mut w, &format!("file-{i}"), format!("data {i}").as_bytes());
        }
        let bytes = w.finish().expect("finish").into_inner();
        let err = ContainerReader::open_limited(Cursor::new(bytes), 1024)
            .expect_err("limit")
            .to_string();
        assert!(err.contains("too large"), "{err}");
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        w.state.max_manifest = 4;
        assert!(w.finish().is_err());
    }

    #[test]
    fn blob_lookups_check_the_key_and_the_record() {
        let base = sample(HashAlgorithm::Sha2_256);
        let mut r = ContainerReader::open(Cursor::new(base.clone())).expect("open");
        assert!(matches!(
            r.blob_info(&Digest::of(HashAlgorithm::Sha2_256, b"nope")),
            Err(Error::Usage(_))
        ));
        let swapped = with_manifest(&base, |m| {
            let o = m.blobs[0].offset;
            m.blobs[0].offset = m.blobs[1].offset;
            m.blobs[1].offset = o;
        });
        let mut r = ContainerReader::open(Cursor::new(swapped)).expect("open");
        let key = r.manifest().blobs[0].key.clone();
        let err = r.blob_info(&key).expect_err("mismatch").to_string();
        assert!(err.contains("doesn't match the manifest"), "{err}");
    }

    #[test]
    fn a_blob_that_runs_into_the_manifest_is_refused() {
        let mut bytes = sample(HashAlgorithm::Sha2_256);
        let spans = walk_records(&mut Cursor::new(bytes.clone())).expect("walk");
        let last = spans
            .iter()
            .rev()
            .find(|s| s.kind == RecordKind::Blob)
            .expect("a blob");
        let at = usize::try_from(last.offset).expect("small");
        if bytes[at + 1] < 0x80 {
            bytes[at + 1] = 0x7f;
        } else {
            assert_eq!(bytes[at + 1], 0x81, "test expects at most one length octet");
            bytes[at + 2] = 0xff;
        }
        // Opening walks every record before the newest manifest.
        let err = ContainerReader::open(Cursor::new(bytes))
            .expect_err("runs over")
            .to_string();
        assert!(err.contains("runs past the next manifest"), "{err}");
    }

    #[test]
    fn the_writer_refuses_bad_starts_and_duplicates() {
        let mut cur = Cursor::new(vec![0u8; 5]);
        cur.set_position(5);
        assert!(ContainerWriter::create(cur, &header(HashAlgorithm::Sha2_256)).is_err());
        let mut h = header(HashAlgorithm::Sha2_256);
        h.version = 1;
        assert!(ContainerWriter::create(Cursor::new(Vec::new()), &h).is_err());

        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        add_stored(&mut w, "a", b"one");
        let key = Digest::of(HashAlgorithm::Sha2_256, b"one");
        assert!(
            w.write_blob(key.clone(), stored(), 3, &mut Cursor::new(b"one"))
                .is_err()
        );
        assert!(
            w.add_content(Content {
                original_digest: key.clone(),
                original_size: 3,
                prep: vec![],
                parts: vec![key.clone()],
                restored_digest: None,
                prepped_size: None,
            })
            .is_err()
        );
        let two = Digest::of(HashAlgorithm::Sha2_256, b"two");
        let err = w
            .write_blob(two, stored(), 4, &mut Cursor::new(b"two"))
            .expect_err("size mismatch")
            .to_string();
        assert!(err.contains("key doesn't match"), "{err}");
    }

    /// Gives fewer bytes once it has been rewound.
    struct Shrinking(Cursor<Vec<u8>>, bool);

    impl Read for Shrinking {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.1 {
                return Ok(0);
            }
            self.0.read(buf)
        }
    }

    impl Seek for Shrinking {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            if self.0.position() > 0 {
                self.1 = true;
            }
            self.0.seek(pos)
        }
    }

    #[test]
    fn a_payload_that_shrinks_while_written_poisons_the_writer() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let key = Digest::of(HashAlgorithm::Sha2_256, b"data");
        let mut src = Shrinking(Cursor::new(b"data".to_vec()), false);
        assert!(w.write_blob(key.clone(), stored(), 4, &mut src).is_err());
        assert!(
            w.write_blob(key, stored(), 4, &mut Cursor::new(b"data"))
                .is_err()
        );
    }

    #[test]
    fn empty_contents_and_restored_digests_are_written() {
        let h = HashAlgorithm::Sha2_256;
        let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(h)).expect("create");
        let empty = Digest::of(h, b"");
        w.add_content(Content {
            original_digest: empty.clone(),
            original_size: 0,
            prep: vec![],
            parts: vec![],
            restored_digest: Some(Digest::of(h, b"r")),
            prepped_size: None,
        })
        .expect("empty content");
        w.add_file(FileEntry {
            meta: None,
            path: "empty".into(),
            content: empty,
            modified: None,
            mode: None,
            link_group: None,
        })
        .expect("file");
        let bytes = w.finish().expect("finish").into_inner();
        let r = ContainerReader::open(Cursor::new(bytes)).expect("open");
        assert_eq!(r.manifest().files.len(), 1);
        let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(h)).expect("create");
        assert!(
            w.add_content(Content {
                original_digest: Digest::of(h, b""),
                original_size: 0,
                prep: vec![],
                parts: vec![],
                restored_digest: Some(Digest::from_bytes(h, vec![1])),
                prepped_size: None,
            })
            .is_err()
        );
    }

    #[test]
    fn blob_prefixes_that_are_badly_sealed_or_misframed_are_refused() {
        let h = HashAlgorithm::Sha2_256;
        let key = Digest::of(h, b"hello");
        let mut enc = Vec::new();
        key.encode_to_vec(&mut enc).expect("key");
        enc.extend([0xa0, 0x00]);
        let mut buf = vec![0x30];
        buf.extend(encode_length(enc.len() as u64));
        buf.extend(&enc);
        // An empty sealing.
        assert!(matches!(
            parse_blob_prefix(&buf, buf.len() as u64),
            Err(Error::Der(_))
        ));
        let mut short = blob_prefix(stored(), &key, &key, 5);
        let n = short.len();
        short[n - 1] = 4;
        let rlen = n as u64 + 5;
        let err = parse_blob_prefix(&short, rlen)
            .expect_err("short")
            .to_string();
        assert!(err.contains("not the last field"), "{err}");
        let mut wrong_size = Vec::new();
        key.encode_to_vec(&mut wrong_size).expect("key");
        stored().encode_to_vec(&mut wrong_size).expect("codec");
        4u64.encode_to_vec(&mut wrong_size).expect("size");
        key.encode_to_vec(&mut wrong_size).expect("digest");
        wrong_size.extend([0x04, 0x05]);
        let mut buf = vec![0x30];
        buf.extend(encode_length(wrong_size.len() as u64 + 5));
        buf.extend(&wrong_size);
        assert!(parse_blob_prefix(&buf, buf.len() as u64 + 5).is_err());
    }

    #[test]
    fn the_trailer_is_read_from_the_end_alone() {
        let bytes = sample(HashAlgorithm::Sha3_384);
        let t = read_trailer(&mut Cursor::new(bytes.clone())).expect("trailer");
        assert_eq!(t.trailer_offset + t.trailer_len, bytes.len() as u64);
        let r = ContainerReader::open(Cursor::new(bytes)).expect("open");
        assert_eq!(t.manifest_offset, r.manifest_offset());
    }

    #[test]
    fn short_or_foreign_files_have_no_trailer() {
        for bytes in [
            vec![],
            vec![0x01],
            vec![0xff, 0xff],
            b"not a lysis file at all".to_vec(),
        ] {
            assert!(
                matches!(read_trailer(&mut Cursor::new(bytes)), Err(Error::Format(_))),
                "should have no trailer"
            );
        }
    }

    #[test]
    fn endings_that_are_not_a_trailer_record_are_refused() {
        for tail in [
            [0x01, 0x02, 0x00, 0x04],
            [0xa3, 0x80, 0x00, 0x04],
            [0xa2, 0x02, 0x00, 0x04],
            [0xa3, 0x01, 0x00, 0x04],
            [0xa3, 0x02, 0x00, 0x04],
        ] {
            let mut bytes = b"padding".to_vec();
            bytes.extend(tail);
            let err = read_trailer(&mut Cursor::new(bytes)).expect_err("not a trailer");
            assert!(
                err.to_string().contains("no valid trailer"),
                "{tail:02x?}: {err}"
            );
        }
    }

    #[test]
    fn a_trailer_for_another_file_type_is_refused() {
        let mut bytes = sample(HashAlgorithm::Sha2_256);
        let t = read_trailer(&mut Cursor::new(bytes.clone())).expect("trailer");
        let oid = crate::format::ID_LYSIS_ARCHIVE.as_bytes();
        let start = usize::try_from(t.trailer_offset).expect("small");
        let at = start
            + bytes[start..]
                .windows(oid.len())
                .position(|w| w == oid)
                .expect("oid");
        bytes[at + oid.len() - 1] = 0x02;
        assert!(open_err(bytes).contains("no valid trailer"));
    }

    #[test]
    fn a_real_file_writes_appends_and_reads_back() {
        let mut file = tempfile::tempfile().expect("temp file");
        let mut w =
            ContainerWriter::create(&mut file, &header(HashAlgorithm::Sha2_256)).expect("create");
        let key = Digest::of(HashAlgorithm::Sha2_256, b"on disk");
        w.write_blob(
            key.clone(),
            stored(),
            7,
            &mut Cursor::new(b"on disk".to_vec()),
        )
        .expect("blob");
        w.finish().expect("finish");
        file.seek(SeekFrom::Start(0)).expect("rewind");
        let w = ContainerWriter::append(&mut file).expect("append");
        assert!(w.has_blob(&key));
        w.finish().expect("finish append");
        let names = walk_records(&mut file).expect("walk");
        assert_eq!(names.len(), 6);
        let mut r = ContainerReader::open(&mut file).expect("open");
        let mut out = Vec::new();
        r.read_payload(&key, &mut out).expect("payload");
        assert_eq!(out, b"on disk");
    }

    /// An archive with "a.txt", then an append of "b.txt": the bytes, the
    /// first manifest's offset and the first trailer's offset and length.
    fn two_groups() -> (Vec<u8>, u64, RecordSpan) {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        add_stored(&mut w, "a.txt", b"one");
        let first = w.finish().expect("finish").into_inner();
        let mut w = ContainerWriter::append(Cursor::new(first)).expect("append");
        add_stored(&mut w, "b.txt", b"two");
        let bytes = w.finish().expect("finish").into_inner();
        let spans = walk_records(&mut Cursor::new(&bytes[..])).expect("walk");
        let m = spans
            .iter()
            .position(|s| s.kind == RecordKind::Manifest)
            .expect("manifest");
        (bytes, spans[m].offset, spans[m + 1])
    }

    fn chain_err(reader_bytes: &[u8], walked: &[u8]) -> String {
        let r = ContainerReader::open(Cursor::new(reader_bytes.to_vec())).expect("open");
        r.state
            .check_chain(&mut Cursor::new(walked.to_vec()))
            .expect_err("chain should fail")
            .to_string()
    }

    fn splice(bytes: &[u8], at: u64, len: u64, with: &[u8]) -> Vec<u8> {
        let at = usize::try_from(at).expect("small");
        let mut out = bytes.to_vec();
        out.splice(
            at..at + usize::try_from(len).expect("small"),
            with.iter().copied(),
        );
        out
    }

    #[test]
    fn a_previous_manifest_must_be_a_plain_manifest_that_ends_in_time() {
        let base = sample(HashAlgorithm::Sha2_256);
        let mo = ContainerReader::open(Cursor::new(base.clone()))
            .expect("open")
            .manifest_offset();
        // Put a record in front of the manifest and point `previous` at it.
        let with_record_before = |rec: &[u8]| {
            let at = usize::try_from(mo).expect("small");
            let mut bytes = base[..at].to_vec();
            bytes.extend(rec);
            let r = ContainerReader::open(Cursor::new(base.clone())).expect("open");
            let mut m = r.manifest().clone();
            m.previous = Some(mo);
            m.previous_digest = Some(Digest::of(HashAlgorithm::Sha2_256, b"x"));
            let new_mo = mo + rec.len() as u64;
            let mrec = manifest_record(&m).expect("manifest");
            bytes.extend(&mrec);
            bytes.extend(
                Trailer::record(new_mo, Digest::of(HashAlgorithm::Sha2_256, &mrec)).expect("t"),
            );
            open_err(bytes)
        };
        let err = with_record_before(&[0xa5, 0x00]);
        assert!(err.contains("can't follow a sealed one"), "{err}");
        let err = with_record_before(&[0xa2, 0x05]);
        assert!(err.contains("runs into the newest one"), "{err}");
        let err = with_record_before(&[0xa1, 0x00]);
        assert!(err.contains("expected Manifest"), "{err}");
    }

    #[test]
    fn the_chain_of_a_good_archive_lists_every_manifest() {
        let (bytes, first, _) = two_groups();
        let mut r = ContainerReader::open(Cursor::new(bytes)).expect("open");
        let newest = r.manifest_offset();
        assert_eq!(r.check_chain().expect("chain"), [first, newest]);
    }

    #[test]
    fn the_chain_wants_header_then_groups_ending_in_a_trailer() {
        let (bytes, _, t) = two_groups();
        let header_len = walk_records(&mut Cursor::new(&bytes[..])).expect("walk")[0].len;
        let header_rec = bytes[..usize::try_from(header_len).expect("small")].to_vec();
        // A manifest with nothing after it.
        let newest_trailer = read_trailer(&mut Cursor::new(&bytes[..])).expect("trailer");
        let cut = &bytes[..usize::try_from(newest_trailer.trailer_offset).expect("small")];
        let err = chain_err(&bytes, cut);
        assert!(err.contains("isn't followed by its trailer"), "{err}");
        // A second trailer, or a second header.
        let trailer =
            &bytes[usize::try_from(t.offset).expect("s")..][..usize::try_from(t.len).expect("s")];
        let err = chain_err(&bytes, &[&bytes[..], trailer].concat());
        assert!(err.contains("out of place"), "{err}");
        let err = chain_err(&bytes, &[&bytes[..], &header_rec[..]].concat());
        assert!(err.contains("out of place"), "{err}");
        // A key epoch in a plain archive.
        let err = chain_err(&bytes, &splice(&bytes, header_len, 0, &[0xa4, 0x00]));
        assert!(err.contains("in a plain archive"), "{err}");
        // A malformed blob record.
        let err = chain_err(&bytes, &splice(&bytes, header_len, 0, &[0xa1, 0x00]));
        assert!(err.contains("cut short"), "{err}");
        // A record that runs past the end.
        let err = chain_err(&bytes, &[&bytes[..], &[0xa1, 0x05][..]].concat());
        assert!(err.contains("runs past the end"), "{err}");
        // A well-formed blob after the last trailer.
        let blob = walk_records(&mut Cursor::new(&bytes[..])).expect("walk")[1];
        let blob_rec = &bytes[usize::try_from(blob.offset).expect("s")..]
            [..usize::try_from(blob.len).expect("s")];
        let err = chain_err(&bytes, &[&bytes[..], blob_rec].concat());
        assert!(
            err.contains("doesn't end with the newest manifest"),
            "{err}"
        );
        // The archive as it was before the append ends with another manifest.
        let before = &bytes[..usize::try_from(t.offset + t.len).expect("s")];
        let err = chain_err(&bytes, before);
        assert!(
            err.contains("doesn't end with the newest manifest"),
            "{err}"
        );
    }

    #[test]
    fn an_older_trailer_must_frame_and_digest_its_manifest() {
        let (bytes, first, t) = two_groups();
        let h = HashAlgorithm::Sha2_256;
        let mrec =
            &bytes[usize::try_from(first).expect("s")..usize::try_from(t.offset).expect("s")];
        let with_trailer = |offset: u64, d: Digest| {
            let rec = Trailer::record(offset, d).expect("trailer");
            assert_eq!(rec.len() as u64, t.len);
            splice(&bytes, t.offset, t.len, &rec)
        };
        let err = chain_err(&bytes, &with_trailer(0, Digest::of(h, mrec)));
        assert!(err.contains("doesn't point at its manifest"), "{err}");
        let err = chain_err(
            &bytes,
            &with_trailer(first, Digest::of(HashAlgorithm::Sha3_256, mrec)),
        );
        assert!(err.contains("must use the header's hash"), "{err}");
        let err = chain_err(&bytes, &with_trailer(first, Digest::of(h, b"not it")));
        assert!(err.contains("digest mismatch: the manifest at"), "{err}");
        let mut big = vec![0xa3, 0x82, 0x04, 0x00];
        big.extend(vec![0u8; 1024]);
        let err = chain_err(&bytes, &splice(&bytes, t.offset, t.len, &big));
        assert!(err.contains("too large"), "{err}");
    }

    #[test]
    fn every_manifest_in_the_chain_is_checked() {
        let (bytes, first, _) = two_groups();
        // Too large for the limit.
        let mut r = ContainerReader::open(Cursor::new(bytes.clone())).expect("open");
        r.state.max_manifest = 1;
        let err = r.check_chain().expect_err("limit").to_string();
        assert!(err.contains("too large"), "{err}");
        // A blob offset that is a record, but not a blob.
        let odd = with_manifest(&bytes, |m| m.blobs[0].offset = first);
        let mut r = ContainerReader::open(Cursor::new(odd)).expect("open");
        let err = r.check_chain().expect_err("blob").to_string();
        assert!(err.contains("isn't a blob record before it"), "{err}");
        // The first manifest may not name a previous one: check the newest
        // group as if it were the first.
        let mut r = ContainerReader::open(Cursor::new(bytes.clone())).expect("open");
        let spans = walk_records(&mut Cursor::new(&bytes[..])).expect("walk");
        let n = spans.len();
        let blobs: BTreeMap<u64, Vec<u8>> = r
            .state
            .newest
            .blobs
            .iter()
            .map(|b| (b.offset, b.key.der_key()))
            .collect();
        let len_octet = bytes[usize::try_from(spans[n - 2].offset).expect("small") + 1];
        let hdr = if len_octet < 0x80 {
            2
        } else {
            2 + u64::from(len_octet & 0x7f)
        };
        let err = r
            .state
            .check_group(
                &mut r.inner,
                (spans[n - 2], hdr),
                spans[n - 1],
                &blobs,
                None,
            )
            .expect_err("first")
            .to_string();
        assert!(err.contains("names a previous manifest"), "{err}");
        // Blob offsets swapped: each is a blob record, but with another key.
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        add_stored(&mut w, "a.txt", b"one");
        add_stored(&mut w, "b.txt", b"two");
        let two_blobs = w.finish().expect("finish").into_inner();
        let swapped = with_manifest(&two_blobs, |m| {
            let o = m.blobs[0].offset;
            m.blobs[0].offset = m.blobs[1].offset;
            m.blobs[1].offset = o;
        });
        let mut r = ContainerReader::open(Cursor::new(swapped)).expect("open");
        let err = r.check_chain().expect_err("swapped").to_string();
        assert!(err.contains("holds another key"), "{err}");
        // The record limit.
        let mut r = ContainerReader::open(Cursor::new(bytes.clone())).expect("open");
        r.state.max_records = 3;
        let err = r.check_chain().expect_err("records").to_string();
        assert!(err.contains("more than 3 records"), "{err}");
    }

    #[test]
    fn the_chain_check_wants_the_archive_that_was_opened() {
        let bytes = sample(HashAlgorithm::Sha2_256);
        let err = chain_err(&bytes, &sample(HashAlgorithm::Sha3_512));
        assert!(err.contains("header changed"), "{err}");
        let other = with_manifest(&bytes, |m| m.files[0].mode = Some(0o600));
        let err = chain_err(&bytes, &other);
        assert!(err.contains("newest manifest changed"), "{err}");
    }

    #[test]
    fn an_older_manifest_must_bind_the_header_with_the_headers_hash() {
        let (bytes, first, t) = two_groups();
        let at = usize::try_from(first).expect("s");
        let end = usize::try_from(t.offset).expect("s");
        let hdr = if bytes[at + 1] < 0x80 {
            2
        } else {
            2 + usize::from(bytes[at + 1] & 0x7f)
        };
        let mut m = unpack_manifest(&bytes[at + hdr..end], 1 << 30).expect("manifest");
        let header_der = ContainerReader::open(Cursor::new(bytes.clone()))
            .expect("open")
            .header()
            .to_der()
            .expect("der");
        m.header_digest = Digest::of(HashAlgorithm::Sha3_256, &header_der);
        let rec = manifest_record(&m).expect("manifest");
        let trec = Trailer::record(first, Digest::of(HashAlgorithm::Sha2_256, &rec)).expect("t");
        // The first group as edited, then the second group's records moved
        // by as much as the first manifest grew or shrank.
        let rest = usize::try_from(t.offset + t.len).expect("s");
        let mut edited = bytes[..at].to_vec();
        edited.extend(&rec);
        edited.extend(&trec);
        let delta = edited.len() as i64 - rest as i64;
        let newest = read_trailer(&mut Cursor::new(&bytes[..])).expect("trailer");
        let second_at = usize::try_from(newest.manifest_offset).expect("s");
        edited.extend(&bytes[rest..second_at]);
        let mut second = ContainerReader::open(Cursor::new(bytes.clone()))
            .expect("open")
            .state
            .newest
            .clone();
        for b in &mut second.blobs {
            b.offset = b.offset.checked_add_signed(delta).expect("offset");
        }
        let moved = newest
            .manifest_offset
            .checked_add_signed(delta)
            .expect("offset");
        let rec2 = manifest_record(&second).expect("manifest");
        let trec2 = Trailer::record(moved, Digest::of(HashAlgorithm::Sha2_256, &rec2)).expect("t");
        edited.extend(&rec2);
        edited.extend(&trec2);
        assert!(open_err(edited.clone()).contains("previous manifest's digest"));
        // Opening reads the whole chain, so it finds the older manifest's
        // header digest under another hash.
        let err = open_err(relink(&edited));
        assert!(err.contains("header digest"), "{err}");
    }

    #[test]
    fn a_previous_manifest_needs_its_own_trailer() {
        let base = sample(HashAlgorithm::Sha2_256);
        let mo = ContainerReader::open(Cursor::new(base.clone()))
            .expect("open")
            .manifest_offset();
        let with_records_before = |recs: &[u8]| {
            let at = usize::try_from(mo).expect("small");
            let mut bytes = base[..at].to_vec();
            bytes.extend(recs);
            let r = ContainerReader::open(Cursor::new(base.clone())).expect("open");
            let mut m = r.manifest().clone();
            m.previous = Some(mo);
            m.previous_digest = Some(Digest::of(HashAlgorithm::Sha2_256, b"x"));
            let new_mo = mo + recs.len() as u64;
            let mrec = manifest_record(&m).expect("manifest");
            bytes.extend(&mrec);
            bytes.extend(
                Trailer::record(new_mo, Digest::of(HashAlgorithm::Sha2_256, &mrec)).expect("t"),
            );
            ContainerReader::open(Cursor::new(bytes)).map(|_| ())
        };
        // A length that overflows u64 when added to the offset.
        let mut huge = vec![0xa2, 0x88];
        huge.extend([0xff; 8]);
        let err = with_records_before(&huge)
            .expect_err("overflow")
            .to_string();
        assert!(err.contains("runs into the newest one"), "{err}");
        // A manifest that ends exactly where the newest starts has no trailer.
        let err = with_records_before(&[0xa2, 0x00])
            .expect_err("edge")
            .to_string();
        assert!(err.contains("runs into the newest one"), "{err}");
        let err = with_records_before(&[0xa2, 0x00, 0xa1, 0x00])
            .expect_err("blob")
            .to_string();
        assert!(err.contains("isn't followed by its trailer"), "{err}");
        let err = with_records_before(&[0xa2, 0x00, 0xa3, 0x05])
            .expect_err("long")
            .to_string();
        assert!(err.contains("isn't followed by its trailer"), "{err}");
        let mut pointing_elsewhere = vec![0xa2, 0x00];
        pointing_elsewhere
            .extend(Trailer::record(0, Digest::of(HashAlgorithm::Sha2_256, b"x")).expect("t"));
        let err = with_records_before(&pointing_elsewhere)
            .expect_err("elsewhere")
            .to_string();
        assert!(err.contains("doesn't point at it"), "{err}");
        // A manifest followed by its trailer passes these checks, and is then
        // read: its trailer's digest here is no digest of it.
        let mut good = vec![0xa2, 0x00];
        good.extend(Trailer::record(mo, Digest::of(HashAlgorithm::Sha2_256, b"x")).expect("t"));
        match with_records_before(&good) {
            Err(Error::DigestMismatch(m)) => assert!(m.contains(&format!("at {mo}")), "{m}"),
            other => panic!("read and digested: {other:?}"),
        }
    }

    #[test]
    fn an_index_counts_in_the_table_as_it_stands_at_its_delta() {
        let mut bytes = sample(HashAlgorithm::Sha2_256);
        for name in ["c.txt", "d.txt"] {
            let mut w = ContainerWriter::append(Cursor::new(bytes)).expect("append");
            add_stored(&mut w, name, name.as_bytes());
            bytes = w.finish().expect("finish").into_inner();
        }
        // The first manifest's content names step 0, which only the second
        // manifest's table adds.
        let prep = |m: &mut Manifest| {
            let c = &mut m.contents[0];
            c.prep = vec![crate::format::PrepStep {
                kind: StepId::Plugin(0),
                implementation: None,
                reversible: true,
                output_size: c.original_size,
                params: None,
            }];
            c.prepped_size = Some(c.original_size);
        };
        let early = rechain(&bytes, |i, m, _| match i {
            0 => prep(m),
            1 => m.transforms_used = Some(vec![step(1)]),
            _ => {}
        });
        let err = open_err(early);
        assert!(err.contains("only a later append's table holds"), "{err}");
        // In the same delta as its table, it opens.
        let same = rechain(&bytes, |i, m, _| {
            if i == 0 {
                prep(m);
                m.transforms_used = Some(vec![step(1)]);
            }
        });
        ContainerReader::open(Cursor::new(same)).expect("opens");
        // Past the whole table, it is left to where it is resolved.
        let past = rechain(&bytes, |i, m, _| {
            if i == 0 {
                prep(m);
            }
        });
        ContainerReader::open(Cursor::new(past)).expect("opens");
    }

    #[test]
    fn a_blob_index_counts_in_the_table_as_it_stands_at_its_append() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let key = w.digester().digest(b"by a plugin");
        let codec = CodecInfo {
            codec: StepId::Plugin(0),
            implementation: None,
            params: None,
        };
        w.write_blob(key.clone(), codec, 11, &mut Cursor::new(b"by a plugin"))
            .expect("blob");
        w.add_content(Content {
            original_digest: key.clone(),
            original_size: 11,
            prep: vec![],
            parts: vec![key.clone()],
            restored_digest: None,
            prepped_size: None,
        })
        .expect("content");
        w.add_file(FileEntry {
            meta: None,
            path: "p.bin".into(),
            content: key.clone(),
            modified: None,
            mode: None,
            link_group: None,
        })
        .expect("file");
        let first = w.finish().expect("finish").into_inner();
        let mut w = ContainerWriter::append(Cursor::new(first)).expect("append");
        add_stored(&mut w, "b.txt", b"b");
        let bytes = w.finish().expect("finish").into_inner();
        // The second manifest's table adds step 0 after the blob was written.
        let later = rechain(&bytes, |i, m, _| {
            if i == 1 {
                m.transforms_used = Some(vec![step(1)]);
            }
        });
        let mut r = ContainerReader::open(Cursor::new(later)).expect("opens");
        let err = r.blob_info(&key).expect_err("later").to_string();
        assert!(err.contains("only a later append's table holds"), "{err}");
        // Listing the blob again in that later delta changes nothing. The
        // blob lies before the first manifest, so rechaining doesn't move it.
        let at = ContainerReader::open(Cursor::new(bytes.clone()))
            .expect("open")
            .manifest()
            .blobs
            .iter()
            .find(|b| b.key == key)
            .expect("listed")
            .clone();
        let relisted = rechain(&bytes, |i, m, _| {
            if i == 1 {
                m.transforms_used = Some(vec![step(1)]);
                m.blobs.push(at.clone());
                m.blobs.sort_by_key(|b| b.key.der_key());
            }
        });
        let mut r = ContainerReader::open(Cursor::new(relisted)).expect("opens");
        let err = r.blob_info(&key).expect_err("relisted").to_string();
        assert!(err.contains("only a later append's table holds"), "{err}");
        // In its own manifest's table, it reads.
        let own = rechain(&bytes, |i, m, _| {
            if i == 0 {
                m.transforms_used = Some(vec![step(1)]);
            }
        });
        let mut r = ContainerReader::open(Cursor::new(own)).expect("opens");
        r.blob_info(&key).expect("in its table");
    }

    #[test]
    fn rename_and_remove_refuse_what_they_must() {
        let mut w =
            ContainerWriter::append(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("append");
        let bad = |r: Result<()>| r.expect_err("refused").to_string();
        assert!(bad(w.remove_tree("../x").map(|_| ())).contains("path"));
        assert!(bad(w.remove_tree("c").map(|_| ())).contains("isn't in the archive"));
        assert!(bad(w.rename("../a", "b").map(|_| ())).contains("path"));
        assert!(bad(w.rename("a.txt", "").map(|_| ())).contains("path"));
        assert!(bad(w.rename("a.txt", "a.txt").map(|_| ())).contains("into itself"));
        assert!(bad(w.rename("a.txt", "a.txt/b").map(|_| ())).contains("into itself"));
        assert!(bad(w.rename("nope", "b").map(|_| ())).contains("isn't in the archive"));
        assert!(bad(w.rename("a.txt", "b.txt").map(|_| ())).contains("already exists"));
        assert!(bad(w.rename("a.txt", "b.txt/x").map(|_| ())).contains("both a file"));
        // A refused rename changed nothing.
        let paths: Vec<&str> = w.paths().collect();
        assert_eq!(paths, ["a.txt", "b.txt", "copy-of-b.txt"]);
        assert_eq!(
            w.rename("b.txt", "d/b.txt").expect("rename"),
            [("b.txt".to_owned(), "d/b.txt".to_owned())]
        );
        assert_eq!(w.remove_tree("d").expect("remove"), ["d/b.txt"]);
        let paths: Vec<&str> = w.paths().collect();
        assert_eq!(paths, ["a.txt", "copy-of-b.txt"]);
    }

    fn folder(path: &str) -> FolderEntry {
        FolderEntry {
            meta: None,
            path: path.into(),
            modified: None,
            mode: Some(0o700),
        }
    }

    #[test]
    fn the_writer_keeps_every_folder() {
        let mut w =
            ContainerWriter::append(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("append");
        let bad = |r: Result<()>| r.expect_err("refused").to_string();
        assert!(bad(w.add_folder(folder("../x"))).contains("path"));
        assert!(bad(w.add_folder(folder("a.txt/x"))).contains("both a file"));
        w.add_folder(folder("e")).expect("e");
        // A folder inside another, and the outer one again: both kept.
        w.add_folder(folder("e/f")).expect("e/f");
        w.add_folder(folder("e")).expect("e again");
        assert!(bad(w.add_folder(folder("e/f/../g"))).contains("path"));
        // A file over a folder entry under it is refused.
        w.add_folder(folder("h/i")).expect("h/i");
        let key = w.digester().digest(b"world");
        let file = |path: &str| FileEntry {
            meta: None,
            path: path.into(),
            content: key.clone(),
            modified: None,
            mode: None,
            link_group: None,
        };
        assert!(bad(w.add_file(file("h"))).contains("both a file \"h\" and \"h/i\""));
        // A file in a folder leaves its entry.
        w.add_file(file("e/f/x")).expect("e/f/x");
        assert!(w.is_folder("e/f") && w.holds_under("e/f"));
        assert!(!w.holds_under("e/f/x"));
        // A file at a folder's path, and a folder at a file's, take its
        // place.
        w.add_folder(folder("g")).expect("g");
        w.add_file(file("g")).expect("g as a file");
        w.add_folder(folder("a.txt")).expect("a.txt as a folder");
        // keep_folder adds an entry only where there is none.
        assert!(w.keep_folder(folder("h")).expect("h has no entry"));
        assert!(!w.keep_folder(folder("h")).expect("h again"));
        assert!(!w.keep_folder(folder("g")).expect("g is a file"));
        assert!(bad(w.keep_folder(folder("/k")).map(drop)).contains("path"));
        let paths: Vec<&str> = w.paths().collect();
        assert_eq!(
            paths,
            [
                "a.txt",
                "b.txt",
                "copy-of-b.txt",
                "e",
                "e/f",
                "e/f/x",
                "g",
                "h",
                "h/i"
            ]
        );
        assert_eq!(w.remove_tree("h").expect("h"), ["h", "h/i"]);
        // Renames move folders with what is under them.
        w.add_folder(folder("n")).expect("n");
        w.add_folder(folder("n/o")).expect("n/o");
        w.add_folder(folder("r")).expect("r");
        assert!(bad(w.rename("n", "a.txt").map(drop)).contains("already exists"));
        assert!(bad(w.rename("n", "b.txt/n").map(drop)).contains("both a file"));
        assert_eq!(
            w.rename("n", "r/p").expect("rename"),
            [
                ("n".to_owned(), "r/p".to_owned()),
                ("n/o".to_owned(), "r/p/o".to_owned())
            ]
        );
        let bytes = w.finish().expect("finish").into_inner();
        let r = ContainerReader::open(Cursor::new(bytes)).expect("open");
        let folders: Vec<&str> = r
            .manifest()
            .folders
            .iter()
            .flatten()
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(folders, ["a.txt", "e", "e/f", "r", "r/p", "r/p/o"]);
        let d = &r.history()[1];
        assert_eq!(d.replaced, ["a.txt"]);
        assert!(d.added.contains(&"r/p/o".to_owned()), "{d:?}");
        assert!(d.added.contains(&"g".to_owned()), "{d:?}");
    }

    #[test]
    fn a_bare_folder_over_entries_needs_no_entry() {
        let mut w =
            ContainerWriter::append(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("append");
        let bare = |path: &str| FolderEntry {
            mode: None,
            ..folder(path)
        };
        w.add_folder(folder("f/g")).expect("f/g");
        w.add_link(link("l/m", "../a.txt")).expect("l/m");
        for p in ["f", "l"] {
            assert!(w.holds_under(p), "{p}");
        }
        assert!(!w.holds_under("a.txt") && !w.holds_under("f/g") && !w.holds_under("nothing"));
        // Nothing recorded, and the entries under it make it: left out.
        w.add_folder_if_needed(bare("f")).expect("f");
        assert!(!w.is_folder("f"));
        // With something to record, or with nothing under it, or over an
        // entry it has: kept.
        w.add_folder_if_needed(folder("f")).expect("f with a mode");
        assert!(w.is_folder("f"));
        w.add_folder_if_needed(bare("f")).expect("f again, bare");
        assert!(w.is_folder("f"));
        w.add_folder_if_needed(bare("empty")).expect("empty");
        assert!(w.is_folder("empty"));
        assert!(!w.keep_folder(folder("l/m")).expect("a link is there"));
    }

    fn link(path: &str, target: &str) -> LinkEntry {
        LinkEntry {
            meta: None,
            path: path.into(),
            target: target.into(),
            modified: None,
        }
    }

    #[test]
    fn the_writer_keeps_links_as_leaves_that_lead_inside() {
        let mut w =
            ContainerWriter::append(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("append");
        let bad = |r: Result<()>| r.expect_err("refused").to_string();
        assert!(bad(w.add_link(link("../l", "a.txt"))).contains("path"));
        assert!(bad(w.add_link(link("l", "a//b"))).contains("bad link target"));
        assert!(bad(w.add_link(link("a.txt/l", "b.txt"))).contains("both a file"));
        w.add_folder(folder("e/f")).expect("e/f");
        assert!(bad(w.add_link(link("e", "a.txt"))).contains("under the link"));
        w.add_link(link("d/l", "../a.txt")).expect("d/l");
        assert!(bad(w.add_link(link("d/l/x", "a.txt"))).contains("under the link"));
        assert!(bad(w.add_folder(folder("d/l/x"))).contains("under the link"));
        // A folder over a link's folder is fine.
        w.add_folder(folder("d")).expect("d");
        let key = w.digester().digest(b"world");
        let file = |path: &str| FileEntry {
            meta: None,
            path: path.into(),
            content: key.clone(),
            modified: None,
            mode: None,
            link_group: None,
        };
        assert!(bad(w.add_file(file("d/l/x"))).contains("under the link"));
        assert!(bad(w.add_file(file("d"))).contains("the link \"d/l\" under it"));
        // A link inside a folder leaves its entry, and a link, a file and a
        // folder take each other's place.
        w.add_link(link("e/f/l", "../../a.txt")).expect("e/f/l");
        w.add_link(link("b.txt", "a.txt"))
            .expect("link over a file");
        w.add_folder(folder("b.txt")).expect("folder over a link");
        w.add_link(link("b.txt", "a.txt"))
            .expect("link over a folder");
        w.add_file(file("b.txt")).expect("file over a link");
        assert!(!w.keep_folder(folder("e/f")).expect("e/f has an entry"));
        assert!(w.is_folder("e/f") && !w.is_folder("e/f/l"));
        // Dangling, and leading out.
        w.add_link(link("none", "nothing/here")).expect("dangling");
        assert_eq!(w.dangling_links(), ["none"]);
        assert!(bad(w.add_link(link("late", "d/l/.."))).contains("'..' after a name"));
        w.add_link(link("d/out", "../..")).expect("out");
        w.add_link(link("via", "d/out/x")).expect("via");
        assert_eq!(
            w.link_problems(),
            [
                ("d/out".to_owned(), LinkProblem::Outside),
                ("via".to_owned(), LinkProblem::Outside)
            ]
        );
        let paths: Vec<&str> = w.paths().collect();
        assert!(
            paths.contains(&"d/out") && paths.contains(&"d/l"),
            "{paths:?}"
        );
        let dropped = w.drop_bad_links();
        assert_eq!(dropped.len(), 2, "{dropped:?}");
        assert!(w.link_problems().is_empty());
        // A rename that makes a link lead out is refused, and changes
        // nothing; a removal leaves the links through it dangling.
        w.add_link(link("s", "e/f")).expect("s");
        w.add_link(link("up", "s/l")).expect("up");
        assert!(w.link_problems().is_empty());
        assert!(bad(w.rename("d/l", "l").map(drop)).contains("outside the archive"));
        w.remove("s").expect("s");
        assert!(w.link_problems().is_empty());
        assert!(w.dangling_links().contains(&"up".to_owned()));
        w.remove_tree("up").expect("up");
        assert!(bad(w.rename("e", "d/l/e").map(drop)).contains("under the link"));
        assert!(bad(w.rename("none", "d").map(drop)).contains("already exists"));
        assert_eq!(
            w.rename("d", "g/d").expect("rename"),
            [
                ("d".to_owned(), "g/d".to_owned()),
                ("d/l".to_owned(), "g/d/l".to_owned())
            ]
        );
        assert_eq!(w.remove_tree("none").expect("none"), ["none"]);
        let bytes = w.finish().expect("finish").into_inner();
        let r = ContainerReader::open(Cursor::new(bytes.clone())).expect("open");
        let links: Vec<(&str, &str)> = r
            .manifest()
            .links
            .iter()
            .flatten()
            .map(|l| (l.path.as_str(), l.target.as_str()))
            .collect();
        assert_eq!(links, [("e/f/l", "../../a.txt"), ("g/d/l", "../a.txt")]);
        assert_eq!(r.max_link_hops(), crate::limits::MAX_LINK_HOPS.default);
        // An append keeps them, and removing one is in its delta.
        let mut w = ContainerWriter::append(Cursor::new(bytes)).expect("append");
        w.remove("g/d/l").expect("remove");
        let bytes = w.finish().expect("finish").into_inner();
        let r = ContainerReader::open(Cursor::new(bytes)).expect("open");
        assert_eq!(r.history()[2].removed, ["g/d/l"]);
        // A writer refuses to finish with a link that leads out.
        let mut w =
            ContainerWriter::append(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("append");
        w.add_link(link("l", "..")).expect("l");
        assert!(w.finish().expect_err("out").to_string().contains("outside"));
    }

    #[test]
    fn the_reader_checks_links() {
        let mut w =
            ContainerWriter::append(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("append");
        w.add_link(link("l", "a.txt")).expect("l");
        let bytes = w.finish().expect("finish").into_inner();
        let edit = |f: fn(&mut Manifest)| {
            open_err(rechain(&bytes, move |i, m, _| {
                if i == 1 {
                    f(m);
                }
            }))
        };
        let err = edit(|m| m.links = Some(Vec::new()));
        assert!(err.contains("links, when present, are not empty"), "{err}");
        let err = edit(|m| m.links = Some(vec![link("m", "a"), link("l", "a")]));
        assert!(err.contains("links are not sorted"), "{err}");
        let err = edit(|m| m.links = Some(vec![link("../l", "a")]));
        assert!(err.contains("unsafe path"), "{err}");
        let err = edit(|m| m.links = Some(vec![link("l", "/a")]));
        assert!(err.contains("bad link target"), "{err}");
        let err = edit(|m| m.removed = Some(vec!["l".into()]));
        assert!(err.contains("both adds and removes"), "{err}");
        let err = edit(|m| {
            m.links = Some(vec![link("l", "a.txt")]);
            m.folders = Some(vec![folder("l")]);
        });
        assert!(err.contains("a folder and a link"), "{err}");
        let err = edit(|m| m.links = Some(vec![link("a.txt/l", "x")]));
        assert!(err.contains("both a file"), "{err}");
        let err = edit(|m| m.links = Some(vec![link("l", "a.txt"), link("l/x", "a.txt")]));
        assert!(err.contains("under the link"), "{err}");
        let err = edit(|m| m.links = Some(vec![link("l", "l")]));
        assert!(err.contains("more than 40 links"), "{err}");
        // A folder under an older link.
        let err = edit(|m| m.folders = Some(vec![folder("l/e")]));
        assert!(err.contains("under the link"), "{err}");
        // A folder entry where a link was replaces it.
        let mut w = ContainerWriter::append(Cursor::new(bytes)).expect("append");
        w.add_folder(folder("l")).expect("folder over a link");
        let bytes = w.finish().expect("finish").into_inner();
        let r = ContainerReader::open(Cursor::new(bytes)).expect("open");
        assert_eq!(r.manifest().links, None);
        assert_eq!(r.history()[2].replaced, ["l"]);
    }

    #[test]
    fn the_reader_checks_folders() {
        let mut w =
            ContainerWriter::append(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("append");
        w.add_folder(folder("e")).expect("e");
        let bytes = w.finish().expect("finish").into_inner();
        let edit = |f: fn(&mut Manifest)| {
            open_err(rechain(&bytes, move |i, m, _| {
                if i == 1 {
                    f(m);
                }
            }))
        };
        let err = edit(|m| m.folders = Some(Vec::new()));
        assert!(err.contains("when present, are not empty"), "{err}");
        let err = edit(|m| m.folders = Some(vec![folder("../e")]));
        assert!(err.contains("unsafe path"), "{err}");
        let err = edit(|m| m.folders = Some(vec![folder("a.txt/e")]));
        assert!(err.contains("both a file \"a.txt\""), "{err}");
        let err = edit(|m| m.folders = Some(vec![folder("f"), folder("e")]));
        assert!(err.contains("folders are not sorted"), "{err}");
        let err = edit(|m| {
            m.removed = Some(vec!["e".into()]);
        });
        assert!(err.contains("both adds and removes"), "{err}");
        // A folder over another, or over a file, is fine.
        let r = ContainerReader::open(Cursor::new(rechain(&bytes, |i, m, _| {
            if i == 1 {
                m.folders = Some(vec![folder("e"), folder("e/f")]);
            }
        })))
        .expect("nested folders");
        assert_eq!(r.manifest().folders.as_ref().map(Vec::len), Some(2));
        // Removing an empty folder in a later append.
        let mut w = ContainerWriter::append(Cursor::new(bytes)).expect("append");
        w.remove("e").expect("remove");
        let bytes = w.finish().expect("finish").into_inner();
        let r = ContainerReader::open(Cursor::new(bytes)).expect("open");
        assert_eq!(r.manifest().folders, None);
        assert_eq!(r.history()[2].removed, ["e"]);
    }

    #[test]
    fn an_older_delta_lists_only_blobs_before_it() {
        let mut bytes = sample(HashAlgorithm::Sha2_256);
        let mut w = ContainerWriter::append(Cursor::new(bytes)).expect("append");
        add_stored(&mut w, "c.txt", b"c");
        bytes = w.finish().expect("finish").into_inner();
        let mut w = ContainerWriter::append(Cursor::new(bytes)).expect("append");
        add_stored(&mut w, "d.txt", b"d");
        bytes = w.finish().expect("finish").into_inner();
        let moved = rechain(&bytes, |i, m, _| {
            if i == 1 {
                m.blobs[0].offset = 0;
            }
        });
        let err = open_err(moved);
        assert!(
            err.contains("lists a blob outside the records before it"),
            "{err}"
        );
    }

    #[test]
    fn a_writer_refuses_what_readers_would() {
        let mut w =
            ContainerWriter::append(Cursor::new(sample(HashAlgorithm::Sha2_256))).expect("append");
        let err = w.remove("nowhere.txt").expect_err("missing").to_string();
        assert!(err.contains("isn't in the archive"), "{err}");
        // The chain's manifests together, past a reader's limit.
        add_stored(&mut w, "c.txt", b"c");
        let total = w.state.base.as_ref().expect("an append").manifests_total;
        w.state.max_manifest = total + 16;
        let err = w.finish().expect_err("together").to_string();
        assert!(err.contains("too large together"), "{err}");
        // A chain at a reader's manifest count takes no more appends.
        let err = check_appendable(4, 4).expect_err("full").to_string();
        assert!(err.contains("takes no more appends"), "{err}");
        check_appendable(3, 4).expect("room");
    }

    #[test]
    fn a_second_key_epoch_needs_a_newer_lysis() {
        let bytes = sealed_sample();
        let r = open_sealed(bytes.clone(), &ReaderLimits::default()).expect("open");
        let (ke_at, ke_end) = r.state.sealed.as_ref().expect("sealed").key_epoch;
        let ke =
            bytes[usize::try_from(ke_at).expect("s")..usize::try_from(ke_end).expect("s")].to_vec();
        let len = ke.len() as u64;
        let mut records = 0;
        let err = check_between(
            &mut Cursor::new(ke.clone()),
            (0, len),
            &mut records,
            9,
            (true, None),
        )
        .expect_err("second");
        assert!(matches!(err, Error::Unsupported(_)), "{err}");
        let err = check_between(
            &mut Cursor::new(ke.clone()),
            (0, len),
            &mut records,
            9,
            (false, None),
        )
        .expect_err("plain");
        assert!(err.to_string().contains("out of place"), "{err}");
        check_between(
            &mut Cursor::new(ke),
            (0, len),
            &mut records,
            9,
            (true, Some(0)),
        )
        .expect("its own");
    }

    #[test]
    fn the_reader_orders_and_matches_digests_by_their_der() {
        let base = sample(HashAlgorithm::Sha2_256);
        // Sorted by octets (00… before ff…) but not by DER: a SHA-2-256
        // digest's DER is shorter, so it sorts before any SHA-2-512 one.
        let k512 = Digest::from_bytes(HashAlgorithm::Sha2_512, vec![0; 64]);
        let k256 = Digest::from_bytes(HashAlgorithm::Sha2_256, vec![0xff; 32]);
        let err = open_err(with_manifest(&base, |m| {
            let offset = m.blobs[0].offset;
            m.blobs = vec![
                BlobLocation { key: k512, offset },
                BlobLocation { key: k256, offset },
            ];
        }));
        assert!(err.contains("blobs are not sorted"), "{err}");
        // The same octets under another hash name nothing in the manifest.
        let other = |d: &Digest| Digest::from_bytes(HashAlgorithm::Sha3_256, d.bytes().to_vec());
        let err = open_err(with_manifest(&base, |m| {
            m.contents[0].parts[0] = other(&m.contents[0].parts[0]);
        }));
        assert!(err.contains("a blob the archive doesn't list"), "{err}");
        let err = open_err(with_manifest(&base, |m| {
            m.files[0].content = other(&m.files[0].content);
        }));
        assert!(err.contains("a content the archive doesn't list"), "{err}");
    }

    #[test]
    fn a_payload_digest_must_use_its_keys_hash() {
        let key = Digest::of(HashAlgorithm::Sha2_256, b"hello");
        let pd = Digest::of(HashAlgorithm::Sha3_256, b"hello");
        let buf = blob_prefix(stored(), &key, &pd, 5);
        let err = parse_blob_prefix(&buf, buf.len() as u64 + 5)
            .expect_err("mixed")
            .to_string();
        assert!(err.contains("its key's hash"), "{err}");
    }

    #[test]
    fn a_payload_read_straight_from_the_archive_is_checked() {
        let base = sample(HashAlgorithm::Sha2_256);
        let mut r = ContainerReader::open(Cursor::new(base.clone())).expect("open");
        let key = r.manifest().blobs[0].key.clone();
        let (info, mut p) = r.open_payload(&key).expect("payload");
        assert!(format!("{p:?}").contains("left"));
        let mut first = [0u8; 2];
        p.read_exact(&mut first).expect("read");
        p.finish().expect("the rest is read and checked");
        let at = usize::try_from(info.payload_offset).expect("small");
        let mut bad = base;
        bad[at] ^= 1;
        let mut r = ContainerReader::open(Cursor::new(bad)).expect("open");
        let (_, p) = r.open_payload(&key).expect("payload");
        assert!(matches!(p.finish(), Err(Error::DigestMismatch(_))));
    }

    // Encrypted archives ---------------------------------------------------

    fn encryption() -> crate::crypt::Encryption {
        crate::crypt::Encryption::new(vec![
            crate::crypt::PasswordSpec::with_profile(
                b"pw",
                crate::crypt::Argon2Profile::Owasp12Mib,
            )
            .expect("spec"),
        ])
    }

    fn sealed_writer() -> ContainerWriter<Cursor<Vec<u8>>> {
        ContainerWriter::create_encrypted(
            Cursor::new(Vec::new()),
            &header(HashAlgorithm::Sha2_256),
            &encryption(),
        )
        .expect("create")
    }

    /// An encrypted archive holding two files.
    fn sealed_sample() -> Vec<u8> {
        let mut w = sealed_writer();
        add_stored(&mut w, "a", b"alpha");
        add_stored(&mut w, "b", b"beta");
        w.finish().expect("finish").into_inner()
    }

    fn pw() -> Decryption {
        Decryption::new(&[b"pw"])
    }

    fn open_sealed(
        bytes: Vec<u8>,
        limits: &ReaderLimits,
    ) -> Result<ContainerReader<Cursor<Vec<u8>>>> {
        ContainerReader::open_decrypting(Cursor::new(bytes), limits, &pw())
    }

    /// `bytes` with its sealed manifest's fields changed by `f`, and the
    /// trailer's digest made to match, so only the reader's own checks
    /// stand in the way.
    fn reseal(bytes: &[u8], f: impl FnOnce(&mut Sealed)) -> Vec<u8> {
        let t = read_trailer(&mut Cursor::new(bytes)).expect("trailer");
        let at = usize::try_from(t.manifest_offset).expect("small");
        let mut r = Cursor::new(bytes.to_vec());
        let (hdr, len) = read_record_head_at(&mut r, t.manifest_offset, RecordKind::SealedManifest)
            .expect("sealed manifest");
        let start = at + usize::try_from(hdr).expect("small");
        let mut sealed =
            Sealed::from_der(&bytes[start..start + usize::try_from(len).expect("small")])
                .expect("sealed");
        f(&mut sealed);
        let rec = encode_record(RecordKind::SealedManifest, &sealed).expect("record");
        let mut out = bytes[..at].to_vec();
        out.extend(&rec);
        out.extend(
            Trailer::record(t.manifest_offset, Digest::of(HashAlgorithm::Sha2_256, &rec))
                .expect("trailer"),
        );
        out
    }

    #[test]
    fn an_encrypted_archive_reads_back_with_its_password() {
        let bytes = sealed_sample();
        let mut r = open_sealed(bytes.clone(), &ReaderLimits::default()).expect("open");
        assert!(r.is_encrypted());
        let key = r.manifest().files[0].content.clone();
        let (_, mut p) = r.open_payload(&key).expect("payload");
        let mut got = Vec::new();
        p.read_to_end(&mut got).expect("read");
        p.finish().expect("its tags check");
        assert_eq!(got, b"alpha");
        r.check_payload(&key).expect("its payload digest");
        assert_eq!(r.check_chain().expect("chain").len(), 1);
        // Two passwords, the first wrong.
        let two = Decryption::new(&[b"nope", b"pw"]);
        let r =
            ContainerReader::open_decrypting(Cursor::new(bytes), &ReaderLimits::default(), &two)
                .expect("the second password opens it");
        assert!(r.digester().is_some_and(Digester::is_keyed));
    }

    #[test]
    fn a_sealed_manifest_must_point_at_its_own_epoch() {
        let bytes = sealed_sample();
        let limits = ReaderLimits::default();
        for at in [0, 1 << 40] {
            let bad = reseal(&bytes, |s| s.key_epoch_offset = at);
            let err = open_sealed(bad, &limits).expect_err("offset").to_string();
            assert!(err.contains("out of bounds"), "{err}");
        }
        let bad = reseal(&bytes, |s| s.epoch = 7);
        let err = open_sealed(bad, &limits).expect_err("epoch").to_string();
        assert!(err.contains("another epoch"), "{err}");
        // A key epoch over max-key-epoch: sixteen slots take more than its
        // floor of 1 KiB.
        let tiny = |p: &[u8]| {
            let mut a = crate::crypt::Argon2idParams::new([1; 32]);
            a.memory_kib = 8;
            a.iterations = 1;
            a.parallelism = 1;
            crate::crypt::PasswordSpec::new(p, a)
        };
        let enc = crate::crypt::Encryption::new((0..16).map(|_| tiny(b"pw")).collect());
        let w = ContainerWriter::create_encrypted(
            Cursor::new(Vec::new()),
            &header(HashAlgorithm::Sha2_256),
            &enc,
        )
        .expect("create");
        let big = w.finish().expect("finish").into_inner();
        let small = ReaderLimits {
            max_key_epoch: limits::MAX_KEY_EPOCH.floor,
            ..ReaderLimits::default()
        };
        let err = open_sealed(big, &small).expect_err("limit").to_string();
        assert!(err.contains("over max-key-epoch"), "{err}");
    }

    #[test]
    fn the_chain_of_an_encrypted_archive_has_one_epoch_and_one_manifest() {
        let bytes = sealed_sample();
        let r = open_sealed(bytes.clone(), &ReaderLimits::default()).expect("open");
        let chain = |walked: &[u8]| {
            r.state
                .check_chain(&mut Cursor::new(walked.to_vec()))
                .expect_err("chain should fail")
                .to_string()
        };
        let (ke_at, ke_end) = r.state.sealed.as_ref().expect("sealed").key_epoch;
        let ke = &bytes[usize::try_from(ke_at).expect("s")..usize::try_from(ke_end).expect("s")];
        // A second key epoch.
        let err = chain(&splice(&bytes, ke_end, 0, ke));
        assert!(err.contains("more than one key epoch"), "{err}");
        // A sealed manifest before the newest one.
        let m = usize::try_from(r.state.manifest_offset).expect("s");
        let twice = [&bytes[..m], &bytes[m..], &bytes[m..]].concat();
        let err = chain(&twice);
        assert!(err.contains("doesn't point at its manifest"), "{err}");
        // A plain manifest where a sealed one belongs, and the other way.
        let empty =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create")
                .finish()
                .expect("finish")
                .into_inner();
        let err = chain(&empty);
        assert!(err.contains("manifest at"), "{err}");
        let plain = sample(HashAlgorithm::Sha2_256);
        let err = chain(&plain);
        assert!(err.contains("isn't sealed the way"), "{err}");
        let err = chain_err(&plain, &bytes);
        assert!(err.contains("key epoch record"), "{err}");
    }

    /// Gives other bytes from its fifth seek on: the writer's second
    /// sealing pass over a stored payload, after its key check and its
    /// first pass.
    struct Changing(Cursor<Vec<u8>>, u32);

    impl Read for Changing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(buf)?;
            if self.1 >= 5 && n > 0 {
                buf[0] ^= 1;
            }
            Ok(n)
        }
    }

    impl Seek for Changing {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.1 += 1;
            self.0.seek(pos)
        }
    }

    #[test]
    fn a_sealing_writer_checks_its_keys_and_payloads() {
        let mut w = sealed_writer();
        assert!(w.is_encrypted());
        let dg = w.digester();
        // A plain key, and a keyed one of the wrong length.
        let plain = Digest::of(HashAlgorithm::Sha2_256, b"data");
        let err = w
            .write_blob(plain.clone(), stored(), 4, &mut Cursor::new(b"data"))
            .expect_err("plain key")
            .to_string();
        assert!(err.contains("keyed"), "{err}");
        let short = dg.wrap(vec![1; 8]);
        assert!(
            w.write_blob(short, stored(), 4, &mut Cursor::new(b"data"))
                .is_err()
        );
        assert!(
            w.add_content(Content {
                original_digest: plain,
                original_size: 4,
                prep: vec![],
                parts: vec![],
                restored_digest: None,
                prepped_size: None,
            })
            .is_err()
        );
        // A stored size that doesn't match.
        let key = dg.digest(b"data");
        let err = w
            .write_blob(key.clone(), stored(), 5, &mut Cursor::new(b"data"))
            .expect_err("size")
            .to_string();
        assert!(err.contains("size"), "{err}");
        // A stored payload that isn't its key, or that changes before
        // anything is written, is refused and leaves the writer usable.
        let err = w
            .write_blob(dg.digest(b"other"), stored(), 4, &mut Cursor::new(b"data"))
            .expect_err("key")
            .to_string();
        assert!(err.contains("doesn't match the stored payload"), "{err}");
        let mut shrinking = Shrinking(Cursor::new(b"data".to_vec()), false);
        assert!(
            w.write_blob(key.clone(), stored(), 4, &mut shrinking)
                .is_err()
        );
        // A payload of another codec that shrinks while it is digested.
        let zstd = CodecInfo {
            codec: Codec::Zstd.into(),
            implementation: Some("zstd".into()),
            params: None,
        };
        let mut shrinking = Shrinking(Cursor::new(b"data".to_vec()), false);
        let err = w
            .write_blob(key.clone(), zstd, 4, &mut shrinking)
            .expect_err("shrinks")
            .to_string();
        assert!(err.contains("changed while it was sealed"), "{err}");
        let mut past = Cursor::new(b"data".to_vec());
        past.set_position(9);
        let err = w
            .write_blob(key.clone(), stored(), 4, &mut past)
            .expect_err("past its end")
            .to_string();
        assert!(err.contains("past its end"), "{err}");
        // One that changes while it is written poisons the writer.
        let mut w = sealed_writer();
        let key = w.digester().digest(b"data");
        let mut changing = Changing(Cursor::new(b"data".to_vec()), 0);
        let err = w
            .write_blob(key.clone(), stored(), 4, &mut changing)
            .expect_err("changed")
            .to_string();
        assert!(err.contains("changed while it was written"), "{err}");
        assert!(
            w.write_blob(key.clone(), stored(), 4, &mut Cursor::new(b"data"))
                .is_err(),
            "a writer that failed mid-record refuses to go on"
        );
        // A duplicate.
        let mut w = sealed_writer();
        let key = w.digester().digest(b"data");
        w.write_blob(key.clone(), stored(), 4, &mut Cursor::new(b"data"))
            .expect("first");
        let err = w
            .write_blob(key, stored(), 4, &mut Cursor::new(b"data"))
            .expect_err("duplicate")
            .to_string();
        assert!(err.contains("already"), "{err}");
        // A manifest over the limit.
        let mut w = sealed_writer();
        w.state.max_manifest = 4;
        assert!(w.finish().is_err());
    }

    #[test]
    fn a_sealing_needs_a_32_octet_salt_and_a_matching_length() {
        let bad = Sealing {
            epoch: 0,
            salt: OctetString::new(vec![0; 16]).expect("salt"),
            segment_size: 4096,
        };
        assert!(check_sealing(&bad).is_err());
    }

    /// A sealed blob's fields before its payload of `payload_len` octets.
    fn sealed_prefix(key: &Digest, sealing: &Sealing, decoded: u64, payload_len: u64) -> Vec<u8> {
        let mut f = Vec::new();
        key.encode_to_vec(&mut f).expect("key");
        lysis_der::explicit(0, sealing)
            .encode_to_vec(&mut f)
            .expect("sealing");
        stored().encode_to_vec(&mut f).expect("codec");
        decoded.encode_to_vec(&mut f).expect("size");
        Digest::of(HashAlgorithm::Sha2_256, b"ct")
            .encode_to_vec(&mut f)
            .expect("payload digest");
        f.push(0x04);
        f.extend(encode_length(payload_len));
        let mut buf = vec![0x30];
        buf.extend(encode_length(f.len() as u64 + payload_len));
        buf.extend(f);
        buf
    }

    #[test]
    fn a_sealed_blob_needs_a_keyed_key_and_its_sealed_length() {
        let sealing = Sealing {
            epoch: 0,
            salt: OctetString::new(vec![0; 32]).expect("salt"),
            segment_size: 4096,
        };
        let keyed = Digester::keyed(HashAlgorithm::Sha2_256, b"k").digest(b"data");
        let good = crate::crypt::sealed_len(4, 4096).expect("fits");
        let buf = sealed_prefix(&keyed, &sealing, 4, good);
        let info = parse_blob_prefix(&buf, buf.len() as u64 + good).expect("a sealed blob");
        assert_eq!(info.sealing, Some(sealing.clone()));
        let buf = sealed_prefix(&keyed, &sealing, 4, good + 1);
        let err = parse_blob_prefix(&buf, buf.len() as u64 + good + 1)
            .expect_err("length")
            .to_string();
        assert!(err.contains("doesn't match its payload"), "{err}");
        let plain = Digest::of(HashAlgorithm::Sha2_256, b"data");
        let buf = sealed_prefix(&plain, &sealing, 4, good);
        let err = parse_blob_prefix(&buf, buf.len() as u64 + good)
            .expect_err("plain key")
            .to_string();
        assert!(err.contains("must be keyed"), "{err}");
    }

    /// `bytes`, an encrypted archive, with its manifest changed by `f` and
    /// sealed again under the archive's own keys, so the checks behind the
    /// AEAD are reached.
    fn reseal_manifest(bytes: &[u8], f: impl FnOnce(&mut Manifest)) -> Vec<u8> {
        let r = open_sealed(bytes.to_vec(), &ReaderLimits::default()).expect("open");
        let st = &r.state;
        let s = st.sealed.as_ref().expect("sealed");
        let mut m = r.manifest().clone();
        // The associated data keeps the manifest the original names.
        let previous = m
            .previous
            .zip(m.previous_digest.clone())
            .map(|(offset, digest)| PreviousRecord { offset, digest });
        f(&mut m);
        let (ke_at, ke_end) = s.key_epoch;
        let ke = &bytes[usize::try_from(ke_at).expect("s")..usize::try_from(ke_end).expect("s")];
        let at = st.manifest_offset;
        let aad = ManifestAad {
            record_type: 5,
            header_digest: st.header_digest.clone(),
            key_epoch_offset: ke_at,
            key_epoch_digest: Digest::of(s.hash, ke),
            epoch: s.epoch,
            segment_size: 4096,
            offset: at,
            previous: previous.clone(),
        }
        .to_der()
        .expect("aad");
        let salt = [9u8; 32];
        let rk = record_key(
            s.hash,
            s.keys.manifest_master.bytes(),
            &salt,
            b"Lysis manifest",
            &aad,
        )
        .expect("key");
        let mut ct = Vec::new();
        let mut w = crate::crypt::SealWriter::new(&mut ct, s.aead, &rk, &aad, 4096).expect("w");
        w.write_all(&pack_manifest(&m, 1).expect("manifest"))
            .expect("seal");
        w.finish().expect("finish");
        let sealed = Sealed {
            epoch: s.epoch,
            key_epoch_offset: ke_at,
            salt: OctetString::new(salt.to_vec()).expect("salt"),
            segment_size: 4096,
            previous_offset: previous.as_ref().map(|p| p.offset),
            ciphertext: OctetString::new(ct).expect("ct"),
        };
        let rec = encode_record(RecordKind::SealedManifest, &sealed).expect("record");
        let mut out = bytes[..usize::try_from(at).expect("s")].to_vec();
        out.extend(&rec);
        out.extend(Trailer::record(at, Digest::of(s.hash, &rec)).expect("trailer"));
        out
    }

    #[test]
    fn a_sealed_manifest_is_checked_once_it_opens() {
        let bytes = sealed_sample();
        let limits = ReaderLimits::default();
        // Resealed as it was, it opens.
        open_sealed(reseal_manifest(&bytes, |_| {}), &limits).expect("resealed as it was");
        // Its plaintext is held to max-manifest, though the sealed record
        // fits the sealed limit.
        let mut w =
            ContainerWriter::append_decrypting(Cursor::new(bytes.clone()), &pw()).expect("append");
        for i in 0..40 {
            add_stored(
                &mut w,
                &format!("file-{i:02}"),
                format!("body {i}").as_bytes(),
            );
        }
        let many = w.finish().expect("finish").into_inner();
        let plain = open_sealed(many.clone(), &limits)
            .expect("open")
            .state
            .newest
            .to_der()
            .expect("der")
            .len() as u64;
        let tight = ReaderLimits {
            max_manifest: plain - 1,
            ..ReaderLimits::default()
        };
        let err = open_sealed(many, &tight)
            .map(|_| ())
            .expect_err("plaintext")
            .to_string();
        assert!(err.contains("too large"), "{err}");
        // A sealed manifest never names the public chunker.
        let err = open_sealed(
            reseal_manifest(&bytes, |m| {
                m.chunking = Some(crate::format::ChunkingParams {
                    algorithm: crate::format::ChunkingAlgorithm::FastCdc2020,
                    implementation: crate::chunk::CHUNKER_IMPL.into(),
                    threshold: 1,
                    min_size: 64,
                    avg_size: 256,
                    max_size: 1024,
                });
            }),
            &limits,
        )
        .map(|_| ())
        .expect_err("public chunker")
        .to_string();
        assert!(err.contains("whether it is sealed"), "{err}");
        let err = open_sealed(
            reseal_manifest(&bytes, |m| {
                m.previous = Some(49);
                m.previous_digest = Some(Digest::of(HashAlgorithm::Sha2_256, b"x"));
            }),
            &limits,
        )
        .expect_err("previous")
        .to_string();
        assert!(err.contains("isn't the one before it"), "{err}");
        let err = open_sealed(reseal_manifest(&bytes, |m| m.blobs[0].offset = 49), &limits)
            .expect_err("before the epoch")
            .to_string();
        assert!(err.contains("before its epoch"), "{err}");
        let err = open_sealed(
            reseal_manifest(&bytes, |m| {
                m.files[0].content = Digest::of(HashAlgorithm::Sha2_256, b"alpha");
            }),
            &limits,
        )
        .expect_err("plain digest")
        .to_string();
        assert!(err.contains("keyed"), "{err}");
        let err = open_sealed(
            reseal_manifest(&bytes, |m| {
                let id = m.files[0].content.algorithm.clone();
                m.files[0].content = Digest {
                    algorithm: id,
                    digest: OctetString::new(vec![1; 8]).expect("short"),
                };
            }),
            &limits,
        )
        .expect_err("short digest")
        .to_string();
        assert!(err.contains("keyed"), "{err}");
    }

    #[test]
    fn a_sealed_payload_isnt_handed_out_as_it_is() {
        let mut r = open_sealed(sealed_sample(), &ReaderLimits::default()).expect("open");
        let key = r.manifest().blobs[0].key.clone();
        let err = r
            .read_payload(&key, &mut Vec::new())
            .expect_err("sealed")
            .to_string();
        assert!(err.contains("open_payload"), "{err}");
        let err = ContainerWriter::append(Cursor::new(sealed_sample()))
            .expect_err("append")
            .to_string();
        assert!(err.contains("give its password"), "{err}");
    }

    #[test]
    fn the_slots_costs_are_read_before_anything_is_derived() {
        let limits = ReaderLimits::default();
        let plain = sample(HashAlgorithm::Sha2_256);
        assert!(
            slot_costs(Cursor::new(&plain[..]), &limits, None)
                .expect("plain")
                .is_none()
        );
        let bytes = sealed_sample();
        let costs = slot_costs(Cursor::new(&bytes[..]), &limits, None)
            .expect("sealed")
            .expect("costs");
        assert_eq!(costs.len(), 1);
        assert_eq!(costs[0].slot, 1);
        assert_eq!(
            slot_costs(Cursor::new(&bytes[..]), &limits, Some(1))
                .expect("chosen")
                .expect("costs"),
            costs
        );
        let e = slot_costs(Cursor::new(&bytes[..]), &limits, Some(2)).expect_err("no slot 2");
        assert!(matches!(e, Error::Usage(_)), "{e}");
        let bad = ReaderLimits {
            max_header: 1,
            ..limits
        };
        assert!(slot_costs(Cursor::new(&bytes[..]), &bad, None).is_err());
        // A trailer that points before the header's end.
        let mut early = bytes.clone();
        let t = read_trailer(&mut Cursor::new(&bytes[..])).expect("trailer");
        let at = usize::try_from(t.trailer_offset).expect("small");
        early.truncate(at);
        early.extend(Trailer::record(1, t.manifest_digest.clone()).expect("trailer"));
        let e = slot_costs(Cursor::new(&early[..]), &limits, None).expect_err("early");
        assert!(e.to_string().contains("outside"), "{e}");
        // A sealed manifest past the sealed limit.
        let mut w =
            ContainerWriter::append_decrypting(Cursor::new(bytes.clone()), &pw()).expect("append");
        for i in 0..80 {
            add_stored(
                &mut w,
                &format!("file-{i:02}"),
                format!("body {i}").as_bytes(),
            );
        }
        let many = w.finish().expect("finish").into_inner();
        let small = ReaderLimits {
            max_manifest: 1024,
            ..limits
        };
        let e = slot_costs(Cursor::new(&many[..]), &small, None).expect_err("large");
        assert!(e.to_string().contains("too large"), "{e}");
        // A sealed manifest whose length runs past its trailer is refused
        // before anything that long is held.
        let t = read_trailer(&mut Cursor::new(&bytes[..])).expect("trailer");
        let at = usize::try_from(t.manifest_offset).expect("small");
        let mut forged = bytes[..at].to_vec();
        forged.extend([
            RecordKind::SealedManifest.tag_byte(),
            0x84,
            0x40,
            0x40,
            0,
            0,
        ]);
        forged.extend(Trailer::record(t.manifest_offset, t.manifest_digest.clone()).expect("t"));
        let e = slot_costs(Cursor::new(&forged[..]), &limits, None).expect_err("forged");
        assert!(
            e.to_string()
                .contains("doesn't end where the trailer starts"),
            "{e}"
        );
    }

    #[test]
    fn an_append_with_the_password_goes_on_in_the_same_epoch() {
        let bytes = sealed_sample();
        let mut w =
            ContainerWriter::append_decrypting(Cursor::new(bytes.clone()), &pw()).expect("append");
        assert!(w.is_encrypted());
        add_stored(&mut w, "c", b"gamma");
        add_stored(&mut w, "a2", b"alpha");
        let two = w.finish().expect("finish").into_inner();
        let mut r = open_sealed(two.clone(), &ReaderLimits::default()).expect("open");
        assert_eq!(r.check_chain().expect("chain").len(), 2);
        assert_eq!(r.transforms().expect("table").len(), 0);
        assert_eq!(r.manifest().files.len(), 4);
        // A third append reads the chain of two sealed manifests.
        let mut w =
            ContainerWriter::append_decrypting(Cursor::new(two.clone()), &pw()).expect("third");
        add_stored(&mut w, "d", b"delta");
        let three = w.finish().expect("finish").into_inner();
        let mut r = open_sealed(three, &ReaderLimits::default()).expect("open");
        assert_eq!(r.check_chain().expect("chain").len(), 3);
        // An older sealed manifest past the reader's limit is refused by the
        // chain check.
        let mut r = open_sealed(two.clone(), &ReaderLimits::default()).expect("open");
        r.state.max_manifest = 16;
        let err = r.check_chain().expect_err("walk").to_string();
        assert!(err.contains("too large"), "{err}");
        // A plain archive with a password is refused for an append.
        let err =
            ContainerWriter::append_decrypting(Cursor::new(sample(HashAlgorithm::Sha2_256)), &pw())
                .expect_err("plain")
                .to_string();
        assert!(err.contains("plain archive"), "{err}");
        // The newest manifest's previous must be the group before it: one
        // resealed with no previous, or another, is refused.
        let bad = reseal_manifest(&two, |m| m.previous = None);
        let err = open_sealed(bad, &ReaderLimits::default())
            .expect_err("no previous")
            .to_string();
        assert!(err.contains("isn't the one before it"), "{err}");
        // An older sealed manifest resealed is caught by the next one.
        let t = read_trailer(&mut Cursor::new(&bytes[..])).expect("first trailer");
        let mut changed = two.clone();
        let at = usize::try_from(t.trailer_offset - 1).expect("small");
        changed[at - 1] ^= 1;
        // One whose clear offset names no manifest before it, or another,
        // with its trailer made to match, fails the AEAD check: the
        // associated data then names another manifest.
        let newest = open_sealed(two.clone(), &ReaderLimits::default()).expect("open");
        let at = newest.state.manifest_offset;
        let s = newest.state.sealed.as_ref().expect("sealed");
        let mut c = Cursor::new(&two[..]);
        let (hdr, len) = read_record_head_at(&mut c, at, RecordKind::SealedManifest).expect("head");
        c.seek(SeekFrom::Start(at + hdr)).expect("seek");
        let sealed = Sealed::from_der(&read_value(&mut c, len).expect("value")).expect("sealed");
        let first = sealed.previous_offset.expect("previous");
        for clear in [None, Some(first + 1)] {
            let moved = Sealed {
                previous_offset: clear,
                ..sealed.clone()
            };
            let rec = encode_record(RecordKind::SealedManifest, &moved).expect("record");
            let mut out = two[..usize::try_from(at).expect("small")].to_vec();
            out.extend(&rec);
            out.extend(Trailer::record(at, Digest::of(s.hash, &rec)).expect("trailer"));
            assert!(
                open_sealed(out, &ReaderLimits::default()).is_err(),
                "{clear:?}"
            );
        }
        // Unsealed with another manifest before it than its clear offset
        // names, or at an offset before its key epoch, it is refused.
        let wrong = PreviousRecord {
            offset: first + 1,
            digest: Digest::of(s.hash, b"x"),
        };
        let err = s
            .unseal(&sealed, at, Some(wrong), u64::MAX)
            .expect_err("previous")
            .to_string();
        assert!(err.contains("names another manifest before it"), "{err}");
        let err = s
            .unseal(&sealed, s.key_epoch.0, None, u64::MAX)
            .expect_err("before")
            .to_string();
        assert!(err.contains("another epoch"), "{err}");
        // Opening reads the older sealed manifest and finds the change.
        let err = open_sealed(changed, &ReaderLimits::default())
            .map(|_| ())
            .expect_err("caught")
            .to_string();
        assert!(err.contains("digest mismatch"), "{err}");
        // A newer sealed manifest that names another manifest before it
        // inside than its associated data does is refused.
        let bad = reseal_manifest(&two, |m| m.previous = Some(0));
        let err = open_sealed(bad, &ReaderLimits::default())
            .expect_err("moved")
            .to_string();
        assert!(err.contains("isn't the one before it"), "{err}");
    }

    #[test]
    fn a_delta_compares_entries_without_their_access_and_change_times() {
        use crate::format::{EntryMetadata, Time};
        let t = |s| Time::from_unix_duration(std::time::Duration::from_secs(s)).expect("t");
        let meta = |accessed, mode_owner: Option<u64>| {
            Some(EntryMetadata {
                accessed: Some(t(accessed)),
                changed: Some(t(accessed)),
                owner: mode_owner.map(|id| crate::format::Principal {
                    id: Some(id),
                    name: None,
                }),
                ..EntryMetadata::default()
            })
        };
        let file = FileEntry {
            path: "a".into(),
            content: Digest::of(HashAlgorithm::default(), b"a"),
            modified: Some(t(1)),
            mode: Some(0o644),
            meta: meta(1, None),
            link_group: None,
        };
        let later = FileEntry {
            meta: meta(2, None),
            ..file.clone()
        };
        assert!(same_file(&file, &later), "only the access time moved");
        assert_eq!(lasting(later.meta.as_ref()), None);
        for other in [
            FileEntry {
                modified: Some(t(3)),
                ..file.clone()
            },
            FileEntry {
                mode: Some(0o600),
                ..file.clone()
            },
            FileEntry {
                meta: meta(1, Some(5)),
                ..file.clone()
            },
            FileEntry {
                link_group: Some(1),
                ..file.clone()
            },
        ] {
            assert!(!same_file(&file, &other), "{other:?}");
        }
        // A link group holds names of one file: the same content, time,
        // mode and lasting metadata, the access time aside.
        let named = |path: &str, f: &FileEntry| FileEntry {
            path: path.into(),
            link_group: Some(1),
            ..f.clone()
        };
        let one = named("a", &file);
        let plain = FileEntry {
            path: "c".into(),
            ..file.clone()
        };
        assert!(check_link_groups(&[&one, &plain, &named("b", &later)]).is_ok());
        for (other, why) in [
            (
                FileEntry {
                    content: Digest::of(HashAlgorithm::default(), b"b"),
                    ..file.clone()
                },
                "contents",
            ),
            (
                FileEntry {
                    modified: Some(t(3)),
                    ..file.clone()
                },
                "metadata",
            ),
            (
                FileEntry {
                    mode: Some(0o600),
                    ..file.clone()
                },
                "metadata",
            ),
            (
                FileEntry {
                    meta: meta(1, Some(5)),
                    ..file.clone()
                },
                "metadata",
            ),
        ] {
            let e = check_link_groups(&[&one, &named("b", &other)])
                .expect_err("refused")
                .to_string();
            assert!(e.contains(&format!("different {why}")), "{e}");
        }
        let folder = FolderEntry {
            path: "e".into(),
            modified: Some(t(1)),
            mode: Some(0o755),
            meta: meta(1, None),
        };
        assert!(same_folder(
            &folder,
            &FolderEntry {
                meta: meta(9, None),
                ..folder.clone()
            }
        ));
        for other in [
            FolderEntry {
                modified: None,
                ..folder.clone()
            },
            FolderEntry {
                mode: None,
                ..folder.clone()
            },
            FolderEntry {
                meta: meta(1, Some(1)),
                ..folder.clone()
            },
        ] {
            assert!(!same_folder(&folder, &other), "{other:?}");
        }
        let link = LinkEntry {
            path: "l".into(),
            target: "a".into(),
            modified: Some(t(1)),
            meta: meta(1, None),
        };
        assert!(same_link(
            &link,
            &LinkEntry {
                meta: meta(7, None),
                ..link.clone()
            }
        ));
        for other in [
            LinkEntry {
                target: "b".into(),
                ..link.clone()
            },
            LinkEntry {
                modified: None,
                ..link.clone()
            },
            LinkEntry {
                meta: meta(1, Some(2)),
                ..link.clone()
            },
        ] {
            assert!(!same_link(&link, &other), "{other:?}");
        }
    }
}
