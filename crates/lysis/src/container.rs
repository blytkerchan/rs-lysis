//! Writing and reading the record sequence of a Lysis file: header, blobs,
//! manifest and trailer, with appends that add a new manifest and trailer.

use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom, Write};

use der::asn1::OctetString;
use der::{Decode, Encode, Reader, SliceReader, Tag};

use crate::error::{Error, Result, format_err};
use crate::format::{
    ArchiveHeader, BlobLocation, Codec, CodecInfo, Content, Digest, FileEntry, ID_LYSIS_ARCHIVE,
    Manifest, RecordKind, Trailer, encode_length, encode_record, wrap_record,
};
use crate::hash::HashAlgorithm;

/// Largest header record a reader accepts.
const MAX_HEADER_RECORD: u64 = 64 * 1024;
/// Largest part of a blob record before its payload that a reader accepts.
const MAX_BLOB_PREFIX: u64 = 64 * 1024;
/// Largest manifest record a reader accepts (1 GiB).
const MAX_MANIFEST_RECORD: u64 = 1 << 30;
/// Most records `walk_records` lists before it gives up.
pub const MAX_WALK_RECORDS: usize = 1 << 24;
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
    let Ok(Some((kind, hdr, body))) = read_record_header(&mut rec.as_slice()) else {
        return no_trailer();
    };
    if kind != RecordKind::Trailer || hdr.checked_add(body) != Some(n) {
        return no_trailer();
    }
    let Ok(t) = Trailer::from_der(&rec[usize::try_from(hdr).expect("small")..]) else {
        return no_trailer();
    };
    if t.format_id != ID_LYSIS_ARCHIVE || t.trailer_length.as_bytes() != len {
        return no_trailer();
    }
    if t.check.as_bytes() != t.compute_check()? {
        return Err(Error::DigestMismatch("trailer checksum".into()));
    }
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
    let mut first = [0u8; 1];
    r.read_exact(&mut first)?;
    if first[0] < 0x80 {
        return Ok((u64::from(first[0]), 1));
    }
    let n = usize::from(first[0] & 0x7f);
    if n == 0 || n > 8 {
        return format_err("record length is indefinite or too long");
    }
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf[8 - n..])?;
    let len = u64::from_be_bytes(buf);
    if buf[8 - n] == 0 || len < 0x80 {
        return format_err("record length is not in its shortest form");
    }
    Ok((len, 1 + n as u64))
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

fn check_manifest(m: &Manifest, hash: HashAlgorithm) -> Result<()> {
    for w in m.blobs.windows(2) {
        if w[0].key.bytes() >= w[1].key.bytes() {
            return format_err("manifest blobs are not sorted and unique");
        }
    }
    for w in m.contents.windows(2) {
        if w[0].original_digest.bytes() >= w[1].original_digest.bytes() {
            return format_err("manifest contents are not sorted and unique");
        }
    }
    for w in m.files.windows(2) {
        if w[0].path.as_bytes() >= w[1].path.as_bytes() {
            return format_err("manifest files are not sorted and unique");
        }
    }
    for b in &m.blobs {
        b.key.check(hash, "a blob key")?;
    }
    for c in &m.contents {
        c.original_digest.check(hash, "a content digest")?;
        for p in &c.parts {
            p.check(hash, "a content part")?;
            if m.blobs
                .binary_search_by(|b| b.key.bytes().cmp(p.bytes()))
                .is_err()
            {
                return format_err("a content refers to a blob the manifest doesn't list");
            }
        }
        if let Some(r) = &c.restored_digest {
            r.check(hash, "a restored digest")?;
        }
    }
    if m.chunking.as_ref().is_some_and(|c| !c.sizes_ok()) {
        return format_err("chunking sizes must satisfy 1 <= min <= avg <= max");
    }
    for c in &m.contents {
        if c.parts.is_empty() && c.original_size != 0 {
            return format_err("a non-empty content has no parts");
        }
    }
    for f in &m.files {
        check_path(&f.path)?;
        f.content.check(hash, "a file entry")?;
        if m.contents
            .binary_search_by(|c| c.original_digest.bytes().cmp(f.content.bytes()))
            .is_err()
        {
            return format_err(format!(
                "file {:?} refers to a content the manifest doesn't list",
                f.path
            ));
        }
    }
    Ok(())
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
    manifest: Manifest,
    manifest_offset: u64,
    blob_index: BTreeMap<Vec<u8>, u64>,
}

impl ReaderState {
    fn open(inner: &mut dyn ReadSeek, max_manifest: u64) -> Result<Self> {
        let end = inner.seek(SeekFrom::End(0))?;
        let (hhdr, hlen) = read_record_head_at(inner, 0, RecordKind::ArchiveHeader)?;
        if hlen > MAX_HEADER_RECORD || hhdr + hlen > end {
            return format_err("the header record is too large or runs past the end");
        }
        let value = read_value(inner, hlen)?;
        let header_end = hhdr + hlen;
        let version = crate::format::peek_version(&value)?;
        if version != crate::format::VERSION_V1 {
            return Err(Error::Unsupported(format!("format version {version}")));
        }
        let header = ArchiveHeader::from_der(&value).map_err(|e| match e.kind() {
            der::ErrorKind::OidUnknown { oid } => {
                Error::Unsupported(format!("hash algorithm {oid}"))
            }
            _ => Error::Der(e),
        })?;
        let hash = header.digest_algorithm;
        let trailer = read_trailer_dyn(inner)?;
        trailer
            .manifest_digest
            .check(hash, "the trailer's manifest digest")?;
        let manifest_offset = trailer.manifest_offset;
        let tstart = trailer.trailer_offset;
        if manifest_offset < header_end {
            return format_err("the trailer points outside the file's records");
        }
        let (mhdr, mlen) = read_record_head_at(inner, manifest_offset, RecordKind::Manifest)?;
        if mhdr.checked_add(mlen) != Some(tstart - manifest_offset) {
            return format_err("the manifest doesn't end where the trailer starts");
        }
        if mlen > max_manifest {
            return format_err("the manifest is too large");
        }
        let mvalue = read_value(inner, mlen)?;
        let record = wrap_record(RecordKind::Manifest, &mvalue);
        if hash.digest(&record) != trailer.manifest_digest.bytes() {
            return Err(Error::DigestMismatch("manifest".into()));
        }
        let manifest = Manifest::from_der(&mvalue)?;
        check_manifest(&manifest, hash)?;
        let in_bounds = |o: u64| o >= header_end && o < manifest_offset;
        if manifest.blobs.iter().any(|b| !in_bounds(b.offset)) {
            return format_err("a blob offset points outside the records before the manifest");
        }
        if let Some(prev) = manifest.previous {
            if !in_bounds(prev) {
                return format_err("the previous manifest's offset is out of bounds");
            }
            read_record_head_at(inner, prev, RecordKind::Manifest)?;
        }
        let blob_index = manifest
            .blobs
            .iter()
            .map(|b| (b.key.bytes().to_vec(), b.offset))
            .collect();
        Ok(Self {
            header,
            manifest,
            manifest_offset,
            blob_index,
        })
    }

    /// Read a blob record's fields, up to its payload.
    ///
    /// # Errors
    /// If the key isn't in the manifest or the record is malformed.
    fn blob_info(&self, inner: &mut dyn ReadSeek, key: &[u8]) -> Result<BlobInfo> {
        let offset = *self
            .blob_index
            .get(key)
            .ok_or_else(|| Error::Usage("no blob with that key in the archive".into()))?;
        let hash = self.header.digest_algorithm;
        let (rhdr, rlen) = read_record_head_at(inner, offset, RecordKind::Blob)?;
        if offset.saturating_add(rhdr).saturating_add(rlen) > self.manifest_offset {
            return format_err(format!("the blob at {offset} runs into the manifest"));
        }
        let take = rlen.min(MAX_BLOB_PREFIX);
        let buf = read_value(inner, take)?;
        let mut info = parse_blob_prefix(&buf, rlen, hash)?;
        if info.key.bytes() != key {
            return format_err("blob record's key doesn't match the manifest");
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
    fn read_payload(
        &self,
        inner: &mut dyn ReadSeek,
        key: &[u8],
        out: &mut dyn Write,
    ) -> Result<BlobInfo> {
        let info = self.blob_info(inner, key)?;
        inner.seek(SeekFrom::Start(info.payload_offset))?;
        let mut hasher = self.header.digest_algorithm.hasher();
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
    /// # Errors
    /// If the file isn't a valid Lysis archive this version can read.
    pub fn open(inner: R) -> Result<Self> {
        Self::open_limited(inner, MAX_MANIFEST_RECORD)
    }

    fn open_limited(mut inner: R, max_manifest: u64) -> Result<Self> {
        let state = ReaderState::open(&mut inner, max_manifest)?;
        Ok(Self { inner, state })
    }

    /// The archive header.
    #[must_use]
    pub fn header(&self) -> &ArchiveHeader {
        &self.state.header
    }

    /// The newest manifest.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.state.manifest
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

    /// Read a blob record's fields, up to its payload.
    ///
    /// # Errors
    /// If the key isn't in the manifest or the record is malformed.
    pub fn blob_info(&mut self, key: &[u8]) -> Result<BlobInfo> {
        self.state.blob_info(&mut self.inner, key)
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
    pub fn read_payload(&mut self, key: &[u8], out: &mut impl Write) -> Result<BlobInfo> {
        self.state.read_payload(&mut self.inner, key, out)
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
    hash: HashAlgorithm,
    previous: Option<u64>,
    manifest: Manifest,
    blobs: BTreeMap<Vec<u8>, BlobLocation>,
    contents: BTreeMap<Vec<u8>, Content>,
    files: BTreeMap<String, FileEntry>,
    /// Set while a record is half written; a failure leaves it set.
    failed: bool,
    /// Largest manifest record this writer produces.
    max_manifest: u64,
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
        let rec = encode_record(RecordKind::ArchiveHeader, header)?;
        out.write_all(&rec)?;
        Ok(Self {
            pos: rec.len() as u64,
            hash: header.digest_algorithm,
            previous: None,
            manifest: Manifest::default(),
            blobs: BTreeMap::new(),
            contents: BTreeMap::new(),
            files: BTreeMap::new(),
            failed: false,
            max_manifest: MAX_MANIFEST_RECORD,
        })
    }

    fn has_blob(&self, key: &[u8]) -> bool {
        self.blobs.contains_key(key)
    }

    fn has_content(&self, original_digest: &[u8]) -> bool {
        self.contents.contains_key(original_digest)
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
        key.check(self.hash, "the blob key")?;
        if self.has_blob(key.bytes()) {
            return Err(Error::Usage(
                "a blob with that key is already in the archive".into(),
            ));
        }
        let start = payload.stream_position()?;
        let mut hasher = self.hash.hasher();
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
        let payload_digest = Digest::from_bytes(self.hash, hasher.finalize());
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
        let mut hasher = self.hash.hasher();
        let copied = copy_hashed(payload, out, &mut hasher, &mut buf)?;
        if copied != payload_len || hasher.finalize() != payload_digest.bytes() {
            return Err(Error::Io(io::Error::other(
                "payload changed while it was written",
            )));
        }
        self.pos += rec_hdr.len() as u64 + rec_len;
        self.failed = false;
        self.blobs
            .insert(key.bytes().to_vec(), BlobLocation { key, offset });
        Ok(offset)
    }

    fn add_content(&mut self, content: Content) -> Result<()> {
        self.usable()?;
        if content.parts.is_empty() && content.original_size != 0 {
            return Err(Error::Usage("a non-empty content needs parts".into()));
        }
        content
            .original_digest
            .check(self.hash, "the content digest")?;
        for p in &content.parts {
            p.check(self.hash, "a content part")?;
            if !self.has_blob(p.bytes()) {
                return Err(Error::Usage(
                    "a content part is not a blob in the archive".into(),
                ));
            }
        }
        if let Some(r) = &content.restored_digest {
            r.check(self.hash, "the restored digest")?;
        }
        let k = content.original_digest.bytes().to_vec();
        if self.contents.contains_key(&k) {
            return Err(Error::Usage(
                "that content is already in the archive".into(),
            ));
        }
        self.contents.insert(k, content);
        Ok(())
    }

    fn add_file(&mut self, entry: FileEntry) -> Result<()> {
        self.usable()?;
        check_path(&entry.path).map_err(|e| Error::Usage(e.to_string()))?;
        entry
            .content
            .check(self.hash, "the file's content digest")?;
        if !self.has_content(entry.content.bytes()) {
            return Err(Error::Usage(format!("no content for {:?}", entry.path)));
        }
        self.files.insert(entry.path.clone(), entry);
        Ok(())
    }

    fn finish(mut self, out: &mut dyn Write) -> Result<()> {
        self.usable()?;
        if self
            .manifest
            .chunking
            .as_ref()
            .is_some_and(|c| !c.sizes_ok())
        {
            return Err(Error::Usage(
                "chunking sizes must satisfy 1 <= min <= avg <= max".into(),
            ));
        }
        let manifest = Manifest {
            previous: self.previous,
            chunking: self.manifest.chunking.take(),
            blobs: self.blobs.into_values().collect(),
            contents: self.contents.into_values().collect(),
            files: self.files.into_values().collect(),
        };
        let rec = encode_record(RecordKind::Manifest, &manifest)?;
        if rec.len() as u64 > self.max_manifest {
            return Err(Error::Usage("the manifest is too large".into()));
        }
        let manifest_offset = self.pos;
        out.write_all(&rec)?;
        let trec = Trailer::record(manifest_offset, Digest::of(self.hash, &rec))?;
        out.write_all(&trec)?;
        out.flush()?;
        Ok(())
    }

    fn for_append(reader: &ReaderState, pos: u64) -> Self {
        let mut m = reader.manifest.clone();
        Self {
            pos,
            hash: reader.header.digest_algorithm,
            previous: Some(reader.manifest_offset),
            blobs: m
                .blobs
                .drain(..)
                .map(|b| (b.key.bytes().to_vec(), b))
                .collect(),
            contents: m
                .contents
                .drain(..)
                .map(|c| (c.original_digest.bytes().to_vec(), c))
                .collect(),
            files: m.files.drain(..).map(|f| (f.path.clone(), f)).collect(),
            manifest: m,
            failed: false,
            max_manifest: MAX_MANIFEST_RECORD,
        }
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

    /// The archive's hash.
    #[must_use]
    pub fn hash(&self) -> HashAlgorithm {
        self.state.hash
    }

    /// Whether a blob with this key is already in the archive.
    #[must_use]
    pub fn has_blob(&self, key: &[u8]) -> bool {
        self.state.has_blob(key)
    }

    /// Whether a content with this original digest is already in the archive.
    #[must_use]
    pub fn has_content(&self, original_digest: &[u8]) -> bool {
        self.state.has_content(original_digest)
    }

    /// Set the chunking parameters recorded in the manifest.
    pub fn set_chunking(&mut self, chunking: Option<crate::format::ChunkingParams>) {
        self.state.manifest.chunking = chunking;
    }

    /// Write a blob whose payload is read from `payload` (from its current
    /// position to its end). The payload is read twice: once for its digest,
    /// which precedes it in the record, and once to copy it.
    ///
    /// # Errors
    /// If the key is already present or uses another hash, or I/O fails.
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
    /// If a part is missing, a digest uses another hash, or the content is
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

    /// Write the manifest and the trailer, and return the writer.
    ///
    /// # Errors
    /// If writing fails.
    pub fn finish(self) -> Result<W> {
        let Self { mut out, state } = self;
        state.finish(&mut out)?;
        Ok(out)
    }
}

impl<F: Read + Write + Seek> ContainerWriter<F> {
    /// Open an existing archive for appending. New blobs, a new manifest
    /// (listing everything, with `previous` set) and a new trailer go after
    /// the old trailer; nothing already written changes.
    ///
    /// # Errors
    /// If the archive can't be read.
    pub fn append(mut file: F) -> Result<Self> {
        let reader = ReaderState::open(&mut file, MAX_MANIFEST_RECORD)?;
        let pos = file.seek(SeekFrom::End(0))?;
        let state = WriterState::for_append(&reader, pos);
        Ok(Self { out: file, state })
    }
}

/// Read a DER identifier octet and length from `buf` at `pos`, allowing
/// lengths beyond what `der` handles (blob payloads can exceed 4 GiB).
/// Returns the tag octet, the header length and the content length.
fn tlv_header(buf: &[u8], pos: usize) -> Result<(u8, u64, u64)> {
    let mut rd = buf
        .get(pos..)
        .filter(|b| !b.is_empty())
        .ok_or_else(|| Error::Format("blob record is cut short".into()))?;
    let tag = rd[0];
    rd = &rd[1..];
    let (len, n) = read_length(&mut rd)?;
    Ok((tag, 1 + n, len))
}

/// Parse a blob record's value up to its payload. `buf` holds the first
/// octets of the value (at most [`MAX_BLOB_PREFIX`]); `rlen` is the whole
/// value's length. The returned `payload_offset` is relative to the value.
fn parse_blob_prefix(buf: &[u8], rlen: u64, hash: HashAlgorithm) -> Result<BlobInfo> {
    let (tag, seq_hdr, seq_len) = tlv_header(buf, 0)?;
    if tag != 0x30 {
        return format_err("a blob record must hold a SEQUENCE");
    }
    if seq_hdr.checked_add(seq_len) != Some(rlen) {
        return format_err("blob SEQUENCE length doesn't match its record");
    }
    let start = usize::try_from(seq_hdr).expect("at most 9");
    let mut rd = SliceReader::new(&buf[start..])?;
    let key = Digest::decode(&mut rd)?;
    if Tag::peek(&rd)? == der::TagNumber(0).context_specific(true) {
        return Err(Error::Unsupported("encrypted blobs".into()));
    }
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
    key.check(hash, "a blob key")?;
    payload_digest.check(hash, "a payload digest")?;
    if codec.codec == Codec::Stored && (payload_digest != key || decoded_size != payload_len) {
        return format_err("a stored blob's payload doesn't match its key");
    }
    Ok(BlobInfo {
        key,
        codec,
        decoded_size,
        payload_digest,
        payload_offset: payload_rel,
        payload_len,
    })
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
    use crate::format::{Codec, VERSION_V1};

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
            codec: Codec::Stored,
            implementation: "lysis".into(),
            params: None,
        }
    }

    /// Store `data` as one stored blob plus a content and a file entry.
    fn add_stored(w: &mut ContainerWriter<Cursor<Vec<u8>>>, path: &str, data: &[u8]) {
        let key = Digest::of(w.hash(), data);
        if !w.has_blob(key.bytes()) {
            w.write_blob(
                key.clone(),
                stored(),
                data.len() as u64,
                &mut Cursor::new(data),
            )
            .expect("blob");
        }
        if !w.has_content(key.bytes()) {
            w.add_content(Content {
                original_digest: key.clone(),
                original_size: data.len() as u64,
                prep: vec![],
                parts: vec![key.clone()],
                restored_digest: None,
            })
            .expect("content");
        }
        w.add_file(FileEntry {
            path: path.into(),
            content: key,
            modified: None,
            mode: None,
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
            r.read_payload(p.bytes(), &mut out).expect("payload");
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
            r.read_payload(key.bytes(), &mut Vec::new()),
            Err(Error::DigestMismatch(_))
        ));
    }

    #[test]
    fn a_corrupted_manifest_is_detected() {
        let mut bytes = sample(HashAlgorithm::Sha2_256);
        let pos = bytes
            .windows(13)
            .position(|w| w == b"copy-of-b.txt")
            .expect("path");
        bytes[pos] = b'C';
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
    fn a_blob_with_another_hash_is_refused() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let key = Digest::of(HashAlgorithm::Sha3_256, b"x");
        assert!(
            w.write_blob(key, stored(), 1, &mut Cursor::new(b"x"))
                .is_err()
        );
    }

    #[test]
    fn a_content_needs_its_blobs_and_a_file_needs_its_content() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let key = Digest::of(HashAlgorithm::Sha2_256, b"x");
        assert!(
            w.add_file(FileEntry {
                path: "x".into(),
                content: key.clone(),
                modified: None,
                mode: None
            })
            .is_err()
        );
        assert!(
            w.add_content(Content {
                original_digest: key.clone(),
                original_size: 1,
                prep: vec![],
                parts: vec![key],
                restored_digest: None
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
        let mut m = r.manifest().clone();
        f(&mut m);
        let rec = encode_record(RecordKind::Manifest, &m).expect("manifest");
        let mut out = bytes[..usize::try_from(offset).expect("small")].to_vec();
        out.extend(&rec);
        out.extend(Trailer::record(offset, Digest::of(hash, &rec)).expect("trailer"));
        out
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
            codec: Codec::Zstd,
            implementation: "zstd".into(),
            params: None,
        };
        let len = 5u64 << 30;
        let buf = blob_prefix(zstd, &key, &key, len);
        let rlen = buf.len() as u64 + len;
        let info = parse_blob_prefix(&buf, rlen, h).expect("parse");
        assert_eq!(info.payload_len, len);
        assert_eq!(info.payload_offset, buf.len() as u64);
        assert!(parse_blob_prefix(&buf, rlen + 1, h).is_err());
    }

    #[test]
    fn malformed_blob_prefixes_are_refused() {
        let h = HashAlgorithm::Sha2_256;
        let key = Digest::of(h, b"hello");
        let other = Digest::of(h, b"other");
        let good = blob_prefix(stored(), &key, &key, 5);
        let rlen = good.len() as u64 + 5;
        parse_blob_prefix(&good, rlen, h).expect("a well-formed stored blob parses");
        let mut not_seq = good.clone();
        not_seq[0] = 0x31;
        assert!(parse_blob_prefix(&not_seq, rlen, h).is_err());
        assert!(parse_blob_prefix(&[], rlen, h).is_err());
        let wrong = blob_prefix(stored(), &key, &other, 5);
        let err = parse_blob_prefix(&wrong, wrong.len() as u64 + 5, h)
            .expect_err("mismatch")
            .to_string();
        assert!(err.contains("doesn't match its key"), "{err}");
        let mut not_os = good.clone();
        let at = not_os.len() - 2;
        not_os[at] = 0x03;
        assert!(parse_blob_prefix(&not_os, rlen, h).is_err());
    }

    #[test]
    fn oversized_blob_fields_are_refused_before_writing() {
        let mut w =
            ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::Sha2_256))
                .expect("create");
        let codec = CodecInfo {
            codec: Codec::Zstd,
            implementation: "zstd".into(),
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
        let bytes = sample(HashAlgorithm::Sha2_256);
        let err = ContainerReader::open_limited(Cursor::new(bytes), 10)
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
        assert!(matches!(r.blob_info(b"nope"), Err(Error::Usage(_))));
        let swapped = with_manifest(&base, |m| {
            let o = m.blobs[0].offset;
            m.blobs[0].offset = m.blobs[1].offset;
            m.blobs[1].offset = o;
        });
        let mut r = ContainerReader::open(Cursor::new(swapped)).expect("open");
        let key = r.manifest().blobs[0].key.bytes().to_vec();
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
        let mut r = ContainerReader::open(Cursor::new(bytes)).expect("open");
        let key = r
            .manifest()
            .blobs
            .iter()
            .find(|b| b.offset == last.offset)
            .expect("listed")
            .key
            .bytes()
            .to_vec();
        let err = r.blob_info(&key).expect_err("runs over").to_string();
        assert!(err.contains("runs into the manifest"), "{err}");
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
        })
        .expect("empty content");
        w.add_file(FileEntry {
            path: "empty".into(),
            content: empty,
            modified: None,
            mode: None,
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
            })
            .is_err()
        );
    }

    #[test]
    fn blob_prefixes_that_are_encrypted_or_misframed_are_refused() {
        let h = HashAlgorithm::Sha2_256;
        let key = Digest::of(h, b"hello");
        let mut enc = Vec::new();
        key.encode_to_vec(&mut enc).expect("key");
        enc.extend([0xa0, 0x00]);
        let mut buf = vec![0x30];
        buf.extend(encode_length(enc.len() as u64));
        buf.extend(&enc);
        assert!(matches!(
            parse_blob_prefix(&buf, buf.len() as u64, h),
            Err(Error::Unsupported(_))
        ));
        let mut short = blob_prefix(stored(), &key, &key, 5);
        let n = short.len();
        short[n - 1] = 4;
        let rlen = n as u64 + 5;
        let err = parse_blob_prefix(&short, rlen, h)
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
        assert!(parse_blob_prefix(&buf, buf.len() as u64 + 5, h).is_err());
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
        assert!(w.has_blob(key.bytes()));
        w.finish().expect("finish append");
        let names = walk_records(&mut file).expect("walk");
        assert_eq!(names.len(), 6);
        let mut r = ContainerReader::open(&mut file).expect("open");
        let mut out = Vec::new();
        r.read_payload(key.bytes(), &mut out).expect("payload");
        assert_eq!(out, b"on disk");
    }
}
