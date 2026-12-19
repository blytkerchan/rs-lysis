//! Writing and reading the record sequence of a Lysis file: header, blobs,
//! manifest and trailer, with appends that add a new manifest and trailer.

use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom, Write};

use der::asn1::OctetString;
use der::{Decode, Encode, Header, Reader, SliceReader, Tag};

use crate::error::{Error, Result, format_err};
use crate::format::{
    ArchiveHeader, BlobLocation, CodecInfo, Content, Digest, FileEntry, ID_LYSIS_ARCHIVE, Manifest,
    RecordKind, Trailer, encode_length, encode_record, wrap_record,
};
use crate::hash::HashAlgorithm;

/// Largest header record a reader accepts.
const MAX_HEADER_RECORD: u64 = 64 * 1024;
/// Largest part of a blob record before its payload that a reader accepts.
const MAX_BLOB_PREFIX: u64 = 64 * 1024;
/// Largest manifest record a reader accepts (1 GiB).
const MAX_MANIFEST_RECORD: u64 = 1 << 30;
/// Copy buffer size.
const BUF: usize = 64 * 1024;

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
    let Some((kind, hdr, body)) = read_record_header(&mut rec.as_slice())? else {
        return no_trailer();
    };
    if kind != RecordKind::Trailer || hdr + body != n {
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
fn read_record_header(r: &mut impl Read) -> Result<Option<(RecordKind, u64, u64)>> {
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
fn read_length(r: &mut impl Read) -> Result<(u64, u64)> {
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
    let end = r.seek(SeekFrom::End(0))?;
    let mut offset = r.seek(SeekFrom::Start(0))?;
    let mut spans = Vec::new();
    while let Some((kind, hdr, len)) = read_record_header(r)? {
        let total = hdr
            .checked_add(len)
            .filter(|t| offset + t <= end)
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

/// Read a whole record of `kind` at `offset`, up to `max` bytes, and return
/// the DER of its value.
fn read_record_at(
    r: &mut (impl Read + Seek),
    offset: u64,
    kind: RecordKind,
    max: u64,
) -> Result<(Vec<u8>, u64)> {
    r.seek(SeekFrom::Start(offset))?;
    let (found, hdr, len) = read_record_header(r)?
        .ok_or_else(|| Error::Format(format!("no record at offset {offset}")))?;
    if found != kind {
        return format_err(format!(
            "expected {kind:?} at offset {offset}, found {found:?}"
        ));
    }
    if len > max {
        return format_err(format!("{kind:?} record at {offset} is too large"));
    }
    let mut value =
        vec![0u8; usize::try_from(len).map_err(|_| Error::Format("record too large".into()))?];
    r.read_exact(&mut value)?;
    Ok((value, hdr + len))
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
    for f in &m.files {
        f.content.check(hash, "a file entry")?;
        if m.contents
            .binary_search_by(|c| c.original_digest.bytes().cmp(f.content.bytes()))
            .is_err()
        {
            return format_err(format!(
                "file {} refers to a content the manifest doesn't list",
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
    header: ArchiveHeader,
    manifest: Manifest,
    manifest_offset: u64,
    blob_index: BTreeMap<Vec<u8>, u64>,
}

impl<R: Read + Seek> ContainerReader<R> {
    /// Open an archive: read the header, find the trailer, check and read
    /// the newest manifest.
    ///
    /// # Errors
    /// If the file isn't a valid Lysis archive this version can read.
    pub fn open(mut inner: R) -> Result<Self> {
        let (value, _) =
            read_record_at(&mut inner, 0, RecordKind::ArchiveHeader, MAX_HEADER_RECORD)?;
        let header = ArchiveHeader::from_der(&value)?;
        if header.version != crate::format::VERSION_V1 {
            return Err(Error::Unsupported(format!(
                "format version {}",
                header.version
            )));
        }
        let hash = header.digest_algorithm;
        let trailer = read_trailer(&mut inner)?;
        trailer
            .manifest_digest
            .check(hash, "the trailer's manifest digest")?;
        let manifest_offset = trailer.manifest_offset;
        let tstart = trailer.trailer_offset;
        let (mvalue, mlen) = read_record_at(
            &mut inner,
            manifest_offset,
            RecordKind::Manifest,
            MAX_MANIFEST_RECORD,
        )?;
        if manifest_offset + mlen != tstart {
            return format_err("the manifest doesn't end where the trailer starts");
        }
        let record = wrap_record(RecordKind::Manifest, &mvalue);
        if hash.digest(&record) != trailer.manifest_digest.bytes() {
            return Err(Error::DigestMismatch("manifest".into()));
        }
        let manifest = Manifest::from_der(&mvalue)?;
        check_manifest(&manifest, hash)?;
        let blob_index = manifest
            .blobs
            .iter()
            .map(|b| (b.key.bytes().to_vec(), b.offset))
            .collect();
        Ok(Self {
            inner,
            header,
            manifest,
            manifest_offset,
            blob_index,
        })
    }

    /// The archive header.
    #[must_use]
    pub fn header(&self) -> &ArchiveHeader {
        &self.header
    }

    /// The newest manifest.
    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Offset of the newest manifest record.
    #[must_use]
    pub fn manifest_offset(&self) -> u64 {
        self.manifest_offset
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
        let offset = *self
            .blob_index
            .get(key)
            .ok_or_else(|| Error::Usage("no blob with that key in the archive".into()))?;
        let hash = self.header.digest_algorithm;
        self.inner.seek(SeekFrom::Start(offset))?;
        let (kind, rhdr, rlen) = read_record_header(&mut self.inner)?
            .ok_or_else(|| Error::Format(format!("no record at offset {offset}")))?;
        if kind != RecordKind::Blob {
            return format_err(format!("expected a blob at offset {offset}"));
        }
        let take = rlen.min(MAX_BLOB_PREFIX);
        let mut buf =
            vec![0u8; usize::try_from(take).map_err(|_| Error::Format("blob too large".into()))?];
        self.inner.read_exact(&mut buf)?;
        let mut rd = SliceReader::new(&buf)?;
        let seq = Header::decode(&mut rd)?;
        seq.tag().assert_eq(Tag::Sequence)?;
        let seq_start = u64::from(u32::from(rd.position()));
        let seq_len = u64::from(u32::from(seq.length()));
        if seq_start + seq_len != rlen {
            return format_err("blob SEQUENCE length doesn't match its record");
        }
        let blob_key = Digest::decode(&mut rd)?;
        if Tag::peek(&rd)? == der::TagNumber(0).context_specific(true) {
            return Err(Error::Unsupported("encrypted blobs".into()));
        }
        let codec = CodecInfo::decode(&mut rd)?;
        let decoded_size = u64::decode(&mut rd)?;
        let payload_digest = Digest::decode(&mut rd)?;
        let os = Header::decode(&mut rd)?;
        os.tag().assert_eq(Tag::OctetString)?;
        let payload_rel = u64::from(u32::from(rd.position()));
        let payload_len = u64::from(u32::from(os.length()));
        if payload_rel + payload_len != rlen {
            return format_err("blob payload is not the last field of its record");
        }
        blob_key.check(hash, "a blob key")?;
        payload_digest.check(hash, "a payload digest")?;
        if blob_key.bytes() != key {
            return format_err("blob record's key doesn't match the manifest");
        }
        Ok(BlobInfo {
            key: blob_key,
            codec,
            decoded_size,
            payload_digest,
            payload_offset: offset + rhdr + payload_rel,
            payload_len,
        })
    }

    /// Copy a blob's payload to `out`, checking its payload digest.
    ///
    /// # Errors
    /// If reading fails or the payload digest doesn't match.
    pub fn read_payload(&mut self, key: &[u8], out: &mut impl Write) -> Result<BlobInfo> {
        let info = self.blob_info(key)?;
        self.inner.seek(SeekFrom::Start(info.payload_offset))?;
        let mut hasher = self.header.digest_algorithm.hasher();
        let mut left = info.payload_len;
        let mut buf = vec![0u8; BUF];
        while left > 0 {
            let n = usize::try_from(left.min(BUF as u64)).expect("at most BUF");
            self.inner.read_exact(&mut buf[..n])?;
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

/// Writes a new archive, or appends to an existing one.
#[derive(Debug)]
pub struct ContainerWriter<W> {
    out: W,
    pos: u64,
    hash: HashAlgorithm,
    previous: Option<u64>,
    manifest: Manifest,
    blobs: BTreeMap<Vec<u8>, BlobLocation>,
    contents: BTreeMap<Vec<u8>, Content>,
    files: BTreeMap<String, FileEntry>,
}

impl<W: Write + Seek> ContainerWriter<W> {
    /// Start a new archive at the current position of `out`, which must be 0.
    ///
    /// # Errors
    /// If `out` isn't at its start or writing fails.
    pub fn create(mut out: W, header: &ArchiveHeader) -> Result<Self> {
        if out.stream_position()? != 0 {
            return Err(Error::Usage("a new archive must start at offset 0".into()));
        }
        if header.version != crate::format::VERSION_V1 {
            return Err(Error::Usage("only format v1 can be written".into()));
        }
        let rec = encode_record(RecordKind::ArchiveHeader, header)?;
        out.write_all(&rec)?;
        Ok(Self {
            out,
            pos: rec.len() as u64,
            hash: header.digest_algorithm,
            previous: None,
            manifest: Manifest::default(),
            blobs: BTreeMap::new(),
            contents: BTreeMap::new(),
            files: BTreeMap::new(),
        })
    }

    /// The archive's hash.
    #[must_use]
    pub fn hash(&self) -> HashAlgorithm {
        self.hash
    }

    /// Whether a blob with this key is already in the archive.
    #[must_use]
    pub fn has_blob(&self, key: &[u8]) -> bool {
        self.blobs.contains_key(key)
    }

    /// Whether a content with this original digest is already in the archive.
    #[must_use]
    pub fn has_content(&self, original_digest: &[u8]) -> bool {
        self.contents.contains_key(original_digest)
    }

    /// Set the chunking parameters recorded in the manifest.
    pub fn set_chunking(&mut self, chunking: Option<crate::format::ChunkingParams>) {
        self.manifest.chunking = chunking;
    }

    /// Write a blob whose payload is read from `payload` (from its current
    /// position to its end). The payload is read twice: once for its digest,
    /// which precedes it in the record, and once to copy it.
    ///
    /// # Errors
    /// If the key is already present or uses another hash, or I/O fails.
    pub fn write_blob<P: Read + Seek>(
        &mut self,
        key: Digest,
        codec: CodecInfo,
        decoded_size: u64,
        payload: &mut P,
    ) -> Result<u64> {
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
        let mut rec_hdr = vec![RecordKind::Blob.tag_byte()];
        rec_hdr.extend(encode_length(rec_len));

        let offset = self.pos;
        self.out.write_all(&rec_hdr)?;
        self.out.write_all(&seq_hdr)?;
        self.out.write_all(&prefix)?;
        payload.seek(SeekFrom::Start(start))?;
        let mut hasher = self.hash.hasher();
        let copied = copy_hashed(payload, &mut self.out, &mut hasher, &mut buf)?;
        if copied != payload_len || hasher.finalize() != payload_digest.bytes() {
            return Err(Error::Io(io::Error::other(
                "payload changed while it was written",
            )));
        }
        self.pos += rec_hdr.len() as u64 + rec_len;
        self.blobs
            .insert(key.bytes().to_vec(), BlobLocation { key, offset });
        Ok(offset)
    }

    /// Record how to rebuild a content. Every part must already be a blob.
    ///
    /// # Errors
    /// If a part is missing, a digest uses another hash, or the content is
    /// already present.
    pub fn add_content(&mut self, content: Content) -> Result<()> {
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

    /// Add or replace the entry for a path. Its content must be present.
    ///
    /// # Errors
    /// If the content isn't in the archive.
    pub fn add_file(&mut self, entry: FileEntry) -> Result<()> {
        entry
            .content
            .check(self.hash, "the file's content digest")?;
        if !self.has_content(entry.content.bytes()) {
            return Err(Error::Usage(format!("no content for {}", entry.path)));
        }
        self.files.insert(entry.path.clone(), entry);
        Ok(())
    }

    /// Write the manifest and the trailer, and return the writer.
    ///
    /// # Errors
    /// If writing fails.
    pub fn finish(mut self) -> Result<W> {
        let manifest = Manifest {
            previous: self.previous,
            chunking: self.manifest.chunking.take(),
            blobs: self.blobs.into_values().collect(),
            contents: self.contents.into_values().collect(),
            files: self.files.into_values().collect(),
        };
        let rec = encode_record(RecordKind::Manifest, &manifest)?;
        let manifest_offset = self.pos;
        self.out.write_all(&rec)?;
        let trec = Trailer::record(manifest_offset, Digest::of(self.hash, &rec))?;
        self.out.write_all(&trec)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<F: Read + Write + Seek> ContainerWriter<F> {
    /// Open an existing archive for appending. New blobs, a new manifest
    /// (listing everything, with `previous` set) and a new trailer go after
    /// the old trailer; nothing already written changes.
    ///
    /// # Errors
    /// If the archive can't be read.
    pub fn append(file: F) -> Result<Self> {
        let reader = ContainerReader::open(file)?;
        let hash = reader.header.digest_algorithm;
        let previous = Some(reader.manifest_offset);
        let mut m = reader.manifest.clone();
        let mut out = reader.into_inner();
        let pos = out.seek(SeekFrom::End(0))?;
        Ok(Self {
            out,
            pos,
            hash,
            previous,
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
        })
    }
}

fn copy_hashed(
    from: &mut impl Read,
    to: &mut impl Write,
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
    fn errors_say_what_went_wrong() {
        let cases = [
            (Error::Format("x".into()), "not a valid Lysis archive"),
            (Error::Unsupported("x".into()), "needs a newer lysis"),
            (Error::DigestMismatch("x".into()), "digest mismatch"),
            (Error::Usage("x".into()), "x"),
            (Error::Io(io::Error::other("x")), "I/O error"),
        ];
        for (e, text) in cases {
            assert!(e.to_string().contains(text), "{e}");
        }
        assert!(std::error::Error::source(&Error::Io(io::Error::other("x"))).is_some());
        assert!(std::error::Error::source(&Error::Usage("x".into())).is_none());
    }
}
