//! Writing and reading archives of files: each new content is compressed
//! with every allowed codec, the winner is checked by decoding it and kept,
//! and a content the archive already holds is not compressed again.
//!
//! This is the API the `lysis` command and embedders use; [`crate::container`]
//! below it only knows records.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use der::asn1::GeneralizedTime;

use crate::codec::{self, CandidateSize, CodecSettings, Plan};
use crate::container::{ContainerReader, ContainerWriter};
use crate::error::{Error, Result, format_err};
use crate::format::{ArchiveHeader, Codec, CodecInfo, Content, Digest, FileEntry, VERSION_V1};
use crate::hash::{HashAlgorithm, Hasher};
use crate::limits::ReaderLimits;

/// What a writer does (see "Library first, thin CLI" in `docs/design.md`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Options {
    /// The hash of the content and blob digests this writer makes. For a
    /// new archive it is also the header's hash.
    pub hash: HashAlgorithm,
    /// Codecs never tried. `stored` can't be excluded.
    pub exclude_codecs: Vec<Codec>,
    /// How much smaller, in percent, an experimental codec must be than the
    /// best stable one to win.
    pub experimental_margin: u32,
    /// Codec levels, windows and presets.
    pub codec_settings: CodecSettings,
    /// How many candidates run at once.
    pub jobs: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            hash: HashAlgorithm::default(),
            exclude_codecs: Vec::new(),
            experimental_margin: 10,
            codec_settings: CodecSettings::default(),
            jobs: std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
        }
    }
}

impl Options {
    /// Check the options. The writer's output must stay within the default
    /// reader limits, so a default reader can open the archive.
    ///
    /// # Errors
    /// [`Error::Usage`] naming the first option out of range.
    pub fn check(&self) -> Result<()> {
        if self.exclude_codecs.contains(&Codec::Stored) {
            return Err(Error::Usage("stored can't be excluded".into()));
        }
        if self.experimental_margin > 100 {
            return Err(Error::Usage(
                "experimental-margin must be 0 to 100 percent".into(),
            ));
        }
        if self.jobs == 0 {
            return Err(Error::Usage("jobs must be at least 1".into()));
        }
        self.codec_settings.check(&ReaderLimits::default())
    }
}

/// A file's modification time and permission bits, recorded when given.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FileMeta {
    /// Modification time.
    pub modified: Option<std::time::SystemTime>,
    /// POSIX permission bits.
    pub mode: Option<u32>,
}

/// What happened to one file added in this run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The archive already held this content; only the path was added.
    Found,
    /// The content was compressed and written.
    Written {
        /// The codec that won.
        codec: Codec,
        /// The payload's size.
        payload_size: u64,
        /// Every candidate tried, with its size.
        candidates: Vec<CandidateSize>,
        /// Candidates that won on size but failed their round-trip check,
        /// with the reason. Each one means a codec bug.
        fallbacks: Vec<(Codec, String)>,
    },
}

/// One file added in this run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileReport {
    /// The path in the archive.
    pub path: String,
    /// The original size.
    pub size: u64,
    /// What happened.
    pub outcome: Outcome,
}

/// What a run did.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Report {
    /// Every file added, in order.
    pub files: Vec<FileReport>,
    /// Contents written in this run and read back from the finished archive
    /// the way extract reads them.
    pub checked: usize,
}

impl Report {
    /// How many files the archive already held.
    #[must_use]
    pub fn found(&self) -> usize {
        self.files
            .iter()
            .filter(|f| f.outcome == Outcome::Found)
            .count()
    }
}

/// Writes a new archive, or appends to one.
#[derive(Debug)]
pub struct ArchiveWriter<F: Read + Write + Seek> {
    inner: ContainerWriter<F>,
    core: WriterCore,
}

/// What the writer's logic needs from the container writer. The logic takes
/// it as a trait object, so it is compiled once for every stream type.
trait Sink {
    fn has_content(&self, d: &Digest) -> bool;
    fn has_blob(&self, d: &Digest) -> bool;
    fn write_blob(&mut self, key: Digest, info: CodecInfo, size: u64, p: &mut File) -> Result<u64>;
    fn add_content(&mut self, c: Content) -> Result<()>;
    fn add_file(&mut self, f: FileEntry) -> Result<()>;
}

impl<W: Write + Seek> Sink for ContainerWriter<W> {
    fn has_content(&self, d: &Digest) -> bool {
        Self::has_content(self, d)
    }
    fn has_blob(&self, d: &Digest) -> bool {
        Self::has_blob(self, d)
    }
    fn write_blob(&mut self, key: Digest, info: CodecInfo, size: u64, p: &mut File) -> Result<u64> {
        Self::write_blob(self, key, info, size, p)
    }
    fn add_content(&mut self, c: Content) -> Result<()> {
        Self::add_content(self, c)
    }
    fn add_file(&mut self, f: FileEntry) -> Result<()> {
        Self::add_file(self, f)
    }
}

/// The writer's state and logic, apart from the stream.
#[derive(Debug)]
struct WriterCore {
    opts: Options,
    report: Report,
    written: Vec<Digest>,
}

/// A writer that hashes and counts what goes through it.
struct HashWriter {
    hasher: Hasher,
    len: u64,
}

impl Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        self.len += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn hash_reader(hash: HashAlgorithm, r: &mut dyn Read) -> Result<(Digest, u64)> {
    let mut w = HashWriter {
        hasher: hash.hasher(),
        len: 0,
    };
    io::copy(r, &mut w)?;
    Ok((Digest::from_bytes(hash, w.hasher.finalize()), w.len))
}

/// Opens the source of a file being added, once per read.
type Opener<'a> = dyn Fn() -> Result<File> + Sync + 'a;

/// Encode the source with one plan. A stored candidate has no output of its
/// own: its payload is the source.
fn encode_plan(
    plan: Plan,
    settings: &CodecSettings,
    size: u64,
    open: &Opener<'_>,
) -> Result<Encoded> {
    if plan == Plan::Stored {
        return Ok(Encoded {
            info: codec::encode(plan, settings, size, &mut io::empty(), &mut io::sink())?,
            file: None,
            size,
        });
    }
    let mut src = open()?;
    let mut out = tempfile::tempfile()?;
    let info = codec::encode(plan, settings, size, &mut src, &mut out)?;
    let len = out.stream_position()?;
    Ok(Encoded {
        info,
        file: Some(out),
        size: len,
    })
}

/// One candidate's output, in a temp file (stored has none: it is the
/// source).
struct Encoded {
    info: CodecInfo,
    file: Option<File>,
    size: u64,
}

impl<F: Read + Write + Seek> ArchiveWriter<F> {
    /// Start a new archive in `file`, which must be empty.
    ///
    /// # Errors
    /// If the options are out of range or writing fails.
    pub fn create(file: F, opts: Options) -> Result<Self> {
        opts.check()?;
        let header = ArchiveHeader {
            version: VERSION_V1,
            digest_algorithm: opts.hash,
            created: GeneralizedTime::from_system_time(std::time::SystemTime::now())
                .map_err(|e| Error::Usage(format!("the clock: {e}")))?,
            tool: Some(crate::version_line()),
        };
        Ok(Self {
            inner: ContainerWriter::create(file, &header)?,
            core: WriterCore::new(opts),
        })
    }

    /// Open an archive to add files to it. New content digests use
    /// `opts.hash`, which may differ from the header's.
    ///
    /// # Errors
    /// If the options are out of range or the archive can't be read.
    pub fn append(file: F, opts: Options) -> Result<Self> {
        opts.check()?;
        Ok(Self {
            inner: ContainerWriter::append(file)?,
            core: WriterCore::new(opts),
        })
    }

    /// Add the file at `source` under `path`. The file is read once to hash
    /// it and once per candidate.
    ///
    /// # Errors
    /// If the path is unsafe, the file can't be read or changes while it is
    /// read, or writing fails.
    pub fn add_file(&mut self, path: &str, source: &Path, meta: FileMeta) -> Result<()> {
        self.core
            .add(&mut self.inner, path, &|| Ok(File::open(source)?), meta)
    }

    /// Add the bytes of `reader` under `path`. They are copied to a
    /// temporary file first, so each candidate can read them.
    ///
    /// # Errors
    /// As [`Self::add_file`].
    pub fn add_reader(&mut self, path: &str, reader: &mut dyn Read, meta: FileMeta) -> Result<()> {
        let mut spool = tempfile::NamedTempFile::new()?;
        io::copy(reader, &mut spool)?;
        spool.flush()?;
        // Each reopen has its own position, so candidates can run at once.
        self.core
            .add(&mut self.inner, path, &|| Ok(spool.reopen()?), meta)
    }

    /// Write the manifest and the trailer, then read back every content
    /// written in this run the way extract does.
    ///
    /// # Errors
    /// If writing fails, or a content doesn't read back.
    pub fn finish(self) -> Result<(F, Report)> {
        let Self { inner, core } = self;
        let WriterCore {
            mut report,
            written,
            ..
        } = core;
        let mut file = inner.finish()?;
        file.seek(SeekFrom::Start(0))?;
        let mut reader = ArchiveReader::open(file, ReaderLimits::default())?;
        for d in &written {
            reader.check_content(d)?;
        }
        report.checked = written.len();
        Ok((reader.into_inner(), report))
    }
}

impl WriterCore {
    fn new(opts: Options) -> Self {
        Self {
            opts,
            report: Report::default(),
            written: Vec::new(),
        }
    }

    fn add(
        &mut self,
        sink: &mut dyn Sink,
        path: &str,
        open: &Opener<'_>,
        meta: FileMeta,
    ) -> Result<()> {
        crate::container::check_path(path).map_err(|e| Error::Usage(e.to_string()))?;
        let hash = self.opts.hash;
        let (digest, size) = hash_reader(hash, &mut open()?)?;
        let outcome = if sink.has_content(&digest) {
            Outcome::Found
        } else {
            self.write_content(sink, &digest, size, open)?
        };
        let modified = meta
            .modified
            .map(|t| {
                GeneralizedTime::from_system_time(t)
                    .map_err(|e| Error::Usage(format!("the modification time of {path:?}: {e}")))
            })
            .transpose()?;
        sink.add_file(FileEntry {
            path: path.into(),
            content: digest,
            modified,
            mode: meta.mode,
        })?;
        self.report.files.push(FileReport {
            path: path.into(),
            size,
            outcome,
        });
        Ok(())
    }

    fn write_content(
        &mut self,
        sink: &mut dyn Sink,
        digest: &Digest,
        size: u64,
        open: &Opener<'_>,
    ) -> Result<Outcome> {
        let plans = codec::plans(&self.opts.codec_settings, &self.opts.exclude_codecs);
        let settings = &self.opts.codec_settings;
        let mut encoded = Vec::with_capacity(plans.len());
        for batch in plans.chunks(self.opts.jobs) {
            let results: Vec<Result<Encoded>> = std::thread::scope(|scope| {
                let handles: Vec<_> = batch
                    .iter()
                    .map(|&plan| scope.spawn(move || encode_plan(plan, settings, size, open)))
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                    .collect()
            });
            for r in results {
                encoded.push(r?);
            }
        }
        let sizes: Vec<CandidateSize> = encoded
            .iter()
            .map(|e| CandidateSize {
                codec: e.info.codec,
                size: e.size,
            })
            .collect();
        let (i, fallbacks) = choose(
            &mut encoded,
            &sizes,
            self.opts.experimental_margin,
            digest,
            size,
        )?;
        let winner = encoded.swap_remove(i);
        let parts = if size == 0 {
            Vec::new()
        } else {
            if !sink.has_blob(digest) {
                let mut payload = match winner.file {
                    Some(f) => f,
                    None => open()?,
                };
                payload.seek(SeekFrom::Start(0))?;
                sink.write_blob(digest.clone(), winner.info.clone(), size, &mut payload)?;
            }
            vec![digest.clone()]
        };
        sink.add_content(Content {
            original_digest: digest.clone(),
            original_size: size,
            prep: vec![],
            parts,
            restored_digest: None,
        })?;
        self.written.push(digest.clone());
        Ok(Outcome::Written {
            codec: winner.info.codec,
            payload_size: winner.size,
            candidates: sizes,
            fallbacks,
        })
    }
}

/// Try the candidates from best to worst by the winner rule, and keep the
/// first that decodes back to the original. Returns its index and the
/// candidates that failed, with why. Stored is always a candidate and
/// passes by construction: its payload is the source itself, which the
/// container checks against the key as it writes it.
fn choose(
    encoded: &mut [Encoded],
    sizes: &[CandidateSize],
    margin: u32,
    digest: &Digest,
    size: u64,
) -> Result<(usize, Vec<(Codec, String)>)> {
    let mut fallbacks = Vec::new();
    for i in codec::rank(sizes, margin) {
        match round_trip(&mut encoded[i], digest, size) {
            Ok(()) => return Ok((i, fallbacks)),
            Err(e) => fallbacks.push((sizes[i].codec, e.to_string())),
        }
    }
    Err(Error::Io(io::Error::other(format!(
        "no candidate restored the file: {fallbacks:?}"
    ))))
}

/// Decode a candidate and check it gives back the original.
fn round_trip(e: &mut Encoded, digest: &Digest, size: u64) -> Result<()> {
    let Some(file) = e.file.as_mut() else {
        return Ok(());
    };
    file.seek(SeekFrom::Start(0))?;
    let hash = digest.check_plain("the content digest")?;
    let mut w = HashWriter {
        hasher: hash.hasher(),
        len: 0,
    };
    codec::decode(
        &e.info,
        size,
        &mut io::Read::take(&mut *file, e.size),
        &mut w,
        &ReaderLimits::default(),
    )?;
    if w.hasher.finalize() != digest.bytes() {
        return Err(Error::DigestMismatch(format!(
            "the {} candidate doesn't restore the file",
            codec::name(e.info.codec)
        )));
    }
    Ok(())
}

/// What [`ArchiveReader::verify`] checked.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VerifyReport {
    /// Manifests in the chain.
    pub manifests: usize,
    /// Contents read back.
    pub contents: usize,
    /// Bytes restored.
    pub bytes: u64,
}

/// Reads an archive of files.
#[derive(Debug)]
pub struct ArchiveReader<R: Read + Seek> {
    inner: ContainerReader<R>,
    limits: ReaderLimits,
}

/// What the reader's logic needs from the container reader, as a trait
/// object (see [`Sink`]).
trait Source {
    fn manifest(&self) -> &crate::format::Manifest;
    fn blob_info(&mut self, key: &Digest) -> Result<crate::container::BlobInfo>;
    fn read_payload(&mut self, key: &Digest, out: &mut File) -> Result<()>;
    fn check_chain(&mut self) -> Result<Vec<u64>>;
}

impl<R: Read + Seek> Source for ContainerReader<R> {
    fn manifest(&self) -> &crate::format::Manifest {
        Self::manifest(self)
    }
    fn blob_info(&mut self, key: &Digest) -> Result<crate::container::BlobInfo> {
        Self::blob_info(self, key)
    }
    fn read_payload(&mut self, key: &Digest, out: &mut File) -> Result<()> {
        Self::read_payload(self, key, out).map(|_| ())
    }
    fn check_chain(&mut self) -> Result<Vec<u64>> {
        Self::check_chain(self)
    }
}

/// The content with this original digest, by binary search on the DER the
/// manifest is sorted by.
fn content_of<'a>(m: &'a crate::format::Manifest, digest: &Digest) -> Option<&'a Content> {
    let key = digest.der_key();
    m.contents
        .binary_search_by(|c| c.original_digest.der_key().cmp(&key))
        .ok()
        .map(|i| &m.contents[i])
}

/// Write the content with `digest` to `out`, checking each part against its
/// key before any of it reaches `out`, and the whole against the content
/// digest at the end.
fn restore(
    src: &mut dyn Source,
    limits: &ReaderLimits,
    digest: &Digest,
    out: &mut dyn Write,
) -> Result<u64> {
    let content = content_of(src.manifest(), digest)
        .ok_or_else(|| Error::Usage("no such content in the archive".into()))?
        .clone();
    if !content.prep.is_empty() {
        return Err(Error::Unsupported("prep steps".into()));
    }
    let hash = content.original_digest.check_plain("a content digest")?;
    let mut whole = HashWriter {
        hasher: hash.hasher(),
        len: 0,
    };
    for part in &content.parts {
        let mut decoded = decode_part(src, limits, part)?;
        let mut tee = Tee {
            a: out,
            b: &mut whole,
        };
        io::copy(&mut decoded, &mut tee)?;
    }
    if whole.len != content.original_size {
        return format_err("a content's parts don't add up to its size");
    }
    if whole.hasher.finalize() != content.original_digest.bytes() {
        return Err(Error::DigestMismatch("a restored file".into()));
    }
    Ok(whole.len)
}

/// Decode one blob into a temp file and check it against its key.
fn decode_part(src: &mut dyn Source, limits: &ReaderLimits, key: &Digest) -> Result<File> {
    let info = src.blob_info(key)?;
    codec::check_decodable(&info.codec, limits)?;
    let mut payload = tempfile::tempfile()?;
    src.read_payload(key, &mut payload)?;
    payload.seek(SeekFrom::Start(0))?;
    let mut decoded = tempfile::tempfile()?;
    let hash = key.check_plain("a blob key")?;
    let mut check = HashWriter {
        hasher: hash.hasher(),
        len: 0,
    };
    {
        let mut tee = Tee {
            a: &mut decoded,
            b: &mut check,
        };
        codec::decode(
            &info.codec,
            info.decoded_size,
            &mut payload,
            &mut tee,
            limits,
        )?;
    }
    if check.hasher.finalize() != key.bytes() {
        return Err(Error::DigestMismatch("a decoded blob".into()));
    }
    decoded.seek(SeekFrom::Start(0))?;
    Ok(decoded)
}

/// The chain of manifests, then every content read back.
fn verify(src: &mut dyn Source, limits: &ReaderLimits) -> Result<VerifyReport> {
    let manifests = src.check_chain()?.len();
    let digests: Vec<Digest> = src
        .manifest()
        .contents
        .iter()
        .map(|c| c.original_digest.clone())
        .collect();
    let mut bytes = 0;
    for d in &digests {
        bytes += restore(src, limits, d, &mut io::sink())?;
    }
    Ok(VerifyReport {
        manifests,
        contents: digests.len(),
        bytes,
    })
}

impl<R: Read + Seek> ArchiveReader<R> {
    /// Open an archive with the given limits.
    ///
    /// # Errors
    /// If a limit is above its ceiling, or the archive isn't valid.
    pub fn open(source: R, limits: ReaderLimits) -> Result<Self> {
        Ok(Self {
            inner: ContainerReader::open_with_limits(source, &limits)?,
            limits,
        })
    }

    /// The files in the archive, sorted by path.
    #[must_use]
    pub fn entries(&self) -> &[FileEntry] {
        &self.inner.manifest().files
    }

    /// The content a file entry names, or `None` for an entry from
    /// elsewhere.
    #[must_use]
    pub fn content(&self, entry: &FileEntry) -> Option<&Content> {
        content_of(self.inner.manifest(), &entry.content)
    }

    /// The underlying container reader, for record-level access.
    #[must_use]
    pub fn container(&self) -> &ContainerReader<R> {
        &self.inner
    }

    /// Give back the source.
    pub fn into_inner(self) -> R {
        self.inner.into_inner()
    }

    /// Write the file at `path` to `out`, and return its size. Each part is
    /// decoded and checked against its key before any of it reaches `out`;
    /// the whole is checked against the content digest at the end, so treat
    /// what `out` holds as unverified until this returns `Ok`.
    ///
    /// # Errors
    /// If no file has that path, a payload is damaged or over a limit, or a
    /// content uses a prep step this version can't undo.
    pub fn extract(&mut self, path: &str, out: &mut dyn Write) -> Result<u64> {
        let entry = self
            .entries()
            .iter()
            .find(|f| f.path == path)
            .ok_or_else(|| Error::Usage(format!("no file {path:?} in the archive")))?
            .content
            .clone();
        restore(&mut self.inner, &self.limits, &entry, out)
    }

    fn check_content(&mut self, digest: &Digest) -> Result<u64> {
        restore(&mut self.inner, &self.limits, digest, &mut io::sink())
    }

    /// Check the whole archive: the chain of manifests, then every content
    /// read back the way extract reads it.
    ///
    /// # Errors
    /// The first problem found.
    pub fn verify(&mut self) -> Result<VerifyReport> {
        verify(&mut self.inner, &self.limits)
    }
}

/// A writer that writes to two writers.
struct Tee<'a> {
    a: &'a mut dyn Write,
    b: &'a mut dyn Write,
}

impl Write for Tee<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.a.write_all(buf)?;
        self.b.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.a.flush()?;
        self.b.flush()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::Cursor;
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::format::{Codec, CodecInfo};

    type Mem = Cursor<Vec<u8>>;

    fn text(n: usize) -> Vec<u8> {
        b"lorem ipsum dolor sit amet "
            .iter()
            .copied()
            .cycle()
            .take(n)
            .collect()
    }

    fn write(opts: Options, files: &[(&str, &[u8])]) -> (Vec<u8>, Report) {
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
        for (p, d) in files {
            w.add_reader(p, &mut &d[..], FileMeta::default())
                .expect("add");
        }
        let (c, r) = w.finish().expect("finish");
        (c.into_inner(), r)
    }

    fn open(bytes: &[u8]) -> ArchiveReader<Mem> {
        ArchiveReader::open(Cursor::new(bytes.to_vec()), ReaderLimits::default()).expect("open")
    }

    fn extract(bytes: &[u8], path: &str) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        open(bytes).extract(path, &mut out)?;
        Ok(out)
    }

    #[test]
    fn options_are_checked() {
        Options::default().check().expect("defaults");
        let bad = |o: Options| o.check().expect_err("bad").to_string();
        let o = Options::default();
        assert!(
            bad(Options {
                exclude_codecs: vec![Codec::Stored],
                ..o.clone()
            })
            .contains("stored")
        );
        assert!(
            bad(Options {
                experimental_margin: 101,
                ..o.clone()
            })
            .contains("experimental-margin")
        );
        assert!(
            bad(Options {
                jobs: 0,
                ..o.clone()
            })
            .contains("jobs")
        );
        let cs = CodecSettings {
            zstd_level: 0,
            ..CodecSettings::default()
        };
        assert!(
            bad(Options {
                codec_settings: cs,
                ..o
            })
            .contains("zstd-level")
        );
    }

    #[test]
    fn files_from_disk_keep_their_time_and_mode_and_one_job_works() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("a.txt");
        std::fs::write(&path, text(10_000)).expect("write");
        let opts = Options {
            jobs: 1,
            ..Options::default()
        };
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
        let meta = FileMeta {
            modified: Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            mode: Some(0o640),
        };
        w.add_file("a.txt", &path, meta).expect("add");
        w.add_reader("empty", &mut io::empty(), FileMeta::default())
            .expect("empty");
        let (c, report) = w.finish().expect("finish");
        assert_eq!(report.checked, 2);
        let bytes = c.into_inner();
        let r = open(&bytes);
        let e = &r.entries()[0];
        assert_eq!(e.mode, Some(0o640));
        assert!(e.modified.is_some());
        assert!(r.content(e).is_some());
        assert_eq!(extract(&bytes, "a.txt").expect("a"), text(10_000));
        assert_eq!(extract(&bytes, "empty").expect("empty"), b"");
        assert!(
            r.content(&FileEntry {
                content: Digest::of(HashAlgorithm::Sha2_256, b"elsewhere"),
                ..e.clone()
            })
            .is_none()
        );
    }

    #[test]
    fn bad_paths_and_times_are_refused() {
        let mut w =
            ArchiveWriter::create(Cursor::new(Vec::new()), Options::default()).expect("create");
        let err = w
            .add_reader("../x", &mut &b"x"[..], FileMeta::default())
            .expect_err("path")
            .to_string();
        assert!(err.contains("unsafe path"), "{err}");
        let before_1970 = FileMeta {
            modified: Some(UNIX_EPOCH - Duration::from_secs(1)),
            mode: None,
        };
        let err = w
            .add_reader("x", &mut &b"x"[..], before_1970)
            .expect_err("time")
            .to_string();
        assert!(err.contains("modification time"), "{err}");
        let err = w
            .add_file("y", Path::new("/no/such/file"), FileMeta::default())
            .expect_err("missing");
        assert!(matches!(err, Error::Io(_)));
        assert!(ArchiveWriter::append(Cursor::new(Vec::new()), Options::default()).is_err());
        assert!(
            ArchiveWriter::create(
                Cursor::new(Vec::new()),
                Options {
                    jobs: 0,
                    ..Options::default()
                }
            )
            .is_err()
        );
        assert!(
            ArchiveWriter::append(
                Cursor::new(Vec::new()),
                Options {
                    jobs: 0,
                    ..Options::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn a_blob_already_in_the_archive_is_reused() {
        // A container archive with a blob that no content names yet.
        let data = text(3000);
        let key = Digest::of(HashAlgorithm::Sha2_256, &data);
        let header = ArchiveHeader {
            version: VERSION_V1,
            digest_algorithm: HashAlgorithm::Sha2_256,
            created: GeneralizedTime::from_unix_duration(Duration::from_secs(1)).expect("time"),
            tool: None,
        };
        let mut cw = ContainerWriter::create(Cursor::new(Vec::new()), &header).expect("create");
        let stored = codec::encode(
            Plan::Stored,
            &CodecSettings::default(),
            0,
            &mut io::empty(),
            &mut io::sink(),
        )
        .expect("info");
        cw.write_blob(key, stored, data.len() as u64, &mut Cursor::new(&data))
            .expect("blob");
        let base = cw.finish().expect("finish").into_inner();
        let mut w = ArchiveWriter::append(Cursor::new(base), Options::default()).expect("append");
        w.add_reader("a", &mut &data[..], FileMeta::default())
            .expect("add");
        let (c, _) = w.finish().expect("finish");
        let bytes = c.into_inner();
        assert_eq!(open(&bytes).container().manifest().blobs.len(), 1);
        assert_eq!(extract(&bytes, "a").expect("a"), data);
    }

    #[test]
    fn a_candidate_that_doesnt_restore_falls_back() {
        let data = text(5000);
        let digest = Digest::of(HashAlgorithm::Sha2_256, &data);
        let mut junk = tempfile::tempfile().expect("tmp");
        junk.write_all(b"not zstd").expect("w");
        let zstd_info = CodecInfo {
            codec: Codec::Zstd,
            implementation: codec::zstd_impl(),
            params: Some(
                crate::container::octets(
                    der::Encode::to_der(&codec::ZstdParams {
                        level: 3,
                        window_log: 13,
                        long_distance: false,
                    })
                    .expect("der"),
                )
                .expect("octets"),
            ),
        };
        let stored_info = CodecInfo {
            codec: Codec::Stored,
            implementation: codec::stored_impl(),
            params: None,
        };
        let mut encoded = vec![
            Encoded {
                info: stored_info,
                file: None,
                size: data.len() as u64,
            },
            Encoded {
                info: zstd_info.clone(),
                file: Some(junk),
                size: 8,
            },
        ];
        let sizes: Vec<CandidateSize> = encoded
            .iter()
            .map(|e| CandidateSize {
                codec: e.info.codec,
                size: e.size,
            })
            .collect();
        let (i, fallbacks) =
            choose(&mut encoded, &sizes, 10, &digest, data.len() as u64).expect("stored");
        assert_eq!(i, 0);
        assert_eq!(fallbacks.len(), 1);
        assert_eq!(fallbacks[0].0, Codec::Zstd);
        // A zstd payload of other bytes decodes, but not to the original.
        let mut other = tempfile::tempfile().expect("tmp");
        let info = codec::encode(
            Plan::Zstd {
                level: 3,
                long_distance: false,
            },
            &CodecSettings::default(),
            5000,
            &mut Cursor::new(text(5001)[1..].to_vec()),
            &mut other,
        )
        .expect("encode");
        let len = other.stream_position().expect("pos");
        let mut only = vec![Encoded {
            info,
            file: Some(other),
            size: len,
        }];
        let err = choose(
            &mut only,
            &[CandidateSize {
                codec: Codec::Zstd,
                size: len,
            }],
            10,
            &digest,
            5000,
        )
        .expect_err("none")
        .to_string();
        assert!(err.contains("doesn't restore"), "{err}");
    }

    /// An archive written at the container level, so its contents can say
    /// anything.
    fn crafted(f: impl FnOnce(&mut ContainerWriter<Mem>)) -> Vec<u8> {
        let header = ArchiveHeader {
            version: VERSION_V1,
            digest_algorithm: HashAlgorithm::Sha2_256,
            created: GeneralizedTime::from_unix_duration(Duration::from_secs(1)).expect("time"),
            tool: None,
        };
        let mut cw = ContainerWriter::create(Cursor::new(Vec::new()), &header).expect("create");
        f(&mut cw);
        cw.finish().expect("finish").into_inner()
    }

    fn stored_blob(cw: &mut ContainerWriter<Mem>, data: &[u8]) -> Digest {
        let key = Digest::of(HashAlgorithm::Sha2_256, data);
        let info = CodecInfo {
            codec: Codec::Stored,
            implementation: codec::stored_impl(),
            params: None,
        };
        cw.write_blob(key.clone(), info, data.len() as u64, &mut Cursor::new(data))
            .expect("blob");
        key
    }

    fn file(cw: &mut ContainerWriter<Mem>, path: &str, content: Content) {
        let d = content.original_digest.clone();
        cw.add_content(content).expect("content");
        cw.add_file(FileEntry {
            path: path.into(),
            content: d,
            modified: None,
            mode: None,
        })
        .expect("file");
    }

    #[test]
    fn the_reader_checks_what_contents_claim() {
        let bytes = crafted(|cw| {
            let k = stored_blob(cw, b"hello");
            let plain = |digest: Digest, size: u64| Content {
                original_digest: digest,
                original_size: size,
                prep: vec![],
                parts: vec![k.clone()],
                restored_digest: None,
            };
            file(
                cw,
                "size",
                plain(Digest::of(HashAlgorithm::Sha2_256, b"hello!"), 6),
            );
            file(
                cw,
                "digest",
                plain(Digest::of(HashAlgorithm::Sha2_256, b"jello"), 5),
            );
            let mut prepped = plain(Digest::of(HashAlgorithm::Sha2_256, b"hello"), 5);
            prepped.prep = vec![crate::format::PrepStep {
                kind: crate::format::PrepKind::PreflateContainer,
                implementation: "preflate-rs 0.7.6".into(),
                reversible: true,
                params: None,
            }];
            file(cw, "prep", prepped);
        });
        let err = |p: &str| extract(&bytes, p).expect_err(p).to_string();
        assert!(err("size").contains("don't add up"));
        assert!(err("digest").contains("a restored file"));
        assert!(err("prep").contains("prep steps"));
        assert!(err("none").contains("no file"));
        assert!(open(&bytes).verify().is_err());
        let mut r = open(&bytes);
        let missing = Digest::of(HashAlgorithm::Sha2_256, b"nothing");
        assert!(r.check_content(&missing).is_err());
    }

    #[test]
    fn a_decoded_blob_must_match_its_key() {
        let a = text(4000);
        let b = text(4001)[1..].to_vec();
        let bytes = crafted(|cw| {
            let mut payload = Vec::new();
            let info = codec::encode(
                Plan::Zstd {
                    level: 3,
                    long_distance: false,
                },
                &CodecSettings::default(),
                b.len() as u64,
                &mut Cursor::new(&b),
                &mut payload,
            )
            .expect("encode");
            let key = Digest::of(HashAlgorithm::Sha2_256, &a);
            cw.write_blob(key.clone(), info, a.len() as u64, &mut Cursor::new(payload))
                .expect("blob");
            file(
                cw,
                "a",
                Content {
                    original_digest: key.clone(),
                    original_size: a.len() as u64,
                    prep: vec![],
                    parts: vec![key],
                    restored_digest: None,
                },
            );
        });
        let err = extract(&bytes, "a").expect_err("mismatch").to_string();
        assert!(err.contains("a decoded blob"), "{err}");
    }

    #[test]
    fn a_blob_with_an_unknown_codec_is_refused_before_decoding() {
        let bytes = crafted(|cw| {
            let key = Digest::of(HashAlgorithm::Sha2_256, b"zz");
            let info = CodecInfo {
                codec: Codec::OpenZl,
                implementation: "openzl 0.2.0; openzl-sys 0.3.0".into(),
                params: None,
            };
            cw.write_blob(key.clone(), info, 2, &mut Cursor::new(b"??"))
                .expect("blob");
            file(
                cw,
                "z",
                Content {
                    original_digest: key.clone(),
                    original_size: 2,
                    prep: vec![],
                    parts: vec![key],
                    restored_digest: None,
                },
            );
        });
        assert!(matches!(
            extract(&bytes, "z").expect_err("openzl"),
            Error::Unsupported(_)
        ));
    }

    #[test]
    fn a_found_file_is_counted_and_reported() {
        let data = text(2000);
        let (_, report) = write(Options::default(), &[("a", &data), ("b", &data)]);
        assert_eq!(report.found(), 1);
        assert_eq!(report.files[1].outcome, Outcome::Found);
        let Outcome::Written { candidates, .. } = &report.files[0].outcome else {
            panic!("a was written");
        };
        assert_eq!(candidates.len(), 4);
    }
}
