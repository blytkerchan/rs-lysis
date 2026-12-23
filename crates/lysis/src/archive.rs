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
use crate::format::{ArchiveHeader, Codec, Content, Digest, FileEntry, VERSION_V1};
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
    info: crate::format::CodecInfo,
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
            opts,
            report: Report::default(),
            written: Vec::new(),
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
            opts,
            report: Report::default(),
            written: Vec::new(),
        })
    }

    /// Add the file at `source` under `path`. The file is read once to hash
    /// it and once per candidate.
    ///
    /// # Errors
    /// If the path is unsafe, the file can't be read or changes while it is
    /// read, or writing fails.
    pub fn add_file(&mut self, path: &str, source: &Path, meta: FileMeta) -> Result<()> {
        self.add(path, &|| Ok(File::open(source)?), meta)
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
        self.add(path, &|| Ok(spool.reopen()?), meta)
    }

    fn add(&mut self, path: &str, open: &Opener<'_>, meta: FileMeta) -> Result<()> {
        crate::container::check_path(path).map_err(|e| Error::Usage(e.to_string()))?;
        let hash = self.opts.hash;
        let (digest, size) = hash_reader(hash, &mut open()?)?;
        let outcome = if self.inner.has_content(&digest) {
            Outcome::Found
        } else {
            self.write_content(&digest, size, open)?
        };
        let modified = meta
            .modified
            .map(|t| {
                GeneralizedTime::from_system_time(t)
                    .map_err(|e| Error::Usage(format!("the modification time of {path:?}: {e}")))
            })
            .transpose()?;
        self.inner.add_file(FileEntry {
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

    fn write_content(&mut self, digest: &Digest, size: u64, open: &Opener<'_>) -> Result<Outcome> {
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
                    .map(|h| {
                        h.join().unwrap_or_else(|_| {
                            Err(Error::Io(io::Error::other("a codec thread panicked")))
                        })
                    })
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
        let mut fallbacks = Vec::new();
        let mut chosen = None;
        for i in codec::rank(&sizes, self.opts.experimental_margin) {
            match self.round_trip(&mut encoded[i], digest, size) {
                Ok(()) => {
                    chosen = Some(i);
                    break;
                }
                Err(e) => fallbacks.push((sizes[i].codec, e.to_string())),
            }
        }
        // Stored decodes to its source by construction, so a stored
        // candidate always passes unless the source changed.
        let i = chosen.ok_or_else(|| {
            Error::Io(io::Error::other(
                "no candidate restored the file; it may have changed while it was read",
            ))
        })?;
        let winner = encoded.swap_remove(i);
        let parts = if size == 0 {
            Vec::new()
        } else {
            if !self.inner.has_blob(digest) {
                let mut payload = match winner.file {
                    Some(f) => f,
                    None => open()?,
                };
                payload.seek(SeekFrom::Start(0))?;
                self.inner
                    .write_blob(digest.clone(), winner.info.clone(), size, &mut payload)?;
            }
            vec![digest.clone()]
        };
        self.inner.add_content(Content {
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

    /// Decode a candidate and check it gives back the original.
    fn round_trip(&self, e: &mut Encoded, digest: &Digest, size: u64) -> Result<()> {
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

    /// Write the manifest and the trailer, then read back every content
    /// written in this run the way extract does.
    ///
    /// # Errors
    /// If writing fails, or a content doesn't read back.
    pub fn finish(self) -> Result<(F, Report)> {
        let Self {
            inner,
            mut report,
            written,
            ..
        } = self;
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

    /// The content a file entry names.
    ///
    /// # Panics
    /// Never for an entry of this archive: opening checked that every file
    /// names a listed content.
    #[must_use]
    pub fn content(&self, entry: &FileEntry) -> &Content {
        self.content_of(&entry.content)
            .expect("opening checked every file's content")
    }

    fn content_of(&self, digest: &Digest) -> Option<&Content> {
        let key = digest.der_key();
        let contents = &self.inner.manifest().contents;
        contents
            .binary_search_by(|c| c.original_digest.der_key().cmp(&key))
            .ok()
            .map(|i| &contents[i])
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
        self.restore(&entry, out)
    }

    fn check_content(&mut self, digest: &Digest) -> Result<u64> {
        self.restore(digest, &mut io::sink())
    }

    fn restore(&mut self, digest: &Digest, out: &mut dyn Write) -> Result<u64> {
        let content = self
            .content_of(digest)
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
            let mut decoded = self.decode_part(part)?;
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
    fn decode_part(&mut self, key: &Digest) -> Result<File> {
        let info = self.inner.blob_info(key)?;
        codec::check_decodable(&info.codec, &self.limits)?;
        let mut payload = tempfile::tempfile()?;
        self.inner.read_payload(key, &mut payload)?;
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
                &self.limits,
            )?;
        }
        if check.hasher.finalize() != key.bytes() {
            return Err(Error::DigestMismatch("a decoded blob".into()));
        }
        decoded.seek(SeekFrom::Start(0))?;
        Ok(decoded)
    }

    /// Check the whole archive: the chain of manifests, then every content
    /// read back the way extract reads it.
    ///
    /// # Errors
    /// The first problem found.
    pub fn verify(&mut self) -> Result<VerifyReport> {
        let manifests = self.inner.check_chain()?.len();
        let digests: Vec<Digest> = self
            .inner
            .manifest()
            .contents
            .iter()
            .map(|c| c.original_digest.clone())
            .collect();
        let mut bytes = 0;
        for d in &digests {
            bytes += self.check_content(d)?;
        }
        Ok(VerifyReport {
            manifests,
            contents: digests.len(),
            bytes,
        })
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
