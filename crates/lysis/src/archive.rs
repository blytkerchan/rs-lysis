//! Writing and reading archives of files: each new content is compressed
//! with every allowed codec, the winner is checked by decoding it and kept,
//! and a content the archive already holds is not compressed again.
//!
//! This is the API the `lysis` command and embedders use; [`crate::container`]
//! below it only knows records.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use der::asn1::GeneralizedTime;

use crate::chunk::{self, Cut};
pub use crate::chunk::{ChunkSizes, Chunking};
use crate::codec::{self, CandidateSize, CodecSettings, Plan};
use crate::container::{BlobInfo, ContainerReader, ContainerWriter, PayloadReader};
use crate::crypt::Decryption;
pub use crate::crypt::Encryption;
use crate::error::{Error, Result, format_err};
use crate::format::{
    ArchiveHeader, ChunkingParams, Codec, CodecInfo, Content, Digest, EntryMetadata, FileEntry,
    FolderEntry, LinkEntry, Manifest, PrepStep, Principal, StepId, Time, TransformUse, VERSION_V1,
};
use crate::hash::{Digester, HashAlgorithm, Hasher};
use crate::limits::{self, ReaderLimits};
use crate::steps::{self, Role};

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
    /// Where temporary files go: the source of a file added from a reader,
    /// and each candidate's output, so about the file's size times the
    /// number of candidates at once. `None` means the system's temp folder.
    pub temp_dir: Option<PathBuf>,
    /// The most a prep step is given or may give back: a file larger than
    /// this isn't offered to one. At most the reader's default
    /// `max-plugin-stream`, so a default reader can read what is written.
    pub max_plugin_stream: u64,
    /// The most links a link may go through on the way to its target: a
    /// link that goes through more is refused, or dropped by
    /// [`ArchiveWriter::drop_bad_links`]. At most the reader's default
    /// `max-link-hops`, so a default reader can open what is written.
    pub max_link_hops: u64,
    /// The largest extended attribute value, or security descriptor, an
    /// entry records; a larger one is left out and counted. At most the
    /// reader's default `max-xattr-size`.
    pub max_xattr_size: u64,
    /// The most extended attributes an entry records; the rest are left
    /// out and counted. At most the reader's default `max-xattrs`.
    pub max_xattrs: u64,
    /// The most alternate data streams an entry records; the rest are
    /// left out and counted. At most the reader's default `max-streams`.
    pub max_streams: u64,
    /// Whether streams are cut into content-defined chunks, and how:
    /// `None` is the default sizes, [`ChunkSizes::default`]. An encrypted
    /// archive isn't cut yet.
    pub chunking: Option<Chunking>,
    /// Encrypt a new archive with these passwords. Every blob and the
    /// manifest are then sealed, and content digests are keyed. `None`
    /// writes a plain archive.
    pub encryption: Option<Encryption>,
    /// Which of each entry's times, owners, mode and Windows attributes
    /// are recorded: `record-metadata`.
    pub record: Record,
    /// Whether files that collect found to be one file on disk are
    /// recorded as one link group: `hard-links`, on by default.
    pub hard_links: bool,
    /// Record a mark of the web as a plain mark of its zone, with no
    /// download addresses: `mark-addresses: drop`. Off by default.
    pub drop_mark_addresses: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            hash: HashAlgorithm::default(),
            exclude_codecs: Vec::new(),
            experimental_margin: 10,
            codec_settings: CodecSettings::default(),
            jobs: std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
            temp_dir: None,
            max_plugin_stream: limits::MAX_PLUGIN_STREAM.default,
            max_link_hops: limits::MAX_LINK_HOPS.default,
            max_xattr_size: limits::MAX_XATTR_SIZE.default,
            max_xattrs: limits::MAX_XATTRS.default,
            max_streams: limits::MAX_STREAMS.default,
            chunking: None,
            encryption: None,
            record: Record::default(),
            hard_links: true,
            drop_mark_addresses: false,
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
        let spec = limits::MAX_PLUGIN_STREAM;
        if !(spec.floor..=spec.default).contains(&self.max_plugin_stream) {
            return Err(Error::Usage(
                "max-plugin-stream must be 1 KiB to the reader's default of 1 GiB".into(),
            ));
        }
        let spec = limits::MAX_LINK_HOPS;
        if !(spec.floor..=spec.default).contains(&self.max_link_hops) {
            return Err(Error::Usage(format!(
                "max-link-hops must be {} to the reader's default of {}",
                spec.floor, spec.default
            )));
        }
        for (spec, value) in [
            (limits::MAX_XATTR_SIZE, self.max_xattr_size),
            (limits::MAX_XATTRS, self.max_xattrs),
            (limits::MAX_STREAMS, self.max_streams),
        ] {
            if !(spec.floor..=spec.default).contains(&value) {
                return Err(Error::Usage(format!(
                    "{} must be {} to the reader's default of {}",
                    spec.name, spec.floor, spec.default
                )));
            }
        }
        if let Some(Chunking::On(sizes)) = &self.chunking {
            sizes.check()?;
        }
        if let Some(e) = &self.encryption {
            e.check()?;
        }
        self.codec_settings.check(&ReaderLimits::default())
    }

    /// The chunk sizes this writer cuts with, or `None` when chunking is
    /// off.
    #[must_use]
    pub fn chunk_sizes(&self) -> Option<ChunkSizes> {
        match self.chunking {
            None => Some(ChunkSizes::default()),
            Some(Chunking::Off) => None,
            Some(Chunking::On(s)) => Some(s),
        }
    }
}

/// A temp file, unnamed where the platform allows it, in `dir` or the
/// system's temp folder.
fn temp_file(dir: Option<&Path>) -> io::Result<File> {
    match dir {
        Some(d) => tempfile::tempfile_in(d),
        None => tempfile::tempfile(),
    }
}

/// What is recorded about a file, an empty folder or a link, when given:
/// its times, its mode, its owner and group, and Windows' attributes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileMeta {
    /// Modification time.
    pub modified: Option<std::time::SystemTime>,
    /// The POSIX mode's low 12 bits: permissions, set-id and sticky.
    pub mode: Option<u32>,
    /// Last access time.
    pub accessed: Option<std::time::SystemTime>,
    /// Creation (birth) time.
    pub created: Option<std::time::SystemTime>,
    /// Last status change time.
    pub changed: Option<std::time::SystemTime>,
    /// The owner: its id, its name, or both.
    pub owner: Option<Principal>,
    /// The group: its id, its name, or both.
    pub group: Option<Principal>,
    /// Windows' file attributes that a program can set.
    pub win_attributes: Option<u32>,
    /// Extended attributes, as names and values, in any order. A name
    /// that isn't UTF-8 is left out when recorded.
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    /// A Windows security descriptor, self-relative.
    pub win_security: Option<Vec<u8>>,
    /// Why some of the extended attributes couldn't be read, if that
    /// happened: counted in the run's note.
    pub xattrs_unread: Option<String>,
    /// Why the security descriptor couldn't be read, if that happened:
    /// counted in the run's note.
    pub security_unread: Option<String>,
    /// The device and inode of the file this was read from, on Unix:
    /// [`ArchiveWriter::add_file`] refuses content from any other, so the
    /// mode, owner and attributes recorded are those of the file whose
    /// content is stored.
    pub identity: Option<(u64, u64)>,
    /// The same number for every name of one file on disk that collect
    /// found, when there are two or more: the writer records them as one
    /// link group.
    pub hard_link: Option<u64>,
    /// The names of the alternate data streams collect found, on Windows:
    /// the writer reads each through the file's own handle.
    pub streams: Vec<String>,
    /// Why the streams couldn't be listed, if that happened: counted in
    /// the run's note.
    pub streams_unread: Option<String>,
}

/// The longest owner or group name recorded, in octets.
pub const MAX_PRINCIPAL_NAME: usize = 256;

/// `meta`'s modification time and the rest of it, as an entry at `path`
/// records them. A time other than the modification time, or an owner or
/// group name, that the format can't hold is left out and counted in
/// `report`'s `left_out`, so one odd file doesn't stop a run.
///
/// # Errors
/// [`Error::Usage`] when the modification time is before 1970 or past the
/// year 9999.
pub fn recorded(
    path: &str,
    meta: &FileMeta,
    opts: &Options,
    report: &mut Report,
) -> Result<(Option<Time>, Option<EntryMetadata>)> {
    let modified = meta
        .modified
        .map(Time::from_system_time)
        .transpose()
        .map_err(|e| Error::Usage(format!("the modification time of {path:?}: {e}")))?;
    let mut time = |t: Option<std::time::SystemTime>, what: &str| {
        t.and_then(|t| match Time::from_system_time(t) {
            Ok(t) => Some(t),
            Err(_) => {
                report.left_out(format!(
                    "the {what} time of {path:?}, which is before 1970 or past 9999"
                ));
                None
            }
        })
    };
    let accessed = time(meta.accessed, "access");
    let created = time(meta.created, "creation");
    let changed = time(meta.changed, "change");
    let rest = EntryMetadata {
        accessed,
        created,
        changed,
        owner: principal(path, meta.owner.as_ref(), report),
        group: principal(path, meta.group.as_ref(), report),
        win_attributes: meta
            .win_attributes
            .map(|a| a & crate::files::WIN_ATTRIBUTES)
            .filter(|a| *a != 0),
        xattrs: xattrs(path, &meta.xattrs, opts, report),
        win_security: win_security(path, meta.win_security.as_deref(), opts, report),
        streams: None,
    };
    if let Some(why) = &meta.xattrs_unread {
        report.left_out(format!("extended attributes of {path:?}: {why}"));
    }
    if let Some(why) = &meta.security_unread {
        report.left_out(format!("the security descriptor of {path:?}: {why}"));
    }
    if let Some(why) = &meta.streams_unread {
        report.left_out(format!("the alternate data streams of {path:?}: {why}"));
    }
    let rest = (rest != EntryMetadata::default()).then_some(rest);
    Ok((modified, rest))
}

/// `list` as it can be recorded, sorted by name: an attribute a default
/// reader would refuse (a bad name, a value past `max-xattr-size`) is left
/// out and counted in `report`, and so is any past `max-xattrs`.
fn xattrs(
    path: &str,
    list: &[(Vec<u8>, Vec<u8>)],
    opts: &Options,
    report: &mut Report,
) -> Option<Vec<crate::format::ExtendedAttribute>> {
    let max_size = opts.max_xattr_size;
    let max_count = usize::try_from(opts.max_xattrs).unwrap_or(usize::MAX);
    let mut kept: Vec<crate::format::ExtendedAttribute> = Vec::new();
    for (raw, value) in list {
        let Ok(name) = std::str::from_utf8(raw) else {
            let shown = String::from_utf8_lossy(raw);
            report.left_out(format!(
                "the extended attribute {shown:?} of {path:?}: its name isn't UTF-8"
            ));
            continue;
        };
        let why = crate::container::xattr_name_problem(name).or_else(|| {
            (value.len() as u64 > max_size).then(|| format!("its value is past {max_size} octets"))
        });
        if let Some(why) = why {
            report.left_out(format!(
                "the extended attribute {name:?} of {path:?}: {why}"
            ));
            continue;
        }
        let Ok(value) = der::asn1::OctetString::new(value.clone()) else {
            report.left_out(format!("the extended attribute {name:?} of {path:?}"));
            continue;
        };
        kept.push(crate::format::ExtendedAttribute {
            name: name.to_owned(),
            value,
        });
    }
    kept.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    kept.dedup_by(|a, b| a.name == b.name);
    for x in kept.drain(kept.len().min(max_count)..) {
        report.left_out(format!(
            "the extended attribute {:?} of {path:?}: it is past {max_count} attributes",
            x.name
        ));
    }
    (!kept.is_empty()).then_some(kept)
}

/// `sd` as it can be recorded: one a reader would refuse, or past
/// `max-xattr-size`, is left out and counted in `report`.
fn win_security(
    path: &str,
    sd: Option<&[u8]>,
    opts: &Options,
    report: &mut Report,
) -> Option<der::asn1::OctetString> {
    let sd = sd?;
    let max = opts.max_xattr_size;
    let why = crate::winsd::problem(sd)
        .map(str::to_owned)
        .or_else(|| (sd.len() as u64 > max).then(|| format!("it is past {max} octets")));
    if let Some(why) = why {
        report.left_out(format!("the security descriptor of {path:?}: {why}"));
        return None;
    }
    der::asn1::OctetString::new(sd.to_vec()).ok()
}

/// `p` as it can be recorded: a name a reader would refuse is left out
/// and counted in `report`, and an id past `u32::MAX - 1` too, since no
/// system that lysis runs on gives out such an id.
fn principal(path: &str, p: Option<&Principal>, report: &mut Report) -> Option<Principal> {
    let p = p?;
    let id = p.id.filter(|id| *id < u64::from(u32::MAX));
    let name = p.name.clone().filter(|n| {
        let probe = Principal {
            id: None,
            name: Some(n.clone()),
        };
        match crate::container::principal_problem(&probe) {
            Some(why) => {
                report.left_out(format!("{path:?}: {why}"));
                false
            }
            None => true,
        }
    });
    (id.is_some() || name.is_some()).then_some(Principal { id, name })
}

/// Which of an entry's metadata a writer records: `record-metadata`. Each
/// is on by default.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Record {
    /// The modification, access, creation and change times.
    pub times: bool,
    /// The owner's and group's ids.
    pub owner: bool,
    /// The owner's and group's names.
    pub names: bool,
    /// The mode: permission, set-id and sticky bits.
    pub mode: bool,
    /// Windows' read-only, hidden, system and archive attributes.
    pub win_attributes: bool,
    /// Extended attributes, POSIX ACLs among them.
    pub xattrs: bool,
    /// Windows' security descriptor: owner, group and access list.
    pub win_security: bool,
    /// Alternate data streams (NTFS, ReFS).
    pub streams: bool,
}

/// A way to reach one of [`Record`]'s settings.
type RecordField = fn(&mut Record) -> &mut bool;

impl Default for Record {
    fn default() -> Self {
        Self {
            times: true,
            owner: true,
            names: true,
            mode: true,
            win_attributes: true,
            xattrs: true,
            win_security: true,
            streams: true,
        }
    }
}

impl Record {
    /// Each setting's name, in order, with a way to reach it.
    const NAMES: [(&'static str, RecordField); 8] = [
        ("times", |r| &mut r.times),
        ("owner", |r| &mut r.owner),
        ("names", |r| &mut r.names),
        ("mode", |r| &mut r.mode),
        ("win-attributes", |r| &mut r.win_attributes),
        ("xattrs", |r| &mut r.xattrs),
        ("win-security", |r| &mut r.win_security),
        ("streams", |r| &mut r.streams),
    ];

    /// The names of what is recorded, in order, as in the config file.
    #[must_use]
    pub fn names(self) -> Vec<&'static str> {
        let mut copy = self;
        Self::NAMES
            .iter()
            .filter(|(_, field)| *field(&mut copy))
            .map(|(name, _)| *name)
            .collect()
    }

    /// `meta` with what isn't recorded taken out.
    #[must_use]
    pub fn keep(self, meta: FileMeta) -> FileMeta {
        let time = |t| if self.times { t } else { None };
        let principal = |p: Option<Principal>| {
            p.map(|p| Principal {
                id: p.id.filter(|_| self.owner),
                name: p.name.filter(|_| self.names),
            })
            .filter(|p| p.id.is_some() || p.name.is_some())
        };
        FileMeta {
            modified: time(meta.modified),
            mode: meta.mode.filter(|_| self.mode),
            accessed: time(meta.accessed),
            created: time(meta.created),
            changed: time(meta.changed),
            owner: principal(meta.owner),
            group: principal(meta.group),
            win_attributes: meta.win_attributes.filter(|_| self.win_attributes),
            xattrs: if self.xattrs { meta.xattrs } else { Vec::new() },
            win_security: meta.win_security.filter(|_| self.win_security),
            xattrs_unread: meta.xattrs_unread.filter(|_| self.xattrs),
            security_unread: meta.security_unread.filter(|_| self.win_security),
            identity: meta.identity,
            hard_link: meta.hard_link,
            streams: if self.streams {
                meta.streams
            } else {
                Vec::new()
            },
            streams_unread: meta.streams_unread.filter(|_| self.streams),
        }
    }
}

impl std::str::FromStr for Record {
    type Err = String;

    /// A list such as `times,mode`: what it names is recorded, nothing
    /// else. `none` records nothing.
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let mut r = Self {
            times: false,
            owner: false,
            names: false,
            mode: false,
            win_attributes: false,
            xattrs: false,
            win_security: false,
            streams: false,
        };
        for word in s.split(',').map(str::trim).filter(|w| *w != "none") {
            let (_, field) = Self::NAMES
                .iter()
                .find(|(name, _)| *name == word)
                .ok_or_else(|| {
                    format!(
                        "{word:?} isn't times, owner, names, mode, win-attributes, xattrs, win-security, streams or none"
                    )
                })?;
            *field(&mut r) = true;
        }
        Ok(r)
    }
}

/// What happened to one file added in this run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The archive already held this content; only the path was added.
    Found,
    /// Another name of a file added before it, in the same link group:
    /// only the path was added, and the file wasn't read again.
    HardLink,
    /// The archive already held a blob with these bytes (and no content for
    /// it yet); the content was added and points at that blob, nothing was
    /// compressed.
    BlobFound {
        /// Why the blob wasn't read back when the archive was finished: a
        /// plugin codec made it, and no plugin here can undo it. A reader
        /// still checks its bytes against the key, which is the file's
        /// digest (Ronald, 2026-12-25: "we're fine trusting the hash").
        not_read_back: Option<String>,
    },
    /// The content was compressed and written.
    Written {
        /// The codec that won.
        codec: Codec,
        /// The payload's size.
        payload_size: u64,
        /// Every candidate that encoded, with its size.
        candidates: Vec<CandidateSize>,
        /// Candidates that failed to encode, or won on size but failed their
        /// round-trip check, with the reason. Each one means a codec bug or
        /// a resource problem (memory, temp space). A prepped candidate's
        /// reason starts with "prepped".
        fallbacks: Vec<(Codec, String)>,
        /// What a prep step made of the file, when one took it.
        prep: Option<PrepReport>,
        /// How the written stream was cut, when it was: `payload_size` is
        /// then what the new chunks' payloads add up to.
        chunks: Option<ChunkReport>,
    },
    /// Every chunk of the file was already in the archive: the content was
    /// added and lists them, and nothing was raced, prepped or compressed.
    ChunksFound {
        /// How many chunks the file was cut into.
        chunks: usize,
        /// Why the content wasn't read back, as for `BlobFound`.
        not_read_back: Option<String>,
    },
}

/// How a written stream was cut into chunks.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ChunkReport {
    /// How many chunks it was cut into.
    pub count: usize,
    /// Chunks written in this run for it.
    pub new: usize,
    /// Chunks already in the archive, or written earlier for it.
    pub reused: usize,
    /// Why the content wasn't read back, as for `Outcome::BlobFound`: a
    /// reused chunk was made by a plugin codec no plugin here can undo.
    pub not_read_back: Option<String>,
}

/// What a prep step made of one file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrepReport {
    /// The step that took it, when the plugins could say.
    pub step: Option<TransformUse>,
    /// What came of it.
    pub outcome: PrepOutcome,
}

/// What came of prepping one file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrepOutcome {
    /// A prepped candidate won: the file is kept prepped.
    Won {
        /// The prepped stream's size.
        prepped_size: u64,
        /// The candidates on the prepped stream, each with its payload's
        /// size plus its params', as they were ranked.
        candidates: Vec<CandidateSize>,
    },
    /// A candidate on the file itself won.
    Lost {
        /// The prepped stream's size.
        prepped_size: u64,
        /// The candidates on the prepped stream, as for `Won`.
        candidates: Vec<CandidateSize>,
    },
    /// The prepped stream wasn't raced, and why.
    NotUsed(String),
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
    /// On an append, how this run's chunk sizes compare with the ones the
    /// archive records; `None` when they are the same or it records none.
    pub chunk_sizes: Option<ChunkSizesUsed>,
    /// Files stored as one part because cutting them would take more
    /// chunks than the archive can still list.
    pub stored_whole: Vec<String>,
    /// How many times and owner names were left out because the format
    /// can't hold them (a time before 1970, a name longer than 256
    /// octets), and why the first one was.
    pub left_out: (usize, Option<String>),
}

impl Report {
    /// Count a time or name left out, keeping the first reason.
    fn left_out(&mut self, why: String) {
        self.left_out.0 += 1;
        self.left_out.1.get_or_insert(why);
    }
}

/// How an append's chunk sizes compare with the ones the archive records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChunkSizesUsed {
    /// The options left chunking unset, so the append cuts with the sizes
    /// the archive records.
    Adopted(ChunkSizes),
    /// The append cuts with other sizes (`now`), or not at all (`None`), so
    /// its new chunks won't line up with the archive's. The sizes it cuts
    /// with are recorded once it cuts a stream.
    Changed {
        /// What the archive records.
        recorded: ChunkingParams,
        /// The sizes this append cuts with.
        now: Option<ChunkSizes>,
    },
}

/// About how many manifest octets a blob's index entry, or one part a
/// content lists, takes with digests of `hash`: an upper estimate (twice the
/// digest; measured at about 53 octets with 32-octet digests and 85 with
/// 64-octet ones).
fn manifest_octets_per_entry(hash: HashAlgorithm) -> u64 {
    2 * hash.output_len() as u64
}

/// How many more chunks a stream may be cut into, when the manifest already
/// holds `entries` blobs and parts with digests of `hash`: each chunk may
/// add both a blob and a part, and the blobs must stay within the default
/// `max-records` and the blobs and parts within the default `max-manifest`.
/// File entries aren't counted, so an archive of very many small files can
/// still reach `max-manifest` on its own.
fn chunk_budget(hash: HashAlgorithm, entries: u64) -> u64 {
    crate::limits::MAX_RECORDS
        .default
        .min(crate::limits::MAX_MANIFEST.default / manifest_octets_per_entry(hash))
        .saturating_sub(entries)
        / 2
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

/// Why [`ArchiveWriter::finish`] failed, with the file when the failure
/// came after the new records were written, so the caller can cut it back
/// to `start` (where this run's records begin) or keep it for a look.
#[derive(Debug)]
pub struct FinishError<F> {
    /// What went wrong.
    pub error: Error,
    /// The file, when it is still at hand.
    pub file: Option<F>,
    /// The offset where this run's records begin: 0 for a new archive, the
    /// old length for an append.
    pub start: u64,
}

impl<F> std::fmt::Display for FinishError<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl<F: std::fmt::Debug> std::error::Error for FinishError<F> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// What a new archive is read back with: every password and key has a
/// slot in it, so one is enough, and a key goes first since it costs no
/// Argon2id.
/// An append given how to open the archive takes no encryption options;
/// out of the generic writer, so it is one function for every file type.
fn check_decrypting_options(opts: &Options) -> Result<()> {
    if opts.encryption.is_some() {
        return Err(Error::Usage(
            "an append that is given how to open the archive takes no encryption options".into(),
        ));
    }
    opts.check()
}

fn new_archive_read_back(encryption: Option<&Encryption>) -> Decryption {
    encryption.map_or_else(Decryption::default, |e| {
        let mut d = e.decryption();
        if d.keys.is_empty() {
            d.passwords.truncate(1);
        } else {
            d.keys.truncate(1);
            d.passwords.clear();
        }
        d
    })
}

/// Writes a new archive, or appends to one.
#[derive(Debug)]
pub struct ArchiveWriter<F: Read + Write + Seek> {
    inner: ContainerWriter<F>,
    core: WriterCore,
    start: u64,
    /// What `finish` reads the archive back with.
    read_back: Decryption,
}

/// What the writer's logic needs from the container writer. The logic takes
/// it as a trait object, so it is compiled once for every stream type.
trait Sink {
    fn has_content(&self, d: &Digest) -> bool;
    fn has_blob(&self, d: &Digest) -> bool;
    fn check_reuse(&mut self, d: &Digest, content: bool) -> Result<()>;
    fn step_index(&mut self, step: &TransformUse) -> Result<u64>;
    fn blob_plugin_codec(&mut self, key: &Digest) -> Result<Option<TransformUse>>;
    fn write_blob(
        &mut self,
        key: Digest,
        info: CodecInfo,
        size: u64,
        p: &mut dyn ReadSeek,
    ) -> Result<u64>;
    fn add_content(&mut self, c: Content) -> Result<()>;
    fn add_file(&mut self, f: FileEntry) -> Result<()>;
    /// The first link group number this run may give: one more than any
    /// the archive uses.
    fn next_link_group(&self) -> Result<u64>;
    /// The link group of the file at `path`, when it has one.
    fn link_group_of(&self, path: &str) -> Option<u64>;
    /// Every link group the archive holds, with its paths, sorted.
    fn link_groups(&self) -> BTreeMap<u64, Vec<String>>;
    fn set_chunking(&mut self, p: ChunkingParams);
    fn entries(&self) -> u64;
    /// The keyed digester of an encrypted archive; `None` for a plain one.
    fn keyed(&self) -> Option<Digester>;
    /// The gear tables its streams are cut with.
    fn gear(&self) -> Result<chunk::Gear>;
}

/// A payload source, as a trait object.
trait ReadSeek: Read + Seek {}
impl<T: Read + Seek + ?Sized> ReadSeek for T {}

impl<W: Read + Write + Seek> Sink for ContainerWriter<W> {
    fn has_content(&self, d: &Digest) -> bool {
        Self::has_content(self, d)
    }
    fn keyed(&self) -> Option<Digester> {
        self.is_encrypted().then(|| self.digester())
    }
    fn next_link_group(&self) -> Result<u64> {
        Self::next_link_group(self)
    }
    fn link_group_of(&self, path: &str) -> Option<u64> {
        Self::link_group_of(self, path)
    }
    fn link_groups(&self) -> BTreeMap<u64, Vec<String>> {
        Self::link_groups(self)
    }
    fn gear(&self) -> Result<chunk::Gear> {
        Self::gear(self)
    }
    fn check_reuse(&mut self, d: &Digest, content: bool) -> Result<()> {
        Self::check_reuse(self, d, content)
    }
    fn step_index(&mut self, step: &TransformUse) -> Result<u64> {
        Self::step_index(self, step)
    }
    fn blob_plugin_codec(&mut self, key: &Digest) -> Result<Option<TransformUse>> {
        Self::blob_plugin_codec(self, key)
    }
    fn has_blob(&self, d: &Digest) -> bool {
        Self::has_blob(self, d)
    }
    fn write_blob(
        &mut self,
        key: Digest,
        info: CodecInfo,
        size: u64,
        mut p: &mut dyn ReadSeek,
    ) -> Result<u64> {
        Self::write_blob(self, key, info, size, &mut p)
    }
    fn add_content(&mut self, c: Content) -> Result<()> {
        Self::add_content(self, c)
    }
    fn add_file(&mut self, f: FileEntry) -> Result<()> {
        Self::add_file(self, f)
    }
    fn set_chunking(&mut self, p: ChunkingParams) {
        Self::set_chunking(self, Some(p));
    }
    fn entries(&self) -> u64 {
        Self::entries(self)
    }
}

/// A temporary file, in `dir` or the system's, holding `bytes`.
fn spool_bytes(dir: Option<&Path>, bytes: &[u8]) -> Result<tempfile::NamedTempFile> {
    let mut f = match dir {
        Some(d) => tempfile::NamedTempFile::new_in(d)?,
        None => tempfile::NamedTempFile::new()?,
    };
    f.write_all(bytes)?;
    f.flush()?;
    Ok(f)
}

/// [`ArchiveWriter::add_file`], for any sink.
fn add_file_at(
    core: &mut WriterCore,
    sink: &mut dyn Sink,
    path: &str,
    source: &Path,
    meta: FileMeta,
) -> Result<()> {
    let identity = meta.identity;
    let open = || open_checked(source, identity);
    if meta.streams.is_empty() || !core.opts.record.streams {
        return core.add(sink, path, &open, meta, &[]);
    }
    // Each stream is opened through the file's own handle, never by
    // path, so a file swapped in can't give another file's streams.
    let base = open()?;
    let names = meta.streams.clone();
    let openers: Vec<Box<Opener<'_>>> = names
        .iter()
        .map(|n| Box::new(|| crate::files::open_stream(&base, n)) as Box<Opener<'_>>)
        .collect();
    let streams: Vec<(String, &Opener<'_>)> = names
        .iter()
        .cloned()
        .zip(openers.iter().map(|o| &**o))
        .collect();
    core.add(sink, path, &open, meta, &streams)
}

/// The entry for the folder at `path`, read from `source`, with its
/// streams stored through `sink`.
fn folder_from(
    core: &mut WriterCore,
    sink: &mut dyn Sink,
    path: &str,
    source: &Path,
    meta: FileMeta,
) -> Result<FolderEntry> {
    let meta = core.opts.record.keep(meta);
    let names = meta.streams.clone();
    let mut entry = folder_entry(path, &meta, &core.opts, &mut core.report)?;
    if names.is_empty() {
        return Ok(entry);
    }
    match crate::files::open_folder_for_streams(source) {
        Err(e) => {
            // Gone or swapped since collect listed them: left out.
            core.report
                .left_out(format!("the alternate data streams of {path:?}: {e}"));
        }
        Ok(base) => {
            let openers: Vec<Box<Opener<'_>>> = names
                .iter()
                .map(|n| Box::new(|| crate::files::open_stream(&base, n)) as Box<Opener<'_>>)
                .collect();
            let streams: Vec<(String, &Opener<'_>)> = names
                .iter()
                .cloned()
                .zip(openers.iter().map(|o| &**o))
                .collect();
            entry.meta = core.with_streams(sink, path, entry.meta, &streams)?;
        }
    }
    Ok(entry)
}

/// [`ArchiveWriter::add_reader_with_streams`], for any sink.
fn add_reader_streams(
    core: &mut WriterCore,
    sink: &mut dyn Sink,
    path: &str,
    reader: &mut dyn Read,
    streams: &mut [(&str, &mut dyn Read)],
    meta: FileMeta,
) -> Result<()> {
    let spool = |r: &mut dyn Read| -> Result<tempfile::NamedTempFile> {
        let mut f = match &core.opts.temp_dir {
            Some(d) => tempfile::NamedTempFile::new_in(d)?,
            None => tempfile::NamedTempFile::new()?,
        };
        io::copy(r, &mut f)?;
        f.flush()?;
        Ok(f)
    };
    let main = spool(reader)?;
    let spooled = streams
        .iter_mut()
        .map(|(n, r)| Ok(((*n).to_owned(), spool(&mut **r)?)))
        .collect::<Result<Vec<_>>>()?;
    let openers: Vec<Box<Opener<'_>>> = spooled
        .iter()
        .map(|(_, f)| Box::new(|| Ok(f.reopen()?)) as Box<Opener<'_>>)
        .collect();
    let list: Vec<(String, &Opener<'_>)> = spooled
        .iter()
        .map(|(n, _)| n.clone())
        .zip(openers.iter().map(|o| &**o))
        .collect();
    core.add(sink, path, &|| Ok(main.reopen()?), meta, &list)
}

/// For each hard link key among `files`, every path of it, sorted.
fn link_names(files: &[crate::files::SourceFile]) -> BTreeMap<u64, Vec<String>> {
    let mut names: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for f in files {
        if let Some(k) = f.meta.hard_link {
            names.entry(k).or_default().push(f.archive_path.clone());
        }
    }
    for v in names.values_mut() {
        v.sort();
    }
    names
}

/// The writer's state and logic, apart from the stream.
struct WriterCore {
    opts: Options,
    report: Report,
    written: Vec<Digest>,
    plugins: Option<Box<dyn PrepPlugins>>,
    /// How content and blob digests are made: keyed in an encrypted
    /// archive, with `opts.hash` otherwise.
    digester: Digester,
    /// The gear tables streams are cut with: the epoch's own in an
    /// encrypted archive.
    gear: chunk::Gear,
    /// For each hard link key collect gave, the entry of its first name,
    /// with the link group it became: every later name is that entry,
    /// under its own path.
    groups: BTreeMap<u64, FileEntry>,
    /// The next link group number to give, once one is.
    next_group: Option<u64>,
    /// For each hard link key, every path collect found for it, sorted:
    /// a group the archive already holds with just these paths keeps its
    /// number.
    link_names: BTreeMap<u64, Vec<String>>,
    /// The archive's own link groups and their paths, read once, when a
    /// new group first needs them.
    archive_groups: Option<BTreeMap<u64, Vec<String>>>,
}

impl std::fmt::Debug for WriterCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriterCore")
            .field("opts", &self.opts)
            .field("report", &self.report)
            .field("written", &self.written)
            .field("plugins", &self.plugins.is_some())
            .finish()
    }
}

/// A writer that hashes and counts what goes through it.
struct HashWriter {
    hasher: Hasher,
    len: u64,
}

impl HashWriter {
    fn new(d: &Digester) -> Self {
        Self {
            hasher: d.hasher(),
            len: 0,
        }
    }
}

/// How to make or check `d`: with the archive's keyed digester, when it is
/// encrypted, or with the hash `d` names.
fn digester_for(d: &Digest, keyed: Option<&Digester>, what: &str) -> Result<Digester> {
    match keyed {
        Some(k) if d.algorithm == k.identifier() => Ok(k.clone()),
        Some(_) => format_err(format!("{what} must be keyed with its epoch's hash")),
        None => Ok(Digester::Plain(d.check_plain(what)?)),
    }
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

fn hash_reader(d: &Digester, r: &mut dyn Read) -> Result<(Digest, u64)> {
    let mut w = HashWriter::new(d);
    io::copy(r, &mut w)?;
    Ok((d.wrap(w.hasher.finalize()), w.len))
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
    temp_dir: Option<&Path>,
) -> Result<Encoded> {
    if plan == Plan::Stored {
        return Ok(Encoded {
            plan,
            codec: plan.codec(),
            info: codec::encode(plan, settings, size, &mut io::empty(), &mut io::sink())?,
            file: None,
            size,
        });
    }
    let mut src = open()?;
    let mut out = temp_file(temp_dir)?;
    let info = codec::encode(plan, settings, size, &mut src, &mut out)?;
    let len = out.stream_position()?;
    Ok(Encoded {
        plan,
        codec: plan.codec(),
        info,
        file: Some(out),
        size: len,
    })
}

/// One candidate's output, in a temp file (stored has none: it is the
/// source).
struct Encoded {
    plan: Plan,
    codec: Codec,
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
        let encryption = opts.encryption.clone();
        let header = ArchiveHeader {
            version: VERSION_V1,
            digest_algorithm: opts.hash,
            created: GeneralizedTime::from_system_time(std::time::SystemTime::now())
                .map_err(|e| Error::Usage(format!("the clock: {e}")))?,
            tool: Some(crate::version_line()),
        };
        let inner = match &encryption {
            Some(e) => ContainerWriter::create_encrypted(file, &header, e)?,
            None => ContainerWriter::create(file, &header)?,
        };
        let mut inner = inner;
        inner.set_max_link_hops(opts.max_link_hops);
        inner.set_manifest_zstd_level(opts.codec_settings.manifest_zstd_level);
        let core = WriterCore::new(opts, Sink::keyed(&inner), Sink::gear(&inner)?);
        let read_back = new_archive_read_back(encryption.as_ref());
        Ok(Self {
            inner,
            core,
            start: 0,
            read_back,
        })
    }

    /// Open an archive to add files to it. New content digests use
    /// `opts.hash`, which may differ from the header's. When `opts` leaves
    /// `chunking` unset, the append cuts with the sizes the archive records,
    /// so new chunks line up with old ones; sizes this version's chunker
    /// didn't record, or can't take, are passed over for the defaults. The
    /// report's `chunk_sizes` says which. With `opts.encryption`, the append
    /// opens the archive with those passwords, checking every slot against
    /// those limits first, and goes on in the archive's epoch: its slots,
    /// AEAD and segment size stay as they are, so the new passwords' Argon2id
    /// parameters, the AEAD and the segment size given are not used.
    ///
    /// # Errors
    /// If the options are out of range or the archive can't be read.
    pub fn append(file: F, opts: Options) -> Result<Self> {
        // Checked as given, passwords and keys included, before they become
        // what opens the archive.
        opts.check()?;
        // An append goes on in the archive's own epoch, whose slots any of
        // the passwords or keys may open, so it reads back with all of them.
        // Checked above, they are never empty, so a plain archive is refused.
        let dec = opts
            .encryption
            .as_ref()
            .map_or_else(Decryption::default, Encryption::decryption);
        Self::append_decrypting(
            file,
            Options {
                encryption: None,
                ..opts
            },
            dec,
        )
    }

    /// As [`Self::append`], opening the archive with `dec`'s passwords or
    /// keys, as a reader does: for an append that only has what opens the
    /// archive. A plain archive with a password or key given is refused.
    ///
    /// # Errors
    /// As [`Self::append`]; [`Error::Usage`] when `opts.encryption` is set,
    /// since `dec` says how the archive opens.
    pub fn append_decrypting(mut file: F, mut opts: Options, dec: Decryption) -> Result<Self> {
        check_decrypting_options(&opts)?;
        let start = file.seek(SeekFrom::End(0))?;
        let read_back = dec;
        let mut inner = ContainerWriter::append_decrypting(file, &read_back)?;
        inner.set_max_link_hops(opts.max_link_hops);
        inner.set_manifest_zstd_level(opts.codec_settings.manifest_zstd_level);
        let gear = Sink::gear(&inner)?;
        let used = choose_chunking(&mut opts, inner.chunking(), gear.algorithm());
        let keyed = Sink::keyed(&inner);
        let mut core = WriterCore::new(opts, keyed, gear);
        core.report.chunk_sizes = used;
        Ok(Self {
            inner,
            core,
            start,
            read_back,
        })
    }

    /// Add the file at `source` under `path`. The file is read once to hash
    /// it and once per candidate.
    ///
    /// # Errors
    /// If the path is unsafe, the file can't be read or changes while it is
    /// read, or writing fails.
    pub fn add_file(&mut self, path: &str, source: &Path, meta: FileMeta) -> Result<()> {
        add_file_at(&mut self.core, &mut self.inner, path, source, meta)
    }

    /// Add a folder at `path`, read from `source` on disk, with its
    /// metadata and the alternate data streams collect found on it.
    ///
    /// # Errors
    /// As [`Self::add_folder`], or when a stream can't be read.
    pub fn add_folder_from(&mut self, path: &str, source: &Path, meta: FileMeta) -> Result<()> {
        let entry = folder_from(&mut self.core, &mut self.inner, path, source, meta)?;
        self.inner.add_folder_if_needed(entry)
    }

    /// Tell the writer every file collect found, before they are added, so
    /// a link group the archive already holds with the same paths keeps
    /// its number, and an append lists it again only when it changed.
    pub fn plan_hard_links(&mut self, files: &[crate::files::SourceFile]) {
        self.core.link_names = link_names(files);
    }

    /// Add the bytes of `reader` under `path`. They are copied to a
    /// temporary file first, so each candidate can read them.
    ///
    /// # Errors
    /// As [`Self::add_file`].
    pub fn add_reader(&mut self, path: &str, reader: &mut dyn Read, meta: FileMeta) -> Result<()> {
        let mut spool = match &self.core.opts.temp_dir {
            Some(d) => tempfile::NamedTempFile::new_in(d)?,
            None => tempfile::NamedTempFile::new()?,
        };
        io::copy(reader, &mut spool)?;
        spool.flush()?;
        // Each reopen has its own position, so candidates can run at once.
        self.core
            .add(&mut self.inner, path, &|| Ok(spool.reopen()?), meta, &[])
    }

    /// Add the bytes of `reader` under `path`, with alternate data streams
    /// of the given names and bytes, as a file from NTFS would have.
    ///
    /// # Errors
    /// As [`Self::add_file`].
    pub fn add_reader_with_streams(
        &mut self,
        path: &str,
        reader: &mut dyn Read,
        streams: &mut [(&str, &mut dyn Read)],
        meta: FileMeta,
    ) -> Result<()> {
        add_reader_streams(&mut self.core, &mut self.inner, path, reader, streams, meta)
    }

    /// Take the file at `path` out of the archive: an append's delta lists
    /// it as removed. Its blobs stay in the file.
    ///
    /// # Errors
    /// [`Error::Usage`] when the archive holds no file at `path`.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.inner.remove(path)
    }

    /// Take away the file at `path`, or every file under the folder `path`,
    /// and give their paths. Their blobs stay in the file.
    ///
    /// # Errors
    /// [`Error::Usage`] when `path` is no valid path or holds no file.
    pub fn remove_tree(&mut self, path: &str) -> Result<Vec<String>> {
        self.inner.remove_tree(path)
    }

    /// Rename a file, or a folder with everything under it, as
    /// [`ContainerWriter::rename`] does: nothing is stored again.
    ///
    /// # Errors
    /// As [`ContainerWriter::rename`].
    pub fn rename(&mut self, old: &str, new: &str) -> Result<Vec<(String, String)>> {
        self.inner.rename(old, new)
    }

    /// The paths of every file, folder and link in the archive as this
    /// writer has it.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.inner.paths()
    }

    /// Add a folder, empty or not, as [`ContainerWriter::add_folder`]
    /// does. A folder with something under it and nothing left to record
    /// of it is left out: the entries under it make it anyway.
    ///
    /// # Errors
    /// As [`ContainerWriter::add_folder`].
    pub fn add_folder(&mut self, path: &str, meta: FileMeta) -> Result<()> {
        let meta = self.core.opts.record.keep(meta);
        let entry = folder_entry(path, &meta, &self.core.opts, &mut self.core.report)?;
        self.inner.add_folder_if_needed(entry)
    }

    /// Add a folder only when nothing the archive lists is at its path, as
    /// [`ContainerWriter::keep_folder`] does.
    ///
    /// # Errors
    /// As [`ContainerWriter::keep_folder`].
    pub fn keep_folder(&mut self, path: &str, meta: FileMeta) -> Result<bool> {
        let meta = self.core.opts.record.keep(meta);
        let entry = folder_entry(path, &meta, &self.core.opts, &mut self.core.report)?;
        self.inner.keep_folder(entry)
    }

    /// Whether `path` is a folder entry in the archive as this writer has
    /// it.
    #[must_use]
    pub fn is_folder(&self, path: &str) -> bool {
        self.inner.is_folder(path)
    }

    /// Whether the archive as this writer has it lists anything under
    /// `path`.
    #[must_use]
    pub fn holds_under(&self, path: &str) -> bool {
        self.inner.holds_under(path)
    }

    /// Add a symbolic link with the target text `target`, as
    /// [`ContainerWriter::add_link`] does.
    ///
    /// # Errors
    /// As [`ContainerWriter::add_link`], and when the time can't be
    /// recorded.
    pub fn add_link(&mut self, path: &str, target: &str, meta: FileMeta) -> Result<()> {
        // A reader refuses a link's security descriptor: Windows would
        // apply it to what the link points to.
        let meta = FileMeta {
            win_security: None,
            ..self.core.opts.record.keep(meta)
        };
        let (modified, meta) = recorded(path, &meta, &self.core.opts, &mut self.core.report)?;
        self.inner.add_link(LinkEntry {
            path: path.to_owned(),
            target: target.to_owned(),
            modified,
            meta,
        })
    }

    /// The links that don't resolve inside the archive, as
    /// [`ContainerWriter::link_problems`].
    #[must_use]
    pub fn link_problems(&self) -> Vec<(String, crate::links::LinkProblem)> {
        self.inner.link_problems()
    }

    /// The links that lead to nothing the archive holds, as
    /// [`ContainerWriter::dangling_links`].
    #[must_use]
    pub fn dangling_links(&self) -> Vec<String> {
        self.inner.dangling_links()
    }

    /// Take away the links that don't resolve inside the archive, as
    /// [`ContainerWriter::drop_bad_links`].
    pub fn drop_bad_links(&mut self) -> Vec<(String, crate::links::LinkProblem)> {
        self.inner.drop_bad_links()
    }

    /// Offer each new file to `plugins`' prep steps from now on, and read
    /// the finished archive back through them. Without, no file is prepped.
    pub fn set_prep_plugins(&mut self, plugins: Box<dyn PrepPlugins>) {
        self.core.plugins = Some(plugins);
    }

    /// Write the manifest and the trailer, then read back every content
    /// written in this run the way extract does.
    ///
    /// # Errors
    /// If writing fails, or a content doesn't read back. When the records
    /// were written, the error holds the file and the offset to cut it back
    /// to.
    pub fn finish(self) -> std::result::Result<(F, Report), FinishError<F>> {
        let Self {
            inner,
            core,
            start,
            read_back: dec,
        } = self;
        let WriterCore {
            mut report,
            written,
            opts,
            mut plugins,
            ..
        } = core;
        let mut file = inner.finish().map_err(|error| FinishError {
            error,
            file: None,
            start,
        })?;
        let check = (|| {
            file.seek(SeekFrom::Start(0))?;
            let limits = ReaderLimits::default();
            let mut src = ContainerReader::open_decrypting(&mut file, &limits, &dec)?;
            for d in &written {
                let plugins = plugins
                    .as_deref_mut()
                    .map(|p| p as &mut (dyn PluginSteps + 'static));
                restore(
                    &mut src,
                    &limits,
                    opts.temp_dir.as_deref(),
                    plugins,
                    d,
                    None,
                )?;
            }
            Ok(())
        })();
        match check {
            Ok(()) => {
                report.checked = written.len();
                Ok((file, report))
            }
            Err(error) => Err(FinishError {
                error,
                file: Some(file),
                start,
            }),
        }
    }
}

impl WriterCore {
    fn new(opts: Options, keyed: Option<Digester>, gear: chunk::Gear) -> Self {
        let digester = keyed.unwrap_or(Digester::Plain(opts.hash));
        Self {
            opts,
            report: Report::default(),
            written: Vec::new(),
            plugins: None,
            digester,
            gear,
            groups: BTreeMap::new(),
            next_group: None,
            link_names: BTreeMap::new(),
            archive_groups: None,
        }
    }

    fn add(
        &mut self,
        sink: &mut dyn Sink,
        path: &str,
        open: &Opener<'_>,
        meta: FileMeta,
        streams: &[(String, &Opener<'_>)],
    ) -> Result<()> {
        crate::container::check_path(path).map_err(|e| Error::Usage(e.to_string()))?;
        let meta = self.opts.record.keep(meta);
        let (modified, rest) = recorded(path, &meta, &self.opts, &mut self.report)?;
        let mut key = meta.hard_link.filter(|_| self.opts.hard_links);
        let (digest, size) = hash_reader(&self.digester, &mut open()?)?;
        // A later name of a file already added is that file: the first
        // name's entry, time and metadata too, as the names of one file
        // share them, even if they moved while collect read the names
        // apart. It is read only to check it is still that file; one that
        // isn't is added as a plain file.
        if let Some(first) = key.and_then(|k| self.groups.get(&k)) {
            if first.content == digest {
                sink.add_file(FileEntry {
                    path: path.into(),
                    ..first.clone()
                })?;
                self.report.files.push(FileReport {
                    path: path.into(),
                    size: 0,
                    outcome: Outcome::HardLink,
                });
                return Ok(());
            }
            key = None;
        }
        let link_group = key.map(|k| self.group_for(sink, k, path)).transpose()?;
        let outcome = self.store(sink, path, &digest, size, open)?;
        let rest = self.with_streams(sink, path, rest, streams)?;
        let entry = FileEntry {
            path: path.into(),
            content: digest,
            modified,
            mode: meta.mode,
            meta: rest,
            link_group,
        };
        sink.add_file(entry.clone())?;
        // Only once it is in the archive may later names be this file.
        if let Some(k) = key {
            self.groups.insert(k, entry);
        }
        self.report.files.push(FileReport {
            path: path.into(),
            size,
            outcome,
        });
        Ok(())
    }

    /// `rest` with the streams `streams` stored and listed: each under a
    /// name a default reader takes, at most `max-streams` of them, the rest
    /// left out and counted.
    fn with_streams(
        &mut self,
        sink: &mut dyn Sink,
        path: &str,
        rest: Option<EntryMetadata>,
        streams: &[(String, &Opener<'_>)],
    ) -> Result<Option<EntryMetadata>> {
        if streams.is_empty() || !self.opts.record.streams {
            return Ok(rest);
        }
        let max = usize::try_from(self.opts.max_streams).unwrap_or(usize::MAX);
        let mut listed: Vec<crate::format::NamedStream> = Vec::new();
        let mut order: Vec<&(String, &Opener<'_>)> = streams.iter().collect();
        order.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, open) in order {
            let shown = format!("{path}:{name}");
            let why = crate::container::stream_name_problem(name)
                .or_else(|| {
                    listed
                        .iter()
                        .any(|s| crate::container::same_stream(&s.name, name))
                        .then(|| "another stream has that name, but for case".to_owned())
                })
                .or_else(|| {
                    (listed.len() >= max).then(|| format!("it is past max-streams ({max})"))
                });
            if let Some(why) = why {
                self.report
                    .left_out(format!("the stream {name:?} of {path:?}: {why}"));
                continue;
            }
            // A stream gone since collect listed it is left out, not fatal.
            let mut src = match open() {
                Ok(f) => f,
                Err(e) => {
                    self.report
                        .left_out(format!("the stream {name:?} of {path:?}: {e}"));
                    continue;
                }
            };
            // With mark-addresses drop, a mark is stored as a plain mark of
            // its zone, spooled so each candidate can read it.
            let plain = if self.opts.drop_mark_addresses && crate::files::is_mark_name(name) {
                Some(spool_bytes(
                    self.opts.temp_dir.as_deref(),
                    &crate::files::plain_mark(&mut src)?,
                )?)
            } else {
                None
            };
            let plain_open = plain
                .as_ref()
                .map(|f| move || -> Result<File> { Ok(f.reopen()?) });
            let (open, mut src): (&Opener<'_>, File) = match &plain_open {
                Some(o) => (o, o()?),
                None => (open, src),
            };
            let (digest, size) = hash_reader(&self.digester, &mut src)?;
            self.store(sink, &shown, &digest, size, open)?;
            listed.push(crate::format::NamedStream {
                name: name.clone(),
                content: digest,
            });
        }
        if listed.is_empty() {
            return Ok(rest);
        }
        Ok(Some(EntryMetadata {
            streams: Some(listed),
            ..rest.unwrap_or_default()
        }))
    }

    /// Store the content `digest`, `size` octets read from `open`, unless
    /// the archive has it: as a blob it holds, as chunks it holds, or
    /// written.
    fn store(
        &mut self,
        sink: &mut dyn Sink,
        path: &str,
        digest: &Digest,
        size: u64,
        open: &Opener<'_>,
    ) -> Result<Outcome> {
        let digest = digest.clone();
        let outcome = if sink.has_content(&digest) {
            sink.check_reuse(&digest, true)?;
            Outcome::Found
        } else if size > 0 && sink.has_blob(&digest) {
            sink.check_reuse(&digest, false)?;
            sink.add_content(Content {
                original_digest: digest.clone(),
                original_size: size,
                prep: vec![],
                parts: vec![digest.clone()],
                restored_digest: None,
                prepped_size: None,
            })?;
            let not_read_back = self.read_back_note(sink, &digest)?;
            if not_read_back.is_none() {
                self.written.push(digest.clone());
            }
            Outcome::BlobFound { not_read_back }
        } else {
            // The file's own chunks, when it is cut: if every one is already
            // in the archive, the content just lists them.
            let cuts = self.cuts(sink, (&digest, size), &mut open()?)?;
            match cuts {
                Some(c) if c.iter().all(|c| sink.has_blob(&c.key)) => {
                    self.chunks_found(sink, &digest, size, &c)?
                }
                cuts => self.write_content(sink, path, &digest, size, open, cuts)?,
            }
        };
        Ok(outcome)
    }

    /// The link group for the first name, `path`, of hard link key `k`:
    /// the archive's group when it holds the same names as collect found,
    /// else a new number.
    fn group_for(&mut self, sink: &mut dyn Sink, k: u64, path: &str) -> Result<u64> {
        let groups = self
            .archive_groups
            .get_or_insert_with(|| sink.link_groups());
        let kept = sink.link_group_of(path).filter(|g| {
            groups
                .get(g)
                .is_some_and(|names| self.link_names.get(&k) == Some(names))
        });
        if let Some(g) = kept {
            return Ok(g);
        }
        let next = match self.next_group {
            Some(n) => n,
            None => sink.next_link_group()?,
        };
        self.next_group = Some(crate::container::next_group_after(Some(next))?);
        Ok(next)
    }

    /// Why a reused blob won't be read back when the archive is finished:
    /// a blob a plugin codec made is read back only through a plugin that
    /// can undo it; without one, its key still binds its bytes.
    fn read_back_note(&mut self, sink: &mut dyn Sink, key: &Digest) -> Result<Option<String>> {
        let Some(step) = sink.blob_plugin_codec(key)? else {
            return Ok(None);
        };
        let can = self.plugins.as_mut().map(|p| p.check(&step, Role::Codec));
        Ok(match can {
            Some(Ok(())) => None,
            Some(Err(e)) => Some(format!(
                "format {} of {}, which made its blob, can't be undone here: {e}",
                step.format_version, step.id
            )),
            None => Some(format!(
                "format {} of {} made its blob, and this writer has no plugins",
                step.format_version, step.id
            )),
        })
    }

    /// Whether the writer cuts a stream of `size` octets.
    fn would_cut(&self, size: u64) -> bool {
        self.opts
            .chunk_sizes()
            .is_some_and(|s| size > 0 && size >= s.threshold)
    }

    /// The chunks of the stream `whole` names (its digest and size), read
    /// from `src`, when the writer cuts one that large; `None` when it
    /// doesn't, or when cutting it would take more chunks than the archive
    /// can still list (see [`Self::stored_whole`]).
    fn cuts(
        &self,
        sink: &dyn Sink,
        whole: (&Digest, u64),
        src: &mut dyn Read,
    ) -> Result<Option<Vec<Cut>>> {
        match self.opts.chunk_sizes() {
            Some(sizes) if self.would_cut(whole.1) => {
                let budget = chunk_budget(self.digester.hash(), sink.entries());
                chunk::cut(src, &sizes, (&self.digester, &self.gear), whole, budget)
            }
            _ => Ok(None),
        }
    }

    /// Name `path` in the report when the stream written for it, of `size`
    /// octets, is one part only because it would pass the chunk budget.
    fn stored_whole(&mut self, path: &str, size: u64) {
        if self.would_cut(size) {
            self.report.stored_whole.push(path.into());
        }
    }

    /// Reuse `key`, already in the archive, as a part: check it may be
    /// reused, and note why it won't be read back, if it won't.
    fn reuse(
        &mut self,
        sink: &mut dyn Sink,
        key: &Digest,
        note: &mut Option<String>,
    ) -> Result<()> {
        sink.check_reuse(key, false)?;
        if note.is_none() {
            *note = self.read_back_note(sink, key)?;
        }
        Ok(())
    }

    /// Add a content whose every chunk is already in the archive.
    fn chunks_found(
        &mut self,
        sink: &mut dyn Sink,
        digest: &Digest,
        size: u64,
        cuts: &[Cut],
    ) -> Result<Outcome> {
        let mut not_read_back = None;
        for c in cuts {
            self.reuse(sink, &c.key, &mut not_read_back)?;
        }
        self.set_chunking(sink);
        sink.add_content(Content {
            original_digest: digest.clone(),
            original_size: size,
            prep: vec![],
            parts: cuts.iter().map(|c| c.key.clone()).collect(),
            restored_digest: None,
            prepped_size: None,
        })?;
        if not_read_back.is_none() {
            self.written.push(digest.clone());
        }
        Ok(Outcome::ChunksFound {
            chunks: cuts.len(),
            not_read_back,
        })
    }

    /// Record the chunk sizes in the manifest, once a content is cut.
    fn set_chunking(&self, sink: &mut dyn Sink) {
        if let Some(sizes) = self.opts.chunk_sizes() {
            sink.set_chunking(ChunkingParams {
                algorithm: self.gear.algorithm(),
                ..sizes.params()
            });
        }
    }

    /// Write a cut stream, read from `src`, as its chunks: each new one
    /// encoded with the winner's plan, `jobs` at a time, checked against its
    /// key, and stored as it is when the plan doesn't shrink it or fails.
    /// Returns the parts, the new payloads' total and the report.
    fn write_chunks(
        &mut self,
        sink: &mut dyn Sink,
        src: &mut dyn ReadSeek,
        plan: Plan,
        cuts: &[Cut],
        fallbacks: &mut Vec<(Codec, String)>,
    ) -> Result<(Vec<Digest>, u64, ChunkReport)> {
        let mut report = ChunkReport {
            count: cuts.len(),
            ..ChunkReport::default()
        };
        let mut pending: Vec<(&Cut, Vec<u8>)> = Vec::new();
        let mut queued = std::collections::HashSet::new();
        let mut payload = 0u64;
        // As many chunks at once as the race runs candidates, so encoding
        // the chunks takes no more memory than the race did.
        let at_once = codec::plans(&self.opts.codec_settings, &self.opts.exclude_codecs)
            .len()
            .clamp(1, self.opts.jobs);
        let mut failed = false;
        for (i, c) in cuts.iter().enumerate() {
            if sink.has_blob(&c.key) || queued.contains(c.key.bytes()) {
                if !queued.contains(c.key.bytes()) {
                    self.reuse(sink, &c.key, &mut report.not_read_back)?;
                }
                report.reused += 1;
            } else {
                pending.push((c, read_chunk(src, c, &self.digester)?));
                queued.insert(c.key.bytes().to_vec());
                report.new += 1;
            }
            if pending.len() == at_once || (i + 1 == cuts.len() && !pending.is_empty()) {
                let settings = &self.opts.codec_settings;
                let dg = &self.digester;
                let encoded: Vec<Result<(CodecInfo, Option<Vec<u8>>)>> =
                    std::thread::scope(|scope| {
                        let handles: Vec<_> = pending
                            .iter()
                            .map(|(c, data)| {
                                scope
                                    .spawn(move || encode_chunk(plan, settings, data, (&c.key, dg)))
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                            .collect()
                    });
                for ((c, data), e) in pending.drain(..).zip(encoded) {
                    let (info, out) = match e {
                        Ok(r) => r,
                        Err(e) => {
                            // The first failure only: the rest are stored too.
                            if !std::mem::replace(&mut failed, true) {
                                fallbacks.push((plan.codec(), format!("a chunk, stored: {e}")));
                            }
                            (stored_info(settings, c.len)?, None)
                        }
                    };
                    let bytes = out.as_deref().unwrap_or(&data);
                    payload += bytes.len() as u64;
                    sink.write_blob(c.key.clone(), info, c.len, &mut io::Cursor::new(bytes))?;
                }
            }
        }
        self.set_chunking(sink);
        Ok((
            cuts.iter().map(|c| c.key.clone()).collect(),
            payload,
            report,
        ))
    }

    /// Encode the source with every plan, `jobs` at a time. Returns the
    /// candidates that encoded, and those that failed with why.
    fn encode_all(
        &self,
        plans: &[Plan],
        size: u64,
        open: &Opener<'_>,
    ) -> (Vec<Encoded>, Vec<(Codec, String)>) {
        let settings = &self.opts.codec_settings;
        let temp_dir = self.opts.temp_dir.as_deref();
        let mut encoded = Vec::with_capacity(plans.len());
        let mut fallbacks = Vec::new();
        for batch in plans.chunks(self.opts.jobs) {
            let results: Vec<Result<Encoded>> = std::thread::scope(|scope| {
                let handles: Vec<_> = batch
                    .iter()
                    .map(|&plan| {
                        scope.spawn(move || encode_plan(plan, settings, size, open, temp_dir))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                    .collect()
            });
            for (plan, r) in batch.iter().zip(results) {
                match r {
                    Ok(e) => encoded.push(e),
                    Err(e) => fallbacks.push((plan.codec(), format!("encoding failed: {e}"))),
                }
            }
        }
        (encoded, fallbacks)
    }

    /// Offer the file to the prep steps, and prep it with the one that
    /// takes it. `None` when there are no plugins, the file is empty or
    /// larger than `max-plugin-stream`, or no step takes it. The plugins
    /// let go of the file afterwards, whatever came of it.
    fn prep(
        &mut self,
        sink: &dyn Sink,
        path: &str,
        size: u64,
        open: &Opener<'_>,
    ) -> Result<Option<std::result::Result<PrepStream, PrepReport>>> {
        let r = self.prep_file(sink, path, size, open);
        // Ok(None): no step took the file, or none was asked.
        if !matches!(r, Ok(None))
            && let Some(p) = self.plugins.as_mut()
        {
            p.release();
        }
        r
    }

    fn prep_file(
        &mut self,
        sink: &dyn Sink,
        path: &str,
        size: u64,
        open: &Opener<'_>,
    ) -> Result<Option<std::result::Result<PrepStream, PrepReport>>> {
        let limit = self.opts.max_plugin_stream;
        let digester = self.digester.clone();
        let temp_dir = self.opts.temp_dir.clone();
        let Some(plugins) = self.plugins.as_mut() else {
            return Ok(None);
        };
        if size == 0 || size > limit {
            return Ok(None);
        }
        let mut head = Vec::new();
        open()?.take(PREP_HEAD as u64).read_to_end(&mut head)?;
        let not_used = |step: Option<&TransformUse>, why: String| {
            Ok(Some(Err(PrepReport {
                step: step.cloned(),
                outcome: PrepOutcome::NotUsed(why),
            })))
        };
        let step = match plugins.takes(path, &head) {
            Ok(Some(step)) => step,
            Ok(None) => return Ok(None),
            Err(e) => {
                return not_used(
                    None,
                    format!("no prep step could say whether it takes the file: {e}"),
                );
            }
        };
        if let Err(why) = check_prep_step(&step) {
            return not_used(Some(&step), why);
        }
        let mut input = match buffer(size, "a file to prep") {
            Ok(b) => b,
            Err(e) => return not_used(Some(&step), e.to_string()),
        };
        open()?.take(size).read_to_end(&mut input)?;
        let prepped = match plugins.prep(&step, &input, limit) {
            Ok(Some(p)) => p,
            Ok(None) => return not_used(Some(&step), "the prep step declined it".into()),
            Err(e) => return not_used(Some(&step), format!("the prep step failed: {e}")),
        };
        drop(input);
        let len = prepped.data.len() as u64;
        if len > limit {
            return not_used(
                Some(&step),
                format!("the prep step gave more than the {limit} octets it may"),
            );
        }
        if len == 0 {
            return not_used(Some(&step), "the prep step gave an empty stream".into());
        }
        if prepped.params.len() > MAX_PREP_PARAMS {
            return not_used(
                Some(&step),
                format!("the prep step's params are longer than {MAX_PREP_PARAMS} octets"),
            );
        }
        let key = digester.digest(&prepped.data);
        if sink.has_blob(&key) {
            return not_used(
                Some(&step),
                "its prepped stream is already a blob in the archive".into(),
            );
        }
        let spooled = (|| {
            let mut spool = match &temp_dir {
                Some(d) => tempfile::NamedTempFile::new_in(d)?,
                None => tempfile::NamedTempFile::new()?,
            };
            spool.write_all(&prepped.data)?;
            spool.flush()?;
            io::Result::Ok(spool)
        })();
        let spool = match spooled {
            Ok(s) => s,
            Err(e) => {
                return not_used(
                    Some(&step),
                    format!("no room for the prepped stream in the temp folder: {e}"),
                );
            }
        };
        Ok(Some(Ok(PrepStream {
            step,
            params: prepped.params,
            data: prepped.data,
            key,
            spool,
            undone: None,
        })))
    }

    fn write_content(
        &mut self,
        sink: &mut dyn Sink,
        path: &str,
        digest: &Digest,
        size: u64,
        open: &Opener<'_>,
        cuts: Option<Vec<Cut>>,
    ) -> Result<Outcome> {
        let plans = if size == 0 {
            vec![Plan::Stored]
        } else {
            codec::plans(&self.opts.codec_settings, &self.opts.exclude_codecs)
        };
        let (mut encoded, mut fallbacks) = self.encode_all(&plans, size, open);
        let sizes: Vec<CandidateSize> = encoded
            .iter()
            .map(|e| CandidateSize {
                codec: e.codec,
                size: e.size,
                experimental: false,
            })
            .collect();
        // The file's own winner first, round trip and all; only it is kept
        // while the prepped stream races, so the losers' temp files go.
        let (i, failed) = choose(
            &mut encoded,
            &sizes,
            self.opts.experimental_margin,
            (digest, &self.digester),
            size,
        )?;
        fallbacks.extend(failed);
        let plain = encoded.swap_remove(i);
        drop(encoded);
        let mut stream = match self.prep(&*sink, path, size, open)? {
            None => None,
            Some(Err(report)) => {
                let w = (plain, sizes, fallbacks);
                return self.write_plain(sink, path, (digest, size), open, w, (Some(report), cuts));
            }
            Some(Ok(s)) => Some(s),
        };
        let Some(s) = stream.as_mut() else {
            let w = (plain, sizes, fallbacks);
            return self.write_plain(sink, path, (digest, size), open, w, (None, cuts));
        };
        // The same plans on the prepped stream, each counted with its
        // params. One wins only when it is smaller than the file's own
        // winner: any gain is enough, and a tie keeps the file unprepped.
        let prepped_size = s.data.len() as u64;
        let spool = &s.spool;
        let reopen = move || Ok(spool.reopen()?);
        let (mut prepped, failed) = self.encode_all(&plans, prepped_size, &reopen);
        fallbacks.extend(
            failed
                .into_iter()
                .map(|(c, why)| (c, format!("prepped: {why}"))),
        );
        let params = s.params.len() as u64;
        let prepped_sizes: Vec<CandidateSize> = prepped
            .iter()
            .map(|e| CandidateSize {
                codec: e.codec,
                size: e.size.saturating_add(params),
                experimental: false,
            })
            .collect();
        let mut winner = None;
        for i in codec::rank(&prepped_sizes, self.opts.experimental_margin) {
            if prepped_sizes[i].size >= plain.size {
                break;
            }
            let plugins = self.plugins.as_deref_mut().expect("prepped with plugins");
            match round_trip_prepped(&mut prepped[i], s, plugins, (digest, &self.digester), size) {
                Ok(()) => {
                    winner = Some(i);
                    break;
                }
                Err(e) => fallbacks.push((prepped_sizes[i].codec, format!("prepped: {e}"))),
            }
        }
        let lost = |prepped_sizes| PrepReport {
            step: Some(s.step.clone()),
            outcome: PrepOutcome::Lost {
                prepped_size,
                candidates: prepped_sizes,
            },
        };
        let Some(i) = winner else {
            let report = lost(prepped_sizes);
            let w = (plain, sizes, fallbacks);
            return self.write_plain(sink, path, (digest, size), open, w, (Some(report), cuts));
        };
        // A table that can't take the step keeps the file unprepped.
        let index = match sink.step_index(&s.step) {
            Ok(i) => i,
            Err(e @ (Error::Limit(_) | Error::Usage(_) | Error::Format(_))) => {
                let report = PrepReport {
                    step: Some(s.step.clone()),
                    outcome: PrepOutcome::NotUsed(format!(
                        "the archive's table can't take its step: {e}"
                    )),
                };
                let w = (plain, sizes, fallbacks);
                return self.write_plain(sink, path, (digest, size), open, w, (Some(report), cuts));
            }
            Err(e) => return Err(e),
        };
        drop(plain);
        drop(cuts);
        let won = prepped.swap_remove(i);
        // The prepped stream is what is cut, when it is large enough.
        let (parts, payload_size, chunks) =
            match self.cuts(sink, (&s.key, prepped_size), &mut &s.data[..])? {
                Some(c) => {
                    let mut src = io::Cursor::new(&s.data[..]);
                    let (parts, n, r) =
                        self.write_chunks(sink, &mut src, won.plan, &c, &mut fallbacks)?;
                    (parts, n, Some(r))
                }
                None => {
                    self.stored_whole(path, prepped_size);
                    let mut payload = match won.file {
                        Some(f) => f,
                        None => s.spool.reopen()?,
                    };
                    payload.seek(SeekFrom::Start(0))?;
                    sink.write_blob(s.key.clone(), won.info.clone(), prepped_size, &mut payload)?;
                    (vec![s.key.clone()], won.size, None)
                }
            };
        let read_back = chunks.as_ref().is_none_or(|c| c.not_read_back.is_none());
        let params = (!s.params.is_empty())
            .then(|| der::asn1::OctetString::new(s.params.clone()))
            .transpose()?;
        sink.add_content(Content {
            original_digest: digest.clone(),
            original_size: size,
            prep: vec![PrepStep {
                kind: StepId::Plugin(index),
                implementation: None,
                reversible: true,
                output_size: prepped_size,
                params,
            }],
            parts,
            restored_digest: None,
            prepped_size: Some(prepped_size),
        })?;
        if read_back {
            self.written.push(digest.clone());
        }
        Ok(Outcome::Written {
            codec: won.codec,
            payload_size,
            candidates: sizes,
            fallbacks,
            prep: Some(PrepReport {
                step: Some(s.step.clone()),
                outcome: PrepOutcome::Won {
                    prepped_size,
                    candidates: prepped_sizes,
                },
            }),
            chunks,
        })
    }

    /// Write the file's own winner, which passed its round trip.
    fn write_plain(
        &mut self,
        sink: &mut dyn Sink,
        path: &str,
        (digest, size): (&Digest, u64),
        open: &Opener<'_>,
        (winner, sizes, mut fallbacks): (Encoded, Vec<CandidateSize>, Vec<(Codec, String)>),
        (prep, cuts): (Option<PrepReport>, Option<Vec<Cut>>),
    ) -> Result<Outcome> {
        if winner.codec == Codec::Stored && fallbacks.iter().any(|(_, w)| !w.starts_with("prepped"))
        {
            // Every compressed candidate failed: more likely the file
            // changed while it was read than every codec at once.
            let (now, _) = hash_reader(&self.digester, &mut open()?)?;
            if now != *digest {
                return Err(Error::Io(io::Error::other(format!(
                    "{path:?} changed while it was read"
                ))));
            }
        }
        let (parts, payload_size, chunks) = match (size, cuts) {
            (0, _) => (Vec::new(), 0, None),
            (_, Some(c)) => {
                drop(winner.file);
                let mut src = open()?;
                let (parts, n, r) =
                    self.write_chunks(sink, &mut src, winner.plan, &c, &mut fallbacks)?;
                (parts, n, Some(r))
            }
            (_, None) => {
                self.stored_whole(path, size);
                let mut payload = match winner.file {
                    Some(f) => f,
                    None => open()?,
                };
                payload.seek(SeekFrom::Start(0))?;
                sink.write_blob(digest.clone(), winner.info.clone(), size, &mut payload)?;
                (vec![digest.clone()], winner.size, None)
            }
        };
        sink.add_content(Content {
            original_digest: digest.clone(),
            original_size: size,
            prep: vec![],
            parts,
            restored_digest: None,
            prepped_size: None,
        })?;
        if chunks.as_ref().is_none_or(|c| c.not_read_back.is_none()) {
            self.written.push(digest.clone());
        }
        Ok(Outcome::Written {
            codec: winner.codec,
            payload_size,
            candidates: sizes,
            fallbacks,
            prep,
            chunks,
        })
    }
}

/// The most octets of a file's start a prep step is shown when it is asked
/// whether it takes the file.
pub const PREP_HEAD: usize = 4096;

/// The longest params a prep step may give, as the plugin protocol allows.
pub const MAX_PREP_PARAMS: usize = 1024;

/// Why a writer can't record `step` as a prep step, if it can't: it must be
/// in a prep arc (or outside Vlinder's), with a format version and an `impl`
/// a reader accepts.
fn check_prep_step(step: &TransformUse) -> std::result::Result<(), String> {
    let inner = |e: Error| match e {
        Error::Format(m) => m,
        e => e.to_string(),
    };
    if steps::role_of(&step.id).map_err(inner)? == Some(Role::Codec) {
        return Err(format!("{} is a codec, not a prep step", step.id));
    }
    if step.format_version == 0 {
        return Err(format!(
            "the plugin step {} has format version 0; versions start at 1",
            step.id
        ));
    }
    steps::check_impl(&step.implementation, "a plugin step's implementation").map_err(inner)
}

/// A prepped stream ready to race: its step, params and octets, its blob
/// key, a copy in a temp file for the encoders, and whether undoing it was
/// checked.
struct PrepStream {
    step: TransformUse,
    params: Vec<u8>,
    data: Vec<u8>,
    key: Digest,
    spool: tempfile::NamedTempFile,
    undone: Option<Result<()>>,
}

/// Runs prep steps for a writer: the CLI gives one backed by the plugins
/// the run names for writing ("Plugins" in `docs/design.md`). It also
/// undoes them, for the writer's own checks, as [`PluginSteps`] does for a
/// reader. This crate runs no plugin itself.
pub trait PrepPlugins: PluginSteps {
    /// The step that takes the file at `path` in the archive, whose first
    /// octets (at most [`PREP_HEAD`]) are `head`: its table entry (id,
    /// format version and `impl`), or `None` when no step takes it.
    ///
    /// # Errors
    /// When the plugins can't say. The writer then keeps the file
    /// unprepped and reports why.
    fn takes(&mut self, path: &str, head: &[u8]) -> Result<Option<TransformUse>>;

    /// Prep `input` with `step`, as [`PrepPlugins::takes`] gave it, into at
    /// most `output_limit` octets: `None` when the step declines it.
    ///
    /// # Errors
    /// When the step fails. The writer then keeps the file unprepped and
    /// reports why; what it gives back is checked, never trusted.
    fn prep(
        &mut self,
        step: &TransformUse,
        input: &[u8],
        output_limit: u64,
    ) -> Result<Option<Prepped>>;

    /// Let go of whatever [`PrepPlugins::takes`] kept for the file, such as
    /// a running plugin: the writer is done prepping it, whether or not it
    /// asked for [`PrepPlugins::prep`]. The default does nothing.
    fn release(&mut self) {}
}

/// What a prep step made of a file: its params and the prepped stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Prepped {
    /// The params a reader passes back when it undoes the step.
    pub params: Vec<u8>,
    /// The prepped stream.
    pub data: Vec<u8>,
}

/// Decode a candidate on the prepped stream and check it against the
/// stream's key, then (once) undo the stream through the plugins and check
/// it gives back the file.
fn round_trip_prepped(
    e: &mut Encoded,
    s: &mut PrepStream,
    plugins: &mut dyn PrepPlugins,
    (digest, dg): (&Digest, &Digester),
    size: u64,
) -> Result<()> {
    let len = s.data.len() as u64;
    if let Some(file) = e.file.as_mut() {
        file.seek(SeekFrom::Start(0))?;
        let mut w = HashWriter::new(dg);
        codec::decode(
            &e.info,
            len,
            &mut io::Read::take(&mut *file, e.size),
            &mut w,
            &ReaderLimits::default(),
        )?;
        if w.hasher.finalize() != s.key.bytes() {
            return Err(Error::DigestMismatch(format!(
                "the {} candidate doesn't restore the prepped stream",
                codec::name(e.codec)
            )));
        }
    }
    let undone = s.undone.get_or_insert_with(|| {
        let back = plugins
            .undo(&s.step, Role::Prep, &s.params, &s.data, size)
            .map_err(|e| Error::Plugin(format!("undoing it: {e}")))?;
        if back.len() as u64 != size || dg.digest(&back) != *digest {
            return Err(Error::DigestMismatch(
                "the prepped stream doesn't undo to the file".into(),
            ));
        }
        Ok(())
    });
    match undone {
        Ok(()) => Ok(()),
        Err(e) => Err(e.again()),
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
    digest: (&Digest, &Digester),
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
fn round_trip(e: &mut Encoded, (digest, dg): (&Digest, &Digester), size: u64) -> Result<()> {
    let Some(file) = e.file.as_mut() else {
        return Ok(());
    };
    file.seek(SeekFrom::Start(0))?;
    let mut w = HashWriter::new(dg);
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
            codec::name(e.codec)
        )));
    }
    Ok(())
}

/// The chunk sizes an append cuts with, against the ones the archive
/// records: when `opts` leaves chunking unset, the recorded ones, if the
/// same chunker version recorded them and it can take them (FastCDC 2020 is
/// the only algorithm the format names). Returns how they compare.
fn choose_chunking(
    opts: &mut Options,
    recorded: Option<&ChunkingParams>,
    algorithm: crate::format::ChunkingAlgorithm,
) -> Option<ChunkSizesUsed> {
    let p = recorded?;
    let sizes = ChunkSizes {
        threshold: p.threshold,
        min: p.min_size,
        avg: p.avg_size,
        max: p.max_size,
    };
    let same_chunker = p.implementation == chunk::CHUNKER_IMPL && p.algorithm == algorithm;
    if opts.chunking.is_none() && same_chunker && sizes.check().is_ok() {
        opts.chunking = Some(Chunking::On(sizes));
        return Some(ChunkSizesUsed::Adopted(sizes));
    }
    let now = opts.chunk_sizes();
    (now != Some(sizes) || !same_chunker).then(|| ChunkSizesUsed::Changed {
        recorded: p.clone(),
        now,
    })
}

/// A chunk's octets, read from `src` and checked against its key: a file
/// that changed since it was cut is refused, never stored under the wrong
/// key.
fn read_chunk(src: &mut dyn ReadSeek, c: &Cut, dg: &Digester) -> Result<Vec<u8>> {
    let mut data = buffer(c.len, "a chunk")?;
    src.seek(SeekFrom::Start(c.offset))?;
    io::Read::take(&mut *src, c.len).read_to_end(&mut data)?;
    if data.len() as u64 != c.len || dg.digest(&data) != c.key {
        return Err(Error::Io(io::Error::other(
            "the file changed while it was read",
        )));
    }
    Ok(data)
}

/// The `stored` codec's info.
fn stored_info(settings: &CodecSettings, len: u64) -> Result<CodecInfo> {
    codec::encode(
        Plan::Stored,
        settings,
        len,
        &mut io::empty(),
        &mut io::sink(),
    )
}

/// Encode one chunk with `plan` and decode it again, checking it against
/// `key`: the payload, or `None` to store the chunk as it is, when the plan
/// is `stored` or doesn't make it smaller.
fn encode_chunk(
    plan: Plan,
    settings: &CodecSettings,
    data: &[u8],
    (key, dg): (&Digest, &Digester),
) -> Result<(CodecInfo, Option<Vec<u8>>)> {
    let len = data.len() as u64;
    if plan == Plan::Stored {
        return Ok((stored_info(settings, len)?, None));
    }
    let mut out = Vec::new();
    let info = codec::encode(plan, settings, len, &mut &data[..], &mut out)?;
    if out.len() >= data.len() {
        return Ok((stored_info(settings, len)?, None));
    }
    let mut w = HashWriter::new(dg);
    codec::decode(&info, len, &mut &out[..], &mut w, &ReaderLimits::default())?;
    if w.len != len || w.hasher.finalize() != key.bytes() {
        return Err(Error::DigestMismatch(format!(
            "the {} codec doesn't restore a chunk",
            codec::name(plan.codec())
        )));
    }
    Ok((info, Some(out)))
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

/// Undoes plugin steps for a reader: the CLI gives one backed by the
/// installed plugins ("Plugins" in `docs/design.md`). This crate runs no
/// plugin itself.
pub trait PluginSteps {
    /// Undo `input`, written by the plugin step `step` (its id, format
    /// version and `impl`, as the archive's table gives them) in `role` with
    /// `params`, into exactly `output_size` octets.
    ///
    /// # Errors
    /// [`Error::NeedsPlugin`] when no installed plugin reads that step, and
    /// [`Error::Plugin`] when the plugin can't run or fails. What it gives
    /// back is checked by the reader, never trusted.
    fn undo(
        &mut self,
        step: &TransformUse,
        role: Role,
        params: &[u8],
        input: &[u8],
        output_size: u64,
    ) -> Result<Vec<u8>>;

    /// Whether `step` can be undone at all, asked for every plugin step of
    /// a content before any plugin runs, so a missing plugin is found
    /// before another is handed the archive's data. The default says yes.
    ///
    /// # Errors
    /// As [`PluginSteps::undo`], for a step no plugin can undo.
    fn check(&mut self, step: &TransformUse, role: Role) -> Result<()> {
        let _ = (step, role);
        Ok(())
    }
}

/// An empty buffer that can hold `n` octets, or a refusal when the memory
/// isn't there, rather than an abort.
fn buffer(n: u64, what: &str) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    usize::try_from(n)
        .ok()
        .and_then(|n| v.try_reserve_exact(n).ok())
        .ok_or_else(|| Error::Limit(format!("no memory for {what} of {n} octets")))?;
    Ok(v)
}

/// Reads an archive of files.
pub struct ArchiveReader<R: Read + Seek> {
    inner: ContainerReader<R>,
    limits: ReaderLimits,
    temp_dir: Option<PathBuf>,
    plugins: Option<Box<dyn PluginSteps>>,
}

impl<R: Read + Seek + std::fmt::Debug> std::fmt::Debug for ArchiveReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveReader")
            .field("inner", &self.inner)
            .field("limits", &self.limits)
            .field("temp_dir", &self.temp_dir)
            .field("plugins", &self.plugins.is_some())
            .finish()
    }
}

/// What the reader's logic needs from the container reader, as a trait
/// object (see [`Sink`]).
trait Source {
    fn manifest(&self) -> &Manifest;
    fn blob_info(&mut self, key: &Digest) -> Result<BlobInfo>;
    fn open_payload(&mut self, key: &Digest) -> Result<(BlobInfo, PayloadReader<'_>)>;
    fn check_chain(&mut self) -> Result<Vec<u64>>;
    fn transforms(&mut self) -> Result<&[TransformUse]>;
    /// The keyed digester of an encrypted archive; `None` for a plain one.
    fn keyed(&self) -> Option<&Digester>;
    fn check_payload(&mut self, key: &Digest) -> Result<BlobInfo>;
}

impl<R: Read + Seek> Source for ContainerReader<R> {
    fn manifest(&self) -> &Manifest {
        Self::manifest(self)
    }
    fn blob_info(&mut self, key: &Digest) -> Result<BlobInfo> {
        Self::blob_info(self, key)
    }
    fn open_payload(&mut self, key: &Digest) -> Result<(BlobInfo, PayloadReader<'_>)> {
        Self::open_payload(self, key)
    }
    fn check_chain(&mut self) -> Result<Vec<u64>> {
        Self::check_chain(self)
    }
    fn transforms(&mut self) -> Result<&[TransformUse]> {
        Self::transforms(self)
    }
    fn keyed(&self) -> Option<&Digester> {
        self.digester()
    }
    fn check_payload(&mut self, key: &Digest) -> Result<BlobInfo> {
        Self::check_payload(self, key)
    }
}

fn describe_codec(src: &mut dyn Source, codec: &StepId) -> Result<String> {
    Ok(match codec {
        StepId::Builtin(v) => codec
            .codec()
            .map_or_else(|| format!("codec {v}"), |c| codec::name(c).to_owned()),
        StepId::Plugin(i) => {
            let t = steps::resolve(src.transforms()?, *i, Role::Codec)?;
            format!("{} format {}", t.id, t.format_version)
        }
        StepId::Other(_) => "an unknown codec".to_owned(),
    })
}

/// Refuse a step this version can't run, by its id: a plugin step is looked
/// up in the chain's table first, so a bad index or role is reported as
/// damage and a good one names the plugin it needs.
fn refuse_step(src: &mut dyn Source, id: &StepId, role: Role) -> Error {
    match id {
        StepId::Builtin(v) => steps::builtin_refusal(role, *v),
        StepId::Plugin(i) => match src.transforms() {
            Ok(table) => steps::plugin_refusal(table, *i, role),
            Err(e) => e,
        },
        StepId::Other(_) => steps::other_refusal(role),
    }
}

fn parts_of(src: &mut dyn Source, content: &Digest) -> Result<Vec<BlobInfo>> {
    let parts = content_of(src.manifest(), content)
        .ok_or_else(|| Error::Format("a file names a content the manifest doesn't hold".into()))?
        .parts
        .clone();
    parts.iter().map(|k| src.blob_info(k)).collect()
}

/// The content with this original digest, by binary search on the DER the
/// manifest is sorted by.
fn content_of<'a>(m: &'a Manifest, digest: &Digest) -> Option<&'a Content> {
    let key = digest.der_key();
    m.contents
        .binary_search_by(|c| c.original_digest.der_key().cmp(&key))
        .ok()
        .map(|i| &m.contents[i])
}

/// Restore the content with `digest`, checked, and write it to `out` if
/// given. Before anything is decoded, the parts' recorded sizes must add up
/// to the content's size, so the content's size bounds the work and the
/// output. With `out`, each part is decoded into a temp file and checked
/// against its key before any of it is written there; without, parts are
/// decoded straight into the check.
fn restore(
    src: &mut dyn Source,
    limits: &ReaderLimits,
    temp_dir: Option<&Path>,
    plugins: Option<&mut (dyn PluginSteps + 'static)>,
    digest: &Digest,
    mut out: Option<&mut dyn Write>,
) -> Result<u64> {
    let content = content_of(src.manifest(), digest)
        .ok_or_else(|| Error::Usage("no such content in the archive".into()))?
        .clone();
    if let Some(plugins) = plugins
        && needs_plugins(src, &content)?
    {
        return restore_with_plugins(src, limits, plugins, &content, out);
    }
    // This version runs no prep step. Damage in any step, or a failure to
    // read the table, is reported first; otherwise the step undone first
    // (the last) names what it needs.
    let mut refusal = None;
    for step in content.prep.iter().rev() {
        let e = refuse_step(src, &step.kind, Role::Prep);
        if !matches!(e, Error::NeedsPlugin(_) | Error::Unsupported(_)) {
            return Err(e);
        }
        refusal.get_or_insert(e);
    }
    if let Some(e) = refusal {
        return Err(e);
    }
    let mut total = 0u64;
    for part in &content.parts {
        let info = src.blob_info(part)?;
        if let StepId::Plugin(_) = info.codec.codec {
            if info.codec.implementation.is_some() {
                return format_err("a plugin codec's blob names an implementation");
            }
            return Err(refuse_step(src, &info.codec.codec, Role::Codec));
        }
        codec::check_decodable(&info.codec, limits)?;
        total = total
            .checked_add(info.decoded_size)
            .filter(|t| *t <= content.original_size)
            .ok_or_else(|| {
                Error::Format("a content's parts add up to more than its size".into())
            })?;
    }
    if total != content.original_size {
        return format_err("a content's parts add up to less than its size");
    }
    let dg = digester_for(&content.original_digest, src.keyed(), "a content digest")?;
    let mut whole = HashWriter::new(&dg);
    for part in &content.parts {
        match out.as_deref_mut() {
            Some(out) => {
                let mut staged = temp_file(temp_dir)?;
                decode_part(src, limits, part, &mut staged)?;
                staged.seek(SeekFrom::Start(0))?;
                let mut tee = Tee {
                    a: out,
                    b: &mut whole,
                };
                io::copy(&mut staged, &mut tee)?;
            }
            None => decode_part(src, limits, part, &mut whole)?,
        }
    }
    if whole.hasher.finalize() != content.original_digest.bytes() {
        return Err(Error::DigestMismatch("a restored file".into()));
    }
    Ok(whole.len)
}

/// Whether restoring `content` takes a plugin: a prep step or a part's
/// codec that is a plugin step.
fn needs_plugins(src: &mut dyn Source, content: &Content) -> Result<bool> {
    if content
        .prep
        .iter()
        .any(|p| matches!(p.kind, StepId::Plugin(_)))
    {
        return Ok(true);
    }
    for part in &content.parts {
        if matches!(src.blob_info(part)?.codec.codec, StepId::Plugin(_)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Check that `size` octets fit in `max-plugin-stream`.
fn within_stream(size: u64, limits: &ReaderLimits, what: &str) -> Result<usize> {
    usize::try_from(size)
        .ok()
        .filter(|_| size <= limits.max_plugin_stream)
        .ok_or_else(|| {
            Error::Limit(format!(
                "{what} is {size} octets, more than max-plugin-stream ({})",
                limits.max_plugin_stream
            ))
        })
}

/// Restore `content` through `plugins`, in memory: every part decoded (a
/// plugin codec's by its plugin) and checked against its key, then the prep
/// steps undone in turn from the last, each checked against the size the
/// archive records, then the whole file against its digest. Every step is
/// resolved, and every size checked against `max-plugin-stream`, before any
/// plugin is asked anything.
fn restore_with_plugins(
    src: &mut dyn Source,
    limits: &ReaderLimits,
    plugins: &mut (dyn PluginSteps + 'static),
    content: &Content,
    out: Option<&mut dyn Write>,
) -> Result<u64> {
    // Every step's table entry, and the damage checks, first.
    let mut prep = Vec::with_capacity(content.prep.len());
    for step in &content.prep {
        // Opening the archive checked that a plugin prep step names no
        // implementation, and that the last step's size is the prepped size.
        let StepId::Plugin(i) = step.kind else {
            return Err(refuse_step(src, &step.kind, Role::Prep));
        };
        prep.push(steps::resolve(src.transforms()?, i, Role::Prep)?.clone());
    }
    let mut parts = Vec::with_capacity(content.parts.len());
    for key in &content.parts {
        let info = src.blob_info(key)?;
        let codec = match info.codec.codec {
            StepId::Plugin(i) => {
                if info.codec.implementation.is_some() {
                    return format_err("a plugin codec's blob names an implementation");
                }
                Some(steps::resolve(src.transforms()?, i, Role::Codec)?.clone())
            }
            _ => {
                codec::check_decodable(&info.codec, limits)?;
                None
            }
        };
        parts.push((key, info, codec));
    }
    // Every plugin the content needs can run, before any is asked anything.
    for entry in &prep {
        plugins.check(entry, Role::Prep)?;
    }
    for step in parts.iter().filter_map(|p| p.2.as_ref()) {
        plugins.check(step, Role::Codec)?;
    }
    let streamed = content.prepped_size.unwrap_or(content.original_size);
    within_stream(content.original_size, limits, "a file")?;
    within_stream(streamed, limits, "a prepped stream")?;
    for step in &content.prep {
        within_stream(step.output_size, limits, "a prep step's output")?;
    }
    let mut total = 0u64;
    for (_, info, _) in &parts {
        within_stream(info.payload_len, limits, "a blob")?;
        total = total
            .checked_add(info.decoded_size)
            .filter(|t| *t <= streamed)
            .ok_or_else(|| {
                Error::Format("a content's parts add up to more than its size".into())
            })?;
    }
    if total != streamed {
        return format_err("a content's parts add up to less than its size");
    }
    // The prepped stream, part by part: a built-in part decoded straight
    // into it, a plugin part's payload read, undone and dropped.
    let mut data = buffer(streamed, "a prepped stream")?;
    for (key, _, codec) in &parts {
        let Some(step) = codec else {
            decode_part(src, limits, key, &mut data)?;
            continue;
        };
        let dg = digester_for(key, src.keyed(), "a blob key")?;
        let (info, mut payload) = src.open_payload(key)?;
        let mut input = buffer(info.payload_len, "a blob")?;
        payload.read_to_end(&mut input)?;
        payload.finish()?;
        let params = info.codec.params.as_ref().map_or(&[][..], |p| p.as_bytes());
        let d = plugins.undo(step, Role::Codec, params, &input, info.decoded_size)?;
        drop(input);
        if d.len() as u64 != info.decoded_size || dg.digest(&d) != **key {
            return Err(Error::DigestMismatch("a blob a plugin decoded".into()));
        }
        data.extend_from_slice(&d);
    }
    // The prep steps, undone from the last.
    // Each step's input is the size it records: the last's is the prepped
    // size, checked above, and each other's was checked as the output of
    // the step after it.
    for (i, (step, entry)) in content.prep.iter().zip(&prep).enumerate().rev() {
        let want = if i == 0 {
            content.original_size
        } else {
            content.prep[i - 1].output_size
        };
        let params = step.params.as_ref().map_or(&[][..], |p| p.as_bytes());
        data = plugins.undo(entry, Role::Prep, params, &data, want)?;
        if data.len() as u64 != want {
            return Err(Error::DigestMismatch(
                "a prep step a plugin undid gave the wrong size".into(),
            ));
        }
    }
    let digest = content
        .restored_digest
        .as_ref()
        .unwrap_or(&content.original_digest);
    let dg = digester_for(digest, src.keyed(), "a content digest")?;
    if dg.digest(&data) != *digest {
        return Err(Error::DigestMismatch("a restored file".into()));
    }
    if let Some(out) = out {
        out.write_all(&data)?;
    }
    Ok(data.len() as u64)
}

/// Decode one blob straight from the archive into `out`, and check the
/// payload against its digest and the decoded bytes against the key. A
/// damaged payload is reported as a digest mismatch even when the decoder
/// trips over it first. `out` is unverified until this returns `Ok`.
fn decode_part(
    src: &mut dyn Source,
    limits: &ReaderLimits,
    key: &Digest,
    out: &mut dyn Write,
) -> Result<()> {
    let dg = digester_for(key, src.keyed(), "a blob key")?;
    let mut check = HashWriter::new(&dg);
    let (info, mut payload) = src.open_payload(key)?;
    let decoded = {
        let mut tee = Tee {
            a: out,
            b: &mut check,
        };
        codec::decode(
            &info.codec,
            info.decoded_size,
            &mut payload,
            &mut tee,
            limits,
        )
    };
    let digest = payload.finish();
    digest?;
    decoded?;
    if check.hasher.finalize() != key.bytes() {
        return Err(Error::DigestMismatch("a decoded blob".into()));
    }
    Ok(())
}

/// The chain of manifests, then every content read back.
fn verify(
    src: &mut dyn Source,
    limits: &ReaderLimits,
    temp_dir: Option<&Path>,
    mut plugins: Option<&mut (dyn PluginSteps + 'static)>,
) -> Result<VerifyReport> {
    let manifests = src.check_chain()?.len();
    if src.keyed().is_some() {
        // A damaged sealed payload fails its AEAD check before anything
        // else reads it, so its payload digest is checked first, to say
        // which record is damaged.
        let keys: Vec<Digest> = src.manifest().blobs.iter().map(|b| b.key.clone()).collect();
        for k in &keys {
            src.check_payload(k)?;
        }
    }
    let digests: Vec<Digest> = src
        .manifest()
        .contents
        .iter()
        .map(|c| c.original_digest.clone())
        .collect();
    let mut bytes = 0;
    for d in &digests {
        bytes += restore(src, limits, temp_dir, plugins.as_deref_mut(), d, None)?;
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
    /// If a limit is out of range, or the archive isn't valid.
    pub fn open(source: R, limits: ReaderLimits) -> Result<Self> {
        Self::open_with(source, limits, &Decryption::default())
    }

    /// Open an archive with the given limits, decrypting an encrypted one
    /// with one of `dec`'s passwords.
    ///
    /// # Errors
    /// As [`Self::open`], and as [`ContainerReader::open_decrypting`].
    pub fn open_with(source: R, limits: ReaderLimits, dec: &Decryption) -> Result<Self> {
        Ok(Self {
            inner: ContainerReader::open_decrypting(source, &limits, dec)?,
            limits,
            temp_dir: None,
            plugins: None,
        })
    }

    /// Whether the archive is encrypted.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.inner.is_encrypted()
    }

    /// Undo plugin steps with `plugins` from now on. Without, a plugin step
    /// is refused, naming the plugin it needs.
    pub fn set_plugins(&mut self, plugins: Box<dyn PluginSteps>) {
        self.plugins = Some(plugins);
    }

    /// Put the temp files [`Self::extract`] stages each part in under `dir`
    /// instead of the system's temp folder. Each holds one decoded part.
    pub fn set_temp_dir(&mut self, dir: Option<PathBuf>) {
        self.temp_dir = dir;
    }

    /// The files in the archive, sorted by path.
    #[must_use]
    pub fn entries(&self) -> &[FileEntry] {
        &self.inner.manifest().files
    }

    /// Every folder, sorted by path.
    #[must_use]
    pub fn folders(&self) -> &[FolderEntry] {
        self.inner.manifest().folders.as_deref().unwrap_or_default()
    }

    /// Every symbolic link, sorted by path.
    #[must_use]
    pub fn links(&self) -> &[LinkEntry] {
        self.inner.manifest().links.as_deref().unwrap_or_default()
    }

    /// The content a file entry names, or `None` for an entry from
    /// elsewhere.
    #[must_use]
    pub fn content(&self, entry: &FileEntry) -> Option<&Content> {
        content_of(self.inner.manifest(), &entry.content)
    }

    /// The blobs a file entry's content is made of, in order, with each
    /// one's codec and sizes, for listing. Nothing is decoded.
    ///
    /// # Errors
    /// `Format` when the entry's content isn't in the manifest, and the
    /// container's errors for a blob it can't read.
    pub fn parts(&mut self, entry: &FileEntry) -> Result<Vec<BlobInfo>> {
        parts_of(&mut self.inner, &entry.content)
    }

    /// How `list` names a part's codec: a built-in's name, or a plugin
    /// step's id and format version from the chain's table. A value or
    /// index this version can't resolve is named as it stands.
    ///
    /// # Errors
    /// If the chain's table can't be read, or a plugin step's index or role
    /// is damaged.
    pub fn codec_name(&mut self, codec: &StepId) -> Result<String> {
        describe_codec(&mut self.inner, codec)
    }

    /// The plugin step at `index` in the chain's table, for a step in
    /// `role`: its id, format version and `impl`, to name the plugin it
    /// needs.
    ///
    /// # Errors
    /// If the table can't be read, or the index or role is damaged.
    pub fn plugin_step(&mut self, index: u64, role: Role) -> Result<TransformUse> {
        steps::resolve(self.inner.transforms()?, index, role).cloned()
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

    /// Write the file at `path` to `out`, and return its size. At most the
    /// file's recorded size is written. Each part is decoded and checked
    /// against its key before any of it reaches `out`; a file of several
    /// parts is checked as a whole only at the end, so a caller writing to
    /// its destination should write to a temp file and move it into place
    /// only after `Ok`.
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
        restore(
            &mut self.inner,
            &self.limits,
            self.temp_dir.as_deref(),
            self.plugins.as_deref_mut(),
            &entry,
            Some(out),
        )
    }

    /// The size of the content `digest` as the manifest gives it, if it
    /// lists it.
    #[must_use]
    pub fn content_size(&self, digest: &Digest) -> Option<u64> {
        content_of(self.inner.manifest(), digest).map(|c| c.original_size)
    }

    /// Decode the content `digest`, such as an alternate data stream's,
    /// into `out`, checked as a file's is, and give its size.
    ///
    /// # Errors
    /// [`Error::Usage`] when the manifest lists no such content, or the
    /// reader's errors.
    pub fn extract_content(&mut self, digest: &Digest, out: &mut dyn Write) -> Result<u64> {
        restore(
            &mut self.inner,
            &self.limits,
            self.temp_dir.as_deref(),
            self.plugins.as_deref_mut(),
            digest,
            Some(out),
        )
    }

    /// Check the whole archive: the chain of manifests, then every content
    /// read back the way extract reads it, without writing it anywhere.
    ///
    /// # Errors
    /// The first problem found.
    pub fn verify(&mut self) -> Result<VerifyReport> {
        verify(
            &mut self.inner,
            &self.limits,
            self.temp_dir.as_deref(),
            self.plugins.as_deref_mut(),
        )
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

/// The file at `source`, opened to read; an error when it isn't the file
/// of the device and inode `identity` its metadata was read from.
fn open_checked(source: &Path, identity: Option<(u64, u64)>) -> Result<File> {
    let file = File::open(source)?;
    let here = crate::files::identity_of(&file.metadata()?);
    if identity.is_some_and(|id| here != Some(id)) {
        return Err(Error::Usage(format!(
            "{} was replaced after its metadata was read",
            source.display()
        )));
    }
    Ok(file)
}

/// The entry for a folder at `path`.
fn folder_entry(
    path: &str,
    meta: &FileMeta,
    opts: &Options,
    report: &mut Report,
) -> Result<FolderEntry> {
    let (modified, rest) = recorded(path, meta, opts, report)?;
    Ok(FolderEntry {
        path: path.to_owned(),
        modified,
        mode: meta.mode,
        meta: rest,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::Cursor;
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::format::{Codec, CodecInfo};

    type Mem = Cursor<Vec<u8>>;

    #[test]
    fn an_append_asked_to_encrypt_never_appends_in_the_clear() {
        let plain = {
            let mut w =
                ArchiveWriter::create(Cursor::new(Vec::new()), Options::default()).expect("create");
            w.add_reader("a.txt", &mut &b"alpha"[..], FileMeta::default())
                .expect("add");
            w.finish().expect("finish").0
        };
        let bad = |r: Result<ArchiveWriter<Cursor<Vec<u8>>>>| match r {
            Ok(_) => panic!("refused"),
            Err(e) => e.to_string(),
        };
        let none = Options {
            encryption: Some(Encryption::new(vec![])),
            ..Options::default()
        };
        let e = bad(ArchiveWriter::append(plain.clone(), none));
        assert!(e.contains("password"), "{e}");
        let e = bad(ArchiveWriter::append_decrypting(
            plain.clone(),
            Options {
                encryption: Some(Encryption::new(vec![])),
                ..Options::default()
            },
            Decryption::default(),
        ));
        assert!(e.contains("takes no encryption options"), "{e}");
        let mut w =
            ArchiveWriter::append_decrypting(plain, Options::default(), Decryption::default())
                .expect("append");
        let moved = w.rename("a.txt", "b.txt").expect("rename");
        assert_eq!(moved.len(), 1);
        assert_eq!(w.paths().collect::<Vec<_>>(), ["b.txt"]);
        assert_eq!(w.remove_tree("b.txt").expect("remove"), ["b.txt"]);
    }

    #[test]
    fn a_later_name_is_its_first_names_file_or_a_plain_file() {
        let when = |s| Some(UNIX_EPOCH + Duration::from_secs(s));
        let meta = |key, secs, mode| FileMeta {
            hard_link: Some(key),
            modified: when(secs),
            mode: Some(mode),
            ..FileMeta::default()
        };
        let mut w =
            ArchiveWriter::create(Cursor::new(Vec::new()), Options::default()).expect("create");
        w.add_reader("a", &mut &b"one"[..], meta(1, 10, 0o644))
            .expect("a");
        // Changed while collect read the names apart: the first's.
        w.add_reader("b", &mut &b"one"[..], meta(1, 20, 0o600))
            .expect("b");
        // Other bytes under the same key aren't that file.
        w.add_reader("c", &mut &b"two"[..], meta(1, 30, 0o600))
            .expect("c");
        let (out, report) = w.finish().expect("finish");
        let outcomes: Vec<_> = report.files.iter().map(|f| f.outcome.clone()).collect();
        assert_eq!(outcomes[1], Outcome::HardLink);
        let r = crate::container::ContainerReader::open(out).expect("open");
        let files = &r.manifest().files;
        assert_eq!(files[0].link_group, Some(1));
        assert_eq!(
            FileEntry {
                path: "a".into(),
                ..files[1].clone()
            },
            files[0]
        );
        assert_eq!(files[2].link_group, None);
        assert_eq!(files[2].mode, Some(0o600));
    }

    #[test]
    fn streams_a_reader_would_refuse_are_left_out() {
        let opts = Options {
            max_streams: 2,
            ..Options::default()
        };
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
        w.add_reader_with_streams(
            "a",
            &mut &b"main"[..],
            &mut [
                ("b", &mut &b"1"[..]),
                ("a:b", &mut &b"2"[..]),
                ("B", &mut &b"3"[..]),
                ("c", &mut &b"4"[..]),
                ("d", &mut &b"5"[..]),
            ],
            FileMeta::default(),
        )
        .expect("add");
        assert_eq!(w.core.report.left_out.0, 3);
        let first = w.core.report.left_out.1.clone().expect("a reason");
        assert!(first.contains("a colon"), "{first}");
        // A stream that can't be opened, as one gone since collect.
        let gone = || Err(Error::Usage("gone".into()));
        let rest = w
            .core
            .with_streams(&mut w.inner, "z", None, &[("s".to_owned(), &gone)])
            .expect("left out");
        assert_eq!(rest, None);
        assert_eq!(w.core.report.left_out.0, 4);
        let (out, _) = w.finish().expect("finish");
        let r = crate::container::ContainerReader::open(out).expect("open");
        let names: Vec<_> = r.manifest().files[0]
            .meta
            .as_ref()
            .and_then(|m| m.streams.as_ref())
            .expect("streams")
            .iter()
            .map(|s| s.name.clone())
            .collect();
        // Sorted: "B", "a:b", "b", "c", "d"; "a:b" is refused, "b" is "B",
        // and "d" is past max-streams.
        assert_eq!(names, ["B", "c"]);
    }

    #[cfg(not(windows))]
    #[test]
    fn streams_that_cant_be_read_here_are_left_out() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("a");
        std::fs::write(&file, "main").expect("write");
        let meta = FileMeta {
            streams: vec!["s".into()],
            ..FileMeta::default()
        };
        let mut w =
            ArchiveWriter::create(Cursor::new(Vec::new()), Options::default()).expect("create");
        w.add_file("a", &file, meta.clone()).expect("file");
        w.add_folder_from("d", dir.path(), meta.clone())
            .expect("folder");
        assert_eq!(w.core.report.left_out.0, 2);
        // Streams collect couldn't list are counted too.
        let unread = FileMeta {
            streams_unread: Some("refused".into()),
            ..FileMeta::default()
        };
        w.add_file("b", &file, unread).expect("unread");
        assert_eq!(w.core.report.left_out.0, 3);
        let (out, _) = w.finish().expect("finish");
        let r = crate::container::ContainerReader::open(out).expect("open");
        assert_eq!(r.manifest().files[0].meta, None);
        // Streams not asked for are never opened, so nothing is left out.
        let opts = Options {
            record: Record {
                streams: false,
                ..Record::default()
            },
            ..Options::default()
        };
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
        let meta = FileMeta {
            streams: vec!["s".into()],
            ..FileMeta::default()
        };
        w.add_file("a", &file, meta).expect("file");
        assert_eq!(w.core.report.left_out.0, 0);
    }

    #[test]
    fn link_group_numbers_run_out_with_an_error() {
        assert_eq!(crate::container::next_group_after(None).expect("one"), 1);
        assert_eq!(
            crate::container::next_group_after(Some(7)).expect("eight"),
            8
        );
        let e = crate::container::next_group_after(Some(u64::MAX)).expect_err("none left");
        assert!(e.to_string().contains("every link group number"), "{e}");
    }

    #[test]
    fn a_buffer_that_cant_be_had_is_refused_not_an_abort() {
        assert_eq!(buffer(16, "a test").expect("small").capacity(), 16);
        let e = buffer(u64::MAX, "a test").expect_err("huge");
        assert!(e.to_string().contains("no memory for a test"), "{e}");
    }

    #[test]
    fn plugins_say_yes_to_every_check_unless_they_know_better() {
        struct Any;
        impl PluginSteps for Any {
            fn undo(
                &mut self,
                _: &TransformUse,
                _: Role,
                _: &[u8],
                i: &[u8],
                _: u64,
            ) -> Result<Vec<u8>> {
                Ok(i.to_vec())
            }
        }
        let step = TransformUse {
            id: "1.2.3".parse().expect("oid"),
            format_version: 1,
            implementation: "x 1".into(),
        };
        assert!(Any.check(&step, Role::Codec).is_ok());
        assert_eq!(
            Any.undo(&step, Role::Codec, &[], b"ab", 2).expect("undo"),
            b"ab"
        );
    }

    #[test]
    fn an_append_adopts_only_recorded_sizes_it_can_cut_with() {
        let sizes = ChunkSizes {
            threshold: 65536,
            min: 4096,
            avg: 8192,
            max: 32768,
        };
        let recorded = sizes.params();
        let mut opts = Options::default();
        let used = choose_chunking(
            &mut opts,
            Some(&recorded),
            crate::format::ChunkingAlgorithm::FastCdc2020,
        );
        assert_eq!(used, Some(ChunkSizesUsed::Adopted(sizes)));
        assert_eq!(opts.chunking, Some(Chunking::On(sizes)));
        // Sizes set in the options win, and differ, or are the same.
        let mut off = Options {
            chunking: Some(Chunking::Off),
            ..Options::default()
        };
        let used = choose_chunking(
            &mut off,
            Some(&recorded),
            crate::format::ChunkingAlgorithm::FastCdc2020,
        );
        assert!(matches!(
            used,
            Some(ChunkSizesUsed::Changed { now: None, .. })
        ));
        assert_eq!(off.chunking, Some(Chunking::Off));
        let mut same = Options {
            chunking: Some(Chunking::On(sizes)),
            ..Options::default()
        };
        assert_eq!(
            choose_chunking(
                &mut same,
                Some(&recorded),
                crate::format::ChunkingAlgorithm::FastCdc2020
            ),
            None
        );
        // Nothing recorded: nothing to say.
        let mut none = Options::default();
        assert_eq!(
            choose_chunking(
                &mut none,
                None,
                crate::format::ChunkingAlgorithm::FastCdc2020
            ),
            None
        );
        // Sizes this chunker can't take, or another version's: the defaults.
        let odd = ChunkingParams {
            min_size: 4095,
            ..recorded.clone()
        };
        let used = choose_chunking(
            &mut none,
            Some(&odd),
            crate::format::ChunkingAlgorithm::FastCdc2020,
        );
        assert!(none.chunking.is_none());
        assert_eq!(
            used,
            Some(ChunkSizesUsed::Changed {
                recorded: odd,
                now: Some(ChunkSizes::default())
            })
        );
        let older = ChunkingParams {
            implementation: "fastcdc 4.0.0".into(),
            ..recorded
        };
        let mut set = Options {
            chunking: Some(Chunking::On(sizes)),
            ..Options::default()
        };
        let used = choose_chunking(
            &mut set,
            Some(&older),
            crate::format::ChunkingAlgorithm::FastCdc2020,
        );
        assert!(matches!(used, Some(ChunkSizesUsed::Changed { now: Some(s), .. }) if s == sizes));
    }

    #[test]
    fn the_chunk_budget_keeps_a_manifest_readable() {
        let h = HashAlgorithm::Sha2_256;
        let most = limits::MAX_RECORDS
            .default
            .min(limits::MAX_MANIFEST.default / 64);
        assert_eq!(chunk_budget(h, 0), most / 2);
        assert_eq!(chunk_budget(h, 10), (most - 10) / 2);
        assert_eq!(chunk_budget(h, u64::MAX), 0);
        // Longer digests leave room for fewer chunks.
        let long = chunk_budget(HashAlgorithm::Sha2_512, 0);
        assert_eq!(long, limits::MAX_MANIFEST.default / 128 / 2);
    }

    /// A container writer whose manifest looks nearly full: `room` entries
    /// short of the budget's limit.
    struct Full {
        cw: ContainerWriter<Cursor<Vec<u8>>>,
        room: u64,
    }

    impl Sink for Full {
        fn has_content(&self, d: &Digest) -> bool {
            self.cw.has_content(d)
        }
        fn next_link_group(&self) -> Result<u64> {
            self.cw.next_link_group()
        }
        fn link_group_of(&self, path: &str) -> Option<u64> {
            self.cw.link_group_of(path)
        }
        fn link_groups(&self) -> BTreeMap<u64, Vec<String>> {
            self.cw.link_groups()
        }
        fn keyed(&self) -> Option<Digester> {
            None
        }
        fn gear(&self) -> Result<chunk::Gear> {
            Ok(chunk::Gear::plain())
        }
        fn has_blob(&self, d: &Digest) -> bool {
            self.cw.has_blob(d)
        }
        fn check_reuse(&mut self, d: &Digest, content: bool) -> Result<()> {
            self.cw.check_reuse(d, content)
        }
        fn step_index(&mut self, step: &TransformUse) -> Result<u64> {
            Sink::step_index(&mut self.cw, step)
        }
        fn blob_plugin_codec(&mut self, key: &Digest) -> Result<Option<TransformUse>> {
            Sink::blob_plugin_codec(&mut self.cw, key)
        }
        fn write_blob(
            &mut self,
            key: Digest,
            info: CodecInfo,
            size: u64,
            p: &mut dyn ReadSeek,
        ) -> Result<u64> {
            Sink::write_blob(&mut self.cw, key, info, size, p)
        }
        fn add_content(&mut self, c: Content) -> Result<()> {
            self.cw.add_content(c)
        }
        fn add_file(&mut self, f: FileEntry) -> Result<()> {
            self.cw.add_file(f)
        }
        fn set_chunking(&mut self, p: ChunkingParams) {
            Sink::set_chunking(&mut self.cw, p);
        }
        fn entries(&self) -> u64 {
            let most = chunk_budget(HashAlgorithm::default(), 0) * 2;
            most - self.room + self.cw.entries()
        }
    }

    #[test]
    fn a_file_past_the_chunk_budget_is_stored_whole() {
        let header = ArchiveHeader {
            version: VERSION_V1,
            digest_algorithm: HashAlgorithm::Sha2_256,
            created: GeneralizedTime::from_unix_duration(Duration::from_secs(1)).expect("time"),
            tool: None,
        };
        let cw = ContainerWriter::create(Cursor::new(Vec::new()), &header).expect("create");
        // Room for 12 chunks: each may add a blob and a part.
        let mut sink = Full { cw, room: 24 };
        let opts = Options {
            chunking: Some(Chunking::On(ChunkSizes {
                threshold: 1,
                min: 1024,
                avg: 2048,
                max: 4096,
            })),
            jobs: 1,
            ..Options::default()
        };
        let mut core = WriterCore::new(opts, None, chunk::Gear::plain());
        let dir = tempfile::tempdir().expect("dir");
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let noise: Vec<u8> = (0..64 * 1024)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let (big, small) = (dir.path().join("big"), dir.path().join("small"));
        std::fs::write(&big, &noise).expect("big");
        std::fs::write(&small, &noise[..8192]).expect("small");
        let open = || Ok(File::open(&big)?);
        let open2 = || Ok(File::open(&small)?);
        core.add(&mut sink, "small", &open2, FileMeta::default(), &[])
            .expect("small");
        let used = sink.cw.entries();
        assert!(used > 2, "the small file was cut: {used} entries");
        core.add(&mut sink, "big", &open, FileMeta::default(), &[])
            .expect("big");
        // The big file is one blob and one part.
        assert_eq!(sink.cw.entries(), used + 2);
        assert_eq!(core.report.stored_whole, vec!["big".to_owned()]);
        let parts = &core.report.files;
        assert!(matches!(
            parts[1].outcome,
            Outcome::Written { chunks: None, .. }
        ));
    }

    #[test]
    fn a_chunk_that_changed_since_it_was_cut_is_refused() {
        let hash = HashAlgorithm::default();
        let data = text(100);
        let c = Cut {
            offset: 10,
            len: 20,
            key: Digest::of(hash, &data[10..30]),
        };
        let mut src = Cursor::new(data.clone());
        assert_eq!(
            read_chunk(&mut src, &c, &Digester::Plain(hash)).expect("read"),
            &data[10..30]
        );
        let other = Cut {
            key: Digest::of(hash, b"something else"),
            ..c.clone()
        };
        let e = read_chunk(&mut src, &other, &Digester::Plain(hash)).expect_err("changed");
        assert!(e.to_string().contains("changed while it was read"), "{e}");
        let past = Cut { offset: 90, ..c };
        assert!(
            read_chunk(&mut src, &past, &Digester::Plain(hash)).is_err(),
            "cut short"
        );
    }

    #[test]
    fn chunks_are_encoded_only_when_that_makes_them_smaller() {
        let hash = HashAlgorithm::default();
        let settings = CodecSettings::default();
        let zstd = Plan::Zstd {
            level: 3,
            long_distance: false,
        };
        let t = text(20_000);
        let key = Digest::of(hash, &t);
        let (info, out) = encode_chunk(
            zstd,
            &settings,
            &t,
            (&key, &Digester::Plain(HashAlgorithm::Sha2_256)),
        )
        .expect("encode");
        assert_eq!(info.codec, StepId::Builtin(Codec::Zstd as u32));
        assert!(out.expect("encoded").len() < t.len());
        let (info, out) = encode_chunk(
            Plan::Stored,
            &settings,
            &t,
            (&key, &Digester::Plain(HashAlgorithm::Sha2_256)),
        )
        .expect("stored");
        assert_eq!(info.codec, StepId::Builtin(Codec::Stored as u32));
        assert!(out.is_none());
        // Octets zstd can't shrink are stored.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
            })
            .collect();
        let (info, out) = encode_chunk(
            zstd,
            &settings,
            &noise,
            (
                &Digest::of(hash, &noise),
                &Digester::Plain(HashAlgorithm::Sha2_256),
            ),
        )
        .expect("noise");
        assert_eq!(info.codec, StepId::Builtin(Codec::Stored as u32));
        assert!(out.is_none());
        // A key the decoded chunk doesn't match is a failure, never a blob
        // under the wrong key.
        let wrong = Digest::of(hash, b"other");
        let e = encode_chunk(
            zstd,
            &settings,
            &t,
            (&wrong, &Digester::Plain(HashAlgorithm::Sha2_256)),
        )
        .expect_err("wrong key");
        assert!(matches!(e, Error::DigestMismatch(_)), "{e}");
    }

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
    fn parts_name_each_blob_and_its_codec() {
        let (bytes, _) = write(Options::default(), &[("a", &text(5000))]);
        let mut r = open(&bytes);
        let entry = r.entries()[0].clone();
        let parts = r.parts(&entry).expect("parts");
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].decoded_size, 5000);
        assert_ne!(parts[0].codec.codec, Codec::Stored);
        let mut odd = entry;
        odd.content = parts[0].payload_digest.clone();
        assert!(r.parts(&odd).is_err());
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
            ..FileMeta::default()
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
            ..FileMeta::default()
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
        let (c, report) = w.finish().expect("finish");
        assert_eq!(
            report.files[0].outcome,
            Outcome::BlobFound {
                not_read_back: None
            }
        );
        assert_eq!(report.checked, 1);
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
            codec: Codec::Zstd.into(),
            implementation: Some(codec::zstd_impl()),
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
            codec: Codec::Stored.into(),
            implementation: Some(codec::stored_impl()),
            params: None,
        };
        let mut encoded = vec![
            Encoded {
                plan: Plan::Stored,
                codec: Codec::Stored,
                info: stored_info,
                file: None,
                size: data.len() as u64,
            },
            Encoded {
                plan: Plan::Zstd {
                    level: 3,
                    long_distance: false,
                },
                codec: Codec::Zstd,
                info: zstd_info.clone(),
                file: Some(junk),
                size: 8,
            },
        ];
        let sizes: Vec<CandidateSize> = encoded
            .iter()
            .map(|e| CandidateSize {
                codec: e.codec,
                size: e.size,
                experimental: false,
            })
            .collect();
        let (i, fallbacks) = choose(
            &mut encoded,
            &sizes,
            10,
            (&digest, &Digester::Plain(HashAlgorithm::Sha2_256)),
            data.len() as u64,
        )
        .expect("stored");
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
            plan: Plan::Zstd {
                level: 3,
                long_distance: false,
            },
            codec: Codec::Zstd,
            info,
            file: Some(other),
            size: len,
        }];
        let err = choose(
            &mut only,
            &[CandidateSize {
                codec: Codec::Zstd,
                size: len,
                experimental: false,
            }],
            10,
            (&digest, &Digester::Plain(HashAlgorithm::Sha2_256)),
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
            codec: Codec::Stored.into(),
            implementation: Some(codec::stored_impl()),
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
            meta: None,
            path: path.into(),
            content: d,
            modified: None,
            mode: None,
            link_group: None,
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
                prepped_size: None,
            };
            file(
                cw,
                "size",
                plain(Digest::of(HashAlgorithm::Sha2_256, b"hello!"), 6),
            );
            file(
                cw,
                "short",
                plain(Digest::of(HashAlgorithm::Sha2_256, b"hell"), 4),
            );
            // The same blob many times, for a content that claims 5 bytes.
            let mut repeated = plain(Digest::of(HashAlgorithm::Sha2_256, b"bomb?"), 5);
            repeated.parts = vec![k.clone(); 1000];
            file(cw, "repeated", repeated);
            file(
                cw,
                "digest",
                plain(Digest::of(HashAlgorithm::Sha2_256, b"jello"), 5),
            );
            let mut prepped = plain(Digest::of(HashAlgorithm::Sha2_256, b"hello"), 5);
            prepped.prep = vec![crate::format::PrepStep {
                kind: StepId::Builtin(9),
                implementation: Some("someday 1.0".into()),
                reversible: true,
                output_size: 5,
                params: None,
            }];
            prepped.prepped_size = Some(5);
            file(cw, "prep", prepped);
        });
        let err = |p: &str| extract(&bytes, p).expect_err(p).to_string();
        assert!(err("size").contains("add up to less than its size"));
        assert!(err("short").contains("add up to more than its size"));
        assert!(err("repeated").contains("add up to more than its size"));
        assert!(err("digest").contains("a restored file"));
        assert!(err("prep").contains("needs a newer lysis: the built-in prep value 9"));
        assert!(err("none").contains("no file"));
        assert!(open(&bytes).verify().is_err());
        let mut r = open(&bytes);
        let missing = Digest::of(HashAlgorithm::Sha2_256, b"nothing");
        assert!(
            restore(
                &mut r.inner,
                &ReaderLimits::default(),
                None,
                None,
                &missing,
                None
            )
            .is_err()
        );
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
                    prepped_size: None,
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
                codec: StepId::Builtin(5),
                implementation: Some("someday 1.0".into()),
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
                    prepped_size: None,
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

    /// A stream that can be made to fail writes or to garble reads.
    #[derive(Debug)]
    struct Flaky {
        inner: Mem,
        garble: std::rc::Rc<std::cell::Cell<bool>>,
        fail_writes: std::rc::Rc<std::cell::Cell<bool>>,
    }

    impl Read for Flaky {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            if self.garble.get() {
                buf[..n].iter_mut().for_each(|b| *b ^= 0xff);
            }
            Ok(n)
        }
    }

    impl Write for Flaky {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_writes.get() {
                return Err(io::Error::other("disk full"));
            }
            self.inner.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Seek for Flaky {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    #[test]
    fn a_failed_finish_hands_back_the_file_and_where_to_cut_it() {
        let garble = std::rc::Rc::new(std::cell::Cell::new(false));
        let fail = std::rc::Rc::new(std::cell::Cell::new(false));
        let base = write(Options::default(), &[("a", &text(1000))]).0;
        let start = base.len() as u64;
        let mut f = Flaky {
            inner: Cursor::new(base),
            garble: garble.clone(),
            fail_writes: fail.clone(),
        };
        f.seek(SeekFrom::End(0)).expect("end");
        let mut w = ArchiveWriter::append(f, Options::default()).expect("append");
        w.add_reader("b", &mut &text(2000)[..], FileMeta::default())
            .expect("add");
        garble.set(true);
        let e = w.finish().expect_err("read-back fails");
        assert_eq!(e.start, start);
        let file = e.file.as_ref().expect("file handed back");
        assert!(file.inner.get_ref().len() as u64 > start);
        assert!(!e.to_string().is_empty());
        assert!(std::error::Error::source(&e).is_some());
        garble.set(false);
        let mut w = ArchiveWriter::create(
            Flaky {
                inner: Cursor::new(Vec::new()),
                garble: garble.clone(),
                fail_writes: fail.clone(),
            },
            Options::default(),
        )
        .expect("create");
        w.add_reader("c", &mut &b"x"[..], FileMeta::default())
            .expect("add");
        fail.set(true);
        let e = w.finish().expect_err("write fails");
        assert!(e.file.is_none());
        assert_eq!(e.start, 0);
    }

    #[test]
    fn a_candidate_that_cant_encode_is_reported_and_skipped() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("a.txt");
        std::fs::write(&path, text(3000)).expect("write");
        let opts = Options {
            temp_dir: Some(dir.path().join("missing")),
            ..Options::default()
        };
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
        w.add_file("a.txt", &path, FileMeta::default())
            .expect("add");
        let (c, report) = w.finish().expect("finish");
        let Outcome::Written {
            codec, fallbacks, ..
        } = &report.files[0].outcome
        else {
            panic!("written");
        };
        assert_eq!(*codec, Codec::Stored);
        assert_eq!(fallbacks.len(), 3);
        assert!(fallbacks.iter().all(|(_, m)| m.contains("encoding failed")));
        assert_eq!(extract(c.get_ref(), "a.txt").expect("a"), text(3000));
    }

    #[test]
    fn a_file_that_changes_while_it_is_read_is_refused_by_name() {
        let dir = tempfile::tempdir().expect("dir");
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, text(3000)).expect("a");
        std::fs::write(&b, &text(3001)[1..]).expect("b");
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let open = || {
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(File::open(if n == 0 { &a } else { &b })?)
        };
        let header = ArchiveHeader {
            version: VERSION_V1,
            digest_algorithm: HashAlgorithm::Sha2_256,
            created: GeneralizedTime::from_unix_duration(Duration::from_secs(1)).expect("time"),
            tool: None,
        };
        let mut cw = ContainerWriter::create(Cursor::new(Vec::new()), &header).expect("create");
        let mut core = WriterCore::new(Options::default(), None, chunk::Gear::plain());
        let err = core
            .add(&mut cw, "a", &open, FileMeta::default(), &[])
            .expect_err("changed")
            .to_string();
        assert!(err.contains("changed while it was read"), "{err}");
    }

    #[test]
    fn an_encrypted_archive_is_appended_to_with_its_password() {
        use crate::crypt::{Argon2Profile, PasswordSpec};
        let enc = Encryption::new(vec![
            PasswordSpec::with_profile(b"pw", Argon2Profile::Owasp12Mib).expect("spec"),
        ]);
        let opts = Options {
            encryption: Some(enc),
            ..Options::default()
        };
        let w = ArchiveWriter::create(Cursor::new(Vec::new()), opts.clone()).expect("create");
        let (file, _) = w.finish().expect("finish");
        let plain = Options::default();
        let err = ArchiveWriter::append(file.clone(), plain).expect_err("no password");
        assert!(err.to_string().contains("give its password"), "{err}");
        let mut w = ArchiveWriter::append(file, opts).expect("with the password");
        w.add_reader("a", &mut &b"alpha"[..], FileMeta::default())
            .expect("add");
        let (file, _) = w.finish().expect("finish");
        let mut r =
            ArchiveReader::open_with(file, ReaderLimits::default(), &Decryption::new(&[b"pw"]))
                .expect("open");
        assert_eq!(r.verify().expect("verify").manifests, 2);
    }

    #[test]
    fn an_append_reads_back_with_whichever_key_or_password_opened_it() {
        use crate::crypt::{Argon2Profile, KeySpec, PasswordSpec};
        let k1 = KeySpec::new(&[1; 32], None).expect("key");
        let kx = KeySpec::new(&[2; 32], None).expect("key");
        let pw = || PasswordSpec::with_profile(b"pw", Argon2Profile::Owasp12Mib).expect("spec");
        let made = |enc: Encryption| {
            let opts = Options {
                encryption: Some(enc),
                ..Options::default()
            };
            let w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
            w.finish().expect("finish").0
        };
        let appended = |file, enc: Encryption| {
            let opts = Options {
                encryption: Some(enc),
                ..Options::default()
            };
            let mut w = ArchiveWriter::append(file, opts).expect("append");
            w.add_reader("a", &mut &b"alpha"[..], FileMeta::default())
                .expect("add");
            w.finish().map(|(f, _)| f).map_err(|e| e.error)
        };
        let keyed = made(Encryption::with_keys(vec![k1.clone()]));
        let labelled = KeySpec::new(&[1; 32], Some(b"other")).expect("key");
        appended(
            keyed.clone(),
            Encryption::with_keys(vec![kx.clone(), k1.clone()]),
        )
        .expect("the second key opened it");
        appended(keyed, Encryption::with_keys(vec![labelled, k1.clone()]))
            .expect("the unlabelled key opened it");
        let protected = made(Encryption::new(vec![pw()]));
        let file = appended(
            protected,
            Encryption {
                keys: vec![kx],
                ..Encryption::new(vec![pw()])
            },
        )
        .expect("the password opened it");
        let mut r =
            ArchiveReader::open_with(file, ReaderLimits::default(), &Decryption::new(&[b"pw"]))
                .expect("open");
        assert_eq!(r.verify().expect("verify").manifests, 2);
        // A key never appends to a plain archive.
        let plain = ArchiveWriter::create(Cursor::new(Vec::new()), Options::default())
            .expect("create")
            .finish()
            .expect("finish")
            .0;
        let opts = Options {
            encryption: Some(Encryption::with_keys(vec![k1])),
            ..Options::default()
        };
        let e = ArchiveWriter::append(plain, opts).expect_err("plain");
        assert!(e.to_string().contains("plain archive"), "{e}");
    }

    #[test]
    fn every_hash_cuts_and_appends_an_encrypted_archive() {
        use crate::crypt::{Argon2Profile, PasswordSpec};
        let data: Vec<u8> = (0..8192u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
            .collect();
        for hash in HashAlgorithm::ALL {
            let opts = Options {
                hash,
                encryption: Some(Encryption::new(vec![
                    PasswordSpec::with_profile(b"pw", Argon2Profile::Owasp12Mib).expect("spec"),
                ])),
                chunking: Some(Chunking::On(ChunkSizes {
                    threshold: 2048,
                    min: 64,
                    avg: 256,
                    max: 1024,
                })),
                ..Options::default()
            };
            let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts.clone())
                .unwrap_or_else(|e| panic!("{hash:?}: {e}"));
            w.add_reader("a", &mut &data[..], FileMeta::default())
                .unwrap_or_else(|e| panic!("{hash:?}: {e}"));
            let (file, _) = w.finish().expect("finish");
            let mut w =
                ArchiveWriter::append(file, opts).unwrap_or_else(|e| panic!("{hash:?}: {e}"));
            w.add_reader("b", &mut &data[1000..], FileMeta::default())
                .unwrap_or_else(|e| panic!("{hash:?}: {e}"));
            let (file, _) = w.finish().expect("finish");
            let mut r =
                ArchiveReader::open_with(file, ReaderLimits::default(), &Decryption::new(&[b"pw"]))
                    .unwrap_or_else(|e| panic!("{hash:?}: {e}"));
            assert_eq!(r.verify().expect("verify").manifests, 2, "{hash:?}");
            let mut out = Vec::new();
            r.extract("b", &mut out).expect("extract");
            assert_eq!(out, data[1000..], "{hash:?}");
        }
    }

    #[test]
    fn an_encrypted_archive_is_cut_and_its_digests_are_keyed() {
        use crate::crypt::{Argon2Profile, PasswordSpec};
        let enc = Encryption::new(vec![
            PasswordSpec::with_profile(b"pw", Argon2Profile::Owasp12Mib).expect("spec"),
        ]);
        let opts = Options {
            encryption: Some(enc),
            chunking: Some(Chunking::On(ChunkSizes::default())),
            ..Options::default()
        };
        opts.check().expect("an encrypted archive is cut too");
        let h = HashAlgorithm::Sha2_256;
        let k = Digester::keyed(h, b"k");
        let plain = Digest::of(h, b"x");
        assert!(digester_for(&plain, Some(&k), "a digest").is_err());
        assert_eq!(
            digester_for(&k.digest(b"x"), Some(&k), "a digest").expect("keyed"),
            k
        );
    }
}
