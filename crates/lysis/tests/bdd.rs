//! BDD acceptance tests for the library API. Feature files live in
//! `tests/features/`. Run with `cargo test -p lysis --test bdd`.

use std::io::{Cursor, Read, Seek, SeekFrom};

use cucumber::{World, given, then, when};
use der::asn1::GeneralizedTime;
use der::{Decode, Encode};
use lysis::HashAlgorithm;
use lysis::archive::Encryption;
use lysis::archive::{
    ArchiveReader, ArchiveWriter, ChunkReport, ChunkSizes, ChunkSizesUsed, Chunking, FileMeta,
    Options, Outcome, Report,
};
use lysis::codec::{CandidateSize, XzParams, ZstdParams};
use lysis::container::{ContainerReader, ContainerWriter, TrailerInfo, read_trailer, walk_records};
use lysis::crypt::{
    self, Aead, Argon2Profile, ContentKey, Decryption, EpochContext, KeySpec, OpenReader,
    PasswordBudget, PasswordLimits, PasswordSpec, SealWriter,
};
use lysis::format::{
    ArchiveHeader, Codec, CodecInfo, Content, Digest, FileEntry, FolderEntry, LinkEntry, Manifest,
    PrepStep, RecordKind, StepId, Trailer, TransformUse, VERSION_V1, wrap_record,
};
use lysis::format::{Argon2idParams, KeyEpoch, KeySlot, PasswordSlot};
use lysis::limits::ReaderLimits;

type Writer = ContainerWriter<Cursor<Vec<u8>>>;

#[derive(Debug, Default, World)]
struct LibWorld {
    version_line: Option<String>,
    writer: Option<Writer>,
    archive: Vec<u8>,
    before_append: Vec<u8>,
    error: Option<String>,
    trailer: Option<TrailerInfo>,
    bytes_read: u64,
    last_data: Vec<u8>,
    archive_writer: Option<ArchiveWriter<Cursor<Vec<u8>>>>,
    added: std::collections::BTreeMap<String, Vec<u8>>,
    report: Option<Report>,
    sizes: Vec<CandidateSize>,
    winner: Option<usize>,
    crafted: Vec<Group>,
    plugins: Option<FakePlugins>,
    max_plugin_stream: Option<u64>,
    prep: Option<FakePrep>,
    /// The options the archive was started with, for an append.
    options: Option<Options>,
    /// Password slots and sealed records.
    crypt: CryptWorld,
    /// The password the reader opens the archive with.
    password: Option<String>,
    /// The master key the reader opens the archive with, and its label.
    master_key: Option<(String, Option<String>)>,
    /// A folder tree on disk, and the root to collect in it.
    disk: Option<(tempfile::TempDir, String)>,
}

/// The state of the password slot and sealed record scenarios.
#[derive(Debug, Default)]
struct CryptWorld {
    header: Vec<u8>,
    epoch_number: u64,
    content_key: Option<ContentKey>,
    epoch: Option<KeyEpoch>,
    opened: Option<Option<ContentKey>>,
    error: Option<lysis::Error>,
    plain: Vec<u8>,
    sealed: Vec<u8>,
    released: usize,
    aad: Vec<u8>,
    open_aad: Option<Vec<u8>>,
    open_label: Option<&'static [u8]>,
}

/// What the fake plugins do with what they are asked to undo.
#[derive(Clone, Debug)]
enum Fake {
    Faithful,
    Wrong,
    Short,
    /// Undoes nothing that is a prep step: no plugin for it.
    NoPrep,
    Fail(String),
}

/// Plugins for the reader that undo every step by giving back their input,
/// changed or not, and note what they were asked.
#[derive(Clone, Debug)]
struct FakePlugins {
    fake: Fake,
    asked: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl lysis::archive::PluginSteps for FakePlugins {
    fn undo(
        &mut self,
        step: &TransformUse,
        role: lysis::steps::Role,
        _params: &[u8],
        input: &[u8],
        output_size: u64,
    ) -> lysis::Result<Vec<u8>> {
        let role = match role {
            lysis::steps::Role::Codec => "a codec",
            lysis::steps::Role::Prep => "a prep step",
        };
        self.asked.borrow_mut().push(format!(
            "{} format {} as {role} into {output_size} octets",
            step.id, step.format_version
        ));
        match &self.fake {
            Fake::Faithful => Ok(input.to_vec()),
            Fake::Wrong => {
                let mut v = input.to_vec();
                v[0] ^= 1;
                Ok(v)
            }
            Fake::Short => Ok(input[..input.len() - 1].to_vec()),
            Fake::NoPrep => Ok(input.to_vec()),
            Fake::Fail(m) => Err(lysis::Error::Plugin(m.clone())),
        }
    }

    fn check(&mut self, step: &TransformUse, role: lysis::steps::Role) -> lysis::Result<()> {
        match (&self.fake, role) {
            (Fake::NoPrep, lysis::steps::Role::Prep) => Err(lysis::Error::NeedsPlugin(format!(
                "no plugin reads {}",
                step.id
            ))),
            _ => Ok(()),
        }
    }
}

/// One manifest of a crafted archive: its own table of plugin steps and the
/// files it adds, each a single blob whose codec and prep steps the scenario
/// chose.
#[derive(Clone, Debug, Default)]
struct Group {
    table: Option<Vec<TransformUse>>,
    files: Vec<CraftedFile>,
    /// Same-length byte changes to the group's blob records, made after
    /// they are written, for what no writer writes.
    patches: Vec<([u8; 4], [u8; 4])>,
}

#[derive(Clone, Debug)]
struct CraftedFile {
    path: String,
    data: Vec<u8>,
    codec: CodecInfo,
    prep: Vec<PrepStep>,
    prepped_size: Option<u64>,
    /// How much more (or less) the content says it holds than it does.
    size_off: i64,
    /// Parts after the first: each one's bytes and codec.
    extra: Vec<(Vec<u8>, CodecInfo)>,
}

impl CraftedFile {
    /// What the file holds: its first part's bytes and the rest's.
    fn whole(&self) -> Vec<u8> {
        let mut v = self.data.clone();
        for (d, _) in &self.extra {
            v.extend(d);
        }
        v
    }
}

/// A reader that counts the bytes it hands out.
struct Counting<R> {
    inner: R,
    count: u64,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        Ok(n)
    }
}

impl<R: Seek> Seek for Counting<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

fn hash_named(name: &str) -> HashAlgorithm {
    match name {
        "SHA-2-256" => HashAlgorithm::Sha2_256,
        "SHA-2-384" => HashAlgorithm::Sha2_384,
        "SHA-2-512" => HashAlgorithm::Sha2_512,
        "SHA-3-256" => HashAlgorithm::Sha3_256,
        "SHA-3-384" => HashAlgorithm::Sha3_384,
        "SHA-3-512" => HashAlgorithm::Sha3_512,
        other => panic!("unknown hash {other}"),
    }
}

fn header(hash: HashAlgorithm) -> ArchiveHeader {
    ArchiveHeader {
        version: VERSION_V1,
        digest_algorithm: hash,
        created: GeneralizedTime::from_system_time(std::time::SystemTime::now())
            .expect("valid time"),
        tool: Some(lysis::version_line()),
    }
}

fn stored() -> CodecInfo {
    CodecInfo::builtin(Codec::Stored, lysis::version_line(), None)
}

fn hash_name(hash: HashAlgorithm) -> &'static str {
    match hash {
        HashAlgorithm::Sha2_256 => "SHA-2-256",
        HashAlgorithm::Sha2_384 => "SHA-2-384",
        HashAlgorithm::Sha2_512 => "SHA-2-512",
        HashAlgorithm::Sha3_256 => "SHA-3-256",
        HashAlgorithm::Sha3_384 => "SHA-3-384",
        HashAlgorithm::Sha3_512 => "SHA-3-512",
    }
}

/// Store `data` uncompressed as one blob, until the codec pipeline exists.
fn try_add_stored(w: &mut Writer, path: &str, data: &[u8]) -> lysis::Result<()> {
    let hash = w.hash();
    try_add_stored_with(w, hash, path, data)
}

/// Store `data` as one blob keyed with `hash`.
fn try_add_stored_with(
    w: &mut Writer,
    hash: HashAlgorithm,
    path: &str,
    data: &[u8],
) -> lysis::Result<()> {
    let key = Digest::of(hash, data);
    if !w.has_blob(&key) {
        w.write_blob(
            key.clone(),
            stored(),
            data.len() as u64,
            &mut Cursor::new(data),
        )?;
    }
    if !w.has_content(&key) {
        w.add_content(Content {
            original_digest: key.clone(),
            original_size: data.len() as u64,
            prep: vec![],
            parts: vec![key.clone()],
            restored_digest: None,
            prepped_size: None,
        })?;
    }
    w.add_file(FileEntry {
        meta: None,
        path: path.into(),
        content: key,
        modified: None,
        mode: None,
        link_group: None,
    })
}

fn add_stored(w: &mut Writer, path: &str, data: &[u8]) {
    try_add_stored(w, path, data).expect("add file");
}

/// A payload source that gives other bytes after it is rewound.
struct Changing {
    first: Cursor<Vec<u8>>,
    rewound: bool,
}

impl Read for Changing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.first.read(buf)?;
        if self.rewound {
            for b in &mut buf[..n] {
                *b ^= 0xff;
            }
        }
        Ok(n)
    }
}

impl Seek for Changing {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        if pos == SeekFrom::Start(0) && self.first.position() > 0 {
            self.rewound = true;
        }
        self.first.seek(pos)
    }
}

fn contains(err: &str, want: &str) {
    assert!(err.contains(want), "error was: {err}");
}

fn read_back(archive: &[u8], path: &str) -> lysis::Result<Vec<u8>> {
    let mut r = ContainerReader::open(Cursor::new(archive.to_vec()))?;
    let file = r
        .manifest()
        .files
        .iter()
        .find(|f| f.path == path)
        .expect("file listed")
        .clone();
    let content = r
        .manifest()
        .contents
        .iter()
        .find(|c| c.original_digest == file.content)
        .expect("content listed")
        .clone();
    let mut out = Vec::new();
    for part in &content.parts {
        r.read_payload(part, &mut out)?;
    }
    Ok(out)
}

#[when("an application asks the library for its version line")]
fn ask_version(world: &mut LibWorld) {
    world.version_line = Some(lysis::version_line());
}

#[then(expr = "the version line starts with {string}")]
fn version_starts_with(world: &mut LibWorld, prefix: String) {
    let line = world.version_line.as_deref().expect("no version line yet");
    assert!(line.starts_with(&prefix), "version line was: {line}");
}

#[then("the version line ends with the library version")]
fn version_ends_with_crate_version(world: &mut LibWorld) {
    let line = world.version_line.as_deref().expect("no version line yet");
    assert!(line.ends_with(lysis::VERSION), "version line was: {line}");
}

#[given(expr = "a new archive using {string}")]
fn new_archive(world: &mut LibWorld, hash: String) {
    world.writer = Some(
        ContainerWriter::create(Cursor::new(Vec::new()), &header(hash_named(&hash)))
            .expect("create"),
    );
}

#[given(expr = "an archive holding {string} containing {string}")]
fn archive_holding(world: &mut LibWorld, path: String, data: String) {
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::default()))
        .expect("create");
    add_stored(&mut w, &path, data.as_bytes());
    world.archive = w.finish().expect("finish").into_inner();
}

#[when(expr = "I add the file {string} containing {string}")]
fn add_file(world: &mut LibWorld, path: String, data: String) {
    world.last_data = data.clone().into_bytes();
    add_stored(
        world.writer.as_mut().expect("no archive open"),
        &path,
        data.as_bytes(),
    );
}

#[when("I finish the archive")]
fn finish(world: &mut LibWorld) {
    let w = world.writer.take().expect("no archive open");
    world.archive = w.finish().expect("finish").into_inner();
}

#[when(expr = "I append the file {string} containing {string}")]
fn append_file(world: &mut LibWorld, path: String, data: String) {
    world.before_append = world.archive.clone();
    let mut cur = Cursor::new(world.archive.clone());
    cur.seek(SeekFrom::End(0)).expect("seek");
    let mut w = ContainerWriter::append(cur).expect("append");
    add_stored(&mut w, &path, data.as_bytes());
    world.archive = w.finish().expect("finish").into_inner();
}

#[when(expr = "I append the empty folder {string} and the file {string} containing {string}")]
fn append_folder_and_file(world: &mut LibWorld, folder: String, path: String, data: String) {
    world.before_append = world.archive.clone();
    let mut cur = Cursor::new(world.archive.clone());
    cur.seek(SeekFrom::End(0)).expect("seek");
    let mut w = ContainerWriter::append(cur).expect("append");
    add_stored(&mut w, &path, data.as_bytes());
    w.add_folder(FolderEntry {
        meta: None,
        path: folder,
        modified: None,
        mode: None,
    })
    .expect("folder");
    world.archive = w.finish().expect("finish").into_inner();
}

#[when(expr = "one byte of the stored {string} is changed")]
fn damage(world: &mut LibWorld, data: String) {
    let needle = data.as_bytes();
    let pos = world
        .archive
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("payload present");
    world.archive[pos] ^= 0x01;
}

#[then(expr = "the archive lists {int} file(s)")]
fn lists_files(world: &mut LibWorld, n: usize) {
    let r = container(world);
    assert_eq!(r.manifest().files.len(), n);
}

#[then(expr = "the archive stores {int} blob(s)")]
fn stores_blobs(world: &mut LibWorld, n: usize) {
    let r = container(world);
    assert_eq!(r.manifest().blobs.len(), n);
}

#[then(expr = "reading {string} gives {string}")]
fn reading_gives(world: &mut LibWorld, path: String, data: String) {
    assert_eq!(
        read_back(&world.archive, &path).expect("read"),
        data.as_bytes()
    );
}

#[then("the bytes written before the append are unchanged")]
fn unchanged(world: &mut LibWorld) {
    let n = world.before_append.len();
    assert_eq!(&world.archive[..n], &world.before_append[..]);
}

#[then(expr = "reading {string} fails with a digest mismatch")]
fn fails_digest(world: &mut LibWorld, path: String) {
    assert!(matches!(
        read_back(&world.archive, &path),
        Err(lysis::Error::DigestMismatch(_))
    ));
}

#[then(expr = "the header names {string}")]
fn header_names(world: &mut LibWorld, hash: String) {
    let r = container(world);
    assert_eq!(r.header().digest_algorithm, hash_named(&hash));
}

#[when("a record claiming almost 2^64 octets is inserted after the header")]
fn insert_huge_record(world: &mut LibWorld) {
    let spans = walk_records(&mut Cursor::new(world.archive.clone())).expect("walk");
    let at = usize::try_from(spans[0].len).expect("small header");
    let mut rec = vec![0xa1, 0x88];
    rec.extend((u64::MAX - 20).to_be_bytes());
    world.archive.splice(at..at, rec);
}

#[then(expr = "listing the records fails, saying {string}")]
fn walk_fails(world: &mut LibWorld, want: String) {
    let err = walk_records(&mut Cursor::new(world.archive.clone())).expect_err("should fail");
    contains(&err.to_string(), &want);
}

#[when(expr = "the manifest's length is changed to {int}")]
fn change_manifest_length(world: &mut LibWorld, len: u32) {
    let r = container(world);
    let at = usize::try_from(r.manifest_offset()).expect("small") + 1;
    let first = world.archive[at];
    let old = if first < 0x80 {
        1
    } else {
        1 + usize::from(first & 0x7f)
    };
    let octets: Vec<u8> = len
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    let mut new = vec![0x80 | u8::try_from(octets.len()).expect("short")];
    new.extend(octets);
    world.archive.splice(at..at + old, new);
}

#[then(expr = "opening the archive fails, saying {string}")]
fn open_fails(world: &mut LibWorld, want: String) {
    let err = ContainerReader::open_decrypting(
        Cursor::new(world.archive.clone()),
        &ReaderLimits::default(),
        &decryption(world),
    )
    .expect_err("should fail");
    contains(&err.to_string(), &want);
}

#[when(expr = "I try to add the file {string} containing {string}")]
fn try_add(world: &mut LibWorld, path: String, data: String) {
    let w = world.writer.as_mut().expect("no archive open");
    world.error = try_add_stored(w, &path, data.as_bytes())
        .err()
        .map(|e| e.to_string());
}

#[then(expr = "it fails, saying {string}")]
fn it_fails(world: &mut LibWorld, want: String) {
    let err = world.error.as_deref().expect("it did not fail");
    contains(err, &want);
}

#[given(expr = "an archive whose manifest lists the path {string}")]
fn archive_with_path(world: &mut LibWorld, path: String) {
    archive_holding(world, "x.txt".into(), "x".into());
    let r = container(world);
    let offset = r.manifest_offset();
    let mut m: Manifest = r.manifest().clone();
    m.files[0].path = path;
    let hash = r.header().digest_algorithm;
    let rec = lysis::container::manifest_record(&m).expect("manifest");
    let mut bytes = world.archive[..usize::try_from(offset).expect("small")].to_vec();
    bytes.extend(&rec);
    bytes.extend(Trailer::record(offset, Digest::of(hash, &rec)).expect("trailer"));
    world.archive = bytes;
}

#[when("writing a blob fails because its source changes while it is copied")]
fn changing_blob(world: &mut LibWorld) {
    let w = world.writer.as_mut().expect("no archive open");
    let data = b"first pass".to_vec();
    let key = Digest::of(w.hash(), &data);
    let mut src = Changing {
        first: Cursor::new(data.clone()),
        rewound: false,
    };
    let err = w
        .write_blob(key, stored(), data.len() as u64, &mut src)
        .expect_err("should fail");
    contains(&err.to_string(), "changed");
}

#[then(expr = "finishing the archive fails, saying {string}")]
fn finish_fails(world: &mut LibWorld, want: String) {
    let w = world.writer.take().expect("no archive open");
    let err = w.finish().expect_err("should fail");
    contains(&err.to_string(), &want);
}

#[when(expr = "I try to store {string} under the key of {string}")]
fn store_under_wrong_key(world: &mut LibWorld, data: String, other: String) {
    let w = world.writer.as_mut().expect("no archive open");
    let key = Digest::of(w.hash(), other.as_bytes());
    world.error = w
        .write_blob(
            key,
            stored(),
            data.len() as u64,
            &mut Cursor::new(data.into_bytes()),
        )
        .err()
        .map(|e| e.to_string());
}

#[when("I read only the trailer")]
fn read_only_trailer(world: &mut LibWorld) {
    let mut r = Counting {
        inner: Cursor::new(world.archive.clone()),
        count: 0,
    };
    world.trailer = Some(read_trailer(&mut r).expect("trailer"));
    world.bytes_read = r.count;
}

#[then("the trailer points at the manifest")]
fn trailer_points_at_manifest(world: &mut LibWorld) {
    let t = world.trailer.as_ref().expect("no trailer read");
    let r = container(world);
    assert_eq!(t.manifest_offset, r.manifest_offset());
    assert_eq!(t.trailer_offset + t.trailer_len, world.archive.len() as u64);
}

#[then(expr = "no more than {int} bytes plus the trailer were read")]
fn bytes_read_bound(world: &mut LibWorld, extra: u64) {
    let t = world.trailer.as_ref().expect("no trailer read");
    assert!(
        world.bytes_read <= extra + t.trailer_len,
        "read {} bytes for a {}-byte trailer",
        world.bytes_read,
        t.trailer_len
    );
}

#[when("the last byte of the archive is cut off")]
fn cut_last_byte(world: &mut LibWorld) {
    world.archive.pop();
}

#[then("opening the archive fails because it has no valid trailer")]
fn fails_no_trailer(world: &mut LibWorld) {
    let err = ContainerReader::open(Cursor::new(world.archive.clone())).expect_err("must fail");
    assert!(matches!(err, lysis::Error::Format(_)), "got {err}");
    assert!(err.to_string().contains("trailer"), "got {err}");
}

#[when("one byte of the trailer's manifest offset is changed")]
fn damage_trailer_offset(world: &mut LibWorld) {
    let t = read_trailer(&mut Cursor::new(world.archive.clone())).expect("trailer");
    let off = usize::try_from(t.trailer_offset).expect("fits");
    // The offset is the first 8-octet OCTET STRING in the trailer: 04 08 <8 octets>.
    let rel = world.archive[off..]
        .windows(2)
        .position(|w| w == [0x04, 0x08])
        .expect("offset field");
    world.archive[off + rel + 2 + 7] ^= 0x01;
}

#[then("opening the archive fails with a trailer checksum mismatch")]
fn fails_trailer_checksum(world: &mut LibWorld) {
    let err = ContainerReader::open(Cursor::new(world.archive.clone())).expect_err("must fail");
    assert!(
        matches!(&err, lysis::Error::DigestMismatch(m) if m.contains("trailer")),
        "got {err}"
    );
}

#[given(expr = "an archive holding {string} with {int} bytes")]
fn archive_with_size(world: &mut LibWorld, path: String, size: usize) {
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::default()))
        .expect("create");
    add_stored(&mut w, &path, &data);
    world.archive = w.finish().expect("finish").into_inner();
}

/// Replace the newest manifest with `f` applied to it, with a new trailer
/// that matches, as a writer that meant it would.
/// Rewrite the newest manifest and reseal its trailer, without opening the
/// archive, so a damaged chain can still be changed.
fn rewrite_newest(world: &mut LibWorld, f: impl FnOnce(&mut Manifest)) {
    let t = read_trailer(&mut Cursor::new(world.archive.clone())).expect("trailer");
    let offset = t.manifest_offset;
    let rec = &world.archive[usize::try_from(offset).expect("small")
        ..usize::try_from(t.trailer_offset).expect("small")];
    let mut m = lysis::container::unpack_manifest(record_value(rec), 1 << 30).expect("manifest");
    let hash = m.header_digest.check_plain("header digest").expect("plain");
    f(&mut m);
    let rec = lysis::container::manifest_record(&m).expect("manifest");
    let mut bytes = world.archive[..usize::try_from(offset).expect("small")].to_vec();
    bytes.extend(&rec);
    bytes.extend(Trailer::record(offset, Digest::of(hash, &rec)).expect("trailer"));
    world.archive = bytes;
}

/// A record's value: what follows its tag and length.
fn record_value(rec: &[u8]) -> &[u8] {
    let at = if rec[1] < 0x80 {
        2
    } else {
        2 + usize::from(rec[1] & 0x7f)
    };
    &rec[at..]
}

/// The digest of the first manifest record, with the header's hash.
fn first_manifest_digest(world: &LibWorld) -> Digest {
    let s = first_span(world, RecordKind::Manifest);
    let rec = &world.archive[usize::try_from(s.offset).expect("small")
        ..usize::try_from(s.offset + s.len).expect("small")];
    let m = lysis::container::unpack_manifest(record_value(rec), 1 << 30).expect("manifest");
    Digest::of(m.header_digest.check_plain("h").expect("plain"), rec)
}

#[when("the newest manifest's previous digest is rewritten to match")]
fn previous_digest_to_match(world: &mut LibWorld) {
    let d = first_manifest_digest(world);
    rewrite_newest(world, |m| m.previous_digest = Some(d));
}

#[when("the newest manifest's previous digest is removed")]
fn remove_previous_digest(world: &mut LibWorld) {
    rewrite_newest(world, |m| m.previous_digest = None);
}

#[when("the newest manifest is given a previous digest")]
fn give_previous_digest(world: &mut LibWorld) {
    rewrite_newest(world, |m| {
        m.previous_digest = Some(m.header_digest.clone());
    });
}

#[when("one byte of the newest manifest's previous digest is changed")]
fn change_previous_digest(world: &mut LibWorld) {
    rewrite_newest(world, |m| {
        let d = m.previous_digest.as_mut().expect("previous digest");
        let hash = d.check_plain("d").expect("plain");
        let mut b = d.bytes().to_vec();
        b[0] ^= 1;
        *d = Digest::from_bytes(hash, b);
    });
}

#[when(expr = "the newest manifest's previous digest is taken with {string}")]
fn previous_digest_with(world: &mut LibWorld, hash: String) {
    let s = first_span(world, RecordKind::Manifest);
    let rec = world.archive[usize::try_from(s.offset).expect("small")
        ..usize::try_from(s.offset + s.len).expect("small")]
        .to_vec();
    rewrite_newest(world, |m| {
        m.previous_digest = Some(Digest::of(hash_named(&hash), &rec))
    });
}

#[then("the newest manifest's previous digest is the digest of the first manifest's record")]
fn previous_digest_is_first(world: &mut LibWorld) {
    let r = container(world);
    assert_eq!(
        r.manifest().previous_digest,
        Some(first_manifest_digest(world))
    );
}

#[then("the first manifest has no previous digest")]
fn first_has_none(world: &mut LibWorld) {
    let s = first_span(world, RecordKind::Manifest);
    let rec = &world.archive[usize::try_from(s.offset).expect("small")
        ..usize::try_from(s.offset + s.len).expect("small")];
    let m = lysis::container::unpack_manifest(record_value(rec), 1 << 30).expect("manifest");
    assert!(m.previous.is_none() && m.previous_digest.is_none());
}

fn first_span(world: &LibWorld, kind: RecordKind) -> lysis::container::RecordSpan {
    walk_records(&mut Cursor::new(world.archive.clone()))
        .expect("walk")
        .into_iter()
        .find(|s| s.kind == kind)
        .expect("record present")
}

#[then(expr = "the manifest's header digest is the {string} digest of the header")]
fn header_digest_is(world: &mut LibWorld, hash: String) {
    let r = container(world);
    let want = Digest::of(hash_named(&hash), &r.header().to_der().expect("header"));
    assert_eq!(r.manifest().header_digest, want);
    assert_eq!(r.header_digest(), &want);
}

#[when("the header's tool string is changed to one of the same length")]
fn change_tool(world: &mut LibWorld) {
    let needle = b"lysis ";
    let pos = world
        .archive
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("tool string present");
    world.archive[pos + 2] = b'x';
}

#[when(expr = "the manifest's header digest is rewritten with {string}")]
fn rewrite_header_digest(world: &mut LibWorld, hash: String) {
    let r = container(world);
    let der = r.header().to_der().expect("header");
    rewrite_newest(world, |m| {
        m.header_digest = Digest::of(hash_named(&hash), &der)
    });
}

#[then("the manifest has no previous manifest")]
fn no_previous(world: &mut LibWorld) {
    let r = container(world);
    assert_eq!(r.manifest().previous, None);
}

#[then(expr = "checking the chain of manifests succeeds with {int} manifest(s)")]
fn chain_ok(world: &mut LibWorld, n: usize) {
    let mut r = container(world);
    let chain = r.check_chain().expect("chain");
    assert_eq!(chain.len(), n);
    assert_eq!(chain.last(), Some(&r.manifest_offset()));
}

#[then(expr = "checking the chain of manifests fails, saying {string}")]
fn chain_fails(world: &mut LibWorld, want: String) {
    let mut r = container(world);
    let err = r.check_chain().expect_err("should fail");
    contains(&err.to_string(), &want);
}

#[when("the newest manifest's previous manifest is removed")]
fn remove_previous(world: &mut LibWorld) {
    rewrite_newest(world, |m| {
        m.previous = None;
        m.previous_digest = None;
    });
}

#[when("the newest manifest's previous manifest is set to the first manifest")]
fn previous_to_first(world: &mut LibWorld) {
    // Someone who rewrites the newest manifest can also give it the first
    // manifest's digest; the chain check still finds the skipped append.
    let first = first_span(world, RecordKind::Manifest).offset;
    let d = first_manifest_digest(world);
    rewrite_newest(world, |m| {
        m.previous = Some(first);
        m.previous_digest = Some(d);
    });
}

#[when("the newest manifest's previous manifest is set to the first blob")]
fn previous_to_blob(world: &mut LibWorld) {
    let blob = first_span(world, RecordKind::Blob).offset;
    rewrite_newest(world, |m| m.previous = Some(blob));
}

#[when("the first manifest's header digest is changed and its trailer rewritten to match")]
fn change_first_header_digest(world: &mut LibWorld) {
    let spans = walk_records(&mut Cursor::new(world.archive.clone())).expect("walk");
    let i = spans
        .iter()
        .position(|s| s.kind == RecordKind::Manifest)
        .expect("manifest");
    let (ms, ts) = (spans[i], spans[i + 1]);
    let range = |s: lysis::container::RecordSpan| {
        usize::try_from(s.offset).expect("small")..usize::try_from(s.offset + s.len).expect("small")
    };
    let rec = &world.archive[range(ms)];
    let value_at = if rec[1] < 0x80 {
        2
    } else {
        2 + usize::from(rec[1] & 0x7f)
    };
    let mut m = lysis::container::unpack_manifest(&rec[value_at..], 1 << 30).expect("manifest");
    let hash = m.header_digest.check_plain("header digest").expect("plain");
    let mut bytes = m.header_digest.bytes().to_vec();
    bytes[0] ^= 1;
    m.header_digest = Digest::from_bytes(hash, bytes);
    let new_rec = lysis::container::manifest_record(&m).expect("manifest");
    assert_eq!(new_rec.len(), rec.len());
    let new_trailer = Trailer::record(ms.offset, Digest::of(hash, &new_rec)).expect("trailer");
    assert_eq!(new_trailer.len() as u64, ts.len);
    world.archive.splice(range(ts), new_trailer);
    world.archive.splice(range(ms), new_rec);
}

#[then("opening the archive succeeds")]
fn open_ok(world: &mut LibWorld) {
    container(world);
}

#[when(expr = "I append the file {string} containing {string} using {string}")]
fn append_with(world: &mut LibWorld, path: String, data: String, hash: String) {
    let mut w = ContainerWriter::append(Cursor::new(world.archive.clone())).expect("append");
    try_add_stored_with(&mut w, hash_named(&hash), &path, data.as_bytes()).expect("add");
    world.archive = w.finish().expect("finish").into_inner();
}

#[then(expr = "the archive uses the hashes {string}")]
fn uses_hashes(world: &mut LibWorld, want: String) {
    let r = container(world);
    let m = r.manifest();
    let mut used = std::collections::BTreeSet::new();
    let digests = m
        .blobs
        .iter()
        .map(|b| &b.key)
        .chain(m.contents.iter().map(|c| &c.original_digest))
        .chain(m.files.iter().map(|f| &f.content));
    for d in digests {
        used.insert(hash_name(d.check_plain("digest").expect("plain")));
    }
    assert_eq!(used.into_iter().collect::<Vec<_>>().join(", "), want);
}

#[when(expr = "I try to add a file entry naming that content's octets under {string}")]
fn add_entry_other_hash(world: &mut LibWorld, hash: String) {
    let w = world.writer.as_mut().expect("no archive open");
    let octets = Digest::of(w.hash(), &world.last_data).bytes().to_vec();
    world.error = w
        .add_file(FileEntry {
            meta: None,
            path: "other.txt".into(),
            content: Digest::from_bytes(hash_named(&hash), octets),
            modified: None,
            mode: None,
            link_group: None,
        })
        .err()
        .map(|e| e.to_string());
}

#[when(expr = "a manifest blob key is cut to {int} octets")]
fn cut_blob_key(world: &mut LibWorld, n: usize) {
    rewrite_newest(world, |m| {
        let hash = m.blobs[0].key.check_plain("key").expect("plain");
        let bytes = m.blobs[0].key.bytes()[..n].to_vec();
        m.blobs[0].key = Digest::from_bytes(hash, bytes);
    });
}

fn repeated_text(n: usize) -> Vec<u8> {
    b"Lysis keeps the smallest of every codec it tries. "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

/// Bytes no codec can shrink, the same every run (xorshift64*).
fn random_bytes(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..n)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
        })
        .collect()
}

fn options_excluding(list: &str) -> Options {
    Options {
        exclude_codecs: list
            .split(',')
            .map(|c| lysis::codec::by_name(c.trim()).expect("codec"))
            .collect(),
        ..Options::default()
    }
}

fn add_bytes(world: &mut LibWorld, path: &str, data: Vec<u8>) {
    world
        .archive_writer
        .as_mut()
        .expect("no archive open")
        .add_reader(path, &mut &data[..], FileMeta::default())
        .expect("add");
    world.added.insert(path.into(), data);
}

fn finish_new(world: &mut LibWorld) {
    let (cur, report) = world
        .archive_writer
        .take()
        .expect("no archive open")
        .finish()
        .expect("finish");
    world.archive = cur.into_inner();
    world.report = Some(report);
}

/// What the reader decrypts with: the world's password, if it has one.
fn decryption(world: &LibWorld) -> Decryption {
    let mut d = world
        .password
        .as_deref()
        .map_or_else(Decryption::default, |p| Decryption::new(&[p.as_bytes()]));
    if let Some((k, label)) = &world.master_key {
        d.keys.push(key_spec(k, label.as_deref()));
    }
    d
}

/// The 32-octet test key a name stands for, so a scenario can name keys.
fn master_key(name: &str) -> Vec<u8> {
    HashAlgorithm::Sha2_256.digest(format!("Lysis test master key {name}").as_bytes())
}

fn key_spec(name: &str, label: Option<&str>) -> KeySpec {
    KeySpec::new(&master_key(name), label.map(str::as_bytes)).expect("key spec")
}

/// The archive's container, opened with the world's password if it has one.
fn container(world: &LibWorld) -> ContainerReader<Cursor<Vec<u8>>> {
    ContainerReader::open_decrypting(
        Cursor::new(world.archive.clone()),
        &ReaderLimits::default(),
        &decryption(world),
    )
    .expect("open")
}

fn reader(world: &LibWorld) -> ArchiveReader<Cursor<Vec<u8>>> {
    let mut limits = ReaderLimits::default();
    if let Some(n) = world.max_plugin_stream {
        limits.max_plugin_stream = n;
    }
    let mut r = ArchiveReader::open_with(
        Cursor::new(world.archive.clone()),
        limits,
        &decryption(world),
    )
    .expect("open");
    if let Some(p) = &world.plugins {
        r.set_plugins(Box::new(p.clone()));
    } else if let Some(p) = &world.prep {
        r.set_plugins(Box::new(p.clone()));
    }
    r
}

fn fake(world: &mut LibWorld, fake: Fake) {
    world.plugins = Some(FakePlugins {
        fake,
        asked: std::rc::Rc::default(),
    });
}

#[given("the reader has plugins that undo every step faithfully")]
fn plugins_faithful(world: &mut LibWorld) {
    fake(world, Fake::Faithful);
}

#[given("the reader has plugins that change one octet of what they undo")]
fn plugins_wrong(world: &mut LibWorld) {
    fake(world, Fake::Wrong);
}

#[given("the reader has plugins for codecs only")]
fn plugins_no_prep(world: &mut LibWorld) {
    fake(world, Fake::NoPrep);
}

#[given("the reader has plugins that drop the last octet of what they undo")]
fn plugins_short(world: &mut LibWorld) {
    fake(world, Fake::Short);
}

#[then(expr = "the plugins were asked {int} times")]
fn plugins_asked_times(world: &mut LibWorld, n: usize) {
    assert_eq!(
        world
            .plugins
            .as_ref()
            .expect("plugins")
            .asked
            .borrow()
            .len(),
        n
    );
}

#[then(expr = "extracting {string} gives {string}")]
fn extract_gives(world: &mut LibWorld, path: String, want: String) {
    let mut out = Vec::new();
    reader(world).extract(&path, &mut out).expect("extract");
    assert_eq!(out, want.as_bytes());
}

#[given(expr = "the reader has plugins that fail, saying {string}")]
fn plugins_fail(world: &mut LibWorld, m: String) {
    fake(world, Fake::Fail(m));
}

#[given(expr = "the reader's plugin stream limit is {int} octets")]
fn plugin_stream_limit(world: &mut LibWorld, n: u64) {
    world.max_plugin_stream = Some(n);
}

#[then(expr = "extracting {string} gives its crafted bytes")]
fn extract_crafted(world: &mut LibWorld, path: String) {
    let mut out = Vec::new();
    reader(world).extract(&path, &mut out).expect("extract");
    assert_eq!(out, payload(&path));
}

#[then(expr = "the plugins were asked to undo {string} format {int} as {string} into {int} octets")]
fn plugins_asked(world: &mut LibWorld, id: String, format: u64, role: String, size: u64) {
    let want = format!("{id} format {format} as {role} into {size} octets");
    let asked = world
        .plugins
        .as_ref()
        .expect("plugins")
        .asked
        .borrow()
        .clone();
    assert!(asked.contains(&want), "{asked:?}");
}

#[then("the plugins were asked nothing")]
fn plugins_asked_nothing(world: &mut LibWorld) {
    assert!(
        world
            .plugins
            .as_ref()
            .expect("plugins")
            .asked
            .borrow()
            .is_empty()
    );
}

#[then("verifying the archive with the plugins succeeds")]
fn verify_with_plugins(world: &mut LibWorld) {
    reader(world).verify().expect("verify");
}

fn blob_of(world: &LibWorld, path: &str) -> lysis::container::BlobInfo {
    let mut r = container(world);
    let file = r
        .manifest()
        .files
        .iter()
        .find(|f| f.path == path)
        .expect("file")
        .clone();
    let content = r
        .manifest()
        .contents
        .iter()
        .find(|c| c.original_digest == file.content)
        .expect("content")
        .clone();
    r.blob_info(&content.parts[0]).expect("blob")
}

#[given("a new archive with the default options")]
fn new_default(world: &mut LibWorld) {
    world.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), Options::default()).expect("create"));
}

#[given(expr = "a new archive excluding {string}")]
fn new_excluding(world: &mut LibWorld, list: String) {
    world.archive_writer = Some(
        ArchiveWriter::create(Cursor::new(Vec::new()), options_excluding(&list)).expect("create"),
    );
}

#[when(expr = "I try to start an archive excluding {string}")]
fn try_excluding(world: &mut LibWorld, list: String) {
    world.error = ArchiveWriter::create(Cursor::new(Vec::new()), options_excluding(&list))
        .err()
        .map(|e| e.to_string());
}

#[then(expr = "starting the archive fails, saying {string}")]
fn start_fails(world: &mut LibWorld, want: String) {
    contains(world.error.as_deref().expect("it did not fail"), &want);
}

#[when(expr = "I add {string} holding {int} bytes of repeated text")]
fn add_text(world: &mut LibWorld, path: String, n: usize) {
    add_bytes(world, &path, repeated_text(n));
}

#[when(expr = "I add {string} holding {int} random bytes")]
fn add_random(world: &mut LibWorld, path: String, n: usize) {
    add_bytes(world, &path, random_bytes(n));
}

#[when(expr = "I add {string} holding the same bytes as {string}")]
fn add_same(world: &mut LibWorld, path: String, other: String) {
    let data = world.added[&other].clone();
    add_bytes(world, &path, data);
}

#[when("I finish the new archive")]
fn finish_new_step(world: &mut LibWorld) {
    finish_new(world);
}

#[given(expr = "an archive written with {string} holding {int} bytes of repeated text")]
fn written_with(world: &mut LibWorld, path: String, n: usize) {
    new_default(world);
    add_bytes(world, &path, repeated_text(n));
    finish_new(world);
}

#[when(expr = "I append {string} holding the same bytes as {string}")]
fn append_same(world: &mut LibWorld, path: String, other: String) {
    world.archive_writer = Some(
        ArchiveWriter::append(Cursor::new(world.archive.clone()), Options::default())
            .expect("append"),
    );
    add_same(world, path, other);
    finish_new(world);
}

#[then(expr = "{string} is kept with a codec other than {string}")]
fn kept_other(world: &mut LibWorld, path: String, codec: String) {
    assert_ne!(name_of(blob_of(world, &path).codec.codec), codec);
}

#[then(expr = "{string} is kept with the codec {string}")]
fn kept_with(world: &mut LibWorld, path: String, codec: String) {
    assert_eq!(name_of(blob_of(world, &path).codec.codec), codec);
}

fn name_of(id: StepId) -> &'static str {
    lysis::codec::name(id.codec().expect("a built-in codec"))
}

#[then(expr = "the payload for {string} is smaller than {int} bytes")]
fn payload_smaller(world: &mut LibWorld, path: String, n: u64) {
    assert!(blob_of(world, &path).payload_len < n);
}

#[then(expr = "extracting {string} gives back what was added")]
fn extract_same(world: &mut LibWorld, path: String) {
    let mut out = Vec::new();
    reader(world).extract(&path, &mut out).expect("extract");
    assert_eq!(out, world.added[&path]);
}

#[then(expr = "the report tried only {string} for {string}")]
fn tried_only(world: &mut LibWorld, codec: String, path: String) {
    let report = world.report.as_ref().expect("no report");
    let f = report.files.iter().find(|f| f.path == path).expect("file");
    let Outcome::Written { candidates, .. } = &f.outcome else {
        panic!("{path} wasn't written");
    };
    let names: Vec<&str> = candidates
        .iter()
        .map(|c| lysis::codec::name(c.codec))
        .collect();
    assert_eq!(names, [codec.as_str()]);
}

#[then(expr = "the archive holds {int} content(s) for {int} files")]
fn contents_for_files(world: &mut LibWorld, contents: usize, files: usize) {
    let r = reader(world);
    assert_eq!(r.container().manifest().contents.len(), contents);
    assert_eq!(r.entries().len(), files);
}

#[then(expr = "the report counts {int} file(s) found already in the archive")]
fn found_count(world: &mut LibWorld, n: usize) {
    assert_eq!(world.report.as_ref().expect("no report").found(), n);
}

#[then(expr = "the codec of {string} names its library and version")]
fn codec_names_version(world: &mut LibWorld, path: String) {
    let info = blob_of(world, &path).codec;
    let name = name_of(info.codec);
    let implementation = info
        .implementation
        .expect("a built-in names its implementation");
    let rest = implementation
        .strip_prefix(&format!("{name} "))
        .expect("starts with the codec's name");
    assert!(
        rest.split('.').count() == 3 && rest.split('.').all(|p| p.parse::<u32>().is_ok()),
        "{implementation}"
    );
}

#[then(expr = "the codec of {string} records its level and window")]
fn codec_records_params(world: &mut LibWorld, path: String) {
    let info = blob_of(world, &path).codec;
    let params = info.params.expect("params");
    match info.codec.codec() {
        Some(Codec::Zstd) => {
            let p = ZstdParams::from_der(params.as_bytes()).expect("zstd params");
            assert!(p.level >= 1 && p.window_log >= 10, "{p:?}");
        }
        Some(Codec::Xz) => {
            let p = XzParams::from_der(params.as_bytes()).expect("xz params");
            assert!(p.dict_size >= 4096, "{p:?}");
        }
        other => panic!("unexpected codec {other:?}"),
    }
}

#[then("the report says every content was checked after writing")]
fn all_checked(world: &mut LibWorld) {
    let report = world.report.as_ref().expect("no report");
    let written = report
        .files
        .iter()
        .filter(|f| matches!(f.outcome, Outcome::Written { .. }))
        .count();
    assert_eq!(report.checked, written);
    assert!(written > 0);
}

#[then("verifying the archive succeeds")]
fn verify_ok(world: &mut LibWorld) {
    let v = reader(world).verify().expect("verify");
    assert_eq!(
        v.contents,
        reader(world).container().manifest().contents.len()
    );
}

#[when(expr = "one byte in the middle of the payload for {string} is changed")]
fn damage_payload(world: &mut LibWorld, path: String) {
    let info = blob_of(world, &path);
    let at = usize::try_from(info.payload_offset + info.payload_len / 2).expect("small");
    world.archive[at] ^= 0x40;
}

#[then(expr = "extracting {string} fails, saying {string}")]
fn extract_fails(world: &mut LibWorld, path: String, want: String) {
    let err = reader(world)
        .extract(&path, &mut Vec::new())
        .expect_err("should fail");
    contains(&err.to_string(), &want);
}

#[then(expr = "verifying the archive fails, saying {string}")]
fn verify_fails(world: &mut LibWorld, want: String) {
    let err = reader(world).verify().expect_err("should fail");
    contains(&err.to_string(), &want);
}

#[given(
    expr = "the best stable candidate is {int} bytes and the best experimental one {int} bytes"
)]
fn candidates_sized(world: &mut LibWorld, stable: u64, experimental: u64) {
    world.sizes = vec![
        CandidateSize {
            codec: Codec::Zstd,
            size: stable,
            experimental: false,
        },
        CandidateSize {
            codec: Codec::Xz,
            size: experimental,
            experimental: true,
        },
    ];
}

#[when(expr = "the winner is picked with a margin of {int}%")]
fn pick(world: &mut LibWorld, margin: u32) {
    world.winner = Some(lysis::codec::pick_winner(&world.sizes, margin));
}

#[then(expr = "the {word} candidate wins")]
fn candidate_wins(world: &mut LibWorld, which: String) {
    let w = world.sizes[world.winner.expect("no winner")];
    assert_eq!(w.experimental, which == "experimental");
}

fn extract_with(world: &LibWorld, path: &str, limits: ReaderLimits) -> String {
    ArchiveReader::open(Cursor::new(world.archive.clone()), limits)
        .expect("open")
        .extract(path, &mut Vec::new())
        .expect_err("should fail")
        .to_string()
}

#[then(expr = "extracting {string} with a zstd window limit of 2^{int} fails, saying {string}")]
fn extract_zstd_limit(world: &mut LibWorld, path: String, log: u64, want: String) {
    let limits = ReaderLimits {
        max_zstd_window_log: log,
        ..ReaderLimits::default()
    };
    contains(&extract_with(world, &path, limits), &want);
}

#[then(expr = "extracting {string} with an xz memory limit of {int} MiB fails, saying {string}")]
fn extract_xz_limit(world: &mut LibWorld, path: String, mib: u64, want: String) {
    let limits = ReaderLimits {
        max_xz_memory: mib << 20,
        ..ReaderLimits::default()
    };
    contains(&extract_with(world, &path, limits), &want);
}

#[when(expr = "I try to open an archive with a zstd window limit of 2^{int}")]
fn open_over_ceiling(world: &mut LibWorld, log: u64) {
    archive_holding(world, "a.txt".into(), "one".into());
    world.error = ArchiveReader::open(
        Cursor::new(world.archive.clone()),
        ReaderLimits {
            max_zstd_window_log: log,
            ..ReaderLimits::default()
        },
    )
    .err()
    .map(|e| e.to_string());
}

#[then(expr = "opening fails, saying {string}")]
fn opening_fails(world: &mut LibWorld, want: String) {
    contains(world.error.as_deref().expect("it did not fail"), &want);
}

#[given(expr = "an archive whose {int}-byte content names the same compressed blob {int} times")]
fn bomb_archive(world: &mut LibWorld, size: u64, times: usize) {
    let zeros = vec![0u8; 1 << 20];
    let mut payload = Vec::new();
    let info = lysis::codec::encode(
        lysis::codec::Plan::Zstd {
            level: 3,
            long_distance: false,
        },
        &lysis::codec::CodecSettings::default(),
        zeros.len() as u64,
        &mut &zeros[..],
        &mut payload,
    )
    .expect("encode");
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::default()))
        .expect("create");
    let key = Digest::of(w.hash(), &zeros);
    w.write_blob(
        key.clone(),
        info,
        zeros.len() as u64,
        &mut Cursor::new(payload),
    )
    .expect("blob");
    let original = Digest::of(w.hash(), b"x");
    w.add_content(Content {
        original_digest: original.clone(),
        original_size: size,
        prep: vec![],
        parts: vec![key; times],
        restored_digest: None,
        prepped_size: None,
    })
    .expect("content");
    w.add_file(FileEntry {
        meta: None,
        path: "bomb".into(),
        content: original,
        modified: None,
        mode: None,
        link_group: None,
    })
    .expect("file");
    world.archive = w.finish().expect("finish").into_inner();
}

// Crafted archives, for plugin steps. Each step changes the description and
// writes the archive again: every group is written (created, or appended to
// the one before), then its newest manifest is rewritten with the group's
// table and prep steps, which the writer itself never produces.

fn craft(world: &mut LibWorld) {
    let mut archive: Option<Vec<u8>> = None;
    for g in &world.crafted {
        let mut w = match archive.take() {
            None => {
                ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::default()))
                    .expect("create")
            }
            Some(a) => ContainerWriter::append(Cursor::new(a)).expect("append"),
        };
        let mut written: Vec<Digest> = Vec::new();
        for f in &g.files {
            let whole = f.whole();
            let original = Digest::of(w.hash(), &whole);
            let mut keys = Vec::new();
            for (data, codec) in
                std::iter::once((&f.data, &f.codec)).chain(f.extra.iter().map(|(d, c)| (d, c)))
            {
                let key = Digest::of(w.hash(), data);
                if !written.contains(&key) {
                    w.write_blob(
                        key.clone(),
                        codec.clone(),
                        data.len() as u64,
                        &mut Cursor::new(data),
                    )
                    .expect("blob");
                    written.push(key.clone());
                }
                keys.push(key);
            }
            w.add_content(Content {
                original_digest: original.clone(),
                original_size: whole.len() as u64,
                prep: vec![],
                parts: keys,
                restored_digest: None,
                prepped_size: None,
            })
            .expect("content");
            w.add_file(FileEntry {
                meta: None,
                path: f.path.clone(),
                content: original,
                modified: None,
                mode: None,
                link_group: None,
            })
            .expect("file");
        }
        let mut bytes = w.finish().expect("finish").into_inner();
        for (from, to) in &g.patches {
            let at = bytes
                .windows(4)
                .rposition(|w| w == from)
                .expect("the bytes to patch");
            bytes[at..at + 4].copy_from_slice(to);
        }
        let r = ContainerReader::open(Cursor::new(bytes.clone())).expect("open");
        let offset = r.manifest_offset();
        let hash = r.header().digest_algorithm;
        let mut m: Manifest = r.manifest().clone();
        m.transforms_used.clone_from(&g.table);
        for f in &g.files {
            let key = Digest::of(hash, &f.whole());
            let c = m
                .contents
                .iter_mut()
                .find(|c| c.original_digest == key)
                .expect("content");
            c.prep.clone_from(&f.prep);
            c.prepped_size = f.prepped_size;
            c.original_size = c.original_size.saturating_add_signed(f.size_off);
        }
        let rec = lysis::container::manifest_record(&m).expect("manifest");
        let mut out = bytes[..usize::try_from(offset).expect("small")].to_vec();
        out.extend(&rec);
        out.extend(Trailer::record(offset, Digest::of(hash, &rec)).expect("trailer"));
        archive = Some(out);
    }
    world.archive = archive.unwrap_or_default();
}

fn group(world: &mut LibWorld) -> &mut Group {
    world.crafted.last_mut().expect("no crafted archive")
}

fn crafted_file(world: &mut LibWorld) -> &mut CraftedFile {
    group(world).files.last_mut().expect("no crafted file")
}

fn add_crafted(world: &mut LibWorld, path: String, data: &[u8], codec: CodecInfo) {
    group(world).files.push(CraftedFile {
        path,
        data: data.to_vec(),
        codec,
        prep: vec![],
        prepped_size: None,
        size_off: 0,
        extra: vec![],
    });
    craft(world);
}

/// Bytes of a crafted file's own, so no two crafted blobs share a key.
fn payload(path: &str) -> Vec<u8> {
    format!("the bytes of {path}").into_bytes()
}

fn list_step(world: &mut LibWorld, id: &str, format: u64, implementation: String) {
    group(world)
        .table
        .get_or_insert_with(Vec::new)
        .push(TransformUse {
            id: id.parse().expect("oid"),
            format_version: format,
            implementation,
        });
    craft(world);
}

fn prep_with(world: &mut LibWorld, path: String, kind: StepId, implementation: Option<String>) {
    let data = payload(&path);
    add_crafted(world, path, &data, stored());
    let f = crafted_file(world);
    let size = f.data.len() as u64;
    f.prep = vec![PrepStep {
        kind,
        implementation,
        reversible: true,
        output_size: size,
        params: None,
    }];
    f.prepped_size = Some(size);
    craft(world);
}

#[given("a crafted archive")]
fn crafted(world: &mut LibWorld) {
    world.crafted = vec![Group::default()];
}

#[given("it is appended to")]
fn crafted_append(world: &mut LibWorld) {
    world.crafted.push(Group::default());
    craft(world);
}

#[given(expr = "its {string} is a blob with the built-in codec value {int}")]
fn crafted_builtin(world: &mut LibWorld, path: String, value: u32) {
    // No writer writes a reserved value, so a reserved one is written as
    // 127 and changed in the blob record afterwards (see `craft`).
    let codec = CodecInfo {
        codec: StepId::Builtin(if value < 5 { 127 } else { value }),
        implementation: Some("someday 1.0".into()),
        params: None,
    };
    add_crafted(world, path.clone(), &payload(&path), codec);
    if value < 5 {
        let v = u8::try_from(value).expect("small");
        group(world)
            .patches
            .push(([0x0a, 0x01, 0x7f, 0x0c], [0x0a, 0x01, v, 0x0c]));
        craft(world);
    }
}

#[given(expr = "its {string} is a stored blob holding {string}")]
fn crafted_stored(world: &mut LibWorld, path: String, data: String) {
    add_crafted(world, path, data.as_bytes(), stored());
}

#[when(expr = "I try to store {string} as a {word} blob that names {word} implementation")]
fn try_store_impl(world: &mut LibWorld, data: String, kind: String, which: String) {
    let w = world.writer.as_mut().expect("no archive open");
    let codec = CodecInfo {
        codec: if kind == "plugin" {
            StepId::Plugin(0)
        } else {
            Codec::Stored.into()
        },
        implementation: match which.as_str() {
            "no" => None,
            "an" => Some("lysis-x 1".into()),
            _ => Some("e".repeat(129)),
        },
        params: None,
    };
    let key = Digest::of(w.hash(), data.as_bytes());
    world.error = w
        .write_blob(
            key,
            codec,
            data.len() as u64,
            &mut Cursor::new(data.into_bytes()),
        )
        .err()
        .map(|e| e.to_string());
}

#[given(expr = "its {string} is a blob made by plugin step {int}")]
fn crafted_plugin(world: &mut LibWorld, path: String, index: u64) {
    let codec = CodecInfo {
        codec: StepId::Plugin(index),
        implementation: None,
        params: None,
    };
    add_crafted(world, path.clone(), &payload(&path), codec);
}

#[given(expr = "its {string} is a {int}-octet blob made by plugin step {int}")]
fn crafted_plugin_sized(world: &mut LibWorld, path: String, size: usize, index: u64) {
    let codec = CodecInfo {
        codec: StepId::Plugin(index),
        implementation: None,
        params: None,
    };
    add_crafted(world, path, &vec![0x5a; size], codec);
}

#[given(
    expr = "its {string} is a blob made by plugin step {int} that also names an implementation"
)]
fn crafted_plugin_impl(world: &mut LibWorld, path: String, index: u64) {
    // No writer writes this, so a built-in 127 with an implementation is
    // written and its id changed to the index afterwards (see `craft`).
    let codec = CodecInfo {
        codec: StepId::Builtin(127),
        implementation: Some("lysis-openzl 0.1.0".into()),
        params: None,
    };
    add_crafted(world, path.clone(), &payload(&path), codec);
    let i = u8::try_from(index).expect("small");
    group(world)
        .patches
        .push(([0x0a, 0x01, 0x7f, 0x0c], [0x02, 0x01, i, 0x0c]));
    craft(world);
}

#[given(expr = "its table lists the plugin step {string} in format {int} by {string}")]
fn crafted_table(world: &mut LibWorld, id: String, format: u64, implementation: String) {
    list_step(world, &id, format, implementation);
}

#[given("its table is empty")]
fn crafted_empty_table(world: &mut LibWorld) {
    group(world).table = Some(vec![]);
    craft(world);
}

#[given(expr = "its table lists a plugin step whose implementation is {int} octets long")]
fn crafted_long_impl(world: &mut LibWorld, n: usize) {
    list_step(world, "1.3.6.1.4.1.49974.1.0.1.2.2.1.1", 1, "x".repeat(n));
}

#[given(expr = "its {string} is a stored blob prepped by the built-in prep value {int}")]
fn crafted_prep_builtin(world: &mut LibWorld, path: String, value: u32) {
    prep_with(
        world,
        path,
        StepId::Builtin(value),
        Some("preflate-rs 0.7.6".into()),
    );
}

#[given(expr = "its {string} is a stored blob prepped by a step of an unknown kind")]
fn crafted_prep_other(world: &mut LibWorld, path: String) {
    let other = lysis::der::asn1::Any::new(
        lysis::der::Tag::ContextSpecific {
            constructed: false,
            number: lysis::der::TagNumber(0),
        },
        [0x77],
    )
    .expect("any");
    prep_with(world, path, StepId::Other(other), None);
}

#[given(expr = "its {string} is a blob made by a codec of an unknown kind")]
fn crafted_codec_other(world: &mut LibWorld, path: String) {
    let codec = CodecInfo {
        codec: StepId::Builtin(127),
        implementation: Some("someday 1.0".into()),
        params: None,
    };
    add_crafted(world, path.clone(), &payload(&path), codec);
    group(world)
        .patches
        .push(([0x0a, 0x01, 0x7f, 0x0c], [0x80, 0x01, 0x7f, 0x0c]));
    craft(world);
}

#[given(expr = "its {string} is a stored blob prepped by plugin step {int}")]
fn crafted_prep_plugin(world: &mut LibWorld, path: String, index: u64) {
    prep_with(world, path, StepId::Plugin(index), None);
}

#[given(expr = "that content has no prepped size")]
fn content_no_prepped(world: &mut LibWorld) {
    crafted_file(world).prepped_size = None;
    craft(world);
}

#[given(expr = "that content has a prepped size one more than its last step's")]
fn content_prepped_plus(world: &mut LibWorld) {
    let f = crafted_file(world);
    f.prepped_size = f.prepped_size.map(|s| s + 1);
    craft(world);
}

#[given(expr = "that content has no prep steps but keeps its prepped size")]
fn content_no_steps(world: &mut LibWorld) {
    crafted_file(world).prep.clear();
    craft(world);
}

#[given(expr = "that content has a built-in prep step with no implementation")]
fn content_builtin_no_impl(world: &mut LibWorld) {
    crafted_file(world).prep[0].implementation = None;
    craft(world);
}

#[given(expr = "that content is also prepped by the built-in prep value {int}")]
fn content_also_builtin(world: &mut LibWorld, value: u32) {
    let f = crafted_file(world);
    let size = f.data.len() as u64;
    f.prep = vec![PrepStep {
        kind: StepId::Builtin(value),
        implementation: Some("someday 1.0".into()),
        reversible: true,
        output_size: size,
        params: None,
    }];
    f.prepped_size = Some(size);
    craft(world);
}

#[given(expr = "that content goes on with a stored part holding {string}")]
fn content_more_parts(world: &mut LibWorld, data: String) {
    crafted_file(world)
        .extra
        .push((data.into_bytes(), stored()));
    craft(world);
}

#[given("that content uses its first part again")]
fn content_part_again(world: &mut LibWorld) {
    let f = crafted_file(world);
    f.extra.push((f.data.clone(), f.codec.clone()));
    craft(world);
}

#[given(expr = "that content is also prepped by plugin step {int}")]
fn content_also_plugin_prep(world: &mut LibWorld, index: u64) {
    let f = crafted_file(world);
    let size = f.data.len() as u64;
    f.prep = vec![PrepStep {
        kind: StepId::Plugin(index),
        implementation: None,
        reversible: true,
        output_size: size,
        params: None,
    }];
    f.prepped_size = Some(size);
    craft(world);
}

#[given(expr = "its {string} is an empty stored blob prepped by plugin step {int}")]
fn crafted_empty_prepped(world: &mut LibWorld, path: String, index: u64) {
    add_crafted(world, path, &[], stored());
    content_also_plugin_prep(world, index);
}

#[given(expr = "that content is prepped again by plugin step {int}")]
fn content_prepped_again(world: &mut LibWorld, index: u64) {
    let f = crafted_file(world);
    let mut step = f.prep[0].clone();
    step.kind = StepId::Plugin(index);
    f.prep.push(step);
    craft(world);
}

#[given(expr = "that content says it is {int} octet {word}")]
fn content_size_off(world: &mut LibWorld, n: u64, how: String) {
    let f = crafted_file(world);
    f.size_off = if how == "longer" {
        n.cast_signed()
    } else {
        -n.cast_signed()
    };
    craft(world);
}

#[given(expr = "that content has a plugin prep step with an implementation")]
fn content_plugin_impl(world: &mut LibWorld) {
    let step = &mut crafted_file(world).prep[0];
    step.kind = StepId::Plugin(0);
    step.implementation = Some("lysis-preflate 0.1.0".into());
    craft(world);
}

#[then(expr = "listing {string} names its codec {string}")]
fn list_names(world: &mut LibWorld, path: String, want: String) {
    let mut r = reader(world);
    let entry = r
        .entries()
        .iter()
        .find(|e| e.path == path)
        .expect("listed")
        .clone();
    let parts = r.parts(&entry).expect("parts");
    assert_eq!(r.codec_name(&parts[0].codec.codec).expect("named"), want);
}

#[then(expr = "listing {string} fails, saying {string}")]
fn list_fails(world: &mut LibWorld, path: String, want: String) {
    let mut r = reader(world);
    let entry = r
        .entries()
        .iter()
        .find(|e| e.path == path)
        .expect("listed")
        .clone();
    let parts = r.parts(&entry).expect("parts");
    let err = r.codec_name(&parts[0].codec.codec).expect_err("refused");
    contains(&err.to_string(), &want);
}

#[when(expr = "I try to append {string} holding the bytes of the crafted {string}")]
fn append_crafted_bytes(world: &mut LibWorld, path: String, other: String) {
    let data = world
        .crafted
        .iter()
        .flat_map(|g| &g.files)
        .find(|f| f.path == other)
        .expect("crafted file")
        .data
        .clone();
    let mut w = ArchiveWriter::append(Cursor::new(world.archive.clone()), Options::default())
        .expect("append");
    match w.add_reader(&path, &mut &data[..], FileMeta::default()) {
        Ok(()) => {
            let (c, report) = w.finish().expect("finish");
            world.archive = c.into_inner();
            world.report = Some(report);
            world.error = None;
        }
        Err(e) => world.error = Some(e.to_string()),
    }
}

#[given(expr = "an archive whose prepped content keeps {string} in a blob a plugin codec made")]
fn archive_plugin_blob(world: &mut LibWorld, bytes: String) {
    let header = ArchiveHeader {
        version: VERSION_V1,
        digest_algorithm: HashAlgorithm::default(),
        created: GeneralizedTime::from_system_time(std::time::SystemTime::now()).expect("time"),
        tool: Some(lysis::version_line()),
    };
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header).expect("create");
    let step = |id: &str| TransformUse {
        id: id.parse().expect("oid"),
        format_version: 1,
        implementation: "someone 1.0".into(),
    };
    let prep = w.step_index(&step(FAKE_PREP)).expect("prep");
    let codec = w
        .step_index(&step("1.3.6.1.4.1.49974.1.0.1.2.2.1.1"))
        .expect("codec");
    let data = bytes.into_bytes();
    let key = Digest::of(w.hash(), &data);
    let info = CodecInfo {
        codec: StepId::Plugin(codec),
        implementation: None,
        params: None,
    };
    w.write_blob(
        key.clone(),
        info,
        data.len() as u64,
        &mut Cursor::new(data.clone()),
    )
    .expect("blob");
    let original = Digest::of(w.hash(), b"the file before it was prepped");
    w.add_content(Content {
        original_digest: original.clone(),
        original_size: 30,
        prep: vec![PrepStep {
            kind: StepId::Plugin(prep),
            implementation: None,
            reversible: true,
            output_size: data.len() as u64,
            params: None,
        }],
        parts: vec![key],
        restored_digest: None,
        prepped_size: Some(data.len() as u64),
    })
    .expect("content");
    w.add_file(FileEntry {
        meta: None,
        path: "orig.bin".into(),
        content: original,
        modified: None,
        mode: None,
        link_group: None,
    })
    .expect("file");
    world.archive = w.finish().expect("finish").into_inner();
}

#[when(expr = "I append {string} holding {string}")]
fn append_holding(world: &mut LibWorld, path: String, data: String) {
    let mut w = ArchiveWriter::append(Cursor::new(world.archive.clone()), Options::default())
        .expect("append");
    w.add_reader(&path, &mut data.as_bytes(), FileMeta::default())
        .expect("add");
    let (c, report) = w.finish().expect("finish");
    world.archive = c.into_inner();
    world.report = Some(report);
}

#[then(expr = "the report says {string} reuses a blob that wasn't read back: {string}")]
fn report_not_read_back(world: &mut LibWorld, path: String, want: String) {
    let Outcome::BlobFound {
        not_read_back: Some(why),
    } = written_of(world, &path)
    else {
        panic!("{path} didn't reuse a blob unread");
    };
    contains(&why, &want);
    assert_eq!(world.report.as_ref().expect("report").checked, 0);
}

#[then(expr = "extracting {string} gives the bytes of the crafted {string}")]
fn extract_crafted_as(world: &mut LibWorld, path: String, other: String) {
    let mut out = Vec::new();
    reader(world).extract(&path, &mut out).expect("extract");
    assert_eq!(out, payload(&other));
}

#[then("the append succeeds")]
fn append_succeeds(world: &mut LibWorld) {
    assert!(world.error.is_none(), "{:?}", world.error);
}

#[then("the manifest has no table of plugin steps")]
fn no_table(world: &mut LibWorld) {
    let r = container(world);
    assert!(r.manifest().transforms_used.is_none());
}

#[then(expr = "the codec of {string} is a built-in, encoded as an ENUMERATED")]
fn builtin_enumerated(world: &mut LibWorld, path: String) {
    let info = blob_of(world, &path);
    assert!(matches!(info.codec.codec, StepId::Builtin(_)));
    assert!(info.codec.implementation.is_some());
    assert_eq!(info.codec.codec.to_der().expect("der")[0], 0x0a);
}

// Writing with prep plugins.

/// The fake prep step's id, under the test plugin's prep arc.
const FAKE_PREP: &str = "1.3.6.1.4.1.49974.1.0.1.2.99.2.1";

/// How the fake prep plugins behave.
#[derive(Clone, Debug)]
enum PrepMode {
    /// Take files that start with "PREP", and undo the keystream that hides
    /// their text.
    Work,
    /// Give back a stream one octet longer than the file.
    NoSmaller,
    Decline,
    Fail(String),
    TakesFail,
    /// Give back one octet more than the writer allows.
    Overflow,
    /// Name a codec as the step that takes the file.
    Codec,
    /// Name a step with no implementation.
    NoImpl,
    /// Undo the prepped stream into something else.
    WrongUndo,
    /// Undo it once (the writer's round trip), then fail (the read-back).
    FailReadBack,
    /// Give back nothing.
    Empty,
    /// Give params past the limit.
    LongParams,
    /// Name format version 0.
    FormatZero,
}

/// Prep plugins for a writer, and the reader of what they wrote, in this
/// process. They share what they were asked between clones.
#[derive(Clone, Debug)]
struct FakePrep {
    mode: PrepMode,
    implementation: String,
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl FakePrep {
    fn new(mode: PrepMode) -> Self {
        Self {
            mode,
            implementation: "fake-prep 1.0.0".into(),
            log: std::rc::Rc::default(),
        }
    }

    fn asked(&self, what: &str) -> usize {
        self.log.borrow().iter().filter(|l| *l == what).count()
    }
}

/// The keystream that hides a fake file's text: the same every run.
fn keystream(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect()
}

fn xor_keystream(data: &[u8]) -> Vec<u8> {
    data.iter()
        .zip(keystream(data.len()))
        .map(|(a, b)| a ^ b)
        .collect()
}

/// "PREP" and then text, hidden by the keystream so no codec can shrink it.
/// The fake prep step undoes the keystream, which leaves the text.
fn prep_file(path: &str, n: usize) -> Vec<u8> {
    if n == 0 {
        return Vec::new();
    }
    let text: Vec<u8> = format!("{path} is text a codec can shrink once it is prepped. ")
        .into_bytes()
        .into_iter()
        .cycle()
        .take(n.saturating_sub(4))
        .collect();
    let mut v = b"PREP".to_vec();
    v.extend(xor_keystream(&text));
    v.truncate(n);
    v
}

impl lysis::archive::PluginSteps for FakePrep {
    fn undo(
        &mut self,
        _step: &TransformUse,
        _role: lysis::steps::Role,
        params: &[u8],
        input: &[u8],
        _output_size: u64,
    ) -> lysis::Result<Vec<u8>> {
        self.log.borrow_mut().push("undo".into());
        match (&self.mode, params) {
            (PrepMode::FailReadBack, _) if self.asked("undo") > 1 => {
                Err(lysis::Error::Plugin("gone".into()))
            }
            (_, b"grow") => Ok(input[..input.len() - 1].to_vec()),
            (PrepMode::WrongUndo, _) => {
                let mut v = input.to_vec();
                v[0] ^= 1;
                Ok(v)
            }
            _ => {
                let mut v = b"PREP".to_vec();
                v.extend(xor_keystream(&input[4..]));
                Ok(v)
            }
        }
    }
}

impl lysis::archive::PrepPlugins for FakePrep {
    fn release(&mut self) {
        self.log.borrow_mut().push("release".into());
    }

    fn takes(&mut self, name: &str, head: &[u8]) -> lysis::Result<Option<TransformUse>> {
        self.log.borrow_mut().push(format!("takes {name}"));
        if !head.starts_with(b"PREP") {
            return Ok(None);
        }
        let id = match self.mode {
            PrepMode::TakesFail => return Err(lysis::Error::Plugin("no answer".into())),
            PrepMode::Codec => "1.3.6.1.4.1.49974.1.0.1.2.99.1.1",
            _ => FAKE_PREP,
        };
        let format_version = u64::from(!matches!(self.mode, PrepMode::FormatZero));
        let implementation = match self.mode {
            PrepMode::NoImpl => String::new(),
            _ => self.implementation.clone(),
        };
        Ok(Some(TransformUse {
            id: id.parse().expect("oid"),
            format_version,
            implementation,
        }))
    }

    fn prep(
        &mut self,
        _step: &TransformUse,
        input: &[u8],
        output_limit: u64,
    ) -> lysis::Result<Option<lysis::archive::Prepped>> {
        self.log.borrow_mut().push("prep".into());
        let prepped = |params: &[u8], data| {
            Ok(Some(lysis::archive::Prepped {
                params: params.to_vec(),
                data,
            }))
        };
        match &self.mode {
            PrepMode::Decline => Ok(None),
            PrepMode::Empty => prepped(b"ks", Vec::new()),
            PrepMode::LongParams => prepped(&[0; 1025], input.to_vec()),
            PrepMode::Fail(m) => Err(lysis::Error::Plugin(m.clone())),
            PrepMode::Overflow => prepped(
                b"",
                vec![0; usize::try_from(output_limit).expect("small") + 1],
            ),
            PrepMode::NoSmaller => {
                let mut v = input.to_vec();
                v.push(0);
                prepped(b"grow", v)
            }
            _ => {
                let mut v = b"PREP".to_vec();
                v.extend(xor_keystream(&input[4..]));
                prepped(b"ks", v)
            }
        }
    }
}

fn new_with_prep(world: &mut LibWorld, mode: PrepMode, limit: Option<u64>) {
    let prep = FakePrep::new(mode);
    let mut opts = Options::default();
    if let Some(n) = limit {
        opts.max_plugin_stream = n;
    }
    let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
    w.set_prep_plugins(Box::new(prep.clone()));
    world.archive_writer = Some(w);
    world.prep = Some(prep);
}

#[given("a new archive with prep plugins that work")]
fn prep_work(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::Work, None);
}

#[given(
    expr = "a new archive with prep plugins that work and a plugin stream limit of {int} octets"
)]
fn prep_work_limit(world: &mut LibWorld, n: u64) {
    new_with_prep(world, PrepMode::Work, Some(n));
}

#[given("a new archive with prep plugins whose stream is no smaller")]
fn prep_no_smaller(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::NoSmaller, None);
}

#[given("a new archive with prep plugins that decline")]
fn prep_decline(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::Decline, None);
}

#[given(expr = "a new archive with prep plugins that fail, saying {string}")]
fn prep_fail(world: &mut LibWorld, m: String) {
    new_with_prep(world, PrepMode::Fail(m), None);
}

#[given("a new archive with prep plugins that can't say whether they take it")]
fn prep_takes_fail(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::TakesFail, None);
}

#[given("a new archive with prep plugins that name a codec as their step")]
fn prep_codec(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::Codec, None);
}

#[given("a new archive with prep plugins that name a step with no implementation")]
fn prep_no_impl(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::NoImpl, None);
}

#[given(
    expr = "a new archive with prep plugins that give more than they may, and a plugin stream limit of {int} octets"
)]
fn prep_overflow(world: &mut LibWorld, n: u64) {
    new_with_prep(world, PrepMode::Overflow, Some(n));
}

#[given("a new archive with prep plugins that give an empty stream")]
fn prep_empty(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::Empty, None);
}

#[given("a new archive with prep plugins that give params longer than 1 KiB")]
fn prep_long_params(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::LongParams, None);
}

#[given("a new archive with prep plugins that name format version 0")]
fn prep_format_zero(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::FormatZero, None);
}

#[when(expr = "I add {string} holding the prepped stream of {string} at {int} octets")]
fn add_prepped_stream(world: &mut LibWorld, path: String, of: String, n: usize) {
    let file = prep_file(&of, n);
    let mut v = b"PREP".to_vec();
    v.extend(xor_keystream(&file[4..]));
    add_bytes(world, &path, v);
}

#[given("a new archive with prep plugins that undo wrongly")]
fn prep_wrong_undo(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::WrongUndo, None);
}

#[given("a new archive with prep plugins that fail on the read-back")]
fn prep_fail_read_back(world: &mut LibWorld) {
    new_with_prep(world, PrepMode::FailReadBack, None);
}

#[when(expr = "I try to start an archive with a plugin stream limit of {int} GiB")]
fn try_prep_limit(world: &mut LibWorld, gib: u64) {
    let opts = Options {
        max_plugin_stream: gib << 30,
        ..Options::default()
    };
    world.error = ArchiveWriter::create(Cursor::new(Vec::new()), opts)
        .err()
        .map(|e| e.to_string());
}

#[when(expr = "I add {string} holding {int} octets a prep step can shrink")]
fn add_prep_file(world: &mut LibWorld, path: String, n: usize) {
    let data = prep_file(&path, n);
    add_bytes(world, &path, data);
}

#[given(expr = "an archive written with prep plugins that work holding {string}")]
fn written_with_prep(world: &mut LibWorld, path: String) {
    prep_work(world);
    add_prep_file(world, path, 20000);
    finish_new(world);
}

fn append_with_prep(world: &mut LibWorld, path: &str, n: usize, implementation: &str) {
    let mut prep = FakePrep::new(PrepMode::Work);
    prep.implementation = implementation.into();
    let mut w = ArchiveWriter::append(Cursor::new(world.archive.clone()), Options::default())
        .expect("append");
    w.set_prep_plugins(Box::new(prep.clone()));
    world.archive_writer = Some(w);
    world.prep = Some(prep);
    add_prep_file(world, path.into(), n);
    finish_new(world);
}

#[when(
    expr = "I append {string} holding {int} octets a prep step can shrink, with prep plugins that work"
)]
fn append_prep(world: &mut LibWorld, path: String, n: usize) {
    append_with_prep(world, &path, n, "fake-prep 1.0.0");
}

#[when(
    expr = "I append {string} holding {int} octets a prep step can shrink, with prep plugins built as {string}"
)]
fn append_prep_built(world: &mut LibWorld, path: String, n: usize, implementation: String) {
    append_with_prep(world, &path, n, &implementation);
}

#[then(expr = "finishing the new archive fails, saying {string}")]
fn finish_new_fails(world: &mut LibWorld, want: String) {
    let w = world.archive_writer.take().expect("no archive open");
    let err = w.finish().expect_err("should fail");
    contains(&err.to_string(), &want);
}

fn content_of_path(world: &LibWorld, path: &str) -> Content {
    let r = container(world);
    let m = r.manifest();
    let file = m.files.iter().find(|f| f.path == path).expect("listed");
    m.contents
        .iter()
        .find(|c| c.original_digest == file.content)
        .expect("content")
        .clone()
}

#[then(expr = "the content of {string} is prepped by plugin step {int} into {int} octets")]
fn prepped_by(world: &mut LibWorld, path: String, index: u64, n: u64) {
    let c = content_of_path(world, &path);
    assert_eq!(c.prep.len(), 1, "{c:?}");
    let step = &c.prep[0];
    assert_eq!(step.kind, StepId::Plugin(index));
    assert!(step.implementation.is_none());
    assert!(step.reversible);
    assert_eq!(step.output_size, n);
    assert_eq!(c.prepped_size, Some(n));
    assert!(c.restored_digest.is_none());
    let mut r = reader(world);
    let entry = r
        .entries()
        .iter()
        .find(|e| e.path == path)
        .expect("entry")
        .clone();
    let parts = r.parts(&entry).expect("parts");
    assert_eq!(parts.iter().map(|p| p.decoded_size).sum::<u64>(), n);
}

#[then(expr = "{string} has no prep steps")]
fn no_prep(world: &mut LibWorld, path: String) {
    let c = content_of_path(world, &path);
    assert!(c.prep.is_empty() && c.prepped_size.is_none(), "{c:?}");
}

fn newest_table(world: &LibWorld) -> Vec<TransformUse> {
    let r = container(world);
    r.manifest().transforms_used.clone().unwrap_or_default()
}

#[then(expr = "the newest manifest's table lists {string} in format {int} by {string}")]
fn table_lists(world: &mut LibWorld, id: String, format: u64, implementation: String) {
    let want = TransformUse {
        id: id.parse().expect("oid"),
        format_version: format,
        implementation,
    };
    let table = newest_table(world);
    assert!(table.contains(&want), "{table:?}");
}

#[then(expr = "the newest manifest's table has {int} entr(y)(ies)")]
fn table_len(world: &mut LibWorld, n: usize) {
    assert_eq!(newest_table(world).len(), n);
}

fn written_of(world: &LibWorld, path: &str) -> Outcome {
    world
        .report
        .as_ref()
        .expect("no report")
        .files
        .iter()
        .find(|f| f.path == path)
        .expect("file")
        .outcome
        .clone()
}

fn prep_of(world: &LibWorld, path: &str) -> Option<lysis::archive::PrepReport> {
    match written_of(world, path) {
        Outcome::Written { prep, .. } => prep,
        o => panic!("{path} wasn't written: {o:?}"),
    }
}

#[then(expr = "the report says {string} was prepped and a prepped candidate won")]
fn report_won(world: &mut LibWorld, path: String) {
    let p = prep_of(world, &path).expect("prepped");
    assert_eq!(p.step.expect("a step").id.to_string(), FAKE_PREP);
    let lysis::archive::PrepOutcome::Won { candidates, .. } = p.outcome else {
        panic!("{:?}", p.outcome);
    };
    assert!(!candidates.is_empty());
}

#[then(
    expr = "the report says {string} was prepped into {int} octets but no prepped candidate won"
)]
fn report_lost(world: &mut LibWorld, path: String, n: u64) {
    let p = prep_of(world, &path).expect("prepped");
    let lysis::archive::PrepOutcome::Lost { prepped_size, .. } = p.outcome else {
        panic!("{:?}", p.outcome);
    };
    assert_eq!(prepped_size, n);
}

#[then(expr = "the report says {string} wasn't prepped: {string}")]
fn report_not_used(world: &mut LibWorld, path: String, want: String) {
    let p = prep_of(world, &path).expect("a prep report");
    let lysis::archive::PrepOutcome::NotUsed(why) = p.outcome else {
        panic!("{:?}", p.outcome);
    };
    contains(&why, &want);
}

#[then(expr = "the report says no prep step took {string}")]
fn report_not_taken(world: &mut LibWorld, path: String) {
    assert!(prep_of(world, &path).is_none());
}

#[then(expr = "the report's fallbacks for {string} say {string}")]
fn report_fallbacks(world: &mut LibWorld, path: String, want: String) {
    let Outcome::Written { fallbacks, .. } = written_of(world, &path) else {
        panic!("{path} wasn't written");
    };
    assert!(
        fallbacks.iter().any(|(_, why)| why.contains(&want)),
        "{fallbacks:?}"
    );
}

#[then(expr = "extracting {string} with the prep plugins gives back what was added")]
fn extract_with_prep(world: &mut LibWorld, path: String) {
    assert!(world.prep.is_some());
    extract_same(world, path);
}

#[then(expr = "the prep plugins undid {int} stream(s)")]
fn prep_undid(world: &mut LibWorld, n: usize) {
    assert_eq!(world.prep.as_ref().expect("prep").asked("undo"), n);
}

#[then(expr = "the prep plugins let go of {int} file(s)")]
fn prep_released(world: &mut LibWorld, n: usize) {
    assert_eq!(world.prep.as_ref().expect("prep").asked("release"), n);
}

#[then(expr = "the prep plugins prepped {int} file(s)")]
fn prep_prepped(world: &mut LibWorld, n: usize) {
    assert_eq!(world.prep.as_ref().expect("prep").asked("prep"), n);
}

#[then(expr = "the prep plugins were asked only whether they take {string}")]
fn prep_asked_takes(world: &mut LibWorld, path: String) {
    let log = world.prep.as_ref().expect("prep").log.borrow().clone();
    assert_eq!(log, [format!("takes {path}")]);
}

#[then("the prep plugins were asked nothing")]
fn prep_asked_nothing(world: &mut LibWorld) {
    let log = world.prep.as_ref().expect("prep").log.borrow().clone();
    assert!(log.is_empty(), "{log:?}");
}

// Chunking.

fn chunking_options(threshold: u64, min: u64, max: u64, avg: u64) -> Options {
    Options {
        chunking: Some(Chunking::On(ChunkSizes {
            threshold,
            min,
            avg,
            max,
        })),
        ..Options::default()
    }
}

#[given(
    expr = "a new archive chunking files of at least {int} octets into chunks of {int} to {int} octets, {int} on average"
)]
fn new_chunking(world: &mut LibWorld, threshold: u64, min: u64, max: u64, avg: u64) {
    let opts = chunking_options(threshold, min, max, avg);
    world.options = Some(opts.clone());
    world.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create"));
}

#[given(
    expr = "a new archive with prep plugins that work, chunking files of at least {int} octets into chunks of {int} to {int} octets, {int} on average"
)]
fn new_prep_chunking(world: &mut LibWorld, threshold: u64, min: u64, max: u64, avg: u64) {
    let prep = FakePrep::new(PrepMode::Work);
    let opts = chunking_options(threshold, min, max, avg);
    world.options = Some(opts.clone());
    let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
    w.set_prep_plugins(Box::new(prep.clone()));
    world.archive_writer = Some(w);
    world.prep = Some(prep);
}

#[given("a new archive with chunking off")]
fn new_chunking_off(world: &mut LibWorld) {
    let opts = Options {
        chunking: Some(Chunking::Off),
        ..Options::default()
    };
    world.options = Some(opts.clone());
    world.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create"));
}

#[when(
    expr = "I try to start an archive chunking files of at least {int} octets into chunks of {int} to {int} octets, {int} on average"
)]
fn try_chunking(world: &mut LibWorld, threshold: u64, min: u64, max: u64, avg: u64) {
    world.error = ArchiveWriter::create(
        Cursor::new(Vec::new()),
        chunking_options(threshold, min, max, avg),
    )
    .err()
    .map(|e| e.to_string());
}

/// Bytes no codec can shrink, unlike [`random_bytes`]'s.
fn other_random_bytes(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x1234_5678_9abc_def1;
    (0..n)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
        })
        .collect()
}

#[when(expr = "I add {string} holding {int} other random bytes, then the bytes of {string}")]
fn add_prefix_then(world: &mut LibWorld, path: String, n: usize, other: String) {
    let mut data = other_random_bytes(n);
    data.extend_from_slice(&world.added[&other]);
    add_bytes(world, &path, data);
}

#[when(expr = "I add {string} holding the bytes of {string} with {int} octets inserted at {int}")]
fn add_inserted(world: &mut LibWorld, path: String, other: String, n: usize, at: usize) {
    let mut data = world.added[&other].clone();
    let extra = other_random_bytes(n);
    data.splice(at..at, extra);
    add_bytes(world, &path, data);
}

#[when(
    expr = "I add {string} holding {int} bytes of repeated text, then {int} random bytes, then {int} bytes of repeated text"
)]
fn add_mixed(world: &mut LibWorld, path: String, a: usize, b: usize, c: usize) {
    let mut data = repeated_text(a);
    data.extend(other_random_bytes(b));
    data.extend(repeated_text(c));
    add_bytes(world, &path, data);
}

/// The decoded sizes of a content's parts, in order.
fn part_sizes(world: &LibWorld, path: &str) -> Vec<u64> {
    let c = content_of_path(world, path);
    let mut r = container(world);
    c.parts
        .iter()
        .map(|k| r.blob_info(k).expect("blob").decoded_size)
        .collect()
}

#[when(expr = "I append {string} holding the first {int} chunks of {string}")]
fn append_first_chunks(world: &mut LibWorld, path: String, n: usize, other: String) {
    let len: u64 = part_sizes(world, &other).iter().take(n).sum();
    let data = world.added[&other][..usize::try_from(len).expect("small")].to_vec();
    let opts = world.options.clone().unwrap_or_default();
    world.archive_writer =
        Some(ArchiveWriter::append(Cursor::new(world.archive.clone()), opts).expect("append"));
    add_bytes(world, &path, data);
    finish_new(world);
}

#[when(
    expr = "I append {string} holding the first {int} chunks of {string}, with prep plugins that work"
)]
fn append_first_chunks_prep(world: &mut LibWorld, path: String, n: usize, other: String) {
    let len: u64 = part_sizes(world, &other).iter().take(n).sum();
    let data = world.added[&other][..usize::try_from(len).expect("small")].to_vec();
    let opts = world.options.clone().unwrap_or_default();
    let prep = FakePrep::new(PrepMode::Work);
    let mut w = ArchiveWriter::append(Cursor::new(world.archive.clone()), opts).expect("append");
    w.set_prep_plugins(Box::new(prep.clone()));
    world.archive_writer = Some(w);
    world.prep = Some(prep);
    add_bytes(world, &path, data);
    finish_new(world);
}

#[when(
    expr = "I append {string} holding the bytes of {string} with {int} octets inserted at {int}, with the default options"
)]
fn append_inserted_default(world: &mut LibWorld, path: String, other: String, n: usize, at: usize) {
    append_inserted_with(world, Options::default(), (path, other, n, at));
}

fn append_inserted_with(
    world: &mut LibWorld,
    opts: Options,
    (path, other, n, at): (String, String, usize, usize),
) {
    world.archive_writer =
        Some(ArchiveWriter::append(Cursor::new(world.archive.clone()), opts).expect("append"));
    add_inserted(world, path, other, n, at);
    finish_new(world);
}

#[when(
    expr = "I append {string} holding the bytes of {string} with {int} octets inserted at {int}, chunking files of at least {int} octets into chunks of {int} to {int} octets, {int} on average"
)]
#[allow(clippy::too_many_arguments)]
fn append_inserted_sizes(
    world: &mut LibWorld,
    path: String,
    other: String,
    n: usize,
    at: usize,
    threshold: u64,
    min: u64,
    max: u64,
    avg: u64,
) {
    let opts = chunking_options(threshold, min, max, avg);
    append_inserted_with(world, opts, (path, other, n, at));
}

#[when(
    expr = "I append {string} holding the bytes of {string} with {int} octets inserted at {int}, with chunking off"
)]
fn append_inserted_off(world: &mut LibWorld, path: String, other: String, n: usize, at: usize) {
    let opts = Options {
        chunking: Some(Chunking::Off),
        ..Options::default()
    };
    append_inserted_with(world, opts, (path, other, n, at));
}

#[then(
    expr = "the report says the append adopted a threshold of {int} and chunks of {int}, {int} and {int} octets"
)]
fn adopted_sizes(world: &mut LibWorld, threshold: u64, min: u64, avg: u64, max: u64) {
    let want = ChunkSizes {
        threshold,
        min,
        avg,
        max,
    };
    let report = world.report.as_ref().expect("report");
    assert_eq!(report.chunk_sizes, Some(ChunkSizesUsed::Adopted(want)));
}

#[then(
    expr = "the report says new chunks won't line up with the archive's, cut at {int}, {int} and {int} octets"
)]
fn sizes_changed(world: &mut LibWorld, min: u64, avg: u64, max: u64) {
    let report = world.report.as_ref().expect("report");
    let Some(ChunkSizesUsed::Changed { recorded, .. }) = &report.chunk_sizes else {
        panic!("{:?}", report.chunk_sizes);
    };
    assert_eq!(
        (recorded.min_size, recorded.avg_size, recorded.max_size),
        (min, avg, max)
    );
}

#[then("the report says nothing about the chunk sizes")]
fn sizes_unchanged(world: &mut LibWorld) {
    assert_eq!(world.report.as_ref().expect("report").chunk_sizes, None);
}

#[then(expr = "the content of {string} has {int} part(s)")]
fn parts_count(world: &mut LibWorld, path: String, n: usize) {
    assert_eq!(content_of_path(world, &path).parts.len(), n);
}

#[then(expr = "the content of {string} has more than {int} part(s)")]
fn parts_more(world: &mut LibWorld, path: String, n: usize) {
    let got = content_of_path(world, &path).parts.len();
    assert!(got > n, "{got} parts");
}

#[then(expr = "the content of {string} has more than {int} parts, none longer than {int} octets")]
fn parts_bounded(world: &mut LibWorld, path: String, n: usize, max: u64) {
    let sizes = part_sizes(world, &path);
    assert!(sizes.len() > n, "{} parts", sizes.len());
    assert!(sizes.iter().all(|&s| s <= max), "{sizes:?}");
}

#[then(expr = "the parts of {string} add up to {int} octets")]
fn parts_sum(world: &mut LibWorld, path: String, n: u64) {
    assert_eq!(part_sizes(world, &path).iter().sum::<u64>(), n);
}

#[then("the manifest records no chunking")]
fn no_chunking(world: &mut LibWorld) {
    let r = container(world);
    assert!(r.manifest().chunking.is_none());
}

#[then(
    expr = "the manifest records FastCDC 2020 by {string} with a threshold of {int} and chunks of {int}, {int} and {int} octets"
)]
fn records_chunking(
    world: &mut LibWorld,
    implementation: String,
    threshold: u64,
    min: u64,
    avg: u64,
    max: u64,
) {
    let r = container(world);
    let c = r.manifest().chunking.clone().expect("chunking");
    assert_eq!(c.algorithm, lysis::format::ChunkingAlgorithm::FastCdc2020);
    assert_eq!(c.implementation, implementation);
    assert_eq!(
        (c.threshold, c.min_size, c.avg_size, c.max_size),
        (threshold, min, avg, max)
    );
}

fn chunk_report(world: &LibWorld, path: &str) -> ChunkReport {
    let report = world.report.as_ref().expect("no report");
    let f = report.files.iter().find(|f| f.path == path).expect("file");
    match &f.outcome {
        Outcome::Written { chunks, .. } => chunks.clone().expect("chunked"),
        o => panic!("{path} wasn't written: {o:?}"),
    }
}

#[then(expr = "the report says {string} was cut into as many chunks as it has parts, all new")]
fn chunks_all_new(world: &mut LibWorld, path: String) {
    let c = chunk_report(world, &path);
    assert_eq!(c.count, content_of_path(world, &path).parts.len());
    assert_eq!((c.new, c.reused), (c.count, 0));
}

#[then(expr = "the report says {string} reused at least {int} chunks")]
fn chunks_reused(world: &mut LibWorld, path: String, n: usize) {
    let c = chunk_report(world, &path);
    assert!(c.reused >= n, "{c:?}");
    assert_eq!(c.new + c.reused, c.count);
}

#[then(expr = "the report says {string} reused all but at most {int} of its chunks")]
fn chunks_mostly_reused(world: &mut LibWorld, path: String, n: usize) {
    let c = chunk_report(world, &path);
    assert!(c.new <= n, "{c:?}");
    assert!(c.reused > 0, "{c:?}");
}

#[then(expr = "the report says every chunk of {string} was already in the archive")]
fn chunks_found(world: &mut LibWorld, path: String) {
    let report = world.report.as_ref().expect("no report");
    let f = report.files.iter().find(|f| f.path == path).expect("file");
    let parts = content_of_path(world, &path).parts.len();
    assert_eq!(
        f.outcome,
        Outcome::ChunksFound {
            chunks: parts,
            not_read_back: None
        }
    );
}

#[then(expr = "the archive stores fewer blobs than {string} has parts")]
fn fewer_blobs(world: &mut LibWorld, path: String) {
    let r = container(world);
    let blobs = r.manifest().blobs.len();
    let parts = content_of_path(world, &path).parts.len();
    assert!(blobs < parts, "{blobs} blobs for {parts} parts");
}

// Password slots and sealed records ---------------------------------------

fn crypt_header(tool: &str) -> Vec<u8> {
    use lysis::der::Encode as _;
    lysis::format::ArchiveHeader {
        version: lysis::format::VERSION_V1,
        digest_algorithm: lysis::HashAlgorithm::Sha2_256,
        created: lysis::der::asn1::GeneralizedTime::from_unix_duration(
            std::time::Duration::from_secs(1_767_225_600),
        )
        .expect("time"),
        tool: Some(tool.into()),
    }
    .to_der()
    .expect("header")
}

fn epoch_context(world: &LibWorld) -> EpochContext<'_> {
    EpochContext {
        header: &world.crypt.header,
        epoch: world.crypt.epoch_number,
        aead: Aead::Aes256GcmSiv,
        hash: lysis::HashAlgorithm::Sha2_256,
    }
}

#[given(
    expr = "an encryption epoch {int} for a SHA-2-256 archive header, with AES-256-GCM-SIV and AES-256 Key Wrap"
)]
fn crypt_epoch(world: &mut LibWorld, epoch: u64) {
    world.crypt.header = crypt_header("lysis test");
    world.crypt.epoch_number = epoch;
}

fn profile(name: &str) -> Argon2Profile {
    Argon2Profile::by_name(name).expect("known profile")
}

#[when(expr = "I make a password slot for {string} with the {string} profile")]
fn make_slot(world: &mut LibWorld, password: String, name: String) {
    let ck = ContentKey::random().expect("random");
    let spec = PasswordSpec::new(
        password.as_bytes(),
        profile(&name).params(crypt::random_salt().expect("salt")),
    );
    let epoch = crypt::make_epoch(
        &epoch_context(world),
        &ck,
        &[spec],
        &PasswordLimits::default(),
    )
    .expect("epoch");
    world.crypt.content_key = Some(ck);
    world.crypt.epoch = Some(epoch);
}

/// An epoch holding `slot` as it is, made without running Argon2id.
fn epoch_with(world: &mut LibWorld, slot: PasswordSlot) {
    let ck = ContentKey::random().expect("random");
    // Made with one cheap slot, which `slot` then takes the place of.
    let mut cheap = Argon2idParams::new([4u8; 32]);
    cheap.memory_kib = 8;
    cheap.iterations = 1;
    cheap.parallelism = 1;
    let spec = PasswordSpec::new(b"cheap", cheap);
    let mut epoch = crypt::make_epoch(
        &epoch_context(world),
        &ck,
        &[spec],
        &PasswordLimits::default(),
    )
    .expect("epoch");
    epoch.slots = vec![KeySlot::Password(slot)];
    world.crypt.content_key = Some(ck);
    world.crypt.epoch = Some(epoch);
}

fn unopenable_slot(params: &Argon2idParams) -> PasswordSlot {
    PasswordSlot {
        kdf: params.identifier(),
        kek_salt: lysis::der::asn1::OctetString::new(vec![1u8; 32]).expect("salt"),
        wrapped_key: lysis::der::asn1::OctetString::new(vec![2u8; 40]).expect("wrapped"),
    }
}

#[when(expr = "I make a password slot for {string} with the {string} profile, without deriving")]
fn make_slot_underived(world: &mut LibWorld, _password: String, name: String) {
    let params = profile(&name).params([3u8; 32]);
    epoch_with(world, unopenable_slot(&params));
}

#[when(
    expr = "I make a password slot for {string} with memory {int} KiB, {int} iterations and {int} lanes, without deriving"
)]
fn make_slot_params(
    world: &mut LibWorld,
    _password: String,
    memory: u64,
    iterations: u64,
    lanes: u64,
) {
    let mut params = profile("owasp-12mib").params([3u8; 32]);
    params.memory_kib = memory;
    params.iterations = iterations;
    params.parallelism = lanes;
    epoch_with(world, unopenable_slot(&params));
}

#[when("I make a password slot whose KDF is PBKDF2")]
fn make_pbkdf2_slot(world: &mut LibWorld) {
    let params = profile("owasp-12mib").params([3u8; 32]);
    let mut slot = unopenable_slot(&params);
    slot.kdf.algorithm = lysis::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
    epoch_with(world, slot);
}

fn the_slot(world: &mut LibWorld) -> &mut PasswordSlot {
    match world
        .crypt
        .epoch
        .as_mut()
        .expect("an epoch")
        .slots
        .first_mut()
    {
        Some(KeySlot::Password(p)) => p,
        other => panic!("not a password slot: {other:?}"),
    }
}

fn change_params(world: &mut LibWorld, f: impl FnOnce(&mut Argon2idParams)) {
    let slot = the_slot(world);
    let mut params = Argon2idParams::from_identifier(&slot.kdf).expect("Argon2id");
    f(&mut params);
    slot.kdf = params.identifier();
}

#[when("the slot is moved to an archive with another header")]
fn moved_header(world: &mut LibWorld) {
    world.crypt.header = crypt_header("lysis other");
}

#[when(expr = "the slot is moved to epoch {int}")]
fn moved_epoch(world: &mut LibWorld, epoch: u64) {
    world.crypt.epoch_number = epoch;
    world.crypt.epoch.as_mut().expect("an epoch").epoch = epoch;
}

#[when(expr = "the slot's Argon2id memory is changed to {int} KiB")]
fn changed_memory(world: &mut LibWorld, memory: u64) {
    change_params(world, |p| p.memory_kib = memory);
}

#[when("the slot's KEK salt is changed")]
fn changed_kek_salt(world: &mut LibWorld) {
    let slot = the_slot(world);
    let mut salt = slot.kek_salt.as_bytes().to_vec();
    salt[0] ^= 1;
    slot.kek_salt = lysis::der::asn1::OctetString::new(salt).expect("salt");
}

#[when("the slot's Argon2id salt is changed")]
fn changed_argon2_salt(world: &mut LibWorld) {
    change_params(world, |p| {
        let mut salt = p.salt.as_bytes().to_vec();
        salt[0] ^= 1;
        p.salt = lysis::der::asn1::OctetString::new(salt).expect("salt");
    });
}

#[when("a PBKDF2 slot is put before it")]
fn pbkdf2_before(world: &mut LibWorld) {
    let params = profile("owasp-12mib").params([3u8; 32]);
    let mut slot = unopenable_slot(&params);
    slot.kdf.algorithm = lysis::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
    let epoch = world.crypt.epoch.as_mut().expect("an epoch");
    epoch.slots.insert(0, KeySlot::Password(slot));
}

#[when("a PBKDF2 slot with a 7-octet wrapped key is put after it")]
fn bad_pbkdf2_after(world: &mut LibWorld) {
    let params = profile("owasp-12mib").params([3u8; 32]);
    let mut slot = unopenable_slot(&params);
    slot.kdf.algorithm = lysis::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
    slot.wrapped_key = lysis::der::asn1::OctetString::new(vec![2u8; 7]).expect("wrapped");
    let epoch = world.crypt.epoch.as_mut().expect("an epoch");
    epoch.slots.push(KeySlot::Password(slot));
}

#[when(expr = "a slot with {int} Argon2id iterations is put after it")]
fn costly_after(world: &mut LibWorld, iterations: u64) {
    let mut params = profile("owasp-12mib").params([3u8; 32]);
    params.iterations = iterations;
    let epoch = world.crypt.epoch.as_mut().expect("an epoch");
    epoch
        .slots
        .push(KeySlot::Password(unopenable_slot(&params)));
}

#[when("the epoch is said to use SHA-3-256")]
fn epoch_hash(world: &mut LibWorld) {
    world.crypt.epoch.as_mut().expect("an epoch").hash =
        Some(lysis::HashAlgorithm::Sha3_256.identifier());
}

#[when("the epoch's commitment is changed")]
fn changed_commitment(world: &mut LibWorld) {
    let epoch = world.crypt.epoch.as_mut().expect("an epoch");
    let mut c = epoch.ck_commitment.as_bytes().to_vec();
    c[0] ^= 1;
    epoch.ck_commitment = lysis::der::asn1::OctetString::new(c).expect("commitment");
}

fn open_slot(world: &mut LibWorld, password: &str, limits: &PasswordLimits) {
    let epoch = world.crypt.epoch.clone().expect("an epoch");
    let mut budget = PasswordBudget::new(*limits);
    match crypt::open_epoch(
        world.crypt.header.as_slice(),
        &epoch,
        password.as_bytes(),
        &mut budget,
    ) {
        Ok(opened) => world.crypt.opened = Some(opened.map(|(ck, _)| ck)),
        Err(e) => world.crypt.error = Some(e),
    }
}

#[when(expr = "I open the slot with {string}")]
fn open_with(world: &mut LibWorld, password: String) {
    open_slot(world, &password, &PasswordLimits::default());
}

#[when(expr = "I open the slot with {string} within a budget of {int} KiB-iterations")]
fn open_within(world: &mut LibWorld, password: String, budget: u64) {
    let limits = PasswordLimits {
        budget_kib_iterations: budget,
        ..PasswordLimits::default()
    };
    open_slot(world, &password, &limits);
}

#[then("the slot gives back the content key")]
fn slot_opened(world: &mut LibWorld) {
    let opened = world.crypt.opened.as_ref().expect("opened, not failed");
    let ck = opened.as_ref().expect("the slot opens");
    assert_eq!(
        ck.bytes(),
        world.crypt.content_key.as_ref().expect("key").bytes()
    );
}

#[then("the content key matches the epoch's commitment")]
fn commitment_matches(world: &mut LibWorld) {
    let epoch = world.crypt.epoch.as_ref().expect("an epoch");
    let ck = world.crypt.content_key.as_ref().expect("key");
    let keys = crypt::epoch_keys_for(&epoch_context(world), epoch, ck).expect("keys");
    crypt::check_commitment(&keys, epoch.ck_commitment.as_bytes()).expect("commitment");
}

#[then("the slot doesn't open")]
fn slot_closed(world: &mut LibWorld) {
    assert!(world.crypt.error.is_none(), "{:?}", world.crypt.error);
    assert!(
        matches!(world.crypt.opened, Some(None)),
        "{:?}",
        world.crypt.opened
    );
}

#[then(expr = "opening the slot fails, saying {string}")]
fn opening_slot_fails(world: &mut LibWorld, text: String) {
    let e = world.crypt.error.as_ref().expect("an error");
    assert!(e.to_string().contains(&text), "{e}");
}

#[then("no key was derived")]
fn nothing_derived(world: &mut LibWorld) {
    assert!(
        matches!(world.crypt.error, Some(lysis::Error::Limit(_))),
        "a limit is checked before any derivation: {:?}",
        world.crypt.error
    );
}

#[then("the slot's Argon2id parameters hold only the salt")]
fn only_salt(world: &mut LibWorld) {
    use lysis::der::Encode as _;
    let slot = the_slot(world).clone();
    let params = Argon2idParams::from_identifier(&slot.kdf).expect("Argon2id");
    // SEQUENCE { OCTET STRING (32) }: 2 + 2 + 32 octets.
    assert_eq!(params.to_der().expect("der").len(), 36);
}

#[when(expr = "the epoch names the AEAD {string}")]
fn epoch_aead(world: &mut LibWorld, oid: String) {
    make_slot_underived(world, String::new(), "owasp-12mib".into());
    world.crypt.epoch.as_mut().expect("an epoch").aead =
        lysis::der::asn1::ObjectIdentifier::new(&oid).expect("oid");
}

#[then(expr = "checking the epoch fails, saying {string}")]
fn epoch_check_fails(world: &mut LibWorld, text: String) {
    let e = world
        .crypt
        .epoch
        .as_ref()
        .expect("an epoch")
        .check()
        .expect_err("refused");
    assert!(e.to_string().contains(&text), "{e}");
}

#[then("the epoch record round-trips through DER")]
fn epoch_der(world: &mut LibWorld) {
    use lysis::der::{Decode as _, Encode as _};
    let epoch = world.crypt.epoch.as_ref().expect("an epoch");
    let der = epoch.to_der().expect("der");
    assert_eq!(&KeyEpoch::from_der(&der).expect("decode"), epoch);
    epoch.check().expect("valid");
}

#[then("the epoch's CK salt is 32 random octets")]
fn ck_salt(world: &mut LibWorld) {
    let salt = world
        .crypt
        .epoch
        .as_ref()
        .expect("an epoch")
        .ck_salt
        .as_bytes();
    assert_eq!(salt.len(), 32);
    assert!(salt.iter().any(|b| *b != 0));
}

#[then(expr = "checking an epoch with no slots fails, saying {string}")]
fn no_slots(world: &mut LibWorld, text: String) {
    let mut epoch = world.crypt.epoch.clone().expect("an epoch");
    epoch.slots.clear();
    let e = epoch.check().expect_err("refused");
    assert!(e.to_string().contains(&text), "{e}");
}

const BLOB_LABEL: &[u8] = b"Lysis blob";
const MANIFEST_LABEL: &[u8] = b"Lysis manifest";

fn record_key(label: &[u8], aad: &[u8]) -> crypt::RecordKey {
    crypt::record_key(
        lysis::HashAlgorithm::Sha2_256,
        &[9u8; 32],
        &[8u8; 32],
        label,
        aad,
    )
    .expect("record key")
}

fn seal_into(world: &mut LibWorld, n: usize, segment: u64) -> lysis::Result<()> {
    world.crypt.plain = repeated_text(n);
    world.crypt.aad = b"the associated data".to_vec();
    let key = record_key(BLOB_LABEL, &world.crypt.aad);
    let mut out = Vec::new();
    let mut w = SealWriter::new(
        &mut out,
        Aead::Aes256GcmSiv,
        &key,
        &world.crypt.aad,
        segment,
    )?;
    std::io::Write::write_all(&mut w, &world.crypt.plain)?;
    w.finish()?;
    world.crypt.sealed = out;
    Ok(())
}

#[when(expr = "I seal {int} octets in segments of {int} octets")]
fn seal(world: &mut LibWorld, n: usize, segment: u64) {
    seal_into(world, n, segment).expect("sealed");
}

#[when(expr = "I try to seal {int} octets in segments of {int} octets")]
fn try_seal(world: &mut LibWorld, n: usize, segment: u64) {
    world.crypt.error = seal_into(world, n, segment).err();
}

#[then(expr = "sealing fails, saying {string}")]
fn sealing_fails(world: &mut LibWorld, text: String) {
    let e = world.crypt.error.as_ref().expect("an error");
    assert!(e.to_string().contains(&text), "{e}");
}

#[then(expr = "the sealed record is {int} octets")]
fn sealed_len(world: &mut LibWorld, n: usize) {
    assert_eq!(world.crypt.sealed.len(), n);
    assert_eq!(
        crypt::sealed_len(world.crypt.plain.len() as u64, 4096),
        Some(n as u64)
    );
}

fn open_sealed(world: &mut LibWorld) -> lysis::Result<Vec<u8>> {
    let aad = world
        .crypt
        .open_aad
        .clone()
        .unwrap_or_else(|| world.crypt.aad.clone());
    let key = record_key(world.crypt.open_label.unwrap_or(BLOB_LABEL), &aad);
    let sealed = world.crypt.sealed.clone();
    let mut src = Cursor::new(&sealed[..]);
    let mut r = OpenReader::new(
        &mut src,
        Aead::Aes256GcmSiv,
        &key,
        &aad,
        4096,
        sealed.len() as u64,
    )?;
    let mut out = Vec::new();
    let mut buf = [0u8; 1000];
    loop {
        match std::io::Read::read(&mut r, &mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                world.crypt.released = out.len();
            }
            Err(e) => return Err(lysis::Error::from(e)),
        }
    }
}

#[then("opening it gives back the same octets")]
fn opened_same(world: &mut LibWorld) {
    let out = open_sealed(world).expect("opens");
    assert_eq!(out, world.crypt.plain);
}

#[when("one bit of the third segment is flipped")]
fn flip_third(world: &mut LibWorld) {
    world.crypt.sealed[2 * 4112 + 10] ^= 0x10;
}

#[when("the last segment is cut off")]
fn cut_last(world: &mut LibWorld) {
    world.crypt.sealed.truncate(2 * 4112);
}

#[when("the second and third segments are swapped")]
fn swap_segments(world: &mut LibWorld) {
    let s = &mut world.crypt.sealed;
    let third: Vec<u8> = s[2 * 4112..].to_vec();
    let second: Vec<u8> = s[4112..2 * 4112].to_vec();
    s.truncate(4112);
    s.extend(third);
    s.extend(second);
}

#[when(expr = "{int} stray octets are added at the end")]
fn stray(world: &mut LibWorld, n: usize) {
    world.crypt.sealed.extend(std::iter::repeat_n(0u8, n));
}

#[when(expr = "it is cut to {int} octets past the second segment")]
fn cut_past_second(world: &mut LibWorld, n: usize) {
    world.crypt.sealed.truncate(2 * 4112 + n);
}

#[when("it is opened with other associated data")]
fn other_aad(world: &mut LibWorld) {
    world.crypt.open_aad = Some(b"other associated data".to_vec());
}

#[when("it is opened as a manifest, not a blob")]
fn as_manifest(world: &mut LibWorld) {
    world.crypt.open_label = Some(MANIFEST_LABEL);
}

#[then(expr = "opening it fails, saying {string}")]
fn opening_it_fails(world: &mut LibWorld, text: String) {
    let e = open_sealed(world).expect_err("refused");
    assert!(e.to_string().contains(&text), "{e}");
}

#[then(expr = "at most {int} octets were released")]
fn released_at_most(world: &mut LibWorld, n: usize) {
    assert!(
        world.crypt.released <= n,
        "{} released",
        world.crypt.released
    );
}

#[then(
    expr = "some chunks of {string} are kept with the codec {string} and some with another codec"
)]
fn mixed_codecs(world: &mut LibWorld, path: String, codec: String) {
    let c = content_of_path(world, &path);
    let mut r = container(world);
    let names: Vec<&str> = c
        .parts
        .iter()
        .map(|k| name_of(r.blob_info(k).expect("blob").codec.codec))
        .collect();
    assert!(names.contains(&codec.as_str()), "{names:?}");
    assert!(names.iter().any(|n| *n != codec), "{names:?}");
}

// Encrypted archives ------------------------------------------------------

/// Password specs for `passwords`, with the quick test profile.
fn encryption(passwords: &[&str]) -> Encryption {
    Encryption::new(
        passwords
            .iter()
            .map(|p| PasswordSpec::with_profile(p.as_bytes(), Argon2Profile::Owasp12Mib))
            .collect::<lysis::Result<Vec<_>>>()
            .expect("password specs"),
    )
}

fn start_encrypted(world: &mut LibWorld, passwords: &[&str]) {
    let opts = Options {
        encryption: Some(encryption(passwords)),
        ..Options::default()
    };
    world.options = Some(opts.clone());
    world.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create"));
}

#[given(expr = "a new archive encrypted with the password {string}")]
fn new_encrypted(world: &mut LibWorld, password: String) {
    start_encrypted(world, &[&password]);
}

#[given(expr = "a new archive encrypted with the passwords {string} and {string}")]
fn new_encrypted_two(world: &mut LibWorld, a: String, b: String) {
    start_encrypted(world, &[&a, &b]);
}

#[when("I try to start an archive encrypted with no password")]
fn start_no_password(world: &mut LibWorld) {
    let opts = Options {
        encryption: Some(encryption(&[])),
        ..Options::default()
    };
    world.error = ArchiveWriter::create(Cursor::new(Vec::new()), opts)
        .err()
        .map(|e| e.to_string());
}

#[given(expr = "the reader's password is {string}")]
#[when(expr = "the reader's password is {string}")]
#[then(expr = "the reader's password is {string}")]
fn reader_password(world: &mut LibWorld, password: String) {
    world.password = Some(password);
}

fn record_name(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::ArchiveHeader => "header",
        RecordKind::Blob => "blob",
        RecordKind::Manifest => "manifest",
        RecordKind::Trailer => "trailer",
        RecordKind::KeyEpoch => "key epoch",
        RecordKind::SealedManifest => "sealed manifest",
    }
}

#[then(expr = "the archive's records are {string}")]
fn records_are(world: &mut LibWorld, want: String) {
    let spans = walk_records(&mut Cursor::new(world.archive.clone())).expect("walk");
    let names: Vec<&str> = spans.iter().map(|s| record_name(s.kind)).collect();
    assert_eq!(names.join(", "), want);
}

fn holds(world: &LibWorld, needle: &[u8]) -> bool {
    world.archive.windows(needle.len()).any(|w| w == needle)
}

#[then(expr = "the archive's octets don't hold the text {string}")]
fn not_text(world: &mut LibWorld, text: String) {
    assert!(!holds(world, text.as_bytes()), "{text:?} is in the clear");
}

#[then(expr = "the archive's octets don't hold the first {int} bytes of {string}")]
fn not_bytes(world: &mut LibWorld, n: usize, path: String) {
    assert!(
        !holds(world, &world.added[&path][..n]),
        "{path}'s bytes are in the clear"
    );
}

#[then(expr = "no plain digest of {string} or {string} is in the archive")]
fn no_plain_digest(world: &mut LibWorld, a: String, b: String) {
    for path in [a, b] {
        for hash in HashAlgorithm::ALL {
            let d = hash.digest(&world.added[&path]);
            assert!(
                !holds(world, &d),
                "the {hash:?} digest of {path} is in the clear"
            );
        }
    }
}

#[then(expr = "every blob key and content digest in the manifest is an HMAC with {string}")]
fn all_keyed(world: &mut LibWorld, hash: String) {
    let want = hash_named(&hash).hmac_identifier();
    let r = container(world);
    let m = r.manifest();
    assert!(!m.blobs.is_empty());
    let mut digests: Vec<&Digest> = m.blobs.iter().map(|b| &b.key).collect();
    for c in &m.contents {
        digests.push(&c.original_digest);
        digests.extend(&c.parts);
        digests.extend(&c.restored_digest);
    }
    digests.extend(m.files.iter().map(|f| &f.content));
    for d in digests {
        assert_eq!(d.algorithm, want, "{d:?}");
    }
}

fn open_with_password(world: &LibWorld, password: &str, required: bool) -> lysis::Result<()> {
    let mut d = Decryption::new(&[password.as_bytes()]);
    d.required = required;
    ArchiveReader::open_with(
        Cursor::new(world.archive.clone()),
        ReaderLimits::default(),
        &d,
    )
    .map(|_| ())
}

#[then(expr = "opening the archive with the password {string} fails, saying {string}")]
fn open_password_fails(world: &mut LibWorld, password: String, want: String) {
    let e = open_with_password(world, &password, false).expect_err("should fail");
    contains(&e.to_string(), &want);
}

#[then(
    expr = "opening the archive with the password {string}, requiring encryption, fails, saying {string}"
)]
fn open_required_fails(world: &mut LibWorld, password: String, want: String) {
    let e = open_with_password(world, &password, true).expect_err("should fail");
    contains(&e.to_string(), &want);
}

#[then(expr = "extracting {string} with the password {string} gives back what was added")]
fn extract_with_password(world: &mut LibWorld, path: String, password: String) {
    world.password = Some(password);
    let mut out = Vec::new();
    reader(world).extract(&path, &mut out).expect("extract");
    assert_eq!(out, world.added[&path]);
}

fn sealed_span(world: &LibWorld) -> lysis::container::RecordSpan {
    first_span(world, RecordKind::SealedManifest)
}

#[when("one byte of the sealed manifest's ciphertext is changed")]
fn damage_sealed_manifest(world: &mut LibWorld) {
    let s = sealed_span(world);
    // The record's last octet is the last segment's tag.
    let at = usize::try_from(s.offset + s.len - 1).expect("small");
    world.archive[at] ^= 1;
}

#[when("the trailer's manifest digest is rewritten to match")]
fn reseal_trailer(world: &mut LibWorld) {
    let t = read_trailer(&mut Cursor::new(world.archive.clone())).expect("trailer");
    let start = usize::try_from(t.manifest_offset).expect("small");
    let end = usize::try_from(t.trailer_offset).expect("small");
    let digest = Digest::of(HashAlgorithm::default(), &world.archive[start..end]);
    let mut bytes = world.archive[..end].to_vec();
    bytes.extend(Trailer::record(t.manifest_offset, digest).expect("trailer"));
    world.archive = bytes;
}

#[when(
    expr = "the codec implementation named in the blob for {string} is changed to one of the same length"
)]
fn relabel_codec(world: &mut LibWorld, path: String) {
    let info = blob_of(world, &path);
    let name = info
        .codec
        .implementation
        .clone()
        .expect("a built-in names its implementation");
    let end = usize::try_from(info.payload_offset).expect("small");
    let region = &world.archive[..end];
    let at = region
        .windows(name.len())
        .rposition(|w| w == name.as_bytes())
        .expect("the implementation is in the blob's fields")
        + name.len()
        - 1;
    world.archive[at] = if world.archive[at] == b'x' {
        b'y'
    } else {
        b'x'
    };
}

fn try_append(world: &mut LibWorld, path: &str, n: usize, encryption: Option<Encryption>) {
    let opts = Options {
        encryption,
        ..Options::default()
    };
    match ArchiveWriter::append(Cursor::new(world.archive.clone()), opts) {
        Err(e) => world.error = Some(e.to_string()),
        Ok(mut w) => {
            w.add_reader(path, &mut &repeated_text(n)[..], FileMeta::default())
                .expect("add");
            match w.finish() {
                Ok((cur, report)) => {
                    world.archive = cur.into_inner();
                    world.report = Some(report);
                    world.added.insert(path.into(), repeated_text(n));
                    world.error = None;
                }
                Err(e) => world.error = Some(e.to_string()),
            }
        }
    }
}

#[when(
    expr = "I try to append {string} holding {int} bytes of repeated text with the password {string}"
)]
fn append_encrypted(world: &mut LibWorld, path: String, n: usize, password: String) {
    try_append(world, &path, n, Some(encryption(&[&password])));
}

#[when(expr = "I try to append {string} holding {int} bytes of repeated text with no password")]
fn append_no_password(world: &mut LibWorld, path: String, n: usize) {
    try_append(world, &path, n, None);
}

// Keyed chunking and encrypted appends ------------------------------------

#[given(
    expr = "a new archive encrypted with the password {string}, chunking files of at least {int} octets into chunks of {int} to {int} octets, {int} on average"
)]
fn new_encrypted_chunking(
    world: &mut LibWorld,
    password: String,
    threshold: u64,
    min: u64,
    max: u64,
    avg: u64,
) {
    let opts = Options {
        encryption: Some(encryption(&[&password])),
        ..chunking_options(threshold, min, max, avg)
    };
    world.options = Some(opts.clone());
    world.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create"));
}

#[then(
    expr = "the manifest records keyed FastCDC 2020 by {string} with a threshold of {int} and chunks of {int}, {int} and {int} octets"
)]
fn records_keyed_chunking(
    world: &mut LibWorld,
    implementation: String,
    threshold: u64,
    min: u64,
    avg: u64,
    max: u64,
) {
    let r = container(world);
    let c = r.manifest().chunking.clone().expect("chunking");
    assert_eq!(
        c.algorithm,
        lysis::format::ChunkingAlgorithm::FastCdc2020Keyed
    );
    assert_eq!(c.implementation, implementation);
    assert_eq!(
        (c.threshold, c.min_size, c.avg_size, c.max_size),
        (threshold, min, avg, max)
    );
}

#[then(
    expr = "the chunks of {string} end elsewhere than a plain archive's chunks of the same octets"
)]
fn keyed_cuts_differ(world: &mut LibWorld, path: String) {
    let keyed = part_sizes(world, &path);
    let mut plain = LibWorld {
        options: world.options.clone().map(|o| Options {
            encryption: None,
            ..o
        }),
        ..LibWorld::default()
    };
    let opts = plain.options.clone().expect("options");
    plain.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create"));
    add_bytes(&mut plain, &path, world.added[&path].clone());
    finish_new(&mut plain);
    let plain = part_sizes(&plain, &path);
    assert!(keyed.len() > 1 && plain.len() > 1, "{keyed:?} {plain:?}");
    let ends = |sizes: &[u64]| {
        sizes
            .iter()
            .scan(0u64, |at, n| {
                *at += n;
                Some(*at)
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let (k, p) = (ends(&keyed), ends(&plain));
    // Only the stream's end is bound to be shared.
    assert!(k.intersection(&p).count() <= 2, "{keyed:?} {plain:?}");
}

#[then(expr = "the archive's records hold {int} key epoch(s) and {int} sealed manifest(s)")]
fn record_counts(world: &mut LibWorld, epochs: usize, manifests: usize) {
    let spans = walk_records(&mut Cursor::new(world.archive.clone())).expect("walk");
    let count = |k: RecordKind| spans.iter().filter(|s| s.kind == k).count();
    assert_eq!(count(RecordKind::KeyEpoch), epochs);
    assert_eq!(count(RecordKind::SealedManifest), manifests);
    assert_eq!(count(RecordKind::Manifest), 0);
}

#[when("one byte of the first sealed manifest's ciphertext is changed")]
fn damage_first_sealed_manifest(world: &mut LibWorld) {
    let spans = walk_records(&mut Cursor::new(world.archive.clone())).expect("walk");
    let s = spans
        .iter()
        .find(|s| s.kind == RecordKind::SealedManifest)
        .expect("a sealed manifest");
    let at = usize::try_from(s.offset + s.len - 1).expect("small");
    world.archive[at] ^= 1;
}

/// Stack for the thread the scenarios run on. In a debug build each step
/// sits under some 35 nested futures of about 28 KiB each, which is more
/// than the 1 MiB that Windows gives a program's main thread.
const SCENARIO_STACK: usize = 16 << 20;

fn main() {
    let runner = std::thread::Builder::new()
        .name("scenarios".into())
        .stack_size(SCENARIO_STACK)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("a runtime")
                .block_on(
                    LibWorld::cucumber()
                        .fail_on_skipped()
                        .run_and_exit("tests/features"),
                );
        })
        .expect("the scenario thread");
    if let Err(panic) = runner.join() {
        std::panic::resume_unwind(panic);
    }
}

// Master keys --------------------------------------------------------------

fn start_with_keys(world: &mut LibWorld, keys: Vec<KeySpec>, passwords: &[&str]) {
    let opts = Options {
        encryption: Some(Encryption {
            keys,
            ..encryption(passwords)
        }),
        ..Options::default()
    };
    world.options = Some(opts.clone());
    world.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create"));
}

#[given(expr = "a new archive encrypted with the master key {string}")]
fn new_with_key(world: &mut LibWorld, key: String) {
    start_with_keys(world, vec![key_spec(&key, None)], &[]);
}

#[given(expr = "a new archive encrypted with the master key {string} and the password {string}")]
fn new_with_key_and_password(world: &mut LibWorld, key: String, password: String) {
    start_with_keys(world, vec![key_spec(&key, None)], &[&password]);
}

#[given(
    expr = "a new archive encrypted with the master keys {string} labelled {string} and {string} labelled {string}"
)]
fn new_with_labelled_keys(world: &mut LibWorld, a: String, la: String, b: String, lb: String) {
    start_with_keys(
        world,
        vec![key_spec(&a, Some(&la)), key_spec(&b, Some(&lb))],
        &[],
    );
}

#[given(expr = "the reader's master key is {string}")]
#[when(expr = "the reader's master key is {string}")]
fn reader_key(world: &mut LibWorld, key: String) {
    world.password = None;
    world.master_key = Some((key, None));
}

#[then(expr = "the archive's octets don't hold the master key {string}")]
fn not_key(world: &mut LibWorld, key: String) {
    assert!(!holds(world, &master_key(&key)), "the key is in the clear");
}

#[then(expr = "the archive's octets hold the text {string}")]
fn holds_text(world: &mut LibWorld, text: String) {
    assert!(holds(world, text.as_bytes()), "{text:?} isn't in the clear");
}

fn open_with_key(world: &LibWorld, key: &str, label: Option<&str>) -> lysis::Result<()> {
    let d = Decryption {
        keys: vec![key_spec(key, label)],
        ..Decryption::default()
    };
    ArchiveReader::open_with(
        Cursor::new(world.archive.clone()),
        ReaderLimits::default(),
        &d,
    )
    .map(|_| ())
}

#[then(expr = "opening the archive with the master key {string} fails, saying {string}")]
fn open_key_fails(world: &mut LibWorld, key: String, want: String) {
    let e = open_with_key(world, &key, None).expect_err("should fail");
    contains(&e.to_string(), &want);
}

#[then(
    expr = "opening the archive with the master key {string} labelled {string} fails, saying {string}"
)]
fn open_labelled_key_fails(world: &mut LibWorld, key: String, label: String, want: String) {
    let e = open_with_key(world, &key, Some(&label)).expect_err("should fail");
    contains(&e.to_string(), &want);
}

#[then(expr = "extracting {string} with the master key {string} gives back what was added")]
fn extract_with_key(world: &mut LibWorld, path: String, key: String) {
    world.password = None;
    world.master_key = Some((key, None));
    let mut out = Vec::new();
    reader(world).extract(&path, &mut out).expect("extract");
    assert_eq!(out, world.added[&path]);
}

#[then(
    expr = "extracting {string} with the master key {string} labelled {string} gives back what was added"
)]
fn extract_with_labelled_key(world: &mut LibWorld, path: String, key: String, label: String) {
    world.password = None;
    world.master_key = Some((key, Some(label)));
    let mut out = Vec::new();
    reader(world).extract(&path, &mut out).expect("extract");
    assert_eq!(out, world.added[&path]);
}

fn tight_budget(d: Decryption) -> Decryption {
    Decryption {
        limits: PasswordLimits {
            budget_kib_iterations: 1,
            ..PasswordLimits::default()
        },
        ..d
    }
}

#[then(
    expr = "the archive opens with the master key {string} under an Argon2id budget of 1 KiB-iteration"
)]
fn key_opens_cheaply(world: &mut LibWorld, key: String) {
    let d = tight_budget(Decryption {
        keys: vec![key_spec(&key, None)],
        ..Decryption::default()
    });
    ArchiveReader::open_with(
        Cursor::new(world.archive.clone()),
        ReaderLimits::default(),
        &d,
    )
    .expect("opens");
}

#[then(
    expr = "opening the archive with the password {string} under an Argon2id budget of 1 KiB-iteration fails, saying {string}"
)]
fn password_costs(world: &mut LibWorld, password: String, want: String) {
    let d = tight_budget(Decryption::new(&[password.as_bytes()]));
    let e = ArchiveReader::open_with(
        Cursor::new(world.archive.clone()),
        ReaderLimits::default(),
        &d,
    )
    .map(|_| ())
    .expect_err("over budget");
    contains(&e.to_string(), &want);
}

#[when(
    expr = "I try to append {string} holding {int} bytes of repeated text with the master key {string}"
)]
fn append_with_key(world: &mut LibWorld, path: String, n: usize, key: String) {
    let enc = Encryption {
        keys: vec![key_spec(&key, None)],
        ..encryption(&[])
    };
    try_append(world, &path, n, Some(enc));
    assert!(world.error.is_none(), "{:?}", world.error);
}

#[then(expr = "a master key of {int} octets is refused, saying {string}")]
fn key_length_refused(_world: &mut LibWorld, n: usize, want: String) {
    let e = KeySpec::new(&vec![7; n], None).expect_err("refused");
    contains(&e.to_string(), &want);
}

#[then(expr = "a master key labelled with {int} octets is refused, saying {string}")]
fn label_refused(_world: &mut LibWorld, n: usize, want: String) {
    let e = KeySpec::new(&[7; 32], Some(&vec![b'x'; n])).expect_err("refused");
    contains(&e.to_string(), &want);
}

#[then(expr = "an archive encrypted with {int} master keys is refused, saying {string}")]
fn too_many_keys(_world: &mut LibWorld, n: usize, want: String) {
    let keys = (0..n).map(|i| key_spec(&i.to_string(), None)).collect();
    let opts = Options {
        encryption: Some(Encryption {
            keys,
            ..encryption(&[])
        }),
        ..Options::default()
    };
    let e = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect_err("refused");
    contains(&e.to_string(), &want);
}

// Delta manifests (step 9a)

/// The first manifest of the archive, as stored.
fn first_manifest(world: &LibWorld) -> Manifest {
    let s = first_span(world, RecordKind::Manifest);
    let rec = &world.archive[usize::try_from(s.offset).expect("small")
        ..usize::try_from(s.offset + s.len).expect("small")];
    lysis::container::unpack_manifest(record_value(rec), 1 << 30).expect("manifest")
}

/// Append `f` applied to a container writer opened on the archive.
fn append_container(world: &mut LibWorld, f: impl FnOnce(&mut Writer)) {
    world.before_append = world.archive.clone();
    let mut cur = Cursor::new(world.archive.clone());
    cur.seek(SeekFrom::End(0)).expect("seek");
    let mut w = ContainerWriter::append(cur).expect("append");
    f(&mut w);
    world.archive = w.finish().expect("finish").into_inner();
}

fn small_file(i: usize) -> (String, Vec<u8>) {
    (
        format!("file-{i:04}.txt"),
        format!("small file {i}").into_bytes(),
    )
}

#[given(expr = "an archive holding {int} small files")]
fn archive_with_small_files(world: &mut LibWorld, n: usize) {
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::default()))
        .expect("create");
    for i in 0..n {
        let (path, data) = small_file(i);
        add_stored(&mut w, &path, &data);
    }
    world.archive = w.finish().expect("finish").into_inner();
}

#[when(expr = "I append {int} more small files")]
fn append_small_files(world: &mut LibWorld, n: usize) {
    let start = container(world).manifest().files.len();
    append_container(world, |w| {
        for i in start..start + n {
            let (path, data) = small_file(i);
            add_stored(w, &path, &data);
        }
    });
}

#[when(expr = "I append a delta that removes {string}")]
fn append_removal(world: &mut LibWorld, path: String) {
    append_container(world, |w| w.remove(&path).expect("remove"));
}

#[then(expr = "the newest delta lists {int} file(s), {int} content(s) and {int} blob(s)")]
fn newest_delta_lists(world: &mut LibWorld, files: usize, contents: usize, blobs: usize) {
    let r = container(world);
    let d = r.newest_delta();
    assert_eq!(
        (d.files.len(), d.contents.len(), d.blobs.len()),
        (files, contents, blobs)
    );
}

#[then(expr = "the archive doesn't list {string}")]
fn doesnt_list(world: &mut LibWorld, path: String) {
    let r = container(world);
    assert!(!r.manifest().files.iter().any(|f| f.path == path));
}

#[then(expr = "the history has {int} append(s)")]
fn history_len(world: &mut LibWorld, n: usize) {
    assert_eq!(container(world).history().len(), n);
}

#[then(expr = "append {int} of the history {word} {string}")]
fn history_entry(world: &mut LibWorld, n: usize, how: String, path: String) {
    let r = container(world);
    let d = &r.history()[n - 1];
    let list = match how.as_str() {
        "adds" => &d.added,
        "replaces" => &d.replaced,
        "removes" => &d.removed,
        "doesn't" => {
            assert!(
                !d.added.contains(&path)
                    && !d.replaced.contains(&path)
                    && !d.removed.contains(&path),
                "{d:?}"
            );
            return;
        }
        other => panic!("no such change: {other}"),
    };
    assert!(list.contains(&path), "{d:?}");
}

#[then(expr = "append {int} of the history doesn't mention {string}")]
fn history_no_entry(world: &mut LibWorld, n: usize, path: String) {
    history_entry(world, n, "doesn't".into(), path);
}

/// The paths of "a", "b" and "c": quoted and joined by commas or "and".
fn path_list(list: &str) -> Vec<String> {
    list.replace(" and ", ", ")
        .split(", ")
        .map(|p| p.trim().trim_matches('"').to_owned())
        .filter(|p| !p.is_empty())
        .collect()
}

#[given(regex = r"^an archive holding the files (.+)$")]
fn archive_holding_files(world: &mut LibWorld, list: String) {
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::default()))
        .expect("create");
    // Each file holds its own path.
    for p in path_list(&list) {
        add_stored(&mut w, &p, p.as_bytes());
    }
    world.archive = w.finish().expect("finish").into_inner();
}

/// An append that `change` edits, finished when it succeeds; its error is
/// kept, and with `finish` the failed append is finished too.
fn append_change(
    world: &mut LibWorld,
    finish: bool,
    change: impl FnOnce(&mut ContainerWriter<Cursor<Vec<u8>>>) -> lysis::Result<()>,
) {
    let mut cur = Cursor::new(world.archive.clone());
    cur.seek(SeekFrom::End(0)).expect("seek");
    let mut w = ContainerWriter::append(cur).expect("append");
    match change(&mut w) {
        Ok(()) => world.archive = w.finish().expect("finish").into_inner(),
        Err(e) => {
            world.error = Some(e.to_string());
            if finish {
                world.archive = w.finish().expect("finish").into_inner();
            }
        }
    }
}

#[given(expr = "an archive holding the file {string} and the empty folder {string}")]
fn archive_with_folder(world: &mut LibWorld, file: String, folder: String) {
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::default()))
        .expect("create");
    add_stored(&mut w, &file, file.as_bytes());
    w.add_folder(FolderEntry {
        meta: None,
        path: folder,
        modified: None,
        mode: None,
    })
    .expect("folder");
    world.archive = w.finish().expect("finish").into_inner();
}

fn link(path: &str, target: &str) -> LinkEntry {
    LinkEntry {
        meta: None,
        path: path.to_owned(),
        target: target.to_owned(),
        modified: None,
    }
}

#[given(expr = "an archive holding the file {string} and the link {string} to {string}")]
fn archive_with_link(world: &mut LibWorld, file: String, path: String, target: String) {
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(HashAlgorithm::default()))
        .expect("create");
    add_stored(&mut w, &file, file.as_bytes());
    w.add_link(link(&path, &target)).expect("link");
    world.archive = w.finish().expect("finish").into_inner();
}

#[when(expr = "I add the link {string} to {string}")]
fn add_link(world: &mut LibWorld, path: String, target: String) {
    let w = world.writer.as_mut().expect("no archive open");
    w.add_link(link(&path, &target)).expect("link");
}

#[when(expr = "I try to add the link {string} to {string}")]
fn try_add_link(world: &mut LibWorld, path: String, target: String) {
    let w = world.writer.as_mut().expect("no archive open");
    world.error = w
        .add_link(link(&path, &target))
        .err()
        .map(|e| e.to_string());
}

#[when(expr = "I append the link {string} to {string}")]
fn append_link(world: &mut LibWorld, path: String, target: String) {
    append_change(world, false, |w| w.add_link(link(&path, &target)));
    assert!(world.error.is_none(), "{:?}", world.error);
}

#[then(expr = "the archive lists the link {string} to {string}")]
fn lists_link(world: &mut LibWorld, path: String, target: String) {
    let r = container(world);
    let got = r
        .manifest()
        .links
        .iter()
        .flatten()
        .find(|l| l.path == path)
        .unwrap_or_else(|| panic!("no link {path:?}"));
    assert_eq!(got.target, target);
}

#[then("the archive lists no links")]
fn lists_no_links(world: &mut LibWorld) {
    assert_eq!(container(world).manifest().links, None);
}

#[when(expr = "the newest manifest also lists the link {string} to {string}")]
fn also_lists_link(world: &mut LibWorld, path: String, target: String) {
    rewrite_newest(world, |m| {
        let v = m.links.get_or_insert_with(Vec::new);
        v.push(link(&path, &target));
        v.sort_by(|a, b| a.path.cmp(&b.path));
    });
}

/// The paths of the folders the archive lists.
fn folder_paths(world: &mut LibWorld) -> Vec<String> {
    container(world)
        .manifest()
        .folders
        .iter()
        .flatten()
        .map(|f| f.path.clone())
        .collect()
}

#[then(expr = "the archive lists the folder {string}")]
fn lists_folder(world: &mut LibWorld, path: String) {
    assert_eq!(folder_paths(world), [path]);
}

#[then(expr = "the archive lists the folders {string} and {string}")]
fn lists_folders(world: &mut LibWorld, a: String, b: String) {
    assert_eq!(folder_paths(world), [a, b]);
}

#[then("the archive lists no empty folders")]
fn lists_no_folders(world: &mut LibWorld) {
    assert_eq!(container(world).manifest().folders, None);
}

#[cfg(unix)]
#[given(expr = "a folder on disk holding {string}, whose folder {string} has the mode 0o{int}")]
fn disk_folder_with_mode(world: &mut LibWorld, file: String, folder: String, mode: String) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("dir");
    let at = dir.path().join(&file);
    std::fs::create_dir_all(at.parent().expect("a folder")).expect("folders");
    std::fs::write(&at, "data").expect("write");
    let mode = u32::from_str_radix(&mode, 8).expect("octal");
    std::fs::set_permissions(
        dir.path().join(&folder),
        std::fs::Permissions::from_mode(mode),
    )
    .expect("chmod");
    world.disk = Some((dir, folder));
}

/// Without Unix modes, the step makes the folder and leaves its mode.
#[cfg(not(unix))]
#[given(expr = "a folder on disk holding {string}, whose folder {string} has the mode 0o{int}")]
fn disk_folder_with_mode(world: &mut LibWorld, file: String, folder: String, _mode: String) {
    let dir = tempfile::tempdir().expect("dir");
    let at = dir.path().join(&file);
    std::fs::create_dir_all(at.parent().expect("a folder")).expect("folders");
    std::fs::write(&at, "data").expect("write");
    world.disk = Some((dir, folder));
}

#[when("I collect and archive it")]
fn collect_and_archive(world: &mut LibWorld) {
    let (dir, root) = world.disk.as_ref().expect("a folder on disk");
    let found = lysis::files::collect_in(dir.path(), &[root.into()]).expect("collect");
    let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), Options::default()).expect("create");
    for f in &found.files {
        w.add_file(&f.archive_path, &f.path, f.meta.clone())
            .expect("file");
    }
    for f in &found.folders {
        w.add_folder(&f.archive_path, f.meta.clone())
            .expect("folder");
    }
    let (cur, _) = w.finish().expect("finish");
    world.archive = cur.into_inner();
}

#[then(expr = "the folder {string} is listed with the mode 0o{int}")]
fn lists_folder_mode(world: &mut LibWorld, path: String, mode: String) {
    let m = container(world);
    let f = m
        .manifest()
        .folders
        .iter()
        .flatten()
        .find(|f| f.path == path)
        .cloned()
        .expect("listed");
    let want = if cfg!(unix) {
        Some(u32::from_str_radix(&mode, 8).expect("octal"))
    } else {
        None
    };
    assert_eq!(f.mode, want);
}

#[when(expr = "the newest manifest also lists the empty folder {string}")]
fn also_lists_folder(world: &mut LibWorld, path: String) {
    rewrite_newest(world, |m| {
        let v = m.folders.get_or_insert_with(Vec::new);
        v.push(FolderEntry {
            meta: None,
            path,
            modified: None,
            mode: None,
        });
        v.sort_by(|a, b| a.path.cmp(&b.path));
    });
}

#[when(expr = "the newest manifest also lists the empty folders {string} and then {string}")]
fn also_lists_folders(world: &mut LibWorld, a: String, b: String) {
    rewrite_newest(world, |m| {
        m.folders
            .get_or_insert_with(Vec::new)
            .extend([a, b].map(|path| FolderEntry {
                meta: None,
                path,
                modified: None,
                mode: None,
            }));
    });
}

#[when(expr = "I remove {string} in an append")]
fn remove_tree(world: &mut LibWorld, path: String) {
    append_change(world, false, |w| w.remove_tree(&path).map(|_| ()));
    assert!(world.error.is_none(), "{:?}", world.error);
}

#[when(expr = "I try to remove {string} in an append")]
fn try_remove_tree(world: &mut LibWorld, path: String) {
    append_change(world, false, |w| w.remove_tree(&path).map(|_| ()));
}

#[when(expr = "I rename {string} to {string} in an append")]
fn rename(world: &mut LibWorld, old: String, new: String) {
    append_change(world, false, |w| w.rename(&old, &new).map(|_| ()));
    assert!(world.error.is_none(), "{:?}", world.error);
}

#[when(expr = "I try to rename {string} to {string} in an append")]
fn try_rename(world: &mut LibWorld, old: String, new: String) {
    append_change(world, false, |w| w.rename(&old, &new).map(|_| ()));
}

#[when(expr = "I try to rename {string} to {string} in an append and finish it")]
fn try_rename_and_finish(world: &mut LibWorld, old: String, new: String) {
    append_change(world, true, |w| w.rename(&old, &new).map(|_| ()));
    assert!(world.error.is_some(), "the rename should fail");
}

#[then(regex = r"^the archive lists only (.+)$")]
fn lists_only(world: &mut LibWorld, list: String) {
    let r = container(world);
    let got: Vec<&str> = r.manifest().files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(got, path_list(&list));
}

#[when("the newest manifest repeats every entry of the manifest before it")]
fn repeat_previous(world: &mut LibWorld) {
    let first = first_manifest(world);
    rewrite_newest(world, |m| {
        m.blobs.extend(first.blobs);
        m.blobs.sort_by_key(|b| b.key.der_key());
        m.blobs.dedup();
        m.contents.extend(first.contents);
        m.contents.sort_by_key(|c| c.original_digest.der_key());
        m.contents.dedup();
        m.files.extend(first.files);
        m.files.sort_by(|a, b| a.path.cmp(&b.path));
        m.files.dedup();
    });
}

#[when(expr = "the newest manifest also removes {string}")]
fn also_removes(world: &mut LibWorld, path: String) {
    rewrite_newest(world, |m| m.removed.get_or_insert_with(Vec::new).push(path));
}

#[when(expr = "the newest manifest also removes {string} and then {string}")]
fn also_removes_two(world: &mut LibWorld, a: String, b: String) {
    rewrite_newest(world, |m| {
        m.removed.get_or_insert_with(Vec::new).extend([a, b])
    });
}

#[when("the newest manifest lists an older blob again at another offset")]
fn older_blob_again(world: &mut LibWorld) {
    let mut b = first_manifest(world).blobs[0].clone();
    b.offset += 1;
    rewrite_newest(world, |m| {
        m.blobs.push(b);
        m.blobs.sort_by_key(|b| b.key.der_key());
    });
}

#[when("the newest manifest lists an older content again with another size")]
fn older_content_again(world: &mut LibWorld) {
    let mut c = first_manifest(world).contents[0].clone();
    c.original_size += 1;
    rewrite_newest(world, |m| {
        m.contents.push(c);
        m.contents.sort_by_key(|c| c.original_digest.der_key());
    });
}

#[when(expr = "the newest manifest lists {string} with a content no manifest lists")]
fn file_without_content(world: &mut LibWorld, path: String) {
    rewrite_newest(world, |m| {
        let hash = m.header_digest.check_plain("h").expect("plain");
        m.files.push(FileEntry {
            meta: None,
            path,
            content: Digest::of(hash, b"listed nowhere"),
            modified: None,
            mode: None,
            link_group: None,
        });
        m.files.sort_by(|a, b| a.path.cmp(&b.path));
    });
}

#[when(expr = "the newest manifest also lists {string} with the content of {string}")]
fn also_lists_with_content_of(world: &mut LibWorld, path: String, of: String) {
    rewrite_newest(world, |m| {
        let mut f = m
            .files
            .iter()
            .find(|f| f.path == of)
            .expect("that file")
            .clone();
        f.path = path;
        m.files.push(f);
        m.files.sort_by(|a, b| a.path.cmp(&b.path));
    });
}

#[when(expr = "I try to append the file {string} containing {string}")]
fn try_append_file(world: &mut LibWorld, path: String, data: String) {
    let mut cur = Cursor::new(world.archive.clone());
    cur.seek(SeekFrom::End(0)).expect("seek");
    let mut w = ContainerWriter::append(cur).expect("append");
    world.error = try_add_stored(&mut w, &path, data.as_bytes())
        .err()
        .map(|e| e.to_string());
}

#[then(expr = "opening the archive with a limit of {int} manifests fails, saying {string}")]
fn open_with_manifests_limit_fails(world: &mut LibWorld, n: u64, want: String) {
    let limits = ReaderLimits {
        max_manifests: n,
        ..ReaderLimits::default()
    };
    let err = ContainerReader::open_with_limits(Cursor::new(world.archive.clone()), &limits)
        .expect_err("over the limit");
    contains(&err.to_string(), &want);
}

#[then(expr = "opening the archive with a limit of {int} manifests succeeds")]
fn open_with_manifests_limit(world: &mut LibWorld, n: u64) {
    let limits = ReaderLimits {
        max_manifests: n,
        ..ReaderLimits::default()
    };
    ContainerReader::open_with_limits(Cursor::new(world.archive.clone()), &limits)
        .expect("within the limit");
}

#[then(
    expr = "opening the archive with a manifest limit just above the newest manifest fails, saying {string}"
)]
fn open_with_manifest_limit_fails(world: &mut LibWorld, want: String) {
    // Each manifest counts by the DER it decodes to.
    let newest = lysis::container::unpack_manifest(&newest_value(world), 1 << 30)
        .expect("manifest")
        .to_der()
        .expect("der")
        .len() as u64;
    let limits = ReaderLimits {
        max_manifest: newest + 1,
        ..ReaderLimits::default()
    };
    let err = ContainerReader::open_with_limits(Cursor::new(world.archive.clone()), &limits)
        .expect_err("the chain is over the limit");
    contains(&err.to_string(), &want);
}

// Times, owners and modes.

/// The time `iso` names, such as "2025-06-01T12:00:00.5Z".
fn at(iso: &str) -> lysis::format::Time {
    let text: Vec<u8> = iso.bytes().filter(|b| !b"-:T".contains(b)).collect();
    let mut der = vec![0x18, u8::try_from(text.len()).expect("short")];
    der.extend(&text);
    lysis::format::Time::from_der(&der).expect("time")
}

fn principal(id: u64, name: &str) -> lysis::format::Principal {
    lysis::format::Principal {
        id: Some(id),
        name: Some(name.into()),
    }
}

/// Everything the writer can record, for "with times, owners, a mode, extended attributes and a security descriptor".
fn full_meta() -> FileMeta {
    FileMeta {
        modified: Some(at("2025-06-01T12:00:00.1234567Z").to_system_time()),
        mode: Some(0o4755),
        accessed: Some(at("2025-06-02T08:30:00.5Z").to_system_time()),
        created: Some(at("2020-01-01T00:00:00Z").to_system_time()),
        changed: Some(at("2025-06-03T00:00:00.0000001Z").to_system_time()),
        owner: Some(principal(1000, "ron")),
        group: Some(principal(100, "users")),
        win_attributes: None,
        xattrs: vec![
            (b"user.b".to_vec(), b"2".to_vec()),
            (b"user.a".to_vec(), b"1".to_vec()),
        ],
        win_security: Some(SECURITY_DESCRIPTOR.to_vec()),
        ..FileMeta::default()
    }
}

/// A self-relative security descriptor: SYSTEM as owner and group, and
/// an access list that allows SYSTEM everything.
const SECURITY_DESCRIPTOR: [u8; 72] = [
    1, 0, 4, 0x80, 20, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0, // header
    1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, // owner: S-1-5-18
    1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, // group: S-1-5-18
    2, 0, 28, 0, 1, 0, 0, 0, // DACL: revision 2, 28 octets, 1 entry
    0, 0, 20, 0, 0xff, 0x01, 0x1f, 0x00, // allowed, 20 octets, full access
    1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, // S-1-5-18
];

#[given(expr = "a new archive recording only {string}")]
fn new_recording(world: &mut LibWorld, list: String) {
    let options = Options {
        record: list.parse().expect("record-metadata"),
        ..Options::default()
    };
    world.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), options).expect("create"));
}

#[when(
    expr = "I add the file {string} with times, owners, a mode, extended attributes and a security descriptor"
)]
fn add_with_meta(world: &mut LibWorld, path: String) {
    world
        .archive_writer
        .as_mut()
        .expect("no archive open")
        .add_reader(&path, &mut &b"data"[..], full_meta())
        .expect("add");
}

#[when(expr = "I add the file {string} with no times, owners or mode")]
fn add_without_meta(world: &mut LibWorld, path: String) {
    add_bytes(world, &path, b"data".to_vec());
}

#[when(expr = "I add the link {string} to {string} with times and owners")]
fn add_link_with_meta(world: &mut LibWorld, path: String, target: String) {
    let meta = FileMeta {
        mode: None,
        ..full_meta()
    };
    world
        .archive_writer
        .as_mut()
        .expect("no archive open")
        .add_link(&path, &target, meta)
        .expect("link");
}

#[when(
    expr = "I add the file {string} owned by {int} with a name of {int} letters and accessed in 1969"
)]
fn add_odd_meta(world: &mut LibWorld, path: String, id: u64, n: usize) {
    let meta = FileMeta {
        owner: Some(principal(id, &"a".repeat(n))),
        accessed: Some(std::time::UNIX_EPOCH - std::time::Duration::from_secs(86_400)),
        ..FileMeta::default()
    };
    world
        .archive_writer
        .as_mut()
        .expect("no archive open")
        .add_reader(&path, &mut &b"data"[..], meta)
        .expect("add");
}

#[then(expr = "the archive lists {string} owned by {int}, with no name and no access time")]
fn lists_odd_meta(world: &mut LibWorld, path: String, id: u64) {
    let m = listed_meta(world, &path);
    assert_eq!(
        m.owner,
        Some(lysis::format::Principal {
            id: Some(id),
            name: None
        })
    );
    assert_eq!(m.accessed, None);
}

#[then(expr = "the report says {int} metadata items were left out, the first {string}")]
fn report_left_out(world: &mut LibWorld, n: usize, first: String) {
    let (count, why) = &world.report.as_ref().expect("report").left_out;
    assert_eq!(*count, n);
    let why = why.as_deref().expect("a reason");
    assert!(why.contains(&first), "{why}");
}

#[when(expr = "I append {string} again, accessed and changed later but otherwise the same")]
fn append_same_later(world: &mut LibWorld, path: String) {
    let mut cur = Cursor::new(world.archive.clone());
    cur.seek(SeekFrom::End(0)).expect("seek");
    let mut w = ArchiveWriter::append(cur, Options::default()).expect("append");
    let meta = FileMeta {
        accessed: Some(at("2026-01-01T00:00:00Z").to_system_time()),
        changed: Some(at("2026-01-02T00:00:00Z").to_system_time()),
        ..full_meta()
    };
    w.add_reader(&path, &mut &b"data"[..], meta).expect("add");
    let (cur, report) = w.finish().expect("finish");
    world.archive = cur.into_inner();
    world.report = Some(report);
}

#[then("the newest manifest lists no files")]
fn newest_lists_no_files(world: &mut LibWorld) {
    let t = read_trailer(&mut Cursor::new(world.archive.clone())).expect("trailer");
    let rec = &world.archive[usize::try_from(t.manifest_offset).expect("small")
        ..usize::try_from(t.trailer_offset).expect("small")];
    let m = lysis::container::unpack_manifest(record_value(rec), 1 << 30).expect("manifest");
    assert!(m.files.is_empty(), "{:?}", m.files);
}

/// The modification time, mode and metadata listed for `path`, whether a
/// file, an empty folder or a link.
fn listed(
    world: &LibWorld,
    path: &str,
) -> (
    Option<lysis::format::Time>,
    Option<u32>,
    Option<lysis::format::EntryMetadata>,
) {
    let r = container(world);
    let m = r.manifest();
    if let Some(f) = m.files.iter().find(|f| f.path == path) {
        return (f.modified, f.mode, f.meta.clone());
    }
    if let Some(f) = m.folders.iter().flatten().find(|f| f.path == path) {
        return (f.modified, f.mode, f.meta.clone());
    }
    let l = m
        .links
        .iter()
        .flatten()
        .find(|l| l.path == path)
        .unwrap_or_else(|| panic!("{path:?} isn't listed"));
    (l.modified, None, l.meta.clone())
}

fn listed_meta(world: &LibWorld, path: &str) -> lysis::format::EntryMetadata {
    listed(world, path).2.expect("metadata")
}

#[then(expr = "the archive lists {string} modified at {string}")]
fn lists_modified(world: &mut LibWorld, path: String, iso: String) {
    assert_eq!(listed(world, &path).0, Some(at(&iso)));
}

#[then(expr = "the archive lists {string} accessed at {string}")]
fn lists_accessed(world: &mut LibWorld, path: String, iso: String) {
    assert_eq!(listed_meta(world, &path).accessed, Some(at(&iso)));
}

#[then(expr = "the archive lists {string} owned by {int} {string} in the group {int} {string}")]
fn lists_owner(
    world: &mut LibWorld,
    path: String,
    uid: u64,
    user: String,
    gid: u64,
    group: String,
) {
    let m = listed_meta(world, &path);
    assert_eq!(m.owner, Some(principal(uid, &user)));
    assert_eq!(m.group, Some(principal(gid, &group)));
}

#[then(expr = "the archive lists {string} owned by {int} in the group {int}, with no names")]
fn lists_owner_ids(world: &mut LibWorld, path: String, uid: u64, gid: u64) {
    let m = listed_meta(world, &path);
    let id = |id| lysis::format::Principal {
        id: Some(id),
        name: None,
    };
    assert_eq!(m.owner, Some(id(uid)));
    assert_eq!(m.group, Some(id(gid)));
}

#[then(expr = "the archive lists {string} owned by {string} in the group {string}, with no ids")]
fn lists_owner_names(world: &mut LibWorld, path: String, user: String, group: String) {
    let m = listed_meta(world, &path);
    let named = |n: &str| lysis::format::Principal {
        id: None,
        name: Some(n.into()),
    };
    assert_eq!(m.owner, Some(named(&user)));
    assert_eq!(m.group, Some(named(&group)));
}

#[then(regex = r"^the archive lists (.+) with the mode 0o([0-7]+)$")]
fn lists_mode(world: &mut LibWorld, path: String, mode: String) {
    let path = path.trim_matches('"');
    let want = u32::from_str_radix(&mode, 8).expect("octal");
    assert_eq!(listed(world, path).1, Some(want));
}

#[then(expr = "the archive lists {string} with no mode")]
fn lists_no_mode(world: &mut LibWorld, path: String) {
    assert_eq!(listed(world, &path).1, None);
}

#[then(expr = "the archive lists {string} with no metadata")]
fn lists_no_meta(world: &mut LibWorld, path: String) {
    let (modified, mode, meta) = listed(world, &path);
    assert_eq!((modified, mode, meta), (None, None, None));
}

#[then(expr = "the archive lists {string} with no times")]
fn lists_no_times(world: &mut LibWorld, path: String) {
    let (modified, _, meta) = listed(world, &path);
    assert_eq!(modified, None);
    let meta = meta.unwrap_or_default();
    assert_eq!(
        (meta.accessed, meta.created, meta.changed),
        (None, None, None)
    );
}

#[then(expr = "the archive lists {string} with the extended attributes {string}")]
fn lists_xattrs(world: &mut LibWorld, path: String, want: String) {
    let got: Vec<String> = listed_meta(world, &path)
        .xattrs
        .iter()
        .flatten()
        .map(|x| format!("{}={}", x.name, String::from_utf8_lossy(x.value.as_bytes())))
        .collect();
    assert_eq!(got.join(" "), want);
}

#[then(expr = "the archive lists {string} with its security descriptor")]
fn lists_security(world: &mut LibWorld, path: String) {
    let sd = listed_meta(world, &path)
        .win_security
        .expect("a descriptor");
    assert_eq!(sd.as_bytes(), SECURITY_DESCRIPTOR);
}

#[then(expr = "the archive lists {string} with no extended attributes or security descriptor")]
fn lists_no_xattrs(world: &mut LibWorld, path: String) {
    let m = listed_meta(world, &path);
    assert_eq!((m.xattrs, m.win_security), (None, None));
}

#[when(expr = "I add the file {string} with an extended attribute of {int} octets")]
fn add_big_xattr(world: &mut LibWorld, path: String, n: usize) {
    let meta = FileMeta {
        xattrs: vec![
            (b"user.big".to_vec(), vec![7; n]),
            (b"user.small".to_vec(), b"s".to_vec()),
        ],
        ..FileMeta::default()
    };
    world
        .archive_writer
        .as_mut()
        .expect("no archive open")
        .add_reader(&path, &mut &b"data"[..], meta)
        .expect("add");
}

/// Add `path` with `meta` to the open writer.
fn add_file_meta(world: &mut LibWorld, path: &str, meta: FileMeta) {
    world
        .archive_writer
        .as_mut()
        .expect("no archive open")
        .add_reader(path, &mut &b"data"[..], meta)
        .expect("add");
}

#[when(
    expr = "I add the file {string} with the extended attributes {string}, {string} and one whose name holds an escape"
)]
fn add_escaped_xattr(world: &mut LibWorld, path: String, a: String, b: String) {
    let xattrs = [a.as_str(), "user.\u{1b}[31m", b.as_str()]
        .map(|n| (n.as_bytes().to_vec(), b"1".to_vec()))
        .to_vec();
    add_file_meta(
        world,
        &path,
        FileMeta {
            xattrs,
            ..FileMeta::default()
        },
    );
}

#[when(
    expr = "I add the file {string} with the extended attributes {string}, {string} and {string}"
)]
fn add_three_xattrs(world: &mut LibWorld, path: String, a: String, b: String, c: String) {
    let xattrs = [a, b, c].map(|n| (n.into_bytes(), b"1".to_vec())).to_vec();
    add_file_meta(
        world,
        &path,
        FileMeta {
            xattrs,
            ..FileMeta::default()
        },
    );
}

#[when(expr = "I add the file {string} whose extended attributes couldn't be read")]
fn add_unread_xattrs(world: &mut LibWorld, path: String) {
    let meta = FileMeta {
        xattrs_unread: Some("couldn't be read: Permission denied (os error 13)".into()),
        ..FileMeta::default()
    };
    add_file_meta(world, &path, meta);
}

#[given(expr = "a new archive that records at most {int} extended attribute per entry")]
fn new_max_xattrs(world: &mut LibWorld, n: u64) {
    let opts = Options {
        max_xattrs: n,
        ..Options::default()
    };
    world.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create"));
}

#[then(expr = "opening the archive with {word} of {int} fails, saying {string}")]
fn open_with_limit_fails(world: &mut LibWorld, limit: String, value: u64, want: String) {
    let mut limits = ReaderLimits::default();
    match limit.as_str() {
        "max-xattrs" => limits.max_xattrs = value,
        "max-xattr-size" => limits.max_xattr_size = value,
        other => panic!("no such limit step: {other}"),
    }
    let Err(e) = ContainerReader::open_with_limits(Cursor::new(world.archive.clone()), &limits)
    else {
        panic!("opened, but should have been refused");
    };
    contains(&e.to_string(), &want);
}

fn octets(b: &[u8]) -> der::asn1::OctetString {
    der::asn1::OctetString::new(b.to_vec()).expect("octets")
}

fn xattr(name: &str, value: &[u8]) -> lysis::format::ExtendedAttribute {
    lysis::format::ExtendedAttribute {
        name: name.into(),
        value: octets(value),
    }
}

/// The metadata a `gives` step puts on an entry.
fn crafted_meta(what: &str) -> (Option<u32>, Option<lysis::format::EntryMetadata>) {
    use lysis::format::{EntryMetadata, Principal};
    let owner = |p: Principal| EntryMetadata {
        owner: Some(p),
        ..EntryMetadata::default()
    };
    let named = |n: &str| Principal {
        id: None,
        name: Some(n.into()),
    };
    match what {
        "the mode 0o17777" => (Some(0o17777), None),
        "metadata with nothing in it" => (None, Some(EntryMetadata::default())),
        "the Windows attributes 0x10" => (
            None,
            Some(EntryMetadata {
                win_attributes: Some(0x10),
                ..EntryMetadata::default()
            }),
        ),
        "an owner with neither an id nor a name" => (
            None,
            Some(owner(Principal {
                id: None,
                name: None,
            })),
        ),
        "an owner whose name has a line break" => (None, Some(owner(named("a\nb")))),
        "an owner with an empty name" => (None, Some(owner(named("")))),
        "a stream" => (
            None,
            Some(EntryMetadata {
                streams: Some(vec![lysis::format::NamedStream {
                    name: "s".into(),
                    content: Digest::of(HashAlgorithm::default(), b"s"),
                }]),
                ..EntryMetadata::default()
            }),
        ),
        "two extended attributes out of order" => (
            None,
            Some(EntryMetadata {
                xattrs: Some(vec![xattr("user.b", b"2"), xattr("user.a", b"1")]),
                ..EntryMetadata::default()
            }),
        ),
        "the same extended attribute twice" => (
            None,
            Some(EntryMetadata {
                xattrs: Some(vec![xattr("user.a", b"1"), xattr("user.a", b"2")]),
                ..EntryMetadata::default()
            }),
        ),
        "an empty list of extended attributes" => (
            None,
            Some(EntryMetadata {
                xattrs: Some(vec![]),
                ..EntryMetadata::default()
            }),
        ),
        "an extended attribute with an empty name" => (
            None,
            Some(EntryMetadata {
                xattrs: Some(vec![xattr("", b"1")]),
                ..EntryMetadata::default()
            }),
        ),
        "an extended attribute whose name holds a NUL" => (
            None,
            Some(EntryMetadata {
                xattrs: Some(vec![xattr("user.a\0b", b"1")]),
                ..EntryMetadata::default()
            }),
        ),
        "an extended attribute whose name holds an escape" => (
            None,
            Some(EntryMetadata {
                xattrs: Some(vec![xattr("user.\u{1b}[2J", b"1")]),
                ..EntryMetadata::default()
            }),
        ),
        "a security descriptor" => (
            None,
            Some(EntryMetadata {
                win_security: Some(octets(&SECURITY_DESCRIPTOR)),
                ..EntryMetadata::default()
            }),
        ),
        "a security descriptor with no owner"
        | "a security descriptor with no group"
        | "a security descriptor with no access list"
        | "a security descriptor with a null access list" => {
            let mut sd = SECURITY_DESCRIPTOR.to_vec();
            match what {
                // The owner's or group's offset, zeroed.
                "a security descriptor with no owner" => sd[4..8].fill(0),
                "a security descriptor with no group" => sd[8..12].fill(0),
                // The access list's offset zeroed, and its present bit
                // cleared or kept.
                "a security descriptor with no access list" => {
                    sd[16..20].fill(0);
                    sd[2] &= !0x04;
                }
                _ => sd[16..20].fill(0),
            }
            (
                None,
                Some(EntryMetadata {
                    win_security: Some(octets(&sd)),
                    ..EntryMetadata::default()
                }),
            )
        }
        "a security descriptor cut short" => (
            None,
            Some(EntryMetadata {
                win_security: Some(octets(&SECURITY_DESCRIPTOR[..60])),
                ..EntryMetadata::default()
            }),
        ),
        "a security descriptor with an audit list" => {
            let mut sd = SECURITY_DESCRIPTOR;
            sd[12] = 44;
            (
                None,
                Some(EntryMetadata {
                    win_security: Some(octets(&sd)),
                    ..EntryMetadata::default()
                }),
            )
        }
        "an owner with the id 4294967295" => (
            None,
            Some(owner(Principal {
                id: Some(4_294_967_295),
                name: None,
            })),
        ),
        other => panic!("no such crafted metadata: {other}"),
    }
}

#[when(regex = r#"^the newest manifest gives "([^"]+)" (.+)$"#)]
fn gives_meta(world: &mut LibWorld, path: String, what: String) {
    let (mode, meta) = crafted_meta(&what);
    rewrite_newest(world, |m| {
        let f = m.files.iter_mut().find(|f| f.path == path).expect("listed");
        if mode.is_some() {
            f.mode = mode;
        }
        f.meta = meta;
    });
}

#[when(expr = "the newest manifest also lists the link {string} to {string}, with {}")]
fn also_lists_link_with_meta(world: &mut LibWorld, path: String, target: String, what: String) {
    let (_, meta) = crafted_meta(&what);
    rewrite_newest(world, |m| {
        let v = m.links.get_or_insert_with(Vec::new);
        v.push(LinkEntry {
            meta,
            ..link(&path, &target)
        });
        v.sort_by(|a, b| a.path.cmp(&b.path));
    });
}

/// `n` paths like `like`, its last run of digits counting up from 1.
fn numbered(like: &str, n: usize) -> Vec<String> {
    let end = like.rfind(|c: char| c.is_ascii_digit()).expect("a number") + 1;
    let start = like[..end]
        .rfind(|c: char| !c.is_ascii_digit())
        .map_or(0, |i| i + 1);
    let width = end - start;
    (1..=n)
        .map(|i| format!("{}{i:0width$}{}", &like[..start], &like[end..]))
        .collect()
}

/// An archive of `n` small files named like `like`, with `opts`.
fn many_files(opts: Options, n: usize, like: &str) -> Vec<u8> {
    let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
    for (i, path) in numbered(like, n).iter().enumerate() {
        w.add_reader(
            path,
            &mut format!("file {i}").as_bytes(),
            FileMeta::default(),
        )
        .expect("add");
    }
    w.finish().expect("finish").0.into_inner()
}

#[given(expr = "an archive holding {int} files named like {string}")]
fn archive_of_many(world: &mut LibWorld, n: usize, like: String) {
    world.archive = many_files(Options::default(), n, &like);
}

#[given(
    expr = "an archive holding {int} files named like {string}, written at manifest level {int}"
)]
fn archive_of_many_at(world: &mut LibWorld, n: usize, like: String, level: u32) {
    let mut opts = Options::default();
    opts.codec_settings.manifest_zstd_level = level;
    world.archive = many_files(opts, n, &like);
}

#[given(expr = "an encrypted archive holding {int} files named like {string}")]
fn encrypted_of_many(world: &mut LibWorld, n: usize, like: String) {
    let opts = Options {
        encryption: Some(encryption(&["pw"])),
        ..Options::default()
    };
    world.archive = many_files(opts, n, &like);
    world.password = Some("pw".into());
}

#[given(expr = "{int} appends of {int} files named like {string}")]
fn appends_of_many(world: &mut LibWorld, appends: usize, n: usize, like: String) {
    for a in 0..appends {
        let mut w = ArchiveWriter::append(Cursor::new(world.archive.clone()), Options::default())
            .expect("append");
        for path in numbered(&like, n) {
            w.add_reader(
                &format!("{a}/{path}"),
                &mut &b"data"[..],
                FileMeta::default(),
            )
            .expect("add");
        }
        world.archive = w.finish().expect("finish").0.into_inner();
    }
}

/// The newest manifest record's value, as stored.
fn newest_value(world: &LibWorld) -> Vec<u8> {
    let t = read_trailer(&mut Cursor::new(world.archive.clone())).expect("trailer");
    let rec = &world.archive[usize::try_from(t.manifest_offset).expect("small")
        ..usize::try_from(t.trailer_offset).expect("small")];
    record_value(rec).to_vec()
}

#[then("the newest manifest record holds a zstd frame")]
fn newest_is_zstd(world: &mut LibWorld) {
    let value = newest_value(world);
    let frame = lysis::container::manifest_frame(&value).expect("an octet string");
    assert!(frame.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]));
}

#[then("the newest manifest record is smaller than the manifest's DER")]
fn newest_is_smaller(world: &mut LibWorld) {
    let packed = newest_value(world).len();
    let der = container(world).manifest().to_der().expect("der").len();
    assert!(packed < der, "{packed} octets stored for {der} of DER");
}

#[then("the sealed manifest is smaller than the manifest's DER")]
fn sealed_is_smaller(world: &mut LibWorld) {
    let sealed = newest_value(world).len();
    let der = container(world).manifest().to_der().expect("der").len();
    assert!(sealed < der, "{sealed} octets sealed for {der} of DER");
}

#[then(expr = "the archive opens and lists {int} files")]
fn opens_and_lists(world: &mut LibWorld, n: usize) {
    assert_eq!(container(world).manifest().files.len(), n);
}

/// Put `value` in place of the newest manifest record's, with a trailer
/// that matches it.
fn replace_newest_value(world: &mut LibWorld, value: &[u8]) {
    let t = read_trailer(&mut Cursor::new(world.archive.clone())).expect("trailer");
    let offset = t.manifest_offset;
    let hash = container(world).header().digest_algorithm;
    let rec = wrap_record(RecordKind::Manifest, value);
    let mut bytes = world.archive[..usize::try_from(offset).expect("small")].to_vec();
    bytes.extend(&rec);
    bytes.extend(Trailer::record(offset, Digest::of(hash, &rec)).expect("trailer"));
    world.archive = bytes;
}

#[when("the newest manifest record is replaced by its DER, with a trailer that matches")]
fn newest_as_der(world: &mut LibWorld) {
    let der = container(world).manifest().to_der().expect("der");
    replace_newest_value(world, &der);
}

#[when(
    expr = "the newest manifest record gets {int} octets after its frame, with a trailer that matches"
)]
fn newest_with_tail(world: &mut LibWorld, n: usize) {
    let value = newest_value(world);
    let mut frame = lysis::container::manifest_frame(&value)
        .expect("an octet string")
        .to_vec();
    frame.extend(std::iter::repeat_n(0u8, n));
    let value = lysis::der::asn1::OctetString::new(frame)
        .expect("octets")
        .to_der()
        .expect("der");
    replace_newest_value(world, &value);
}

/// `world`'s archive opened with `max_manifest`.
fn open_with_max(
    world: &LibWorld,
    max_manifest: u64,
) -> lysis::Result<ContainerReader<Cursor<Vec<u8>>>> {
    let limits = ReaderLimits {
        max_manifest,
        ..ReaderLimits::default()
    };
    ContainerReader::open_decrypting(
        Cursor::new(world.archive.clone()),
        &limits,
        &decryption(world),
    )
}

#[then(
    expr = "opening the archive with max-manifest just under the newest manifest's DER fails, saying {string}"
)]
fn open_under_newest_fails(world: &mut LibWorld, want: String) {
    let der = lysis::container::unpack_manifest(&newest_value(world), 1 << 30)
        .expect("manifest")
        .to_der()
        .expect("der")
        .len() as u64;
    // The stored frame is well under it, so the frame's own size is what
    // is refused.
    assert!((newest_value(world).len() as u64) < der - 1);
    let Err(err) = open_with_max(world, der - 1) else {
        panic!("should fail");
    };
    contains(&err.to_string(), &want);
}

#[when("the newest manifest record holds its DER as its octets, with a trailer that matches")]
fn newest_der_in_octets(world: &mut LibWorld) {
    let der = container(world).manifest().to_der().expect("der");
    let value = lysis::der::asn1::OctetString::new(der)
        .expect("octets")
        .to_der()
        .expect("der");
    replace_newest_value(world, &value);
}

/// The DER size of every manifest of the chain together.
fn chain_der_size(world: &LibWorld) -> u64 {
    walk_records(&mut Cursor::new(world.archive.clone()))
        .expect("walk")
        .into_iter()
        .filter(|s| s.kind == RecordKind::Manifest)
        .map(|s| {
            let rec = &world.archive[usize::try_from(s.offset).expect("small")
                ..usize::try_from(s.offset + s.len).expect("small")];
            let m =
                lysis::container::unpack_manifest(record_value(rec), 1 << 30).expect("manifest");
            m.to_der().expect("der").len() as u64
        })
        .sum()
}

#[then(
    expr = "opening the archive with max-manifest just under the chain's decoded size fails, saying {string}"
)]
fn open_under_chain_fails(world: &mut LibWorld, want: String) {
    let size = chain_der_size(world);
    let Err(err) = open_with_max(world, size - 1) else {
        panic!("should fail");
    };
    contains(&err.to_string(), &want);
}

#[then("opening the archive with max-manifest of the chain's decoded size succeeds")]
fn open_at_chain_succeeds(world: &mut LibWorld) {
    let size = chain_der_size(world);
    open_with_max(world, size).expect("opens");
}

/// The newest manifest, as its record holds it.
fn newest_manifest(world: &LibWorld) -> Manifest {
    let t = read_trailer(&mut Cursor::new(world.archive.clone())).expect("trailer");
    let rec = &world.archive[usize::try_from(t.manifest_offset).expect("small")
        ..usize::try_from(t.trailer_offset).expect("small")];
    lysis::container::unpack_manifest(record_value(rec), 1 << 30).expect("manifest")
}

#[given(expr = "a folder on disk holding {string} and its hard link {string}")]
fn disk_hard_link(world: &mut LibWorld, file: String, link: String) {
    let dir = tempfile::tempdir().expect("dir");
    let at = dir.path().join(&file);
    std::fs::create_dir_all(at.parent().expect("a folder")).expect("folders");
    std::fs::write(&at, "shared").expect("write");
    std::fs::hard_link(&at, dir.path().join(&link)).expect("link");
    let root = file.split('/').next().expect("a root").to_owned();
    world.disk = Some((dir, root));
}

#[when(expr = "I make {string} a hard link to {string} on disk")]
fn make_hard_link(world: &mut LibWorld, link: String, file: String) {
    let (dir, _) = world.disk.as_ref().expect("a folder on disk");
    std::fs::hard_link(dir.path().join(file), dir.path().join(link)).expect("link");
}

#[when("I collect and append it again")]
fn collect_and_append(world: &mut LibWorld) {
    let (dir, root) = world.disk.as_ref().expect("a folder on disk");
    let found = lysis::files::collect_in(dir.path(), &[root.into()]).expect("collect");
    world.before_append = world.archive.clone();
    let mut w = ArchiveWriter::append(Cursor::new(world.archive.clone()), Options::default())
        .expect("append");
    w.plan_hard_links(&found.files);
    for f in &found.files {
        w.add_file(&f.archive_path, &f.path, f.meta.clone())
            .expect("file");
    }
    for f in &found.folders {
        w.add_folder(&f.archive_path, f.meta.clone())
            .expect("folder");
    }
    let (cur, _) = w.finish().expect("finish");
    world.archive = cur.into_inner();
}

#[then(expr = "the archive lists {string} and {string} in one link group")]
fn lists_one_group(world: &mut LibWorld, a: String, b: String) {
    let m = container(world).manifest().clone();
    let group = |p: &str| {
        m.files
            .iter()
            .find(|f| f.path == p)
            .expect("listed")
            .link_group
    };
    assert!(group(&a).is_some(), "{a} has no link group");
    assert_eq!(group(&a), group(&b));
}

#[when(expr = "I append the file {string} containing {string} with the mode 0o{int}")]
fn append_file_with_mode(world: &mut LibWorld, path: String, data: String, mode: String) {
    append_file(world, path.clone(), data);
    let mode = u32::from_str_radix(&mode, 8).expect("octal");
    rewrite_newest(world, |m| {
        m.files
            .iter_mut()
            .filter(|f| f.path == path)
            .for_each(|f| f.mode = Some(mode));
    });
}

#[when(expr = "the newest manifest puts {string} in the link group of {string}")]
fn put_in_group(world: &mut LibWorld, path: String, first: String) {
    let mut one = first_manifest(world)
        .files
        .into_iter()
        .find(|f| f.path == first)
        .expect("listed");
    one.link_group = Some(1);
    rewrite_newest(world, |m| {
        for f in m.files.iter_mut().filter(|f| f.path == path) {
            f.link_group = Some(1);
        }
        m.files.push(one);
        m.files.sort_by(|a, b| a.path.cmp(&b.path));
    });
}

#[when(expr = "the newest manifest puts {string} in the link group {int}")]
fn give_group(world: &mut LibWorld, path: String, group: u64) {
    rewrite_newest(world, |m| {
        for f in m.files.iter_mut().filter(|f| f.path == path) {
            f.link_group = Some(group);
        }
    });
}

#[then(
    regex = r#"^the newest manifest lists (.+) in a link group the first manifest doesn't use$"#
)]
fn newest_lists_new_group(world: &mut LibWorld, list: String) {
    let used: Vec<Option<u64>> = first_manifest(world)
        .files
        .iter()
        .map(|f| f.link_group)
        .collect();
    let newest = newest_manifest(world);
    let mut groups = path_list(&list).into_iter().map(|p| {
        newest
            .files
            .iter()
            .find(|f| f.path == p)
            .unwrap_or_else(|| panic!("{p} isn't listed"))
            .link_group
    });
    let first = groups.next().expect("a path");
    assert!(first.is_some(), "no link group");
    assert!(!used.contains(&first), "the first manifest uses {first:?}");
    assert!(groups.all(|g| g == first));
}

fn add_with_stream(world: &mut LibWorld, path: &str, data: &str, stream: &str, held: &str) {
    world
        .archive_writer
        .as_mut()
        .expect("no archive open")
        .add_reader_with_streams(
            path,
            &mut data.as_bytes(),
            &mut [(stream, &mut held.as_bytes())],
            FileMeta::default(),
        )
        .expect("add");
}

#[when(expr = "I add {string} holding {string}, with the stream {string} holding {string}")]
fn add_stream_step(world: &mut LibWorld, path: String, data: String, stream: String, held: String) {
    add_with_stream(world, &path, &data, &stream, &held);
}

#[when(expr = "I append {string} holding {string}, with the stream {string} holding {string}")]
fn append_stream_step(
    world: &mut LibWorld,
    path: String,
    data: String,
    stream: String,
    held: String,
) {
    world.archive_writer = Some(
        ArchiveWriter::append(Cursor::new(world.archive.clone()), Options::default())
            .expect("append"),
    );
    add_with_stream(world, &path, &data, &stream, &held);
    finish_new(world);
}

/// A mark of the web for `zone` that names the file it came from.
fn mark_from(zone: u32, url: &str) -> String {
    format!("[ZoneTransfer]\r\nZoneId={zone}\r\nHostUrl={url}\r\n")
}

#[when(
    expr = "I add {string} holding {string}, with a mark of the web for zone {int} from {string}"
)]
fn add_marked(world: &mut LibWorld, path: String, data: String, zone: u32, url: String) {
    add_with_stream(
        world,
        &path,
        &data,
        "Zone.Identifier",
        &mark_from(zone, &url),
    );
}

#[given("a new archive that drops mark addresses")]
fn new_dropping_addresses(world: &mut LibWorld) {
    let opts = Options {
        drop_mark_addresses: true,
        ..Options::default()
    };
    world.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create"));
}

#[then(expr = "the stream {string} of {string} holds the mark for zone {int} from {string}")]
fn stream_holds_mark_from(
    world: &mut LibWorld,
    stream: String,
    path: String,
    zone: u32,
    url: String,
) {
    stream_holds(world, stream, path, mark_from(zone, &url));
}

#[then(expr = "the stream {string} of {string} holds the plain mark for zone {int}")]
fn stream_holds_plain_mark(world: &mut LibWorld, stream: String, path: String, zone: u32) {
    stream_holds(
        world,
        stream,
        path,
        format!("[ZoneTransfer]\r\nZoneId={zone}\r\n"),
    );
}

#[given("a new archive that records no streams")]
fn new_without_streams(world: &mut LibWorld) {
    let opts = Options {
        record: lysis::archive::Record {
            streams: false,
            ..lysis::archive::Record::default()
        },
        ..Options::default()
    };
    world.archive_writer =
        Some(ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create"));
}

/// The streams the archive lists for the file at `path`.
fn streams_of(world: &LibWorld, path: &str) -> Vec<lysis::format::NamedStream> {
    container(world)
        .manifest()
        .files
        .iter()
        .find(|f| f.path == path)
        .expect("listed")
        .meta
        .as_ref()
        .and_then(|m| m.streams.clone())
        .unwrap_or_default()
}

#[then(expr = "the archive lists {string} with the streams {string}")]
fn lists_streams(world: &mut LibWorld, path: String, names: String) {
    let got: Vec<String> = streams_of(world, &path)
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(got, path_list(&names));
}

#[then(expr = "the archive lists {string} with no streams")]
fn lists_no_streams(world: &mut LibWorld, path: String) {
    assert_eq!(streams_of(world, &path), vec![]);
}

#[then(expr = "the stream {string} of {string} holds {string}")]
fn stream_holds(world: &mut LibWorld, stream: String, path: String, want: String) {
    let s = streams_of(world, &path)
        .into_iter()
        .find(|s| s.name == stream)
        .expect("a stream of that name");
    let mut r = ArchiveReader::open(Cursor::new(world.archive.clone()), ReaderLimits::default())
        .expect("open");
    let mut got = Vec::new();
    r.extract_content(&s.content, &mut got).expect("extract");
    assert_eq!(String::from_utf8(got).expect("text"), want);
}

#[then(expr = "the archive holds {int} contents")]
fn holds_contents(world: &mut LibWorld, n: usize) {
    assert_eq!(container(world).manifest().contents.len(), n);
}

/// Give the file at `path` in the newest manifest the streams `streams`.
fn put_streams(world: &mut LibWorld, path: &str, streams: Vec<lysis::format::NamedStream>) {
    rewrite_newest(world, |m| {
        let f = m.files.iter_mut().find(|f| f.path == path).expect("listed");
        let meta = f.meta.get_or_insert_with(Default::default);
        meta.streams = Some(streams);
    });
}

/// The content of the file at `path` in the newest manifest.
fn own_content(world: &LibWorld, path: &str) -> Digest {
    newest_manifest(world)
        .files
        .into_iter()
        .find(|f| f.path == path)
        .expect("listed")
        .content
}

fn named(name: String, content: &Digest) -> lysis::format::NamedStream {
    lysis::format::NamedStream {
        name,
        content: content.clone(),
    }
}

#[when(
    regex = r#"^the newest manifest adds to "([^"]+)" a stream named (.+) holding its own content$"#
)]
fn add_named_stream(world: &mut LibWorld, path: String, spec: String) {
    let name = match spec.as_str() {
        "with a backslash" => "a\\b".to_owned(),
        "with a NUL" => "a\0b".to_owned(),
        r#"256 "x" characters"# => "x".repeat(256),
        quoted => quoted.trim_matches('"').to_owned(),
    };
    let content = own_content(world, &path);
    put_streams(world, &path, vec![named(name, &content)]);
}

#[when(expr = "the newest manifest adds to {string} the streams {string} and then {string}")]
fn add_two_streams(world: &mut LibWorld, path: String, a: String, b: String) {
    let content = own_content(world, &path);
    put_streams(world, &path, vec![named(a, &content), named(b, &content)]);
}

#[when(
    expr = "the newest manifest adds to {string} a stream named {string} whose content isn't listed"
)]
fn add_unlisted_stream(world: &mut LibWorld, path: String, name: String) {
    let other = Digest::of(HashAlgorithm::default(), b"not in the archive");
    put_streams(world, &path, vec![named(name, &other)]);
}

#[when(expr = "the newest manifest adds to {string} {int} streams holding its own content")]
fn add_many_streams(world: &mut LibWorld, path: String, n: usize) {
    let content = own_content(world, &path);
    let list = (0..n)
        .map(|i| named(format!("s{i:03}"), &content))
        .collect();
    put_streams(world, &path, list);
}

#[then(regex = r#"^the newest manifest lists "([^"]+)"$"#)]
fn newest_lists(world: &mut LibWorld, path: String) {
    assert!(
        newest_manifest(world).files.iter().any(|f| f.path == path),
        "{path} isn't in the newest manifest"
    );
}
