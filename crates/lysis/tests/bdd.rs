//! BDD acceptance tests for the library API. Feature files live in
//! `tests/features/`. Run with `cargo test -p lysis --test bdd`.

use std::io::{Cursor, Seek, SeekFrom};

use cucumber::{World, given, then, when};
use der::asn1::GeneralizedTime;
use lysis::HashAlgorithm;
use lysis::container::{ContainerReader, ContainerWriter};
use lysis::format::{ArchiveHeader, Codec, CodecInfo, Content, Digest, FileEntry, VERSION_V1};

type Writer = ContainerWriter<Cursor<Vec<u8>>>;

#[derive(Debug, Default, World)]
struct LibWorld {
    version_line: Option<String>,
    writer: Option<Writer>,
    archive: Vec<u8>,
    before_append: Vec<u8>,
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

/// Store `data` uncompressed as one blob, until the codec pipeline exists.
fn add_stored(w: &mut Writer, path: &str, data: &[u8]) {
    let key = Digest::of(w.hash(), data);
    if !w.has_blob(key.bytes()) {
        let codec = CodecInfo {
            codec: Codec::Stored,
            implementation: lysis::version_line(),
            params: None,
        };
        w.write_blob(
            key.clone(),
            codec,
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
        r.read_payload(part.bytes(), &mut out)?;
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

#[then(expr = "the archive lists {int} files")]
fn lists_files(world: &mut LibWorld, n: usize) {
    let r = ContainerReader::open(Cursor::new(world.archive.clone())).expect("open");
    assert_eq!(r.manifest().files.len(), n);
}

#[then(expr = "the archive stores {int} blob(s)")]
fn stores_blobs(world: &mut LibWorld, n: usize) {
    let r = ContainerReader::open(Cursor::new(world.archive.clone())).expect("open");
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
    let r = ContainerReader::open(Cursor::new(world.archive.clone())).expect("open");
    assert_eq!(r.header().digest_algorithm, hash_named(&hash));
}

#[tokio::main]
async fn main() {
    LibWorld::cucumber()
        .fail_on_skipped()
        .run_and_exit("tests/features")
        .await;
}
