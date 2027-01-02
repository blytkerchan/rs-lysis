//! Property tests: generated archives must round-trip, and damaged or
//! arbitrary input must be rejected with an error, never a panic and never
//! wrong data.
//!
//! The fuzz targets in `fuzz/` explore the same reader with coverage
//! guidance; these properties run with every `cargo test`.

use std::collections::BTreeMap;
use std::io::{Cursor, Seek, sink};

use der::Encode;
use der::asn1::{GeneralizedTime, OctetString};
use lysis::HashAlgorithm;
use lysis::container::{ContainerReader, ContainerWriter, read_trailer, walk_records};
use lysis::format::{
    ArchiveHeader, ChunkingAlgorithm, ChunkingParams, Codec, CodecInfo, Content, Digest, FileEntry,
    PrepStep, StepId, VERSION_V1,
};
use proptest::prelude::*;

/// What a test asks the writer to store for one path.
#[derive(Clone, Debug)]
struct FileSpec {
    data: Vec<u8>,
    /// Where the data is cut into parts, each its own blob.
    cuts: Vec<usize>,
    codec: StepId,
    prep: Option<(StepId, bool)>,
    modified: Option<u64>,
    mode: Option<u32>,
}

type Specs = BTreeMap<String, FileSpec>;
type Files = BTreeMap<String, Vec<u8>>;

fn header(hash: HashAlgorithm) -> ArchiveHeader {
    ArchiveHeader {
        version: VERSION_V1,
        digest_algorithm: hash,
        created: time(1_766_102_400),
        tool: Some(lysis::version_line()),
    }
}

fn time(secs: u64) -> GeneralizedTime {
    GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(secs)).expect("valid time")
}

/// An `impl` string for a built-in step; none for a plugin step, whose
/// `impl` is in the manifest's table.
fn impl_for(id: &StepId, s: &str) -> Option<String> {
    matches!(id, StepId::Builtin(_)).then(|| s.to_owned())
}

fn codec_info(codec: &StepId) -> CodecInfo {
    CodecInfo {
        codec: codec.clone(),
        implementation: impl_for(codec, "lysis"),
        params: (*codec != Codec::Stored).then(|| OctetString::new(vec![3, 22]).expect("params")),
    }
}

fn parts_of(spec: &FileSpec) -> Vec<&[u8]> {
    let mut parts = Vec::new();
    let mut at = 0;
    for &cut in &spec.cuts {
        parts.push(&spec.data[at..cut]);
        at = cut;
    }
    parts.push(&spec.data[at..]);
    parts
}

/// The content and file entry the writer is given for `spec`.
fn entries(hash: HashAlgorithm, path: &str, spec: &FileSpec) -> (Content, FileEntry) {
    let original = Digest::of(hash, &spec.data);
    let content = Content {
        original_digest: original.clone(),
        original_size: spec.data.len() as u64,
        prep: spec
            .prep
            .iter()
            .map(|(kind, reversible)| PrepStep {
                kind: kind.clone(),
                implementation: impl_for(kind, "preflate-rs 0.0.0"),
                reversible: *reversible,
                output_size: spec.data.len() as u64,
                params: None,
            })
            .collect(),
        parts: if spec.data.is_empty() {
            vec![]
        } else {
            parts_of(spec).iter().map(|p| Digest::of(hash, p)).collect()
        },
        restored_digest: spec
            .prep
            .as_ref()
            .filter(|(_, reversible)| !reversible)
            .map(|_| original.clone()),
        prepped_size: spec.prep.as_ref().map(|_| spec.data.len() as u64),
    };
    let file = FileEntry {
        path: path.into(),
        content: original,
        modified: spec.modified.map(|secs| {
            lysis::format::Time::from_unix_duration(std::time::Duration::from_secs(secs))
                .expect("time")
        }),
        mode: spec.mode,
        meta: None,
        link_group: None,
    };
    (content, file)
}

/// Store every file, sharing blobs and contents between files with the same
/// bytes. The first file to bring a blob or a content decides its fields.
fn add_files<W: std::io::Write + Seek>(w: &mut ContainerWriter<W>, specs: &Specs) {
    let hash = w.hash();
    add_files_with(w, hash, specs);
}

/// As [`add_files`], with every blob, content and file digest made with
/// `hash`, which need not be the header's.
fn add_files_with<W: std::io::Write + Seek>(
    w: &mut ContainerWriter<W>,
    hash: HashAlgorithm,
    specs: &Specs,
) {
    for (path, spec) in specs {
        let (content, file) = entries(hash, path, spec);
        if !spec.data.is_empty() {
            for part in parts_of(spec) {
                let key = Digest::of(hash, part);
                if !w.has_blob(&key) {
                    w.write_blob(
                        key,
                        codec_info(&spec.codec),
                        part.len() as u64,
                        &mut Cursor::new(part.to_vec()),
                    )
                    .expect("blob");
                }
            }
        }
        if !w.has_content(&content.original_digest) {
            w.add_content(content).expect("content");
        }
        w.add_file(file).expect("file");
    }
}

fn write_archive(hash: HashAlgorithm, chunking: Option<&ChunkingParams>, specs: &Specs) -> Vec<u8> {
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(hash)).expect("create");
    w.set_chunking(chunking.cloned());
    add_files(&mut w, specs);
    w.finish().expect("finish").into_inner()
}

fn data_of(specs: &Specs) -> Files {
    specs
        .iter()
        .map(|(p, s)| (p.clone(), s.data.clone()))
        .collect()
}

/// Every file in the archive's newest manifest, read back through its
/// content's parts.
fn read_all(bytes: &[u8]) -> lysis::Result<Files> {
    let mut r = ContainerReader::open(Cursor::new(bytes))?;
    let manifest = r.manifest().clone();
    let mut out = Files::new();
    for f in &manifest.files {
        let content = manifest
            .contents
            .iter()
            .find(|c| c.original_digest == f.content)
            .expect("check_manifest guarantees the content exists");
        let mut data = Vec::new();
        for part in &content.parts {
            r.read_payload(part, &mut data)?;
        }
        out.insert(f.path.clone(), data);
    }
    Ok(out)
}

fn any_hash() -> impl Strategy<Value = HashAlgorithm> {
    prop_oneof![
        Just(HashAlgorithm::Sha2_256),
        Just(HashAlgorithm::Sha2_384),
        Just(HashAlgorithm::Sha2_512),
        Just(HashAlgorithm::Sha3_256),
        Just(HashAlgorithm::Sha3_384),
        Just(HashAlgorithm::Sha3_512),
    ]
}

/// Any codec id the container must carry, known or not, but the reserved
/// values 3 and 4, which no writer writes: the container layer resolves no
/// step, and only checks that a stored blob is its key.
fn any_codec() -> impl Strategy<Value = StepId> {
    prop_oneof![
        Just(StepId::from(Codec::Stored)),
        Just(StepId::from(Codec::Zstd)),
        Just(StepId::from(Codec::Xz)),
        (5u32..16).prop_map(StepId::Builtin),
        (0u64..4).prop_map(StepId::Plugin),
    ]
}

/// Any prep step id but the reserved built-in values 1 to 3.
fn any_prep() -> impl Strategy<Value = Option<(StepId, bool)>> {
    let kind = prop_oneof![
        (4u32..8).prop_map(StepId::Builtin),
        (0u64..4).prop_map(StepId::Plugin),
    ];
    prop::option::of((kind, any::<bool>()))
}

/// Chunking parameters that satisfy `1 <= min <= avg <= max`.
fn any_chunking() -> impl Strategy<Value = Option<ChunkingParams>> {
    prop::option::of((1u64..4096, 0u64..4096, 0u64..4096, any::<u64>()).prop_map(
        |(min, a, b, threshold)| ChunkingParams {
            algorithm: ChunkingAlgorithm::FastCdc2020,
            implementation: "fastcdc 3.2.1".into(),
            threshold,
            min_size: min,
            avg_size: min + a,
            max_size: min + a + b,
        },
    ))
}

/// Up to eight files with safe relative paths and every optional field the
/// manifest has. A small pool of payloads makes duplicate contents likely,
/// so deduplication is exercised too.
/// Whether no path of any of `specs` is a folder of another: a file can't
/// also be a folder, across appends too.
fn no_file_over_folder<'a>(specs: impl IntoIterator<Item = &'a Specs>) -> bool {
    let paths: Vec<&String> = specs.into_iter().flat_map(BTreeMap::keys).collect();
    paths.iter().all(|p| {
        let under = format!("{p}/");
        !paths.iter().any(|q| q.starts_with(&under))
    })
}

fn any_specs() -> impl Strategy<Value = Specs> {
    let payloads = prop::collection::vec(prop::collection::vec(any::<u8>(), 0..512), 1..4);
    payloads.prop_flat_map(|pool| {
        let n = pool.len();
        let spec = (
            0..n,
            prop::collection::vec(any::<prop::sample::Index>(), 0..3),
            any_codec(),
            any_prep(),
            prop::option::of(0u64..4_102_444_800),
            prop::option::of(0u32..=0o7777),
        );
        prop::collection::btree_map("[a-z]{1,6}(/[a-z0-9._-]{1,6}){0,2}", spec, 0..8).prop_map(
            move |picks| {
                // No path may be another's folder: a file can't be one.
                let folders: std::collections::BTreeSet<String> = picks
                    .keys()
                    .flat_map(|p| p.match_indices('/').map(|(i, _)| p[..i].to_owned()))
                    .collect();
                picks
                    .into_iter()
                    .filter(|(p, _)| p.split('/').all(|c| c != "." && c != ".."))
                    .filter(|(p, _)| !folders.contains(p))
                    .map(|(p, (i, cuts, codec, prep, modified, mode))| {
                        let data = pool[i].clone();
                        let mut cuts: Vec<usize> =
                            cuts.iter().map(|c| c.index(data.len() + 1)).collect();
                        cuts.sort_unstable();
                        (
                            p,
                            FileSpec {
                                data,
                                cuts,
                                codec,
                                prep,
                                modified,
                                mode,
                            },
                        )
                    })
                    .collect()
            },
        )
    })
}

/// Everything a reader of untrusted bytes can be asked to do, with the
/// results thrown away: only a panic or a hang fails.
fn exercise_reader(bytes: &[u8]) {
    let _ = read_trailer(&mut Cursor::new(bytes));
    let _ = walk_records(&mut Cursor::new(bytes));
    if let Ok(mut r) = ContainerReader::open(Cursor::new(bytes)) {
        let _ = r.check_chain();
        let keys: Vec<Digest> = r.manifest().blobs.iter().map(|b| b.key.clone()).collect();
        for key in keys {
            let _ = r.read_payload(&key, &mut sink());
        }
    }
    if let Ok(w) = ContainerWriter::append(Cursor::new(bytes.to_vec())) {
        let _ = w.finish();
    }
}

/// What the newest manifest must say after writing `layers` in order, each
/// later layer an append: its chunking, contents and files.
fn expected_manifest(
    hash: HashAlgorithm,
    layers: &[&Specs],
) -> (BTreeMap<Vec<u8>, Content>, Vec<FileEntry>) {
    let mut contents = BTreeMap::new();
    let mut files = BTreeMap::new();
    for specs in layers {
        for (path, spec) in *specs {
            let (content, file) = entries(hash, path, spec);
            contents
                .entry(content.original_digest.der_key())
                .or_insert(content);
            files.insert(path.clone(), file);
        }
    }
    (contents, files.into_values().collect())
}

/// A valid header record, so generated bytes get past the first check.
fn header_record() -> Vec<u8> {
    let bytes = write_archive(HashAlgorithm::Sha2_256, None, &Specs::new());
    let spans = walk_records(&mut Cursor::new(&bytes[..])).expect("walk");
    bytes[..usize::try_from(spans[0].len).expect("small")].to_vec()
}

proptest! {
    /// Every append may use its own hash for blobs, contents and files; the
    /// archive reads back, every manifest binds the header, and the chain
    /// links each manifest to the one before it.
    #[test]
    fn appends_with_other_hashes_read_back_and_chain(
        hash in any_hash(),
        layers in prop::collection::vec((any_hash(), any_specs()), 1..4),
    ) {
        prop_assume!(no_file_over_folder(layers.iter().map(|(_, s)| s)));
        let mut cursor = Cursor::new(write_archive(hash, None, &Specs::new()));
        let mut expected = Files::new();
        for (layer_hash, specs) in &layers {
            let mut w = ContainerWriter::append(&mut cursor).expect("append");
            add_files_with(&mut w, *layer_hash, specs);
            w.finish().expect("finish");
            expected.extend(data_of(specs));
        }
        prop_assert_eq!(read_all(cursor.get_ref()).expect("read back"), expected);
        let mut r = ContainerReader::open(Cursor::new(cursor.get_ref())).expect("open");
        let want = Digest::of(hash, &header(hash).to_der().expect("header"));
        prop_assert_eq!(&r.manifest().header_digest, &want);
        prop_assert_eq!(r.check_chain().expect("chain").len(), layers.len() + 1);
    }

    /// The manifest binds the header, so a changed header byte is always
    /// refused: either the header no longer decodes or its digest differs.
    #[test]
    fn a_changed_header_byte_is_always_refused(
        hash in any_hash(),
        specs in any_specs(),
        at in any::<prop::sample::Index>(),
        mask in 1u8..=255,
    ) {
        let mut bytes = write_archive(hash, None, &specs);
        let header_len = walk_records(&mut Cursor::new(&bytes[..])).expect("walk")[0].len;
        let i = at.index(usize::try_from(header_len).expect("small"));
        bytes[i] ^= mask;
        prop_assert!(ContainerReader::open(Cursor::new(&bytes[..])).is_err());
        exercise_reader(&bytes);
    }

    #[test]
    fn an_archive_reads_back_what_was_written(
        hash in any_hash(),
        chunking in any_chunking(),
        specs in any_specs(),
    ) {
        let bytes = write_archive(hash, chunking.as_ref(), &specs);
        prop_assert_eq!(read_all(&bytes).expect("read back"), data_of(&specs));
    }

    #[test]
    fn the_manifest_reads_back_field_for_field(
        hash in any_hash(),
        chunking in any_chunking(),
        specs in any_specs(),
    ) {
        let bytes = write_archive(hash, chunking.as_ref(), &specs);
        let r = ContainerReader::open(Cursor::new(&bytes[..])).expect("open");
        let m = r.manifest();
        let (contents, files) = expected_manifest(hash, &[&specs]);
        prop_assert_eq!(&m.chunking, &chunking);
        prop_assert_eq!(m.previous, None);
        prop_assert_eq!(&m.files, &files);
        for c in &m.contents {
            prop_assert_eq!(Some(c), contents.get(&c.original_digest.der_key()));
        }
        prop_assert_eq!(m.contents.len(), contents.len());
    }

    #[test]
    fn an_append_adds_to_what_was_there(
        hash in any_hash(),
        chunking in any_chunking(),
        first in any_specs(),
        second in any_specs(),
    ) {
        prop_assume!(no_file_over_folder([&first, &second]));
        let mut cursor = Cursor::new(write_archive(hash, chunking.as_ref(), &first));
        let first_manifest = ContainerReader::open(&mut cursor).expect("open").manifest_offset();
        let mut w = ContainerWriter::append(&mut cursor).expect("append");
        add_files(&mut w, &second);
        w.finish().expect("finish");
        let mut expected = data_of(&first);
        expected.extend(data_of(&second));
        prop_assert_eq!(read_all(cursor.get_ref()).expect("read back"), expected);
        let r = ContainerReader::open(Cursor::new(cursor.get_ref())).expect("open");
        let (_, files) = expected_manifest(hash, &[&first, &second]);
        prop_assert_eq!(&r.manifest().files, &files);
        prop_assert_eq!(r.manifest().previous, Some(first_manifest));
        prop_assert_eq!(&r.manifest().chunking, &chunking);
    }

    #[test]
    fn every_truncation_is_rejected(
        hash in any_hash(),
        specs in any_specs(),
        cut in any::<prop::sample::Index>(),
    ) {
        let bytes = write_archive(hash, None, &specs);
        let short = &bytes[..cut.index(bytes.len())];
        prop_assert!(ContainerReader::open(Cursor::new(short)).is_err());
        prop_assert!(ContainerWriter::append(Cursor::new(short.to_vec())).is_err());
        exercise_reader(short);
    }

    #[test]
    fn bytes_after_the_trailer_are_rejected(
        hash in any_hash(),
        specs in any_specs(),
        junk in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let mut bytes = write_archive(hash, None, &specs);
        bytes.extend(&junk);
        prop_assert!(ContainerReader::open(Cursor::new(&bytes[..])).is_err());
        exercise_reader(&bytes);
    }

    /// A changed byte anywhere either makes the archive unreadable or
    /// leaves the manifest and every payload that reads back unchanged:
    /// accidental damage is never passed on. (The digests are not keyed, so
    /// this says nothing about a deliberate edit that recomputes them.)
    #[test]
    fn a_changed_byte_never_yields_wrong_data(
        hash in any_hash(),
        chunking in any_chunking(),
        specs in any_specs(),
        at in any::<prop::sample::Index>(),
        mask in 1u8..=255,
    ) {
        let good = write_archive(hash, chunking.as_ref(), &specs);
        let manifest = ContainerReader::open(Cursor::new(&good[..]))
            .expect("open")
            .manifest()
            .clone();
        let mut bad = good.clone();
        let i = at.index(bad.len());
        bad[i] ^= mask;
        exercise_reader(&bad);
        let Ok(mut r) = ContainerReader::open(Cursor::new(&bad[..])) else {
            return Ok(());
        };
        prop_assert_eq!(r.manifest(), &manifest);
        let mut original = ContainerReader::open(Cursor::new(&good[..])).expect("open");
        for blob in &manifest.blobs {
            let mut got = Vec::new();
            if r.read_payload(&blob.key, &mut got).is_ok() {
                let mut want = Vec::new();
                original.read_payload(&blob.key, &mut want).expect("payload");
                prop_assert_eq!(got, want);
            }
        }
    }

    /// Bytes after a valid header record, so the reader gets past the first
    /// tag and length.
    #[test]
    fn arbitrary_bytes_after_a_header_never_panic(
        tail in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        let mut bytes = header_record();
        bytes.extend(&tail);
        exercise_reader(&bytes);
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        exercise_reader(&bytes);
    }

    #[test]
    fn a_valid_archive_is_accepted_by_every_reader_entry_point(
        hash in any_hash(),
        chunking in any_chunking(),
        specs in any_specs(),
    ) {
        let bytes = write_archive(hash, chunking.as_ref(), &specs);
        let spans = walk_records(&mut Cursor::new(&bytes[..])).expect("walk");
        let trailer = read_trailer(&mut Cursor::new(&bytes[..])).expect("trailer");
        prop_assert_eq!(trailer.trailer_offset, spans[spans.len() - 1].offset);
        prop_assert_eq!(trailer.manifest_offset, spans[spans.len() - 2].offset);
        let mut r = ContainerReader::open(Cursor::new(&bytes[..])).expect("open");
        prop_assert_eq!(r.check_chain().expect("chain"), vec![trailer.manifest_offset]);
        let keys: Vec<Digest> = r.manifest().blobs.iter().map(|b| b.key.clone()).collect();
        for key in keys {
            let mut out = Vec::new();
            let info = r.read_payload(&key, &mut out).expect("payload");
            prop_assert_eq!(hash.digest(&out), info.payload_digest.bytes());
            prop_assert_eq!(Digest::of(hash, &out), key);
        }
        let w = ContainerWriter::append(Cursor::new(bytes.clone())).expect("append");
        let again = w.finish().expect("finish").into_inner();
        prop_assert!(again.len() > bytes.len());
        prop_assert_eq!(read_all(&again).expect("read"), data_of(&specs));
    }
}
