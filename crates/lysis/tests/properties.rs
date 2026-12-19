//! Property tests: generated archives must round-trip, and damaged or
//! arbitrary input must be rejected with an error, never a panic and never
//! wrong data.
//!
//! The fuzz targets in `fuzz/` explore the same reader with coverage
//! guidance; these properties run with every `cargo test`.

use std::collections::BTreeMap;
use std::io::{Cursor, Seek, SeekFrom, sink};

use der::asn1::GeneralizedTime;
use lysis::HashAlgorithm;
use lysis::container::{ContainerReader, ContainerWriter, read_trailer, walk_records};
use lysis::format::{ArchiveHeader, Codec, CodecInfo, Content, Digest, FileEntry, VERSION_V1};
use proptest::prelude::*;

type Files = BTreeMap<String, Vec<u8>>;

fn header(hash: HashAlgorithm) -> ArchiveHeader {
    ArchiveHeader {
        version: VERSION_V1,
        digest_algorithm: hash,
        created: GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(1_766_102_400))
            .expect("valid time"),
        tool: Some(lysis::version_line()),
    }
}

fn stored() -> CodecInfo {
    CodecInfo {
        codec: Codec::Stored,
        implementation: "lysis".into(),
        params: None,
    }
}

/// Store every file as one stored blob, sharing blobs and contents between
/// files with the same bytes.
fn add_files<W: std::io::Write + Seek>(w: &mut ContainerWriter<W>, files: &Files) {
    for (path, data) in files {
        let key = Digest::of(w.hash(), data);
        if !w.has_blob(key.bytes()) {
            w.write_blob(
                key.clone(),
                stored(),
                data.len() as u64,
                &mut Cursor::new(data.clone()),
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
            path: path.clone(),
            content: key,
            modified: None,
            mode: None,
        })
        .expect("file");
    }
}

fn write_archive(hash: HashAlgorithm, files: &Files) -> Vec<u8> {
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header(hash)).expect("create");
    add_files(&mut w, files);
    w.finish().expect("finish").into_inner()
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
            r.read_payload(part.bytes(), &mut data)?;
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

/// Up to eight files with safe relative paths. A small pool of payloads
/// makes duplicate contents likely, so deduplication is exercised too.
fn any_files() -> impl Strategy<Value = Files> {
    let payloads = prop::collection::vec(prop::collection::vec(any::<u8>(), 0..512), 1..4);
    payloads.prop_flat_map(|pool| {
        let n = pool.len();
        prop::collection::btree_map("[a-z]{1,6}(/[a-z0-9._-]{1,6}){0,2}", 0..n, 0..8).prop_map(
            move |picks| {
                picks
                    .into_iter()
                    .filter(|(p, _)| p.split('/').all(|c| c != "." && c != ".."))
                    .map(|(p, i)| (p, pool[i].clone()))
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
        let keys: Vec<Vec<u8>> = r
            .manifest()
            .blobs
            .iter()
            .map(|b| b.key.bytes().to_vec())
            .collect();
        for key in keys {
            let _ = r.read_payload(&key, &mut sink());
        }
    }
    if let Ok(w) = ContainerWriter::append(Cursor::new(bytes.to_vec())) {
        let _ = w.finish();
    }
}

proptest! {
    #[test]
    fn an_archive_reads_back_what_was_written(hash in any_hash(), files in any_files()) {
        let bytes = write_archive(hash, &files);
        prop_assert_eq!(read_all(&bytes).expect("read back"), files);
    }

    #[test]
    fn an_append_adds_to_what_was_there(
        hash in any_hash(),
        first in any_files(),
        second in any_files(),
    ) {
        let mut cursor = Cursor::new(write_archive(hash, &first));
        let mut w = ContainerWriter::append(&mut cursor).expect("append");
        add_files(&mut w, &second);
        w.finish().expect("finish");
        let mut expected = first;
        expected.extend(second);
        prop_assert_eq!(read_all(cursor.get_ref()).expect("read back"), expected);
    }

    #[test]
    fn every_truncation_is_rejected(
        hash in any_hash(),
        files in any_files(),
        cut in any::<prop::sample::Index>(),
    ) {
        let bytes = write_archive(hash, &files);
        let short = &bytes[..cut.index(bytes.len())];
        prop_assert!(ContainerReader::open(Cursor::new(short)).is_err());
        exercise_reader(short);
    }

    #[test]
    fn bytes_after_the_trailer_are_rejected(
        hash in any_hash(),
        files in any_files(),
        junk in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        let mut bytes = write_archive(hash, &files);
        bytes.extend(&junk);
        prop_assert!(ContainerReader::open(Cursor::new(&bytes[..])).is_err());
        exercise_reader(&bytes);
    }

    /// A changed byte anywhere either makes the archive unreadable or
    /// leaves the manifest and every payload that reads back unchanged:
    /// damage is never silently passed on.
    #[test]
    fn a_changed_byte_never_yields_wrong_data(
        hash in any_hash(),
        files in any_files(),
        at in any::<prop::sample::Index>(),
        mask in 1u8..=255,
    ) {
        let good = write_archive(hash, &files);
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
            if r.read_payload(blob.key.bytes(), &mut got).is_ok() {
                let mut want = Vec::new();
                original.read_payload(blob.key.bytes(), &mut want).expect("payload");
                prop_assert_eq!(got, want);
            }
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        exercise_reader(&bytes);
    }

    #[test]
    fn a_valid_archive_survives_every_reader_entry_point(
        hash in any_hash(),
        files in any_files(),
    ) {
        let mut bytes = write_archive(hash, &files);
        exercise_reader(&bytes);
        let spans = walk_records(&mut Cursor::new(&bytes[..])).expect("walk");
        // Header, one blob per distinct payload, manifest, trailer.
        prop_assert!(spans.len() >= 3);
        let trailer = read_trailer(&mut Cursor::new(&bytes[..])).expect("trailer");
        let mut c = Cursor::new(&mut bytes);
        c.seek(SeekFrom::End(0)).expect("seek");
        prop_assert!(trailer.trailer_offset < c.position());
    }
}
