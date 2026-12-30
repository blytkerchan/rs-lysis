//! An encrypted archive with the default Argon2id profile, RFC 9106's
//! high-memory option: 2 GiB, one pass, four lanes. The scenarios use the
//! 12 MiB profile so they stay quick; this one checks the default once, on
//! Linux only (Ronald, 2026-12-30: "Test: ok").

#![cfg(target_os = "linux")]

use std::io::Cursor;

use lysis::archive::{ArchiveReader, ArchiveWriter, Encryption, FileMeta, Options};
use lysis::crypt::{Argon2Profile, Decryption, PasswordSpec};
use lysis::format::{KeyEpoch, KeySlot, RecordKind};
use lysis::limits::ReaderLimits;

#[test]
fn the_default_profile_round_trips_and_stores_only_its_salt() {
    let spec =
        PasswordSpec::with_profile(b"correct horse", Argon2Profile::default()).expect("spec");
    let opts = Options {
        encryption: Some(Encryption::new(vec![spec])),
        ..Options::default()
    };
    let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
    w.add_reader(
        "a.txt",
        &mut &b"hello, default profile"[..],
        FileMeta::default(),
    )
    .expect("add");
    let (cur, _) = w.finish().expect("finish");
    let archive = cur.into_inner();

    let spans = lysis::container::walk_records(&mut Cursor::new(archive.clone())).expect("walk");
    let epoch = spans
        .iter()
        .find(|s| s.kind == RecordKind::KeyEpoch)
        .expect("a key epoch");
    let rec = &archive[usize::try_from(epoch.offset).expect("small")
        ..usize::try_from(epoch.offset + epoch.len).expect("small")];
    let hdr = if rec[1] < 0x80 {
        2
    } else {
        2 + usize::from(rec[1] & 0x7f)
    };
    let e = <KeyEpoch as lysis::der::Decode>::from_der(&rec[hdr..]).expect("an epoch");
    let KeySlot::Password(slot) = &e.slots[0] else {
        panic!("a password slot")
    };
    // The default stores only the salt: SEQUENCE { OCTET STRING (32) }.
    let params = slot.kdf.parameters.as_ref().expect("parameters");
    assert_eq!(params.value().len(), 34);

    let mut r = ArchiveReader::open_with(
        Cursor::new(archive),
        ReaderLimits::default(),
        &Decryption::new(&[b"correct horse"]),
    )
    .expect("open");
    let mut out = Vec::new();
    r.extract("a.txt", &mut out).expect("extract");
    assert_eq!(out, b"hello, default profile");
}
