//! Property tests for the archive writer and reader: whatever files go in,
//! with whatever codecs allowed, come back out byte for byte; the archive
//! verifies; and damage to a compressed archive never yields wrong data.

use std::collections::BTreeMap;
use std::io::Cursor;

use lysis::archive::{ArchiveReader, ArchiveWriter, FileMeta, Options, Outcome};
use lysis::format::Codec;
use lysis::limits::ReaderLimits;
use proptest::prelude::*;

type Files = BTreeMap<String, Vec<u8>>;

/// Files whose contents are short runs of a few symbols, so they compress
/// at every size, mixed with arbitrary bytes, which don't.
fn any_files() -> impl Strategy<Value = Files> {
    let content = prop_oneof![
        prop::collection::vec(0u8..4, 0..3000),
        prop::collection::vec(any::<u8>(), 0..600),
    ];
    prop::collection::btree_map("[a-z]{1,6}(/[a-z]{1,6})?", content, 1..5)
        .prop_filter("a file over a folder", |files| {
            no_file_over_folder(files.keys())
        })
}

/// A file can't also be a folder: no path is another's folder.
fn no_file_over_folder<'a>(paths: impl Iterator<Item = &'a String> + Clone) -> bool {
    paths
        .clone()
        .all(|p| !paths.clone().any(|q| q.starts_with(&format!("{p}/"))))
}

fn any_exclusions() -> impl Strategy<Value = Vec<Codec>> {
    prop::sample::subsequence(vec![Codec::Zstd, Codec::Xz], 0..=2)
}

fn options(exclude: Vec<Codec>, low: bool) -> Options {
    let mut o = Options {
        exclude_codecs: exclude,
        jobs: 2,
        ..Options::default()
    };
    if low {
        // Fast levels keep the property quick; the codecs are the same.
        o.codec_settings.zstd_level = 3;
        o.codec_settings.zstd_ultra_level = 5;
        o.codec_settings.xz_preset.level = 1;
        o.codec_settings.xz_preset.extreme = false;
    }
    o
}

fn write(files: &Files, opts: Options) -> Vec<u8> {
    let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
    for (p, d) in files {
        w.add_reader(p, &mut &d[..], FileMeta::default())
            .expect("add");
    }
    let (c, report) = w.finish().expect("finish");
    let written = report
        .files
        .iter()
        .filter(|f| matches!(f.outcome, Outcome::Written { .. }))
        .count();
    assert_eq!(report.checked, written);
    c.into_inner()
}

fn read_all(bytes: &[u8]) -> lysis::Result<Files> {
    let mut r = ArchiveReader::open(Cursor::new(bytes), ReaderLimits::default())?;
    let paths: Vec<String> = r.entries().iter().map(|e| e.path.clone()).collect();
    let mut out = Files::new();
    for p in paths {
        let mut data = Vec::new();
        r.extract(&p, &mut data)?;
        out.insert(p, data);
    }
    Ok(out)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|c| c.parse().ok()).unwrap_or(64),
        ..ProptestConfig::default()
    })]

    #[test]
    fn what_goes_in_comes_out(files in any_files(), exclude in any_exclusions()) {
        let bytes = write(&files, options(exclude.clone(), true));
        prop_assert_eq!(read_all(&bytes).expect("read"), files);
        let mut r = ArchiveReader::open(Cursor::new(&bytes[..]), ReaderLimits::default())
            .expect("open");
        r.verify().expect("verify");
        for b in &r.container().manifest().blobs {
            let mut c = lysis::container::ContainerReader::open(Cursor::new(&bytes[..]))
                .expect("open");
            let info = c.blob_info(&b.key).expect("blob");
            prop_assert!(exclude.iter().all(|c| info.codec.codec != *c));
            prop_assert!(info.payload_len <= info.decoded_size, "never larger than stored");
        }
    }

    #[test]
    fn appends_keep_what_was_there(first in any_files(), second in any_files()) {
        prop_assume!(no_file_over_folder(first.keys().chain(second.keys())));
        let base = write(&first, options(vec![], true));
        let mut w = ArchiveWriter::append(Cursor::new(base), options(vec![], true))
            .expect("append");
        for (p, d) in &second {
            w.add_reader(p, &mut &d[..], FileMeta::default()).expect("add");
        }
        let (c, _) = w.finish().expect("finish");
        let mut want = first.clone();
        want.extend(second);
        prop_assert_eq!(read_all(c.get_ref()).expect("read"), want);
    }

    /// A changed byte either makes a file unreadable or leaves it exactly
    /// as it was: a compressed archive never hands back wrong data.
    #[test]
    fn a_changed_byte_never_yields_wrong_data(
        files in any_files(),
        at in any::<prop::sample::Index>(),
        mask in 1u8..=255,
    ) {
        let good = write(&files, options(vec![], true));
        let mut bad = good.clone();
        let i = at.index(bad.len());
        bad[i] ^= mask;
        let Ok(mut r) = ArchiveReader::open(Cursor::new(&bad[..]), ReaderLimits::default()) else {
            return Ok(());
        };
        let _ = r.verify();
        let entries = r.entries().to_vec();
        for e in entries {
            let mut out = Vec::new();
            if r.extract(&e.path, &mut out).is_ok() {
                prop_assert_eq!(Some(&out), files.get(&e.path));
            }
        }
    }
}
