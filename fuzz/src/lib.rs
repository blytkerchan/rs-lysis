//! Shared checks for the fuzz targets. Each target hands the fuzzer's bytes
//! to one of these; a panic, an abort or a hang is a finding.

use std::io::{Cursor, sink};

use der::{Decode, Encode};
use lysis::container::{ContainerReader, ContainerWriter, read_trailer, walk_records};
use lysis::format::{ArchiveHeader, Manifest, Trailer, peek_version};

/// Find and check the trailer. On success its offsets must lie inside the
/// input.
pub fn trailer(data: &[u8]) {
    if let Ok(t) = read_trailer(&mut Cursor::new(data)) {
        let len = data.len() as u64;
        assert_eq!(
            t.trailer_offset + t.trailer_len,
            len,
            "trailer doesn't end the input"
        );
        assert!(
            t.manifest_offset <= t.trailer_offset,
            "manifest after trailer"
        );
    }
}

/// Walk the record framing. On success the records must tile the input:
/// each starts where the last ended, and the last ends at the end.
pub fn records(data: &[u8]) {
    if let Ok(spans) = walk_records(&mut Cursor::new(data)) {
        let mut at = 0u64;
        for s in &spans {
            assert_eq!(s.offset, at, "records leave a gap or overlap");
            at = s.offset + s.len;
        }
        assert_eq!(at, data.len() as u64, "records don't reach the end");
    }
}

/// Decode the DER structures the reader parses. DER has exactly one
/// encoding for each value, so whatever decodes must encode back to the
/// same bytes; anything else means the decoder accepts a non-canonical form.
pub fn der_records(data: &[u8]) {
    let _ = peek_version(data);
    if let Ok(h) = ArchiveHeader::from_der(data) {
        assert_eq!(h.to_der().expect("re-encode header"), data, "header");
    }
    if let Ok(m) = Manifest::from_der(data) {
        assert_eq!(m.to_der().expect("re-encode manifest"), data, "manifest");
    }
    if let Ok(t) = Trailer::from_der(data) {
        assert_eq!(t.to_der().expect("re-encode trailer"), data, "trailer");
        let _ = t.offset();
        let _ = t.compute_check();
    }
}

/// Open the input as an archive, read every payload, and open it for an
/// append. If it opens, the manifest must have passed its checks: every
/// blob read must either fail or match its digest, which the reader checks.
pub fn open_archive(data: &[u8]) {
    if let Ok(mut r) = ContainerReader::open(Cursor::new(data)) {
        let offset = r.manifest_offset();
        assert!(offset < data.len() as u64, "manifest offset past the end");
        let keys: Vec<Vec<u8>> = r
            .manifest()
            .blobs
            .iter()
            .map(|b| b.key.bytes().to_vec())
            .collect();
        for key in keys {
            if let Ok(info) = r.blob_info(&key) {
                assert!(info.payload_offset <= offset, "payload past the manifest");
            }
            let _ = r.read_payload(&key, &mut sink());
        }
    }
    if let Ok(w) = ContainerWriter::append(Cursor::new(data.to_vec()))
        && let Ok(out) = w.finish()
    {
        // A finished append must itself be a readable archive.
        ContainerReader::open(Cursor::new(out.into_inner()))
            .expect("an archive that took an append must open afterwards");
    }
}
