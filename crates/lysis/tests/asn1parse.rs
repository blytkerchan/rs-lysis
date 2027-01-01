//! Cross-check the records Lysis writes with an independent DER parser,
//! `openssl asn1parse`. Skipped (with a message) when `openssl` isn't on PATH;
//! CI's Linux job requires it by setting `LYSIS_REQUIRE_OPENSSL=1`.

use std::io::Cursor;
use std::process::Command;

use der::asn1::GeneralizedTime;
use lysis::HashAlgorithm;
use lysis::container::{ContainerWriter, walk_records};
use lysis::format::{ArchiveHeader, Codec, CodecInfo, Content, Digest, FileEntry, VERSION_V1};

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn sample(hash: HashAlgorithm) -> Vec<u8> {
    let header = ArchiveHeader {
        version: VERSION_V1,
        digest_algorithm: hash,
        created: GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(1_766_102_400))
            .expect("valid time"),
        tool: Some(lysis::version_line()),
    };
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header).expect("create");
    // One small blob and one over 64 KiB, so long-form lengths are exercised.
    let big = vec![0x5a_u8; 70_000];
    for (path, data) in [
        ("small.txt", b"hello".as_slice()),
        ("big.bin", big.as_slice()),
    ] {
        let key = Digest::of(hash, data);
        let codec = CodecInfo {
            codec: Codec::Stored.into(),
            implementation: Some(lysis::version_line()),
            params: None,
        };
        w.write_blob(
            key.clone(),
            codec,
            data.len() as u64,
            &mut Cursor::new(data),
        )
        .expect("blob");
        w.add_content(Content {
            original_digest: key.clone(),
            original_size: data.len() as u64,
            prep: vec![],
            parts: vec![key.clone()],
            restored_digest: None,
            prepped_size: None,
        })
        .expect("content");
        w.add_file(FileEntry {
            meta: None,
            path: path.into(),
            content: key,
            modified: None,
            mode: Some(0o644),
            link_group: None,
        })
        .expect("file");
    }
    w.finish().expect("finish").into_inner()
}

#[test]
fn every_record_parses_with_openssl() {
    if !openssl_available() {
        assert!(
            std::env::var("LYSIS_REQUIRE_OPENSSL").map_or(true, |v| v.is_empty()),
            "openssl is required but not on PATH"
        );
        eprintln!("skipping: openssl not on PATH");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    for hash in [HashAlgorithm::Sha2_256, HashAlgorithm::Sha3_512] {
        let bytes = sample(hash);
        let path = dir.path().join(format!("{hash:?}.lys"));
        std::fs::write(&path, &bytes).expect("write sample");
        let spans = walk_records(&mut Cursor::new(bytes)).expect("walk");
        assert_eq!(spans.len(), 5);
        for span in spans {
            let mut cmd = Command::new("openssl");
            cmd.args(["asn1parse", "-inform", "DER", "-i", "-in"])
                .arg(&path);
            if span.offset > 0 {
                // openssl rejects "-offset 0".
                cmd.args(["-offset", &span.offset.to_string()]);
            }
            let out = cmd
                .args(["-length", &span.len.to_string()])
                .output()
                .expect("run openssl");
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && !text.contains("Error"),
                "{:?} record at {} did not parse:\n{text}\n{}",
                span.kind,
                span.offset,
                String::from_utf8_lossy(&out.stderr)
            );
            if std::env::var_os("LYSIS_SHOW_ASN1").is_some() {
                eprintln!("{:?} at {}:\n{text}", span.kind, span.offset);
            }
            let tag = format!("cont [ {} ]", span.kind as u8);
            assert!(
                text.lines()
                    .next()
                    .is_some_and(|l| l.contains("d=0") && l.contains(&tag)),
                "record must start with its {tag} tag:\n{text}"
            );
        }
    }
}
