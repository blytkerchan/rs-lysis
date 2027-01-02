//! Shared checks for the fuzz targets. Each target hands the fuzzer's bytes
//! to one of these. A panic, an abort, a hang or running out of memory is a
//! finding; so is a failed assertion, which states what the reader promises.

use std::io::{Cursor, sink};
use std::path::{Component, Path};
use std::sync::OnceLock;

use lysis::container::{ContainerReader, ContainerWriter, check_path, read_trailer, walk_records};
use lysis::der::{Decode, Encode};
use lysis::format::{
    ArchiveHeader, Argon2idParams, Codec, Digest, KeyEpoch, Manifest, RecordKind, Sealed, Sealing,
    Trailer, peek_version, wrap_record,
};

/// Find and check the trailer. This target only looks for panics and hangs:
/// the reader's results hold by construction.
pub fn trailer(data: &[u8]) {
    let _ = read_trailer(&mut Cursor::new(data));
}

/// Walk the record framing. This target only looks for panics, hangs and
/// unbounded allocation.
pub fn records(data: &[u8]) {
    let _ = walk_records(&mut Cursor::new(data));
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
    if let Ok(e) = KeyEpoch::from_der(data) {
        assert_eq!(e.to_der().expect("re-encode epoch"), data, "key epoch");
        let _ = e.check();
    }
    if let Ok(p) = Argon2idParams::from_der(data) {
        assert_eq!(
            p.to_der().expect("re-encode params"),
            data,
            "Argon2id parameters"
        );
    }
    if let Ok(s) = Sealing::from_der(data) {
        assert_eq!(s.to_der().expect("re-encode sealing"), data, "sealing");
    }
    if let Ok(s) = Sealed::from_der(data) {
        assert_eq!(s.to_der().expect("re-encode sealed"), data, "sealed");
    }
}

/// The header the password-slot target opens epochs under.
fn fuzz_header() -> &'static [u8] {
    static HEADER: OnceLock<Vec<u8>> = OnceLock::new();
    HEADER.get_or_init(|| {
        ArchiveHeader {
            version: lysis::format::VERSION_V1,
            digest_algorithm: lysis::HashAlgorithm::Sha2_256,
            created: lysis::der::asn1::GeneralizedTime::from_unix_duration(
                std::time::Duration::from_secs(1_767_225_600),
            )
            .expect("time"),
            tool: None,
        }
        .to_der()
        .expect("header")
    })
}

/// The master key the seeds with key slots were made with.
const FUZZ_MASTER_KEY: &[u8] = b"Lysis fuzz master key, 32 octets";

/// Limits small enough that no input makes a run slow.
fn password_limits() -> lysis::crypt::PasswordLimits {
    lysis::crypt::PasswordLimits {
        max_memory_kib: 256,
        max_iterations: 2,
        max_parallelism: 2,
        budget_kib_iterations: 1024,
    }
}

/// Read the input's first element every way `lysis-der` reads one, and
/// check that they agree:
///
/// - `peek_head`, `tlv_header`, `read_head` and `read_tlv` give the same
///   head, or the same refusal; `read_head` reads no octet past the head;
/// - an element that reads encodes back to the same octets with `wrap`;
/// - `read_length` on the octets after the first reads what `peek_head`
///   reads there.
pub fn der_framing(data: &[u8]) {
    use lysis_der::{FramingError, Malformed};
    let peeked = lysis_der::peek_head(data, 8);
    let framed = lysis_der::tlv_header(data, 0);
    let mut cursor = Cursor::new(data);
    let streamed = lysis_der::read_head(&mut cursor, 8);
    let sliced = lysis_der::read_tlv(data, 8);
    match peeked {
        Ok(Some(head)) => {
            let hl = usize::try_from(head.header_len).expect("at most 10");
            assert_eq!(
                framed.expect("the same head"),
                (head.tag, head.header_len, head.len)
            );
            let (h, octets) = streamed.expect("the same head");
            assert_eq!((h, &octets[..]), (head, &data[..hl]));
            assert_eq!(cursor.position(), head.header_len, "nothing past the head");
            let fits = usize::try_from(head.len)
                .ok()
                .and_then(|l| l.checked_add(hl))
                .is_some_and(|e| e <= data.len());
            match sliced {
                Ok((t, rest)) => {
                    assert!(fits);
                    assert_eq!(t.tag, head.tag);
                    assert_eq!(t.value.len() as u64, head.len);
                    assert_eq!(lysis_der::wrap(t.tag, t.value), t.whole, "canonical");
                    assert_eq!(t.whole.len() + rest.len(), data.len());
                }
                Err(m) => {
                    assert!(!fits);
                    assert_eq!(m, Malformed::CutShort);
                }
            }
        }
        Ok(None) => {
            assert!(matches!(
                framed,
                Err(FramingError::Malformed(Malformed::CutShort))
            ));
            assert!(matches!(streamed, Err(FramingError::Io(_))));
            assert_eq!(sliced.expect_err("cut short"), Malformed::CutShort);
        }
        Err(m) => {
            assert!(matches!(framed, Err(FramingError::Malformed(f)) if f == m));
            assert!(matches!(streamed, Err(FramingError::Malformed(f)) if f == m));
            assert_eq!(sliced.expect_err("refused"), m);
        }
    }
    if let Some(rest) = data.get(1..) {
        let mut with_tag = vec![0u8];
        with_tag.extend_from_slice(rest);
        let want = lysis_der::peek_head(&with_tag, 8);
        match lysis_der::read_length(&mut Cursor::new(rest)) {
            Ok((len, octets)) => {
                let head = want.expect("agrees").expect("whole");
                assert_eq!((len, octets), (head.len, head.header_len - 1));
            }
            Err(FramingError::Malformed(m)) => assert_eq!(want, Err(m)),
            Err(FramingError::Io(_)) => assert_eq!(want, Ok(None)),
        }
    }
}

/// Open the input as a key epoch with the password "pw", and as a sealed
/// record under a fixed key.
///
/// - A decoded epoch encodes back to the same octets.
/// - Opening never runs Argon2id past the limits it was given, and a slot
///   that opens gives a key that matches the commitment.
/// - A sealed record opens only if its framing is canonical, and what
///   opens seals back to the same octets.
pub fn password_slots(data: &[u8]) {
    use lysis::crypt::{Aead, OpenReader, RecordKey, SealWriter};
    if let Ok(e) = KeyEpoch::from_der(data) {
        assert_eq!(e.to_der().expect("re-encode epoch"), data, "key epoch");
        // The seeds' master key alone: key slots cost no Argon2id, so
        // nothing is charged, whatever the password slots claim.
        let key = lysis::crypt::KeySpec::new(FUZZ_MASTER_KEY, None).expect("a 32-octet key");
        let mut budget = lysis::crypt::PasswordBudget::new(password_limits());
        let by_key = lysis::crypt::open_epoch_keyed(
            fuzz_header(),
            &e,
            (&[], std::slice::from_ref(&key)),
            None,
            &mut budget,
        );
        assert_eq!(budget.spent(), 0, "a key alone charges nothing");
        let by_key = matches!(by_key, Ok(Some(_)));
        // The key with a password: the key goes first, as a reader's keys do.
        let mut budget = lysis::crypt::PasswordBudget::new(password_limits());
        let opened = lysis::crypt::open_epoch_keyed(
            fuzz_header(),
            &e,
            (&[b"pw"], std::slice::from_ref(&key)),
            None,
            &mut budget,
        );
        if by_key {
            assert!(
                matches!(opened, Ok(Some(_))),
                "the key opens it with a password too"
            );
            assert_eq!(budget.spent(), 0, "the key opened it before any charge");
        } else if opened.is_ok() {
            // Every Argon2id slot was charged, whichever opened, counted here
            // from the slots themselves.
            let cost: u64 = e
                .slots
                .iter()
                .filter_map(|s| match s {
                    lysis::format::KeySlot::Password(p) => {
                        lysis::format::Argon2idParams::from_identifier(&p.kdf).ok()
                    }
                    lysis::format::KeySlot::Recipient(_) | lysis::format::KeySlot::Key(_) => None,
                })
                .map(|p| p.memory_kib * p.iterations)
                .sum();
            assert_eq!(budget.spent(), cost, "every Argon2id slot is charged");
        }
        if let Ok(Some((ck, keys))) = opened {
            // The key that opened matches the commitment the epoch carries.
            let ctx = lysis::crypt::EpochContext {
                header: fuzz_header(),
                epoch: e.epoch,
                aead: lysis::crypt::Aead::from_oid(&e.aead).expect("an epoch that opened"),
                hash: e.hash.as_ref().map_or_else(
                    || {
                        lysis::format::ArchiveHeader::from_der(fuzz_header())
                            .expect("header")
                            .digest_algorithm
                    },
                    |id| lysis::HashAlgorithm::from_identifier(id).expect("hash"),
                ),
            };
            let again = lysis::crypt::epoch_keys_for(&ctx, &e, &ck).expect("keys");
            assert_eq!(again.commitment, keys.commitment, "the same keys");
            assert_eq!(&again.commitment[..], e.ck_commitment.as_bytes());
        }
    }
    let key = RecordKey::from_parts([7; 32], [9; 7]);
    let mut src = Cursor::new(data);
    let len = data.len() as u64;
    if let Ok(mut r) = OpenReader::new(&mut src, Aead::Aes256GcmSiv, &key, b"aad", 4096, len) {
        let mut plain = Vec::new();
        if std::io::Read::read_to_end(&mut r, &mut plain).is_ok() {
            let mut again = Vec::new();
            let mut w = SealWriter::new(&mut again, Aead::Aes256GcmSiv, &key, b"aad", 4096)
                .expect("writer");
            std::io::Write::write_all(&mut w, &plain).expect("seal");
            w.finish().expect("finish");
            assert_eq!(again, data, "an opened record seals back to itself");
        }
    }
}

/// Open the input as an archive, read every payload, and open it for an
/// append.
///
/// - Every payload that reads back `Ok` must match the payload digest the
///   reader reports, and for a stored blob the blob key.
/// - Every payload must lie before the manifest.
/// - An archive that opens has its header bound by the manifest.
/// - A chain that checks out ends at the newest manifest, in file order.
/// - An archive that took an append must open afterwards, and an append to
///   a sound chain keeps it sound.
pub fn open_archive(data: &[u8]) {
    let mut chain_ok = false;
    if let Ok(mut r) = ContainerReader::open(Cursor::new(data)) {
        let manifest_offset = r.manifest_offset();
        assert!(
            manifest_offset < data.len() as u64,
            "manifest offset past the end"
        );
        let header = r.header().clone();
        assert_eq!(
            r.manifest().header_digest,
            Digest::of(header.digest_algorithm, &header.to_der().expect("header")),
            "an archive that opens has its header bound"
        );
        if let Ok(chain) = r.check_chain() {
            chain_ok = true;
            assert_eq!(
                chain.last(),
                Some(&manifest_offset),
                "chain ends at the newest"
            );
            assert!(
                chain.windows(2).all(|w| w[0] < w[1]),
                "chain is in file order"
            );
        }
        let keys: Vec<Digest> = r.manifest().blobs.iter().map(|b| b.key.clone()).collect();
        for key in keys {
            if let Ok(info) = r.blob_info(&key) {
                assert!(
                    info.payload_offset + info.payload_len <= manifest_offset,
                    "payload runs into the manifest"
                );
                assert_eq!(info.key, key, "blob record matches its key");
            }
            let mut out = Vec::new();
            if let Ok(info) = r.read_payload(&key, &mut out) {
                let hash = key.check_plain("key").expect("the reader checked the key");
                assert_eq!(
                    Digest::of(hash, &out),
                    info.payload_digest,
                    "payload digest, with the key's hash"
                );
                if info.codec.codec == Codec::Stored {
                    assert_eq!(Digest::of(hash, &out), key, "stored blob key");
                }
            }
        }
        let missing = Digest::of(header.digest_algorithm, b"not a key");
        let _ = r.read_payload(&missing, &mut sink());
        // The table of plugin steps reads the older manifests back along
        // `previous`; a chain that checks out gives a table.
        let table = r.transforms().map(<[_]>::len);
        assert!(
            !chain_ok || table.is_ok(),
            "a sound chain has a table: {table:?}"
        );
    }
    if let Ok(w) = ContainerWriter::append(Cursor::new(data.to_vec()))
        && let Ok(out) = w.finish()
    {
        let mut r = ContainerReader::open(Cursor::new(out.into_inner()))
            .expect("an archive that took an append must open afterwards");
        let chain = r.check_chain();
        assert!(
            !chain_ok || chain.is_ok(),
            "an append to a sound chain keeps it sound: {chain:?}"
        );
    }
}

/// A valid archive with every optional manifest field, and where its
/// manifest and trailer start.
fn base() -> &'static (Vec<u8>, u64, u64) {
    static BASE: OnceLock<(Vec<u8>, u64, u64)> = OnceLock::new();
    BASE.get_or_init(|| {
        let bytes = include_bytes!("../seeds/archives/rich.lys").to_vec();
        let t = read_trailer(&mut Cursor::new(&bytes[..])).expect("seed archive trailer");
        (bytes, t.manifest_offset, t.trailer_offset)
    })
}

/// What a manifest record holds for the input: the input itself when it is
/// already a zstd frame, so the frame's own decoding gets fuzzed, and
/// otherwise the input's frame, so the seeds' DER still reaches the
/// manifest's checks.
fn packed(data: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
    if data.starts_with(&ZSTD_MAGIC) {
        std::borrow::Cow::Borrowed(data)
    } else {
        std::borrow::Cow::Owned(zstd::bulk::compress(data, 1).expect("zstd"))
    }
}

/// `frame` as the OCTET STRING a plain manifest record holds.
fn in_octets(frame: &[u8]) -> Vec<u8> {
    lysis::der::asn1::OctetStringRef::new(frame)
        .and_then(|o| o.to_der())
        .expect("octets")
}

/// Use the input as the manifest of a valid archive, with the manifest
/// digest and the trailer's CRC recomputed, so the manifest's own checks
/// (order, references, paths, offsets) get fuzzed and not only its digest.
pub fn sealed_manifest(data: &[u8]) {
    let (bytes, manifest_offset, _) = base();
    let mut archive = bytes[..usize::try_from(*manifest_offset).expect("small")].to_vec();
    let record = wrap_record(RecordKind::Manifest, &in_octets(&packed(data)));
    let digest = Digest::of(lysis::HashAlgorithm::Sha2_384, &record);
    archive.extend(&record);
    archive.extend(Trailer::record(*manifest_offset, digest).expect("trailer"));
    open_archive(&archive);
}

/// A valid archive with three manifests (the last append using another
/// hash), cut into its groups: for each, the blob records before the
/// manifest. The trailer after the last group ends the file.
fn chain_base() -> &'static Vec<Vec<u8>> {
    static BASE: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    BASE.get_or_init(|| {
        let bytes = include_bytes!("../seeds/archives/mixed.lys");
        let spans = walk_records(&mut Cursor::new(&bytes[..])).expect("seed archive records");
        let mut groups = vec![bytes[..usize::try_from(spans[0].len).expect("small")].to_vec()];
        let mut blobs = Vec::new();
        for s in &spans[1..] {
            let rec = &bytes[usize::try_from(s.offset).expect("small")..]
                [..usize::try_from(s.len).expect("small")];
            match s.kind {
                RecordKind::Blob => blobs.extend_from_slice(rec),
                RecordKind::Manifest => groups.push(std::mem::take(&mut blobs)),
                _ => {}
            }
        }
        groups
    })
}

/// Use the input as the three manifests of a valid archive (after a flags
/// octet, the first two each behind a two-octet big-endian length, the third
/// the rest), with every trailer's offset, digest and CRC recomputed. When
/// the flags' low bit is clear, every previous digest that a later manifest
/// names is set to the record before it, so the checks behind it are
/// reached; when it is set, the digests stay as the input has them, so the
/// mismatches are fuzzed too.
pub fn sealed_chain(data: &[u8]) {
    if let Some(archive) = chain_archive(data) {
        open_archive(&archive);
        // And what extract, verify and list do with it, past every digest:
        // the refusals of plugin steps over the whole chain's table.
        extract(&archive);
    }
}

/// The archive [`sealed_chain`] builds from its input, or `None` when the
/// input is too short for its two length prefixes.
fn chain_archive(data: &[u8]) -> Option<Vec<u8>> {
    let groups = chain_base();
    let (&flags, data) = data.split_first()?;
    let repair = flags & 1 == 0;
    let mut values = Vec::new();
    let mut rest = data;
    for _ in 0..2 {
        let (len, tail) = rest.split_first_chunk::<2>()?;
        let len = usize::from(u16::from_be_bytes(*len));
        if tail.len() < len {
            return None;
        }
        values.push(&tail[..len]);
        rest = &tail[len..];
    }
    values.push(rest);
    let hash = lysis::HashAlgorithm::Sha2_256;
    let mut archive = groups[0].clone();
    let mut previous: Option<Digest> = None;
    for (blobs, value) in groups[1..].iter().zip(values) {
        archive.extend(blobs);
        let offset = archive.len() as u64;
        // A manifest that names a previous digest gets the right one, so the
        // checks behind it are reached; leaving it out is still fuzzed.
        let fixed = Manifest::from_der(value)
            .ok()
            .filter(|_| repair)
            .and_then(|mut m| {
                m.previous_digest.as_ref()?;
                m.previous_digest = Some(previous.clone()?);
                m.to_der().ok()
            });
        let record = wrap_record(
            RecordKind::Manifest,
            &in_octets(&packed(fixed.as_deref().unwrap_or(value))),
        );
        let digest = Digest::of(hash, &record);
        archive.extend(&record);
        archive.extend(Trailer::record(offset, digest.clone()).expect("trailer"));
        previous = Some(digest);
    }
    Some(archive)
}

/// Replace the trailer of a valid archive with one that points anywhere,
/// with a correct CRC. The first byte chooses whether the manifest digest
/// is the right one for the real manifest; the next eight are the offset.
pub fn sealed_trailer(data: &[u8]) {
    let (bytes, manifest_offset, trailer_offset) = base();
    let (Some(&flag), Some(offset)) = (data.first(), data.get(1..9)) else {
        return;
    };
    let offset = u64::from_be_bytes(offset.try_into().expect("eight bytes"));
    let mut archive = bytes[..usize::try_from(*trailer_offset).expect("small")].to_vec();
    let hash = lysis::HashAlgorithm::Sha2_384;
    let digest = if flag & 1 == 1 {
        let start = usize::try_from(*manifest_offset).expect("small");
        Digest::of(hash, &archive[start..])
    } else {
        Digest::from_bytes(hash, data[9..].to_vec())
    };
    if let Ok(t) = Trailer::record(offset, digest) {
        archive.extend(t);
        open_archive(&archive);
    }
}

/// Check a path the way the reader checks every path in a manifest. A path
/// it accepts must stay under the directory it is extracted to: every
/// component is a plain name, on this platform and with Windows separators.
pub fn paths(data: &[u8]) {
    let Ok(path) = std::str::from_utf8(data) else {
        return;
    };
    if check_path(path).is_ok() {
        assert!(
            Path::new(path)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
            "accepted {path:?}, which leaves the extraction directory"
        );
        assert!(
            !path.contains(['\\', ':']),
            "accepted {path:?}, which a Windows reader splits differently"
        );
    }
}

/// Limits small enough that a fuzz run can't exhaust memory by decoding.
fn fuzz_limits() -> lysis::limits::ReaderLimits {
    lysis::limits::ReaderLimits {
        max_manifest: 1 << 20,
        max_zstd_window_log: 20,
        max_xz_memory: lysis::limits::MAX_XZ_MEMORY.floor,
        ..lysis::limits::ReaderLimits::default()
    }
}

/// Open the input with the archive reader, verify it and extract every
/// file. Whatever `extract` returns `Ok` for must hash to the file's
/// content digest, and `verify` succeeding means every file extracts.
pub fn extract(data: &[u8]) {
    extract_with(data, &lysis::crypt::Decryption::default());
}

/// As [`extract`], trying `dec`'s passwords on an encrypted archive.
fn extract_with(data: &[u8], dec: &lysis::crypt::Decryption) {
    let limits = fuzz_limits();
    limits.check().expect("the fuzz limits are valid limits");
    let Ok(mut r) = lysis::archive::ArchiveReader::open_with(Cursor::new(data), limits, dec) else {
        return;
    };
    let keyed = r.container().digester().cloned();
    // A content's size bounds what restoring it does, so keep claims small
    // enough for a fuzz run's memory.
    if r.container()
        .manifest()
        .contents
        .iter()
        .any(|c| c.original_size > 16 << 20)
    {
        return;
    }
    let verified = r.verify().is_ok();
    let entries = r.entries().to_vec();
    for e in &entries {
        // What `lysis list` reads: never decodes, so never over a limit.
        if let Ok(parts) = r.parts(e) {
            for p in &parts {
                if let Ok(name) = r.codec_name(&p.codec.codec) {
                    assert!(!name.is_empty(), "every codec has a name");
                } else {
                    assert!(!verified, "verify passed but {:?} can't be listed", e.path);
                }
            }
            let listed: u64 = parts.iter().map(|p| p.decoded_size).sum();
            if verified {
                let content = r.content(e).expect("verify found it");
                assert_eq!(listed, content.original_size, "listed size");
            }
        } else {
            assert!(!verified, "verify passed but {:?} doesn't list", e.path);
        }
        let mut out = Vec::new();
        let ok = r.extract(&e.path, &mut out);
        if let Ok(n) = ok {
            let digester = keyed.clone().unwrap_or_else(|| {
                lysis::hash::Digester::Plain(
                    e.content
                        .check_plain("content")
                        .expect("the reader checked it"),
                )
            });
            assert_eq!(digester.digest(&out), e.content, "extracted bytes match");
            assert_eq!(n, out.len() as u64, "extract returns the size");
        } else {
            assert!(!verified, "verify passed but {:?} doesn't extract", e.path);
        }
    }
}

/// The password the encrypted seeds were made with, and limits that keep
/// each try to a few KiB of Argon2id, whatever the input's slots claim.
fn fuzz_decryption() -> lysis::crypt::Decryption {
    let mut d = lysis::crypt::Decryption::new(&[b"fuzz"]);
    d.keys = vec![lysis::crypt::KeySpec::new(FUZZ_MASTER_KEY, None).expect("a 32-octet key")];
    d.limits = lysis::crypt::PasswordLimits {
        max_memory_kib: 64,
        max_iterations: 2,
        max_parallelism: 2,
        budget_kib_iterations: 256,
    };
    d
}

/// Open the input as an encrypted archive with the seeds' password: an
/// archive that opens keys every digest it lists, every sealed payload that
/// reads to its end passed its tags, and then it extracts as [`extract`]
/// says.
pub fn encrypted_archive(data: &[u8]) {
    // The costs a reader reports before it derives anything: never a
    // panic, and every slot named is one the epoch has.
    for chosen in [None, Some(1), Some(2)] {
        if let Ok(Some(costs)) =
            lysis::container::slot_costs(Cursor::new(data), &fuzz_limits(), chosen)
        {
            assert!(chosen.is_none_or(|n| costs.iter().all(|c| c.slot == n)));
        }
    }
    let dec = fuzz_decryption();
    if let Ok(mut r) = ContainerReader::open_decrypting(Cursor::new(data), &fuzz_limits(), &dec)
        && let Some(k) = r.digester().cloned()
    {
        let m = r.manifest();
        let id = k.identifier();
        assert!(
            m.blobs.iter().all(|b| b.key.algorithm == id)
                && m.contents.iter().all(|c| c.original_digest.algorithm == id)
                && m.files.iter().all(|f| f.content.algorithm == id),
            "an encrypted archive's digests are all keyed"
        );
        let keys: Vec<Digest> = m.blobs.iter().map(|b| b.key.clone()).collect();
        let _ = r.check_chain();
        for key in keys {
            if let Ok((info, mut p)) = r.open_payload(&key) {
                assert!(
                    info.sealing.is_some(),
                    "an encrypted archive's blobs are sealed"
                );
                let _ = std::io::copy(&mut p, &mut sink());
                let _ = p.finish();
            }
            let _ = r.check_payload(&key);
        }
    }
    extract_with(data, &dec);
}

/// What sealing a manifest of the `two-files` seed takes: its octets up to
/// the sealed manifest, the manifest's associated data, its record key, and
/// the AEAD and segment size.
struct KeyedBase {
    prefix: Vec<u8>,
    aad: Vec<u8>,
    key: lysis::crypt::RecordKey,
    salt: [u8; 32],
    sealed: Sealed,
    aead: lysis::crypt::Aead,
}

fn keyed_base() -> &'static KeyedBase {
    static BASE: OnceLock<KeyedBase> = OnceLock::new();
    BASE.get_or_init(|| {
        let bytes = include_bytes!("../seeds/encrypted/two-files.lys");
        let r = ContainerReader::open_decrypting(
            Cursor::new(&bytes[..]),
            &fuzz_limits(),
            &fuzz_decryption(),
        )
        .expect("the seed opens");
        let hash = r.header().digest_algorithm;
        let header = r.header().to_der().expect("header");
        let offset = r.manifest_offset();
        let record = |at: u64| {
            let rec = &bytes[usize::try_from(at).expect("small")..];
            let head = lysis_der::peek_head(rec, 8)
                .expect("framed")
                .expect("whole");
            let all = usize::try_from(head.header_len + head.len).expect("small");
            (
                &rec[..all],
                &rec[usize::try_from(head.header_len).expect("small")..all],
            )
        };
        let (_, svalue) = record(offset);
        let sealed = Sealed::from_der(svalue).expect("sealed manifest");
        let (krec, kvalue) = record(sealed.key_epoch_offset);
        let epoch = KeyEpoch::from_der(kvalue).expect("key epoch");
        let (_, keys) = lysis::crypt::open_epoch(
            &header,
            &epoch,
            b"fuzz",
            &mut lysis::crypt::PasswordBudget::new(fuzz_decryption().limits),
        )
        .expect("the slot checks")
        .expect("the password opens it");
        let aad = lysis::crypt::ManifestAad {
            record_type: 5,
            header_digest: r.manifest().header_digest.clone(),
            key_epoch_offset: sealed.key_epoch_offset,
            key_epoch_digest: Digest::of(hash, krec),
            epoch: epoch.epoch,
            segment_size: sealed.segment_size,
            offset,
            previous: None,
        }
        .to_der()
        .expect("aad");
        let salt: [u8; 32] = sealed.salt.as_bytes().try_into().expect("32 octets");
        let key = lysis::crypt::record_key(
            hash,
            keys.manifest_master.bytes(),
            &salt,
            b"Lysis manifest",
            &aad,
        )
        .expect("record key");
        KeyedBase {
            prefix: bytes[..usize::try_from(offset).expect("small")].to_vec(),
            aad,
            key,
            salt,
            aead: lysis::crypt::Aead::from_oid(&epoch.aead).expect("aead"),
            sealed,
        }
    })
}

/// Seal the input as the manifest of the `two-files` seed, under its real
/// keys, so the checks behind the AEAD (keyed digests, blob records, the
/// chain) are reached, then read the archive as [`encrypted_archive`] does.
pub fn keyed_manifest(data: &[u8]) {
    encrypted_archive(&keyed_archive(data));
}

/// The `two-files` seed with `data` sealed as its manifest.
fn keyed_archive(data: &[u8]) -> Vec<u8> {
    let b = keyed_base();
    let mut ct = Vec::new();
    let mut w =
        lysis::crypt::SealWriter::new(&mut ct, b.aead, &b.key, &b.aad, b.sealed.segment_size)
            .expect("writer");
    std::io::Write::write_all(&mut w, &packed(data)).expect("seal");
    w.finish().expect("finish");
    let sealed = Sealed {
        ciphertext: lysis::der::asn1::OctetString::new(ct).expect("ciphertext"),
        salt: lysis::der::asn1::OctetString::new(b.salt.to_vec()).expect("salt"),
        ..b.sealed.clone()
    };
    let record = wrap_record(
        RecordKind::SealedManifest,
        &sealed.to_der().expect("sealed"),
    );
    let mut archive = b.prefix.clone();
    let offset = archive.len() as u64;
    let hash = lysis::HashAlgorithm::Sha2_256;
    archive.extend(&record);
    archive.extend(Trailer::record(offset, Digest::of(hash, &record)).expect("trailer"));
    archive
}

/// Decode the input as a codec payload: the first byte picks the codec and
/// whether the parameters are honest, the next three the decoded size (at
/// most 16 MiB), the rest is the payload. Decoding must never panic, never
/// write more than the recorded size, and an `Ok` means exactly that many
/// bytes came out.
pub fn decode(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let Some((size, payload)) = rest.split_first_chunk::<3>() else {
        return;
    };
    let size = u64::from(u32::from_be_bytes([0, size[0], size[1], size[2]]));
    let window_log = u32::from(pick >> 3) % 32;
    let params = match pick & 3 {
        1 => lysis::codec::ZstdParams {
            level: 3,
            window_log,
            long_distance: pick & 4 != 0,
        }
        .to_der(),
        2 => lysis::codec::XzParams {
            preset: 6,
            extreme: pick & 4 != 0,
            dict_size: 1 << window_log.clamp(12, 30),
        }
        .to_der(),
        _ => Ok(Vec::new()),
    }
    .expect("params encode");
    let codec = match pick & 3 {
        1 => Codec::Zstd,
        2 => Codec::Xz,
        _ => Codec::Stored,
    };
    let info = lysis::format::CodecInfo::builtin(
        codec,
        "fuzz".into(),
        (codec != Codec::Stored).then(|| lysis::container::octets(params).expect("octets")),
    );
    let mut out = Vec::new();
    let r = lysis::codec::decode(&info, size, &mut &payload[..], &mut out, &fuzz_limits());
    assert!(
        out.len() as u64 <= size,
        "wrote more than the recorded size"
    );
    if r.is_ok() {
        assert_eq!(out.len() as u64, size, "Ok means exactly the recorded size");
    }
}

/// A transform for `plugin_messages`: forward and inverse give back their
/// input, so `serve`'s own checks of the output are reached.
struct Echo;

impl lysis_plugin::serve::Transform for Echo {
    fn hello(&self) -> (String, Vec<lysis_plugin::proto::Offer>) {
        let id = lysis::der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.99.1.1");
        let offer = lysis_plugin::proto::Offer {
            id,
            writes: 1,
            reads: vec![1, 2],
            max_expansion: None,
        };
        ("echo 1".into(), vec![offer])
    }

    fn takes(&mut self, _: &lysis::der::asn1::ObjectIdentifier, name: &str, _: &[u8]) -> bool {
        name.len() % 2 == 0
    }

    fn memory(
        &mut self,
        _: &lysis::der::asn1::ObjectIdentifier,
        format_version: u64,
        _: &[u8],
    ) -> Result<u64, String> {
        if format_version == 2 {
            Err("no".into())
        } else {
            Ok(0)
        }
    }

    fn forward(
        &mut self,
        _: &lysis::der::asn1::ObjectIdentifier,
        input: Vec<u8>,
        _: u64,
    ) -> Result<lysis_plugin::proto::Forwarded, String> {
        Ok(lysis_plugin::proto::Forwarded::Output {
            params: input.iter().take(2).copied().collect(),
            data: input,
        })
    }

    fn inverse(
        &mut self,
        _: &lysis::der::asn1::ObjectIdentifier,
        _: u64,
        _: &[u8],
        input: Vec<u8>,
        _: u64,
    ) -> Result<Vec<u8>, String> {
        Ok(input)
    }
}

/// Whatever decodes as `T` encodes back to the same bytes, and its range
/// check doesn't panic.
fn canonical<T>(msg: &[u8], check: impl Fn(&T))
where
    T: for<'a> Decode<'a> + Encode + std::fmt::Debug,
{
    if let Ok(v) = T::from_der(msg) {
        assert_eq!(v.to_der().expect("re-encode"), msg, "{v:?}");
        check(&v);
    }
}

/// The plugin protocol's messages, read as both sides read them: every
/// message that decodes is canonical DER; `serve` answers arbitrary host
/// input without a panic and never writes a message past the ceiling; the
/// host's reading of output stays within its limit.
pub fn plugin_messages(data: &[u8]) {
    use lysis_plugin::frame::{MAX_MESSAGE, read_message};
    use lysis_plugin::proto::{Answer, Data, HostHello, PluginHello, Request};
    let mut rest = data;
    while let Ok(msg) = read_message(&mut rest) {
        assert!(msg.len() <= MAX_MESSAGE);
        let host = HostHello::new();
        canonical::<HostHello>(&msg, |h| drop(h.check()));
        canonical::<PluginHello>(&msg, |h| drop(h.check(&host)));
        canonical::<Request>(&msg, |r| drop(r.check()));
        canonical::<Data>(&msg, |d| drop(d.check()));
        canonical::<Answer>(&msg, |a| drop(a.check()));
    }
    let mut out = Vec::new();
    let _ = lysis_plugin::serve::serve(&mut &data[..], &mut out, &mut Echo);
    let mut answers = &out[..];
    while !answers.is_empty() {
        let msg = read_message(&mut answers).expect("serve writes whole messages");
        assert!(msg.len() <= MAX_MESSAGE);
    }
    let (limit, exact) = data
        .first()
        .map_or((0, false), |b| (u64::from(*b) * 16, b % 2 == 1));
    if let Ok(got) = lysis_plugin::host::read_output(&mut &data[1.min(data.len())..], limit, exact)
    {
        assert!(got.len() as u64 <= limit);
        assert!(!exact || got.len() as u64 == limit);
    }
}

/// A signed plugin manifest, checked against the test roots, timestamp
/// authority and bundled CRLs: no input
/// panics; an accepted manifest's DER re-encodes to what was signed, names a
/// binary only with the manifest's digest algorithm, and claims the plugin id
/// and version it was accepted as.
pub fn plugin_manifest(data: &[u8]) {
    use std::sync::OnceLock;
    use std::time::{Duration, UNIX_EPOCH};
    static STORE: OnceLock<lysis_trust::TrustStore> = OnceLock::new();
    let store = STORE.get_or_init(lysis_testkit::store);
    let limits = lysis_trust::TrustLimits::default();
    let now = UNIX_EPOCH + Duration::from_secs(lysis_testkit::NOW);
    let claimed = lysis_trust::claimed_plugin(data, &limits);
    if let Ok(a) = lysis_trust::accept(
        data,
        store,
        &lysis_trust::TrustPolicy::default(),
        &limits,
        now,
    ) {
        let c = claimed.expect("an accepted manifest decodes");
        assert_eq!(
            (c.plugin_id, c.version_number),
            (*a.plugin_id(), a.version_number())
        );
        assert_eq!(c.name, a.name());
        // What was accepted is DER as it stands: decoding and re-encoding
        // gives the same octets.
        let again = lysis_trust::asn1::SignedPluginManifest::from_der(data).expect("decodes");
        assert_eq!(again.to_der().expect("encode"), data);
        assert_eq!(a.manifest_der(), a.manifest().to_der().expect("encode"));
        assert!(!a.signer_certificates().is_empty());
        for b in &a.manifest().binaries {
            assert_eq!(
                b.digest.digest.as_bytes().len(),
                a.digest_algorithm().output_len()
            );
        }
    }
}

/// Panics inside preflate are the plugin's to catch (it turns them into a
/// stream it can't take, or a refusal); libFuzzer's hook would abort on
/// them all the same, so the preflate targets quiet it. A panic that
/// escapes the plugin still fails the target.
fn quiet_panics() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::panic::set_hook(Box::new(|_| {})));
}

/// Undoing an arbitrary prepped stream: never a panic out of the plugin,
/// and what comes back is exactly the size asked for. The first eight
/// octets give the original size and the params' largest text, kept to a
/// few MiB; the params' prepped size is the stream's own, so the header's
/// own checks are what's tested.
pub fn preflate_undo(data: &[u8]) {
    use lysis_plugin::serve::Transform;
    use lysis_preflate::format::Params;
    quiet_panics();
    let Some((sizes, prepped)) = data.split_first_chunk::<8>() else {
        return;
    };
    let original = u64::from(u32::from_le_bytes([sizes[0], sizes[1], sizes[2], sizes[3]]));
    let text = u64::from(u32::from_le_bytes([sizes[4], sizes[5], sizes[6], sizes[7]]));
    if original > 1 << 22 || text > 1 << 24 {
        return;
    }
    // The part count is the header's own, when it has one, so the check
    // that compares them isn't all that's reached.
    let parts = <lysis_preflate::format::Header as der::Decode>::from_der_partial(prepped)
        .map_or(0, |(h, _)| h.parts() as u64);
    let p = Params {
        prepped_size: prepped.len() as u64,
        original_size: original,
        largest_text: text,
        largest_compressed: original,
        largest_run: original,
        parts,
    };
    let params = der::Encode::to_der(&p).expect("params");
    let mut plugin = lysis_preflate::Preflate;
    let _ = plugin.memory(&lysis_preflate::PREP, 1, &params);
    if let Ok(out) = plugin.inverse(
        &lysis_preflate::PREP,
        1,
        &params,
        prepped.to_vec(),
        p.original_size,
    ) {
        assert_eq!(out.len() as u64, p.original_size);
    }
}

/// Prepping an arbitrary file, read as gzip, ZIP or PNG by its first octet:
/// never a panic out of the plugin, never past the output limit, and every
/// prepped stream undoes to the file.
pub fn preflate_forward(data: &[u8]) {
    use lysis_plugin::proto::Forwarded;
    use lysis_plugin::serve::Transform;
    quiet_panics();
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let head: &[u8] = match pick % 3 {
        0 => &[0x1f, 0x8b, 8],
        1 => b"PK\x03\x04",
        _ => b"\x89PNG\r\n\x1a\n",
    };
    let mut file = head.to_vec();
    file.extend_from_slice(rest);
    let limit = 1 << 22;
    let mut plugin = lysis_preflate::Preflate;
    if let Ok(Forwarded::Output {
        params,
        data: prepped,
    }) = plugin.forward(&lysis_preflate::PREP, file.clone(), limit)
    {
        assert!(prepped.len() as u64 <= limit);
        let back = plugin
            .inverse(
                &lysis_preflate::PREP,
                1,
                &params,
                prepped,
                file.len() as u64,
            )
            .expect("undo");
        assert!(back == file);
    }
}

/// Prepping an arbitrary file as a PDF, behind a PDF header: never a panic
/// out of the plugin, never past the output limit, and every prepped stream
/// undoes to the file. The PDF step's prepped stream has the deflate step's
/// layout, so `preflate_undo` covers undoing it.
pub fn preflate_pdf_forward(data: &[u8]) {
    use lysis_plugin::proto::Forwarded;
    use lysis_plugin::serve::Transform;
    quiet_panics();
    let mut file = b"%PDF-1.7\n".to_vec();
    file.extend_from_slice(data);
    let limit = 1 << 22;
    let mut plugin = lysis_preflate::Preflate;
    if let Ok(Forwarded::Output {
        params,
        data: prepped,
    }) = plugin.forward(&lysis_preflate::PDF, file.clone(), limit)
    {
        assert!(prepped.len() as u64 <= limit);
        let back = plugin
            .inverse(&lysis_preflate::PDF, 1, &params, prepped, file.len() as u64)
            .expect("undo");
        assert!(back == file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The encrypted seeds: written by `write_encrypted_seeds`, with the
    /// smallest Argon2id costs so a fuzz run tries many inputs.
    const ENCRYPTED_SEEDS: [&str; 4] = ["two-files", "empty", "chunked-append", "master-key"];

    fn tiny_spec(password: &[u8]) -> lysis::crypt::PasswordSpec {
        let mut p = lysis::format::Argon2idParams::new(lysis::crypt::random_salt().expect("salt"));
        p.memory_kib = 8;
        p.iterations = 1;
        p.parallelism = 1;
        lysis::crypt::PasswordSpec::new(password, p)
    }

    /// Rewrite the encrypted seeds: `cargo test -p lysis-fuzz --
    /// --ignored write_encrypted_seeds`.
    #[test]
    #[ignore = "rewrites the checked-in seeds"]
    fn write_encrypted_seeds() {
        for (name, files) in [
            (
                "two-files",
                vec![
                    ("notes.txt", b"hello hello hello hello".to_vec()),
                    ("raw.bin", (0..=255u8).collect()),
                ],
            ),
            ("empty", vec![]),
        ] {
            let opts = lysis::archive::Options {
                encryption: Some(lysis::crypt::Encryption::new(vec![tiny_spec(b"fuzz")])),
                ..lysis::archive::Options::default()
            };
            let mut w = lysis::archive::ArchiveWriter::create(Cursor::new(Vec::new()), opts)
                .expect("create");
            for (path, data) in files {
                w.add_reader(path, &mut &data[..], lysis::archive::FileMeta::default())
                    .expect("add");
            }
            let (out, _) = w.finish().expect("finish");
            let path = format!("{}/seeds/encrypted/{name}.lys", env!("CARGO_MANIFEST_DIR"));
            let bytes = out.into_inner();
            if name == "empty" {
                // An archive cut into chunks with the epoch's own tables,
                // then appended to with the password.
                let chunked = lysis::archive::Options {
                    encryption: Some(lysis::crypt::Encryption::new(vec![tiny_spec(b"fuzz")])),
                    chunking: Some(lysis::chunk::Chunking::On(lysis::chunk::ChunkSizes {
                        threshold: 2048,
                        min: 64,
                        avg: 256,
                        max: 1024,
                    })),
                    ..lysis::archive::Options::default()
                };
                let data: Vec<u8> = (0..4096u32)
                    .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
                    .collect();
                let mut w =
                    lysis::archive::ArchiveWriter::create(Cursor::new(Vec::new()), chunked.clone())
                        .expect("create");
                w.add_reader(
                    "first.bin",
                    &mut &data[..],
                    lysis::archive::FileMeta::default(),
                )
                .expect("add");
                let (out, _) = w.finish().expect("finish");
                let mut w = lysis::archive::ArchiveWriter::append(out, chunked).expect("append");
                w.add_reader(
                    "second.bin",
                    &mut &data[1000..],
                    lysis::archive::FileMeta::default(),
                )
                .expect("add");
                let (out, _) = w.finish().expect("finish");
                let p = format!(
                    "{}/seeds/encrypted/chunked-append.lys",
                    env!("CARGO_MANIFEST_DIR")
                );
                std::fs::write(p, out.into_inner()).expect("write seed");
            }
            std::fs::write(path, &bytes).expect("write seed");
            if name == "two-files" {
                let r = ContainerReader::open_decrypting(
                    Cursor::new(&bytes[..]),
                    &fuzz_limits(),
                    &fuzz_decryption(),
                )
                .expect("open");
                let path = format!(
                    "{}/seeds/keyed-manifests/two-files.der",
                    env!("CARGO_MANIFEST_DIR")
                );
                std::fs::write(path, r.manifest().to_der().expect("manifest")).expect("write seed");
            }
        }
    }

    /// An archive of three manifests: a create, an append that replaces,
    /// adds and removes, and one that removes and adds a file back.
    fn delta_archive(opts: &lysis::archive::Options) -> Vec<u8> {
        use lysis::archive::{ArchiveWriter, FileMeta};
        let meta = FileMeta::default;
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts.clone()).expect("create");
        for (path, data) in [
            ("a.txt", &b"alpha alpha alpha"[..]),
            ("b.txt", b"bravo"),
            ("c/d.txt", b"delta"),
        ] {
            w.add_reader(path, &mut &data[..], meta()).expect("add");
        }
        let (out, _) = w.finish().expect("finish");
        let mut w = ArchiveWriter::append(out, opts.clone()).expect("append");
        w.add_reader("a.txt", &mut &b"alpha, changed"[..], meta())
            .expect("replace");
        w.add_reader("e.txt", &mut &b"echo"[..], meta())
            .expect("add");
        w.remove("b.txt").expect("remove");
        let (out, _) = w.finish().expect("finish");
        let mut w = ArchiveWriter::append(out, opts.clone()).expect("append");
        w.remove("c/d.txt").expect("remove");
        w.add_reader("b.txt", &mut &b"bravo"[..], meta())
            .expect("add back");
        let (out, _) = w.finish().expect("finish");
        out.into_inner()
    }

    fn delta_seeds() -> [(&'static str, Vec<u8>); 2] {
        let plain = lysis::archive::Options::default();
        let sealed = lysis::archive::Options {
            encryption: Some(lysis::crypt::Encryption::new(vec![tiny_spec(b"fuzz")])),
            ..lysis::archive::Options::default()
        };
        [
            ("archives/deltas.lys", delta_archive(&plain)),
            ("encrypted/deltas.lys", delta_archive(&sealed)),
        ]
    }

    /// Write the seeds with delta manifests: `cargo test -p lysis-fuzz --
    /// --ignored write_delta_seeds`.
    #[test]
    #[ignore = "rewrites the checked-in seeds"]
    fn write_delta_seeds() {
        for (name, bytes) in delta_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            std::fs::write(path, bytes).expect("write seed");
        }
    }

    #[test]
    fn the_delta_seeds_hold_three_deltas() {
        for (name, _) in delta_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            let bytes = std::fs::read(path).expect("seed");
            let dec = if name.starts_with("encrypted") {
                fuzz_decryption()
            } else {
                lysis::crypt::Decryption::default()
            };
            let r = ContainerReader::open_decrypting(Cursor::new(&bytes[..]), &fuzz_limits(), &dec)
                .expect("open");
            let history = r.history();
            assert_eq!(history.len(), 3, "{name}");
            assert_eq!(history[1].removed, ["b.txt"], "{name}");
            assert_eq!(history[2].removed, ["c/d.txt"], "{name}");
            let paths: Vec<_> = r.manifest().files.iter().map(|f| f.path.as_str()).collect();
            assert_eq!(paths, ["a.txt", "b.txt", "e.txt"], "{name}");
            open_archive(&bytes);
            encrypted_archive(&bytes);
        }
    }

    /// An archive of three manifests with empty folders: a create with two,
    /// an append that fills one, renames the other and swaps a file and a
    /// folder, and one that removes a folder and keeps its parent.
    fn folder_archive(opts: &lysis::archive::Options) -> Vec<u8> {
        use lysis::archive::{ArchiveWriter, FileMeta};
        let meta = FileMeta::default;
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts.clone()).expect("create");
        w.add_reader("a.txt", &mut &b"alpha alpha alpha"[..], meta())
            .expect("add");
        w.add_folder("e", meta()).expect("e");
        w.add_folder("f/g", meta()).expect("f/g");
        let (out, _) = w.finish().expect("finish");
        let mut w = ArchiveWriter::append(out, opts.clone()).expect("append");
        w.add_reader("e/x.txt", &mut &b"x"[..], meta())
            .expect("fill e");
        w.rename("f", "h").expect("rename");
        w.add_folder("a.txt", meta()).expect("file to folder");
        let (out, _) = w.finish().expect("finish");
        let mut w = ArchiveWriter::append(out, opts.clone()).expect("append");
        w.remove_tree("h/g").expect("remove");
        assert!(w.keep_folder("h", meta()).expect("keep"));
        let (out, _) = w.finish().expect("finish");
        out.into_inner()
    }

    fn folder_seeds() -> [(&'static str, Vec<u8>); 2] {
        let plain = lysis::archive::Options::default();
        let sealed = lysis::archive::Options {
            encryption: Some(lysis::crypt::Encryption::new(vec![tiny_spec(b"fuzz")])),
            ..lysis::archive::Options::default()
        };
        [
            ("archives/folders.lys", folder_archive(&plain)),
            ("encrypted/folders.lys", folder_archive(&sealed)),
        ]
    }

    /// Write the seeds with empty folders: `cargo test -p lysis-fuzz --
    /// --ignored write_folder_seeds`.
    #[test]
    #[ignore = "rewrites the checked-in seeds"]
    fn write_folder_seeds() {
        for (name, bytes) in folder_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            std::fs::write(path, bytes).expect("write seed");
        }
    }

    #[test]
    fn the_folder_seeds_hold_folders() {
        for (name, _) in folder_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            let bytes = std::fs::read(path).expect("seed");
            let dec = if name.starts_with("encrypted") {
                fuzz_decryption()
            } else {
                lysis::crypt::Decryption::default()
            };
            let r = ContainerReader::open_decrypting(Cursor::new(&bytes[..]), &fuzz_limits(), &dec)
                .expect("open");
            assert_eq!(r.history().len(), 3, "{name}");
            let folders: Vec<_> = r
                .manifest()
                .folders
                .iter()
                .flatten()
                .map(|f| f.path.as_str())
                .collect();
            // "e" keeps its entry once a file goes in it: every folder
            // is an entry.
            assert_eq!(folders, ["a.txt", "e", "h"], "{name}");
            open_archive(&bytes);
            encrypted_archive(&bytes);
            extract(&bytes);
        }
    }

    /// An archive of three manifests with links: a create with links to a
    /// file, to the root, through another link, to nothing and in a chain;
    /// an append that renames a link's folder and leaves one dangling; and
    /// one that puts a file where a link was.
    fn link_archive(opts: &lysis::archive::Options) -> Vec<u8> {
        use lysis::archive::{ArchiveWriter, FileMeta};
        let meta = FileMeta::default;
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts.clone()).expect("create");
        w.add_reader("a.txt", &mut &b"alpha alpha alpha"[..], meta())
            .expect("add");
        w.add_reader("d/e/f.txt", &mut &b"f"[..], meta())
            .expect("add");
        for (path, target) in [
            ("l", "a.txt"),
            ("d/up", ".."),
            ("via", "d/up/a.txt"),
            ("dang", "nothing/here"),
            ("c0", "c1/f.txt"),
            ("c1", "./d/e"),
        ] {
            w.add_link(path, target, meta()).expect("link");
        }
        let (out, _) = w.finish().expect("finish");
        let mut w = ArchiveWriter::append(out, opts.clone()).expect("append");
        w.rename("d", "g").expect("rename");
        let (out, _) = w.finish().expect("finish");
        let mut w = ArchiveWriter::append(out, opts.clone()).expect("append");
        w.add_reader("l", &mut &b"now a file"[..], meta())
            .expect("file over a link");
        let (out, _) = w.finish().expect("finish");
        out.into_inner()
    }

    fn link_seeds() -> [(&'static str, Vec<u8>); 2] {
        let plain = lysis::archive::Options::default();
        let sealed = lysis::archive::Options {
            encryption: Some(lysis::crypt::Encryption::new(vec![tiny_spec(b"fuzz")])),
            ..lysis::archive::Options::default()
        };
        [
            ("archives/links.lys", link_archive(&plain)),
            ("encrypted/links.lys", link_archive(&sealed)),
        ]
    }

    /// Write the seeds with links: `cargo test -p lysis-fuzz -- --ignored
    /// write_link_seeds`.
    #[test]
    #[ignore = "rewrites the checked-in seeds"]
    fn write_link_seeds() {
        for (name, bytes) in link_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            std::fs::write(path, bytes).expect("write seed");
        }
    }

    #[test]
    fn the_link_seeds_hold_links() {
        for (name, _) in link_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            let bytes = std::fs::read(path).expect("seed");
            let dec = if name.starts_with("encrypted") {
                fuzz_decryption()
            } else {
                lysis::crypt::Decryption::default()
            };
            let r = ContainerReader::open_decrypting(Cursor::new(&bytes[..]), &fuzz_limits(), &dec)
                .expect("open");
            assert_eq!(r.history().len(), 3, "{name}");
            let links: Vec<_> = r
                .manifest()
                .links
                .iter()
                .flatten()
                .map(|l| l.path.as_str())
                .collect();
            assert_eq!(links, ["c0", "c1", "dang", "g/up", "via"], "{name}");
            open_archive(&bytes);
            encrypted_archive(&bytes);
            extract(&bytes);
        }
    }

    fn stream_archive(opts: &lysis::archive::Options) -> Vec<u8> {
        use lysis::archive::{ArchiveWriter, FileMeta};
        let mark = b"[ZoneTransfer]\r\nZoneId=3\r\n";
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts.clone()).expect("create");
        w.add_reader_with_streams(
            "a.txt",
            &mut &b"one file"[..],
            &mut [
                ("notes", &mut &b"beside it"[..]),
                ("Zone.Identifier", &mut &mark[..]),
            ],
            FileMeta::default(),
        )
        .expect("add");
        w.add_reader_with_streams(
            "d/b.bin",
            &mut &b"another"[..],
            &mut [("Zone.Identifier", &mut &mark[..])],
            FileMeta::default(),
        )
        .expect("add");
        let (out, _) = w.finish().expect("finish");
        let mut w = ArchiveWriter::append(out, opts.clone()).expect("append");
        w.add_reader_with_streams(
            "a.txt",
            &mut &b"one file"[..],
            &mut [("notes", &mut &b"changed"[..])],
            FileMeta::default(),
        )
        .expect("append");
        let (out, _) = w.finish().expect("finish");
        out.into_inner()
    }

    fn stream_seeds() -> [(&'static str, Vec<u8>); 2] {
        let plain = lysis::archive::Options::default();
        let sealed = lysis::archive::Options {
            encryption: Some(lysis::crypt::Encryption::new(vec![tiny_spec(b"fuzz")])),
            ..lysis::archive::Options::default()
        };
        [
            ("archives/streams.lys", stream_archive(&plain)),
            ("encrypted/streams.lys", stream_archive(&sealed)),
        ]
    }

    /// Write the seeds with alternate data streams: `cargo test -p
    /// lysis-fuzz -- --ignored write_stream_seeds`.
    #[test]
    #[ignore = "rewrites the checked-in seeds"]
    fn write_stream_seeds() {
        for (name, bytes) in stream_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            std::fs::write(path, bytes).expect("write seed");
        }
    }

    #[test]
    fn the_stream_seeds_hold_streams() {
        for (name, _) in stream_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            let bytes = std::fs::read(path).expect("seed");
            let dec = if name.starts_with("encrypted") {
                fuzz_decryption()
            } else {
                lysis::crypt::Decryption::default()
            };
            let r = ContainerReader::open_decrypting(Cursor::new(&bytes[..]), &fuzz_limits(), &dec)
                .expect("open");
            let streams: Vec<_> = r
                .manifest()
                .files
                .iter()
                .map(|f| {
                    let names: Vec<_> = f
                        .meta
                        .iter()
                        .flat_map(|m| m.streams.iter().flatten())
                        .map(|s| s.name.clone())
                        .collect();
                    (f.path.clone(), names)
                })
                .collect();
            assert_eq!(
                streams,
                [
                    ("a.txt".to_owned(), vec!["notes".to_owned()]),
                    ("d/b.bin".to_owned(), vec!["Zone.Identifier".to_owned()])
                ],
                "{name}"
            );
            open_archive(&bytes);
            encrypted_archive(&bytes);
            extract(&bytes);
        }
    }

    fn hard_link_archive(opts: &lysis::archive::Options) -> Vec<u8> {
        use lysis::archive::{ArchiveWriter, FileMeta};
        let linked = |k| FileMeta {
            hard_link: Some(k),
            ..FileMeta::default()
        };
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts.clone()).expect("create");
        for (path, key) in [("a.txt", 1), ("d/b.txt", 1), ("c.bin", 2), ("d/e.bin", 2)] {
            let data: &[u8] = if key == 1 { b"one file" } else { b"another" };
            w.add_reader(path, &mut &data[..], linked(key))
                .expect("add");
        }
        let (out, _) = w.finish().expect("finish");
        let mut w = ArchiveWriter::append(out, opts.clone()).expect("append");
        w.rename("d/b.txt", "f.txt").expect("rename");
        w.remove("c.bin").expect("remove");
        let (out, _) = w.finish().expect("finish");
        out.into_inner()
    }

    fn hard_link_seeds() -> [(&'static str, Vec<u8>); 2] {
        let plain = lysis::archive::Options::default();
        let sealed = lysis::archive::Options {
            encryption: Some(lysis::crypt::Encryption::new(vec![tiny_spec(b"fuzz")])),
            ..lysis::archive::Options::default()
        };
        [
            ("archives/hard-links.lys", hard_link_archive(&plain)),
            ("encrypted/hard-links.lys", hard_link_archive(&sealed)),
        ]
    }

    /// Write the seeds with hard links: `cargo test -p lysis-fuzz --
    /// --ignored write_hard_link_seeds`.
    #[test]
    #[ignore = "rewrites the checked-in seeds"]
    fn write_hard_link_seeds() {
        for (name, bytes) in hard_link_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            std::fs::write(path, bytes).expect("write seed");
        }
    }

    #[test]
    fn the_hard_link_seeds_hold_link_groups() {
        for (name, _) in hard_link_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            let bytes = std::fs::read(path).expect("seed");
            let dec = if name.starts_with("encrypted") {
                fuzz_decryption()
            } else {
                lysis::crypt::Decryption::default()
            };
            let r = ContainerReader::open_decrypting(Cursor::new(&bytes[..]), &fuzz_limits(), &dec)
                .expect("open");
            let groups: Vec<_> = r
                .manifest()
                .files
                .iter()
                .map(|f| (f.path.as_str(), f.link_group))
                .collect();
            assert_eq!(
                groups,
                [("a.txt", Some(1)), ("d/e.bin", Some(2)), ("f.txt", Some(1))],
                "{name}"
            );
            open_archive(&bytes);
            encrypted_archive(&bytes);
            extract(&bytes);
        }
    }

    /// SYSTEM as owner and group, and an access list that allows it.
    const SECURITY_DESCRIPTOR: [u8; 72] = [
        1, 0, 4, 0x80, 20, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0, // header
        1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, // owner
        1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, // group
        2, 0, 28, 0, 1, 0, 0, 0, // DACL header
        0, 0, 20, 0, 0xff, 0x01, 0x1f, 0x00, // allowed, full access
        1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, // its SID
    ];

    fn metadata_archive(opts: &lysis::archive::Options) -> Vec<u8> {
        use lysis::archive::{ArchiveWriter, FileMeta};
        use lysis::format::Principal;
        use std::time::{Duration, UNIX_EPOCH};
        let at = |s, n| Some(UNIX_EPOCH + Duration::new(s, n));
        let who = |id, name: &str| {
            Some(Principal {
                id: Some(id),
                name: Some(name.into()),
            })
        };
        let meta = |mode| FileMeta {
            modified: at(1_750_000_000, 123_456_789),
            mode,
            accessed: at(1_750_000_001, 5),
            created: at(1_700_000_000, 0),
            changed: at(1_750_000_002, 100),
            owner: who(1000, "ron"),
            group: who(100, "users"),
            win_attributes: Some(0x21),
            xattrs: vec![(b"user.mime_type".to_vec(), b"text/plain".to_vec())],
            win_security: Some(SECURITY_DESCRIPTOR.to_vec()),
            ..FileMeta::default()
        };
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), opts.clone()).expect("create");
        w.add_reader("a.txt", &mut &b"alpha alpha alpha"[..], meta(Some(0o4755)))
            .expect("add");
        w.add_folder("e", meta(Some(0o2775))).expect("folder");
        w.add_link("l", "a.txt", meta(None)).expect("link");
        let (out, _) = w.finish().expect("finish");
        let mut w = ArchiveWriter::append(out, opts.clone()).expect("append");
        let names_only = FileMeta {
            owner: Some(Principal {
                id: None,
                name: Some("nobody".into()),
            }),
            ..meta(Some(0o600))
        };
        w.add_reader("a.txt", &mut &b"alpha alpha alpha"[..], names_only)
            .expect("same bytes, new owner");
        let (out, _) = w.finish().expect("finish");
        out.into_inner()
    }

    fn metadata_seeds() -> [(&'static str, Vec<u8>); 2] {
        let plain = lysis::archive::Options::default();
        let sealed = lysis::archive::Options {
            encryption: Some(lysis::crypt::Encryption::new(vec![tiny_spec(b"fuzz")])),
            ..lysis::archive::Options::default()
        };
        [
            ("archives/metadata.lys", metadata_archive(&plain)),
            ("encrypted/metadata.lys", metadata_archive(&sealed)),
        ]
    }

    /// Write the seeds with times, owners and modes: `cargo test -p
    /// lysis-fuzz -- --ignored write_metadata_seeds`.
    #[test]
    #[ignore = "rewrites the checked-in seeds"]
    fn write_metadata_seeds() {
        for (name, bytes) in metadata_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            std::fs::write(path, bytes).expect("write seed");
        }
    }

    #[test]
    fn the_metadata_seeds_hold_metadata() {
        for (name, _) in metadata_seeds() {
            let path = format!("{}/seeds/{name}", env!("CARGO_MANIFEST_DIR"));
            let bytes = std::fs::read(path).expect("seed");
            let dec = if name.starts_with("encrypted") {
                fuzz_decryption()
            } else {
                lysis::crypt::Decryption::default()
            };
            let r = ContainerReader::open_decrypting(Cursor::new(&bytes[..]), &fuzz_limits(), &dec)
                .expect("open");
            assert_eq!(r.history().len(), 2, "{name}");
            let a = &r.manifest().files[0];
            assert_eq!(a.mode, Some(0o600), "{name}");
            assert!(a.meta.as_ref().is_some_and(|m| m.owner.is_some()), "{name}");
            assert!(
                a.meta
                    .as_ref()
                    .is_some_and(|m| m.xattrs.is_some() && m.win_security.is_some()),
                "{name}"
            );
            open_archive(&bytes);
            encrypted_archive(&bytes);
            extract(&bytes);
        }
    }

    /// Write the encrypted seed with master key slots: `cargo test -p
    /// lysis-fuzz -- --ignored write_master_key_seed`.
    #[test]
    #[ignore = "rewrites the checked-in seed"]
    fn write_master_key_seed() {
        let keys = vec![
            lysis::crypt::KeySpec::new(&[0x42; 48], Some(b"backup-2026")).expect("key"),
            lysis::crypt::KeySpec::new(FUZZ_MASTER_KEY, Some(b"fuzz")).expect("key"),
        ];
        let opts = lysis::archive::Options {
            encryption: Some(lysis::crypt::Encryption {
                keys,
                ..lysis::crypt::Encryption::new(vec![tiny_spec(b"other")])
            }),
            ..lysis::archive::Options::default()
        };
        let mut w =
            lysis::archive::ArchiveWriter::create(Cursor::new(Vec::new()), opts).expect("create");
        w.add_reader(
            "notes.txt",
            &mut &b"hello hello hello hello"[..],
            lysis::archive::FileMeta::default(),
        )
        .expect("add");
        let (out, _) = w.finish().expect("finish");
        let path = format!(
            "{}/seeds/encrypted/master-key.lys",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::write(path, out.into_inner()).expect("write seed");
    }

    /// The encrypted seeds open with the fuzz password and extract, so the
    /// fuzzer starts past the key epoch and the sealed manifest.
    #[test]
    fn the_encrypted_seeds_open_with_the_fuzz_password() {
        for seed in ENCRYPTED_SEEDS {
            let path = format!("{}/seeds/encrypted/{seed}.lys", env!("CARGO_MANIFEST_DIR"));
            let bytes = std::fs::read(path).expect("seed");
            let mut r = lysis::archive::ArchiveReader::open_with(
                Cursor::new(&bytes[..]),
                fuzz_limits(),
                &fuzz_decryption(),
            )
            .expect("open");
            assert!(r.is_encrypted());
            r.verify().expect("verify");
            encrypted_archive(&bytes);
        }
        // The seed's own manifest, sealed again, opens and extracts.
        let bytes = include_bytes!("../seeds/encrypted/two-files.lys");
        let r = ContainerReader::open_decrypting(
            Cursor::new(&bytes[..]),
            &fuzz_limits(),
            &fuzz_decryption(),
        )
        .expect("open");
        let plain = r.manifest().to_der().expect("manifest");
        let path = format!(
            "{}/seeds/keyed-manifests/two-files.der",
            env!("CARGO_MANIFEST_DIR")
        );
        assert_eq!(
            std::fs::read(path).expect("seed"),
            plain,
            "the keyed-manifest seed is current"
        );
        let resealed = keyed_archive(&plain);
        let mut r = lysis::archive::ArchiveReader::open_with(
            Cursor::new(&resealed[..]),
            fuzz_limits(),
            &fuzz_decryption(),
        )
        .expect("the resealed seed opens");
        r.verify().expect("and verifies");
        keyed_manifest(&plain);
    }

    fn plugin_manifest_seeds() -> [(&'static str, Vec<u8>); 3] {
        let m = lysis_testkit::manifest(
            "lysis-test-plugin",
            3,
            b"binary",
            "x86_64-unknown-linux-musl",
        );
        let main = lysis_testkit::signed_der(&m, 0);
        let mut signed = lysis_trust::asn1::SignedPluginManifest::from_der(&main).expect("decodes");
        signed.plugin_manifest.version_number = 4;
        [
            ("main-root", main),
            ("spare-root", lysis_testkit::signed_der(&m, 1)),
            ("tampered", signed.to_der().expect("encode")),
        ]
    }

    fn epoch_seeds() -> Vec<(&'static str, Vec<u8>)> {
        use lysis::crypt::{
            Aead, ContentKey, EpochContext, PasswordSpec, RecordKey, SealWriter, make_epoch,
        };
        let ctx = EpochContext {
            header: fuzz_header(),
            epoch: 0,
            aead: Aead::Aes256GcmSiv,
            hash: lysis::HashAlgorithm::Sha2_256,
        };
        let mut params = lysis::format::Argon2idParams::new([1; 32]);
        params.memory_kib = 64;
        params.iterations = 1;
        params.parallelism = 1;
        let ck = ContentKey::from_bytes([3; 32]);
        let one = make_epoch(
            &ctx,
            &ck,
            &[PasswordSpec::new(b"pw", params.clone())],
            &lysis::crypt::PasswordLimits::default(),
        )
        .expect("epoch");
        let two = make_epoch(
            &ctx,
            &ck,
            &[
                PasswordSpec::new(b"other", params.clone()),
                PasswordSpec::new(b"pw", params.clone()),
            ],
            &lysis::crypt::PasswordLimits::default(),
        )
        .expect("epoch");
        let key = RecordKey::from_parts([7; 32], [9; 7]);
        let mut sealed = Vec::new();
        let mut w =
            SealWriter::new(&mut sealed, Aead::Aes256GcmSiv, &key, b"aad", 4096).expect("w");
        std::io::Write::write_all(&mut w, &[0x5a; 5000]).expect("seal");
        w.finish().expect("finish");
        let keyed = lysis::crypt::make_epoch_with(
            &ctx,
            &ck,
            &[PasswordSpec::new(b"other", params)],
            &[
                lysis::crypt::KeySpec::new(&[0x42; 64], Some(b"backup")).expect("key"),
                lysis::crypt::KeySpec::new(FUZZ_MASTER_KEY, None).expect("key"),
            ],
            &lysis::crypt::PasswordLimits::default(),
        )
        .expect("epoch");
        vec![
            ("one-slot", one.to_der().expect("der")),
            ("two-slots", two.to_der().expect("der")),
            ("key-slots", keyed.to_der().expect("der")),
            ("sealed-5000", sealed),
        ]
    }

    /// Writes the epoch seeds: run with `--ignored`. The salts are random,
    /// so each run gives other octets.
    #[test]
    #[ignore = "writes the seeds"]
    fn write_epoch_seeds() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/epochs");
        std::fs::create_dir_all(&dir).expect("dir");
        for (name, der) in epoch_seeds() {
            std::fs::write(dir.join(name), der).expect("write");
        }
    }

    /// The epoch seeds open with "pw" within the fuzz limits, and the sealed
    /// one opens under the target's key.
    #[test]
    fn the_epoch_seeds_open() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/epochs");
        let key = lysis::crypt::KeySpec::new(FUZZ_MASTER_KEY, None).expect("key");
        for name in ["one-slot", "two-slots", "key-slots"] {
            let der = std::fs::read(dir.join(name)).expect("seed");
            let e = KeyEpoch::from_der(&der).expect("an epoch");
            let opened = lysis::crypt::open_epoch_keyed(
                fuzz_header(),
                &e,
                (&[b"pw"], std::slice::from_ref(&key)),
                None,
                &mut lysis::crypt::PasswordBudget::new(password_limits()),
            );
            assert!(matches!(opened, Ok(Some(_))), "{name}: {opened:?}");
            password_slots(&der);
        }
        password_slots(&std::fs::read(dir.join("sealed-5000")).expect("seed"));
    }

    /// Writes the plugin manifest seeds: run with `--ignored` after the test
    /// kit changes what a signed manifest holds.
    #[test]
    #[ignore = "writes the seeds"]
    fn write_plugin_manifest_seeds() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/plugin-manifests");
        for (name, der) in plugin_manifest_seeds() {
            std::fs::write(dir.join(name), der).expect("write");
        }
    }

    /// The plugin manifest seeds are the test kit's: two accepted, with
    /// timestamps and CRLs, and one refused after its signature.
    #[test]
    fn the_plugin_manifest_seeds_are_current() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/plugin-manifests");
        let store = lysis_testkit::store();
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(lysis_testkit::NOW);
        for (name, want) in plugin_manifest_seeds() {
            let got = std::fs::read(dir.join(name)).expect("seed");
            let accepted = lysis_trust::accept(
                &got,
                &store,
                &lysis_trust::TrustPolicy::default(),
                &lysis_trust::TrustLimits::default(),
                now,
            );
            assert_eq!(accepted.is_ok(), name != "tampered", "{name}: {accepted:?}");
            assert_eq!(got.len(), want.len(), "{name} is stale");
            plugin_manifest(&got);
        }
    }

    /// The plugin protocol seeds reach past the hellos: the host session is
    /// answered in full, and the plugin's output is read to its end.
    #[test]
    fn the_plugin_seeds_reach_the_requests() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/plugin");
        let session = std::fs::read(dir.join("host-session")).expect("seed");
        let mut out = Vec::new();
        lysis_plugin::serve::serve(&mut &session[..], &mut out, &mut Echo).expect("serve");
        // The hello, then takes, memory, a forward's start, chunk and end,
        // and an inverse's start, chunk and end.
        let mut rest = &out[..];
        let mut n = 0;
        while !rest.is_empty() {
            lysis_plugin::frame::read_message(&mut rest).expect("message");
            n += 1;
        }
        assert_eq!(n, 9);
        let exact = std::fs::read(dir.join("output-exact")).expect("seed");
        let got = lysis_plugin::host::read_output(&mut &exact[1..], 16, true).expect("output");
        assert_eq!(got, [7u8; 16]);
        for f in ["host-session", "output-exact", "plugin-answers"] {
            plugin_messages(&std::fs::read(dir.join(f)).expect("seed"));
        }
    }

    /// The plugin-step seeds reach the table: each builds a sound chain
    /// whose table counts across its manifests, so the fuzzer starts from
    /// inputs past the digest and chain checks.
    #[test]
    fn the_plugin_step_seeds_reach_the_table() {
        let bytes = include_bytes!("../seeds/archives/plugins.lys");
        let mut r = ContainerReader::open(Cursor::new(&bytes[..])).expect("open");
        r.check_chain().expect("chain");
        assert_eq!(r.transforms().expect("table").len(), 3);
        open_archive(bytes);
        extract(bytes);

        let chain = chain_archive(include_bytes!("../seeds/chains/plugins")).expect("long enough");
        let mut r = ContainerReader::open(Cursor::new(&chain[..])).expect("open");
        r.check_chain().expect("chain");
        assert_eq!(r.transforms().expect("table").len(), 3);
        sealed_chain(include_bytes!("../seeds/chains/plugins"));
        let mixed = chain_archive(include_bytes!("../seeds/chains/mixed")).expect("long enough");
        let mut r = ContainerReader::open(Cursor::new(&mixed[..])).expect("open");
        assert_eq!(r.check_chain().expect("chain").len(), 3);
        for seed in ["appended", "mixed", "plugins"] {
            let path = format!("{}/seeds/archives/{seed}.lys", env!("CARGO_MANIFEST_DIR"));
            let bytes = std::fs::read(path).expect("seed");
            let mut r = ContainerReader::open(Cursor::new(&bytes[..])).expect("open");
            r.check_chain()
                .expect("each append names the manifest before it");
        }

        let rich = include_bytes!("../seeds/archives/rich.lys");
        let mut r = ContainerReader::open(Cursor::new(&rich[..])).expect("open");
        assert_eq!(r.transforms().expect("table").len(), 1);
        sealed_manifest(include_bytes!(
            "../seeds/manifests/rich-value3-Manifest.der"
        ));
        for seed in [&bytes[..], &rich[..]] {
            der_records(seed);
        }
    }
}
