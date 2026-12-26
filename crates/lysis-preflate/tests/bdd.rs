//! BDD acceptance tests for the preflate prep step. Feature files live in
//! `tests/features/`. Run with `cargo test -p lysis-preflate --test bdd`.
//!
//! The scenarios make their gzip, ZIP and PNG files themselves, with
//! `flate2`, so every octet of them is known.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime};

use cucumber::{World, given, then, when};
use der::asn1::OctetString;
use der::{Decode, Encode};
use flate2::Compression;
use flate2::write::{DeflateEncoder, ZlibEncoder};
use lysis_plugin::host::{Plugin, PluginLimits};
use lysis_plugin::proto::Forwarded;
use lysis_plugin::serve::Transform;
use lysis_plugin::set::{EXE_SUFFIX, InstalledPlugin, PLATFORM, PluginSet, Trust};
use lysis_preflate::format::{Header, Params, Segment};
use lysis_preflate::{FORMAT, MAX_EXPANSION, PLUGIN_ID, PREP, Preflate};
use lysis_trust::asn1::TransformOffer;

#[derive(Debug, Default, World)]
struct PrepWorld {
    /// The file to prep.
    file: Vec<u8>,
    /// Every deflate stream's inflated text in it, in file order.
    texts: Vec<Vec<u8>>,
    limit: Option<u64>,
    /// What the plugin answered: the params and the prepped stream, or
    /// `None` when it declined.
    prepped: Option<Option<(Vec<u8>, Vec<u8>)>>,
    /// The size to ask undoing for, when a scenario changes it.
    output_size: Option<u64>,
    folder: Option<tempfile::TempDir>,
    installed: Option<InstalledPlugin>,
}

impl PrepWorld {
    fn prepped(&self) -> &(Vec<u8>, Vec<u8>) {
        self.prepped
            .as_ref()
            .expect("prepped")
            .as_ref()
            .expect("not declined")
    }

    fn undo(&self) -> Result<Vec<u8>, String> {
        let (params, data) = self.prepped();
        let size = self.output_size.unwrap_or(self.file.len() as u64);
        Preflate.inverse(&PREP, FORMAT, params, data.clone(), size)
    }
}

/// Text that compresses like text: words from a small list, picked by a
/// fixed pseudo-random sequence.
fn text(len: usize, seed: u32) -> Vec<u8> {
    const WORDS: [&str; 16] = [
        "the ", "quick ", "brown ", "fox ", "jumps ", "over ", "lazy ", "dog ", "archive ",
        "stream ", "lysis ", "deflate ", "plugin ", "file ", "octet ", "\n",
    ];
    let mut s = seed;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        s = s.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        out.extend_from_slice(WORDS[(s >> 16) as usize % WORDS.len()].as_bytes());
    }
    out.truncate(len);
    out
}

fn deflate(data: &[u8], level: u32) -> Vec<u8> {
    let mut e = DeflateEncoder::new(Vec::new(), Compression::new(level));
    e.write_all(data).expect("deflate");
    e.finish().expect("deflate")
}

fn zlib(data: &[u8], level: u32) -> Vec<u8> {
    let mut e = ZlibEncoder::new(Vec::new(), Compression::new(level));
    e.write_all(data).expect("zlib");
    e.finish().expect("zlib")
}

fn crc(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// A gzip member of `data`: the given header flags and fields, the
/// deflate stream, and the trailer.
fn gzip_member(data: &[u8], level: u32, every_field: bool) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8];
    if every_field {
        // FTEXT, FHCRC, FEXTRA, FNAME, FCOMMENT.
        out.push(0x1f);
        out.extend_from_slice(&[1, 2, 3, 4, 0, 3]);
        out.extend_from_slice(&5u16.to_le_bytes());
        out.extend_from_slice(b"ab\x02\x00x");
        out.extend_from_slice(b"name.txt\0");
        out.extend_from_slice(b"a comment\0");
        let hcrc = crc(&out) as u16;
        out.extend_from_slice(&hcrc.to_le_bytes());
    } else {
        out.push(0);
        out.extend_from_slice(&[0, 0, 0, 0, 0, 3]);
    }
    out.extend_from_slice(&deflate(data, level));
    out.extend_from_slice(&crc(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[given(expr = "a gzip file of {int} octets of text compressed at level {int}")]
fn gzip_level(w: &mut PrepWorld, len: usize, level: u32) {
    let t = text(len, 1);
    w.file = gzip_member(&t, level, false);
    w.texts = vec![t];
}

#[given(expr = "a gzip file of {int} random letters compressed at level {int}")]
fn gzip_letters(w: &mut PrepWorld, len: usize, level: u32) {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = 7u64;
    let t: Vec<u8> = (0..len)
        .map(|_| {
            s = s
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            LETTERS[(s >> 58) as usize]
        })
        .collect();
    w.file = gzip_member(&t, level, false);
    w.texts = vec![t];
}

#[given(expr = "a gzip file of {int} octets of text with every optional header field")]
fn gzip_fields(w: &mut PrepWorld, len: usize) {
    let t = text(len, 2);
    w.file = gzip_member(&t, 6, true);
    w.texts = vec![t];
}

#[given(expr = "a gzip file of two members of {int} octets of text each")]
fn gzip_two(w: &mut PrepWorld, len: usize) {
    let (a, b) = (text(len, 3), text(len, 4));
    w.file = gzip_member(&a, 6, false);
    w.file.extend_from_slice(&gzip_member(&b, 9, true));
    w.texts = vec![a, b];
}

#[given(expr = "a gzip file of {int} octets of text followed by {string}")]
fn gzip_trailing(w: &mut PrepWorld, len: usize, junk: String) {
    let t = text(len, 5);
    w.file = gzip_member(&t, 6, false);
    w.file.extend_from_slice(junk.as_bytes());
    w.texts = vec![t];
}

#[given(expr = "a gzip file of {int} octets of text cut short by {int} octets")]
fn gzip_cut(w: &mut PrepWorld, len: usize, cut: usize) {
    let t = text(len, 6);
    w.file = gzip_member(&t, 6, false);
    w.file.truncate(w.file.len() - cut);
}

#[given(expr = "a file holding {string}")]
fn plain_file(w: &mut PrepWorld, s: String) {
    w.file = s.into_bytes();
}

/// One ZIP entry as the scenarios make it.
struct Entry {
    name: String,
    /// Stored (0) or deflated (8).
    method: u16,
    encrypted: bool,
    descriptor: bool,
    data: Vec<u8>,
}

/// A ZIP of `entries`: local headers and data, then the central
/// directory and its end record.
fn zip(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for e in entries {
        let offset = out.len() as u32;
        let stored = match (e.encrypted, e.method) {
            // Not real encryption: the plugin only has to leave it alone.
            (true, _) => text(e.data.len() / 2, 99)
                .iter()
                .map(|b| b ^ 0xa5)
                .collect(),
            (false, 8) => deflate(&e.data, 6),
            (false, _) => e.data.clone(),
        };
        let flags: u16 = u16::from(e.encrypted) | if e.descriptor { 8 } else { 0 };
        let (c, cs, us) = (crc(&e.data), stored.len() as u32, e.data.len() as u32);
        let mut local = Vec::new();
        local.extend_from_slice(b"PK\x03\x04");
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&flags.to_le_bytes());
        local.extend_from_slice(&e.method.to_le_bytes());
        local.extend_from_slice(&[0, 0, 0x21, 0]);
        if e.descriptor {
            local.extend_from_slice(&[0; 12]);
        } else {
            local.extend_from_slice(&c.to_le_bytes());
            local.extend_from_slice(&cs.to_le_bytes());
            local.extend_from_slice(&us.to_le_bytes());
        }
        local.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(e.name.as_bytes());
        out.extend_from_slice(&local);
        out.extend_from_slice(&stored);
        if e.descriptor {
            out.extend_from_slice(b"PK\x07\x08");
            out.extend_from_slice(&c.to_le_bytes());
            out.extend_from_slice(&cs.to_le_bytes());
            out.extend_from_slice(&us.to_le_bytes());
        }
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&e.method.to_le_bytes());
        central.extend_from_slice(&[0, 0, 0x21, 0]);
        central.extend_from_slice(&c.to_le_bytes());
        central.extend_from_slice(&cs.to_le_bytes());
        central.extend_from_slice(&us.to_le_bytes());
        central.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(e.name.as_bytes());
    }
    let at = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0; 4]);
    let n = entries.len() as u16;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn deflated(n: usize, len: usize, descriptor: bool) -> Vec<Entry> {
    (0..n)
        .map(|i| Entry {
            name: format!("d{i}.txt"),
            method: 8,
            encrypted: false,
            descriptor,
            data: text(len, 10 + i as u32),
        })
        .collect()
}

fn set_zip(w: &mut PrepWorld, entries: &[Entry]) {
    w.file = zip(entries);
    w.texts = entries
        .iter()
        .filter(|e| e.method == 8 && !e.encrypted)
        .map(|e| e.data.clone())
        .collect();
}

#[given(expr = "a ZIP holding a stored entry and {int} deflated entries of {int} octets of text")]
fn zip_stored(w: &mut PrepWorld, n: usize, len: usize) {
    let mut entries = vec![Entry {
        name: "stored.txt".into(),
        method: 0,
        encrypted: false,
        descriptor: false,
        data: text(1000, 7),
    }];
    entries.extend(deflated(n, len, false));
    set_zip(w, &entries);
}

#[given(
    expr = "a ZIP holding {int} deflated entries of {int} octets of text with data descriptors"
)]
fn zip_descriptors(w: &mut PrepWorld, n: usize, len: usize) {
    set_zip(w, &deflated(n, len, true));
}

#[given(expr = "a ZIP holding an encrypted entry and {int} deflated entry of {int} octets of text")]
fn zip_encrypted(w: &mut PrepWorld, n: usize, len: usize) {
    let mut entries = vec![Entry {
        name: "secret.txt".into(),
        method: 8,
        encrypted: true,
        descriptor: false,
        data: text(4000, 8),
    }];
    entries.extend(deflated(n, len, false));
    set_zip(w, &entries);
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let mut c = kind.to_vec();
    c.extend_from_slice(data);
    out.extend_from_slice(&c);
    out.extend_from_slice(&crc(&c).to_be_bytes());
}

#[given(expr = "a PNG of {int} by {int} pixels with its image data in chunks of {int} octets")]
fn png(w: &mut PrepWorld, width: u32, height: u32, chunk: usize) {
    let mut raw = Vec::new();
    for y in 0..height {
        raw.push(0);
        for x in 0..width {
            raw.extend_from_slice(&[x as u8, y as u8, (x ^ y) as u8]);
        }
    }
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut out, b"IHDR", &ihdr);
    png_chunk(&mut out, b"tEXt", b"Comment\0made by a test");
    let z = zlib(&raw, 6);
    for c in z.chunks(chunk) {
        png_chunk(&mut out, b"IDAT", c);
    }
    png_chunk(&mut out, b"IEND", &[]);
    w.file = out;
    w.texts = vec![raw];
}

#[given(expr = "an output limit of {int} octets")]
fn output_limit(w: &mut PrepWorld, n: u64) {
    w.limit = Some(n);
}

#[when("the file is prepped")]
fn prep(w: &mut PrepWorld) {
    let limit = w.limit.unwrap_or(1 << 30);
    let got = Preflate
        .forward(&PREP, w.file.clone(), limit)
        .expect("forward");
    w.prepped = Some(match got {
        Forwarded::Output { params, data } => {
            assert!(data.len() as u64 <= limit, "past the output limit");
            Some((params, data))
        }
        Forwarded::Declined => None,
    });
}

#[then("the plugin declines it")]
fn declined(w: &mut PrepWorld) {
    assert_eq!(w.prepped, Some(None));
}

/// The prepped stream after its DER header.
fn body(prepped: &[u8]) -> &[u8] {
    let (_, rest) = Header::from_der_partial(prepped).expect("header");
    rest
}

fn holds(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[then("the prepped stream holds the inflated text")]
fn holds_text(w: &mut PrepWorld) {
    let b = body(&w.prepped().1);
    for t in &w.texts {
        assert!(holds(b, t), "the inflated text isn't in the prepped stream");
    }
}

fn deflate_parts(prepped: &[u8]) -> usize {
    let (h, _) = Header::from_der_partial(prepped).expect("header");
    h.deflate_parts()
}

#[then(expr = "the prepped stream has {int} deflate part(s)")]
fn parts(w: &mut PrepWorld, n: usize) {
    assert_eq!(deflate_parts(&w.prepped().1), n);
    holds_text(w);
}

#[then("undoing it gives the original file")]
fn undone(w: &mut PrepWorld) {
    let got = w.undo().expect("undo");
    assert!(got == w.file, "undoing didn't give the original file");
}

#[then(expr = "undoing it fails, saying {string}")]
fn undo_fails(w: &mut PrepWorld, why: String) {
    let e = w.undo().expect_err("undoing a damaged stream succeeded");
    assert!(e.contains(&why), "{e}");
}

#[then("undoing it needs at least the prepped and original sizes together")]
fn memory(w: &mut PrepWorld) {
    let (params, data) = w.prepped();
    let need = Preflate.memory(&PREP, FORMAT, params).expect("memory");
    assert!(need >= (data.len() + w.file.len()) as u64, "{need}");
}

#[then(expr = "asking how much memory undoing params {string} needs fails")]
fn memory_fails(_w: &mut PrepWorld, params: String) {
    assert!(Preflate.memory(&PREP, FORMAT, params.as_bytes()).is_err());
}

/// The params with their prepped size made `data`'s, so a damaged stream
/// reaches the check its scenario names.
fn refit(params: &[u8], data: &[u8]) -> Vec<u8> {
    let mut p = Params::from_der(params).expect("params");
    p.prepped_size = data.len() as u64;
    p.to_der().expect("der")
}

/// Change the prepped stream's header with `f` and encode it again.
fn edit_header(w: &mut PrepWorld, f: impl FnOnce(&mut Header)) {
    let (params, data) = w.prepped().clone();
    let (mut h, rest) = Header::from_der_partial(&data).expect("header");
    f(&mut h);
    let mut out = h.to_der().expect("der");
    out.extend_from_slice(rest);
    w.prepped = Some(Some((refit(&params, &out), out)));
}

fn first_deflate(h: &mut Header) -> &mut lysis_preflate::format::Deflate {
    h.segments
        .iter_mut()
        .find_map(|s| match s {
            Segment::Deflate(d) => Some(d),
            _ => None,
        })
        .expect("a deflate part")
}

#[when(expr = "the prepped stream is damaged by {}")]
fn damage(w: &mut PrepWorld, how: String) {
    let (params, mut data) = w.prepped().clone();
    match how.as_str() {
        "cutting its header short" => {
            let header = data.len() - body(&data).len();
            data.truncate(header - 1);
        }
        "cutting its body short" => {
            data.pop();
        }
        "adding an octet to its body" => data.push(0),
        "changing a part's text length" => {
            return edit_header(w, |h| first_deflate(h).text_length -= 1);
        }
        "changing its corrections" => {
            return edit_header(w, |h| {
                let d = first_deflate(h);
                let mut c = d.corrections.as_bytes().to_vec();
                let mid = c.len() / 2;
                c[mid] ^= 0x10;
                d.corrections = OctetString::new(c).expect("octets");
            });
        }
        "changing its format version" => return edit_header(w, |h| h.version = 2),
        "changing the original size" => {
            w.output_size = Some(w.file.len() as u64 + 1);
            return;
        }
        "changing the params" => {
            let mut p = Params::from_der(&params).expect("params");
            p.largest_text -= 1;
            w.prepped = Some(Some((p.to_der().expect("der"), data)));
            return;
        }
        "changing its part count" => {
            let mut p = Params::from_der(&params).expect("params");
            p.parts += 1;
            w.prepped = Some(Some((p.to_der().expect("der"), data)));
            return;
        }
        "changing its prepped size" => {
            let mut p = Params::from_der(&params).expect("params");
            p.prepped_size += 1;
            w.prepped = Some(Some((p.to_der().expect("der"), data)));
            return;
        }
        _ => panic!("unknown damage {how}"),
    }
    w.prepped = Some(Some((refit(&params, &data), data)));
}

#[then(expr = "the plugin's impl starts with {string}")]
fn impl_name(_w: &mut PrepWorld, prefix: String) {
    let (name, _) = Preflate.hello();
    assert!(name.starts_with(&prefix), "{name}");
}

#[then(expr = "the plugin's impl names {string}")]
fn impl_names(_w: &mut PrepWorld, what: String) {
    let (name, _) = Preflate.hello();
    assert!(name.contains(&what), "{name}");
    assert!(name.len() <= 128 && name.is_ascii());
}

#[then(
    expr = "the plugin offers the preflate prep step writing format {int} and reading format {int}"
)]
fn offers(_w: &mut PrepWorld, writes: u64, reads: u64) {
    let (_, offers) = Preflate.hello();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].id, PREP);
    assert_eq!(offers[0].writes, writes);
    assert_eq!(offers[0].reads, vec![reads]);
}

#[then(expr = "the preflate prep step's expansion bound is {int}")]
fn expansion(_w: &mut PrepWorld, n: u64) {
    let (_, offers) = Preflate.hello();
    assert_eq!(offers[0].max_expansion, Some(n));
    assert_eq!(MAX_EXPANSION, n);
}

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).expect("hex"))
        .collect()
}

#[then(expr = "the plugin takes a stream named {string} starting with {}")]
fn takes(_w: &mut PrepWorld, name: String, head: String) {
    assert!(Preflate.takes(&PREP, &name, &hex(&head)));
}

#[then(expr = "the plugin doesn't take a stream named {string} starting with {}")]
fn not_takes(_w: &mut PrepWorld, name: String, head: String) {
    assert!(!Preflate.takes(&PREP, &name, &hex(&head)));
}

// Through the host.

const NAME: &str = "lysis-preflate";

fn trust() -> Trust {
    Trust {
        store: lysis_testkit::store(),
        ..Trust::default()
    }
}

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(lysis_testkit::NOW)
}

fn limits() -> PluginLimits {
    PluginLimits {
        // The sandbox wherever Lysis has one.
        sandbox: cfg!(any(target_os = "linux", windows)),
        ..PluginLimits::default()
    }
}

#[given("lysis-preflate installed and signed with the test roots")]
fn install(w: &mut PrepWorld) {
    let dir = tempfile::tempdir().expect("temp dir");
    lysis_testkit::install(
        dir.path(),
        NAME,
        Path::new(env!("CARGO_BIN_EXE_lysis-preflate")),
        PLATFORM,
        EXE_SUFFIX,
        |m| {
            m.plugin_id = PLUGIN_ID;
            m.transforms = vec![TransformOffer {
                id: PREP,
                writes: FORMAT,
                max_expansion: Some(MAX_EXPANSION),
                reads: vec![FORMAT],
            }];
            lysis_testkit::signed_der_wide(m, &PLUGIN_ID.to_string())
        },
    );
    let set = PluginSet::scan(dir.path(), &trust(), now()).expect("scan");
    assert!(set.refusals().is_empty(), "{:?}", set.refusals());
    w.installed = Some(set.plugins()[0].clone());
    w.folder = Some(dir);
}

#[when("the host preps the file through the installed plugin")]
fn host_prep(w: &mut PrepWorld) {
    let mut p =
        Plugin::start(w.installed.as_ref().expect("installed"), &[], limits()).expect("start");
    let got = p.forward(&PREP, &w.file, 1 << 30).expect("forward");
    p.finish().expect("finish");
    w.prepped = Some(match got {
        Forwarded::Output { params, data } => Some((params, data)),
        Forwarded::Declined => None,
    });
}

#[then("the host's prepped stream holds the inflated text")]
fn host_holds(w: &mut PrepWorld) {
    holds_text(w);
}

#[then(
    "undoing it through the installed plugin with only the memory it asks for gives the original file"
)]
fn host_undo_in_its_memory(w: &mut PrepWorld) {
    let (params, data) = w.prepped().clone();
    let need = Preflate.memory(&PREP, FORMAT, &params).expect("memory");
    let limits = PluginLimits {
        max_memory: need,
        ..limits()
    };
    let mut p =
        Plugin::start(w.installed.as_ref().expect("installed"), &[], limits).expect("start");
    let got = p
        .inverse(&PREP, FORMAT, &params, &data, w.file.len() as u64)
        .expect("inverse within the memory it asked for");
    p.finish().expect("finish");
    assert!(
        got == w.file,
        "undoing through the host didn't give the file"
    );
}

#[then("undoing it through the installed plugin gives the original file")]
fn host_undo(w: &mut PrepWorld) {
    let (params, data) = w.prepped().clone();
    let mut p =
        Plugin::start(w.installed.as_ref().expect("installed"), &[], limits()).expect("start");
    let need = p.memory(&PREP, FORMAT, &params).expect("memory");
    assert!(need <= limits().max_memory, "{need}");
    let got = p
        .inverse(&PREP, FORMAT, &params, &data, w.file.len() as u64)
        .expect("inverse");
    p.finish().expect("finish");
    assert!(
        got == w.file,
        "undoing through the host didn't give the file"
    );
}

#[tokio::main]
async fn main() {
    PrepWorld::cucumber()
        .fail_on_skipped()
        .run_and_exit("tests/features")
        .await;
}
