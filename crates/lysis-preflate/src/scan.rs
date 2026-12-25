//! Finding the deflate streams in a gzip, ZIP or PNG file by reading the
//! format's own structure, never by looking for a stream's first octets in
//! the middle of the file; and, through [`crate::pdf`], a PDF's FlateDecode
//! streams.
//!
//! Whatever the parsing finds, every octet of the file ends up in a part, in
//! order, and every deflate part is one preflate rebuilds exactly; so a file
//! the parser misreads still round-trips, only with less of it prepped.

use std::ops::Range;

use crate::stream::{Stream, take_apart};

/// A part of the file, as the prepped stream will record it.
#[derive(Debug)]
pub enum Part {
    /// These octets of the file, kept as they are.
    Raw(Range<usize>),
    /// The deflate stream at these octets.
    Deflate(Range<usize>, Stream),
    /// A run of PNG IDAT chunks.
    Idat(Idat),
}

/// A run of PNG IDAT chunks whose joined data holds a zlib stream.
#[derive(Debug)]
pub struct Idat {
    /// Each chunk's data length and CRC.
    pub chunks: Vec<(u32, [u8; 4])>,
    /// The joined data's parts.
    pub inner: Vec<InnerPart>,
}

/// A part of a PNG's joined image data.
#[derive(Debug)]
pub enum InnerPart {
    /// Octets kept as they are.
    Raw(Vec<u8>),
    /// A deflate stream, its octets in the joined data.
    Deflate(Vec<u8>, Stream),
}

/// What kind of file a stream is, by its first octets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// gzip.
    Gzip,
    /// ZIP, and formats built on it (docx, jar, apk, …).
    Zip,
    /// PNG.
    Png,
    /// PDF, which only the PDF step takes.
    Pdf,
}

const GZIP: &[u8] = &[0x1f, 0x8b, 8];
const ZIP_LOCAL: &[u8] = b"PK\x03\x04";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

/// The kind of file that starts with `head`, if it's one the plugin reads.
#[must_use]
pub fn kind(head: &[u8]) -> Option<Kind> {
    if head.starts_with(GZIP) {
        Some(Kind::Gzip)
    } else if head.starts_with(ZIP_LOCAL) {
        Some(Kind::Zip)
    } else if head.starts_with(PNG) {
        Some(Kind::Png)
    } else if crate::pdf::is_pdf(head) {
        Some(Kind::Pdf)
    } else {
        None
    }
}

/// How many times a file's length preflate may read, all told, while the
/// file's streams are looked for. A stream that ends costs its own length;
/// one that doesn't may cost the rest of the file, and a crafted file could
/// otherwise make that quadratic.
const LOOK_FACTOR: usize = 4;

/// How much inflated text the parts found so far may still add, and how
/// much more preflate may read.
#[derive(Debug)]
pub struct Budget {
    left: usize,
    look: usize,
}

impl Budget {
    /// A budget of `octets` of text.
    #[must_use]
    pub const fn new(octets: usize) -> Self {
        Self {
            left: octets,
            look: usize::MAX,
        }
    }

    /// The deflate stream at the start of `data`, within what's left.
    pub(crate) fn take(&mut self, data: &[u8]) -> Option<Stream> {
        if data.len() > self.look {
            self.look = 0;
            return None;
        }
        let got = take_apart(data, self.left);
        self.look -= got.as_ref().map_or(data.len(), |s| s.compressed_len);
        // preflate checks its limit block by block, so a stream may come
        // back a little past it.
        let s = got?;
        self.left = self.left.checked_sub(s.text.len())?;
        Some(s)
    }
}

/// The parts of `file`, a `kind` file.
#[must_use]
pub fn parts(file: &[u8], kind: Kind, budget: &mut Budget) -> Vec<Part> {
    budget.look = budget.look.min(file.len().saturating_mul(LOOK_FACTOR));
    let mut out = Parts::default();
    match kind {
        Kind::Gzip => gzip(file, budget, &mut out),
        Kind::Zip => zip(file, budget, &mut out),
        Kind::Png => png(file, budget, &mut out),
        Kind::Pdf => crate::pdf::pdf(file, budget, &mut out),
    }
    out.finish(file.len())
}

/// Parts as they're found: kept octets accumulate until the next stream.
#[derive(Debug, Default)]
pub(crate) struct Parts {
    parts: Vec<Part>,
    /// Where the kept octets not yet in a part start.
    kept: usize,
}

impl Parts {
    /// Keep everything up to `at`, then add `p`, which ends at `end`.
    pub(crate) fn add(&mut self, at: usize, p: Part, end: usize) {
        if at > self.kept {
            self.parts.push(Part::Raw(self.kept..at));
        }
        self.parts.push(p);
        self.kept = end;
    }

    pub(crate) fn finish(mut self, len: usize) -> Vec<Part> {
        if len > self.kept {
            self.parts.push(Part::Raw(self.kept..len));
        }
        self.parts
    }
}

fn le16(d: &[u8], at: usize) -> Option<usize> {
    let b = d.get(at..at + 2)?;
    Some(usize::from(u16::from_le_bytes([b[0], b[1]])))
}

fn le32(d: &[u8], at: usize) -> Option<u32> {
    let b = d.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn be32(d: &[u8], at: usize) -> Option<u32> {
    let b = d.get(at..at + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// The length of the gzip member header at the start of `d`.
fn gzip_header(d: &[u8]) -> Option<usize> {
    const FHCRC: u8 = 2;
    const FEXTRA: u8 = 4;
    const FNAME: u8 = 8;
    const FCOMMENT: u8 = 16;
    const RESERVED: u8 = 0xe0;
    if !d.starts_with(GZIP) {
        return None;
    }
    let flags = *d.get(3)?;
    if flags & RESERVED != 0 {
        return None;
    }
    let mut at = 10;
    if flags & FEXTRA != 0 {
        at += 2 + le16(d, at)?;
    }
    for f in [FNAME, FCOMMENT] {
        if flags & f != 0 {
            at += 1 + d.get(at..)?.iter().position(|&b| b == 0)?;
        }
    }
    if flags & FHCRC != 0 {
        at += 2;
    }
    (at <= d.len()).then_some(at)
}

/// Every gzip member in turn, until something isn't one.
fn gzip(file: &[u8], budget: &mut Budget, out: &mut Parts) {
    const TRAILER: usize = 8;
    let mut at = 0;
    while let Some(h) = gzip_header(&file[at..]) {
        let start = at + h;
        let Some(s) = budget.take(&file[start..]) else {
            break;
        };
        let end = start + s.compressed_len;
        out.add(start, Part::Deflate(start..end, s), end);
        at = (end + TRAILER).min(file.len());
    }
}

/// Every ZIP local file entry in turn, from the start of the file, until
/// one's length can't be known.
fn zip(file: &[u8], budget: &mut Budget, out: &mut Parts) {
    const HEADER: usize = 30;
    const ENCRYPTED: usize = 1;
    const DESCRIPTOR: usize = 8;
    const DEFLATE: usize = 8;
    const UNKNOWN: u32 = u32::MAX;
    let mut at = 0;
    while file[at..].starts_with(ZIP_LOCAL) {
        let (Some(flags), Some(method), Some(size), Some(name), Some(extra)) = (
            le16(file, at + 6),
            le16(file, at + 8),
            le32(file, at + 18),
            le16(file, at + 26),
            le16(file, at + 28),
        ) else {
            return;
        };
        let Some(data) = (at + HEADER).checked_add(name + extra) else {
            return;
        };
        if data > file.len() {
            return;
        }
        // The stream ends within the entry's size, when the header gives it.
        let known = flags & DESCRIPTOR == 0 && size != UNKNOWN;
        let stream = if known {
            &file[data..file.len().min(data.saturating_add(size as usize))]
        } else {
            &file[data..]
        };
        if method == DEFLATE
            && flags & ENCRYPTED == 0
            && let Some(s) = budget.take(stream)
        {
            let end = data + s.compressed_len;
            out.add(data, Part::Deflate(data..end, s), end);
            // A data descriptor, of whichever of its shapes, may follow.
            match [0, 12, 16, 20, 24]
                .into_iter()
                .map(|skip| end + skip)
                .find(|&n| file.get(n..).is_some_and(|r| r.starts_with(ZIP_LOCAL)))
            {
                Some(next) => {
                    at = next;
                    continue;
                }
                None => return,
            }
        }
        if !known {
            return;
        }
        match data.checked_add(size as usize) {
            Some(next) if next <= file.len() => at = next,
            _ => return,
        }
    }
}

/// The parts of a zlib stream: its two-octet header kept, the deflate
/// stream after it, and its checksum and whatever follows kept. `None`
/// when it isn't a zlib deflate stream preflate rebuilds.
fn zlib(data: &[u8], budget: &mut Budget) -> Option<Vec<InnerPart>> {
    const DEFLATE: u8 = 8;
    const PRESET_DICTIONARY: u8 = 0x20;
    let (&cmf, &flg) = (data.first()?, data.get(1)?);
    if cmf & 0x0f != DEFLATE
        || flg & PRESET_DICTIONARY != 0
        || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0
    {
        return None;
    }
    let s = budget.take(&data[2..])?;
    let end = 2 + s.compressed_len;
    let mut inner = vec![
        InnerPart::Raw(data[..2].to_vec()),
        InnerPart::Deflate(data[2..end].to_vec(), s),
    ];
    if end < data.len() {
        inner.push(InnerPart::Raw(data[end..].to_vec()));
    }
    Some(inner)
}

/// Each run of IDAT chunks, until a chunk is cut short.
fn png(file: &[u8], budget: &mut Budget, out: &mut Parts) {
    const FRAMING: usize = 12;
    let chunk = |at: usize| -> Option<(usize, &[u8])> {
        let len = be32(file, at)? as usize;
        let kind = file.get(at + 4..at + 8)?;
        (at.checked_add(FRAMING)?.checked_add(len)? <= file.len()).then_some((len, kind))
    };
    let mut at = PNG.len();
    while let Some((len, kind)) = chunk(at) {
        if kind != b"IDAT" {
            at += FRAMING + len;
            continue;
        }
        let start = at;
        let mut chunks = Vec::new();
        let mut data = Vec::new();
        while let Some((len, b"IDAT")) = chunk(at) {
            data.extend_from_slice(&file[at + 8..at + 8 + len]);
            let c = &file[at + 8 + len..at + FRAMING + len];
            chunks.push((len as u32, [c[0], c[1], c[2], c[3]]));
            at += FRAMING + len;
        }
        if let Some(inner) = zlib(&data, budget) {
            out.add(start, Part::Idat(Idat { chunks, inner }), at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(kind(b"\x1f\x8b\x08"), Some(Kind::Gzip));
        assert_eq!(kind(b"PK\x03\x04"), Some(Kind::Zip));
        assert_eq!(kind(PNG), Some(Kind::Png));
        assert_eq!(kind(b"\x1f\x8b"), None);
        assert_eq!(kind(b"%PDF-1.7"), Some(Kind::Pdf));
    }

    #[test]
    fn gzip_headers() {
        let mut h = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        assert_eq!(gzip_header(&h), Some(10));
        h[3] = 0x20;
        assert_eq!(gzip_header(&h), None, "a reserved flag");
        h[3] = 8;
        assert_eq!(gzip_header(&h), None, "a name with no end");
        h.push(0);
        assert_eq!(gzip_header(&h), Some(11));
        h[3] = 4;
        assert_eq!(gzip_header(&h), None, "an extra field cut short");
        h[3] = 2;
        assert_eq!(gzip_header(&h), None, "a header CRC cut short");
        h.push(0);
        assert_eq!(gzip_header(&h), Some(12));
        assert_eq!(gzip_header(b"\x1f\x8b\x08"), None);
    }

    #[test]
    fn zlib_headers() {
        let mut b = Budget::new(1 << 20);
        assert!(zlib(&[0x78], &mut b).is_none());
        assert!(zlib(&[0x79, 0x9c, 3, 0], &mut b).is_none(), "not deflate");
        assert!(zlib(&[0x78, 0x9d, 3, 0], &mut b).is_none(), "bad check");
        assert!(zlib(&[0x78, 0xbb, 3, 0], &mut b).is_none(), "a dictionary");
        // An empty deflate stream, then its checksum.
        let parts = zlib(&[0x78, 0x9c, 3, 0, 0, 0, 0, 1], &mut b).expect("zlib");
        assert_eq!(parts.len(), 3);
        assert!(zlib(&[0x78, 0x9c, 3, 0], &mut b).expect("zlib").len() == 2);
    }

    #[test]
    fn zip_entries_cut_short() {
        let mut b = Budget::new(1 << 20);
        let header = |method: u16, flags: u16, size: u32, name: u16| {
            let mut h = b"PK\x03\x04".to_vec();
            h.extend_from_slice(&[20, 0]);
            h.extend_from_slice(&flags.to_le_bytes());
            h.extend_from_slice(&method.to_le_bytes());
            h.extend_from_slice(&[0; 8]);
            h.extend_from_slice(&size.to_le_bytes());
            h.extend_from_slice(&[0; 4]);
            h.extend_from_slice(&name.to_le_bytes());
            h.extend_from_slice(&[0, 0]);
            h
        };
        let one = |f: &[u8], b: &mut Budget| parts(f, Kind::Zip, b);
        assert_eq!(one(b"PK\x03\x04", &mut b).len(), 1, "header cut short");
        assert_eq!(one(&header(0, 0, 0, 9), &mut b).len(), 1, "name cut short");
        let mut stored = header(0, 0, 5, 0);
        assert_eq!(one(&stored, &mut b).len(), 1, "data cut short");
        stored.extend_from_slice(b"hello");
        assert_eq!(one(&stored, &mut b).len(), 1, "stored");
        assert_eq!(
            one(&header(0, 0, u32::MAX, 0), &mut b).len(),
            1,
            "unknown size"
        );
        // A deflate stream with nothing like a header after it.
        let mut d = header(8, 0, 2, 0);
        d.extend_from_slice(&[3, 0, 0xff]);
        let p = one(&d, &mut b);
        assert!(matches!(p[1], Part::Deflate(..)), "{p:?}");
        assert_eq!(p.len(), 3);
    }

    #[test]
    fn png_chunks_cut_short() {
        let mut b = Budget::new(1 << 20);
        let mut f = PNG.to_vec();
        f.extend_from_slice(&[0, 0, 0, 9]);
        f.extend_from_slice(b"IDAT");
        assert_eq!(parts(&f, Kind::Png, &mut b).len(), 1);
        // IDAT data that isn't zlib.
        let mut f = PNG.to_vec();
        f.extend_from_slice(&[0, 0, 0, 2]);
        f.extend_from_slice(b"IDAT");
        f.extend_from_slice(&[1, 2, 0, 0, 0, 0]);
        assert_eq!(parts(&f, Kind::Png, &mut b).len(), 1);
    }

    #[test]
    fn preflate_reads_a_bounded_amount() {
        // Stored blocks that never end: each take reads the rest.
        let open = [0u8, 2, 0, 0xfd, 0xff, b'h', b'i'];
        let file: Vec<u8> = open.iter().copied().cycle().take(70).collect();
        let mut b = Budget::new(1 << 20);
        b.look = file.len() * 2;
        assert!(b.take(&file).is_none());
        assert_eq!(b.look, file.len(), "a failed take costs what it read");
        assert!(b.take(&file).is_none());
        assert!(b.take(&file).is_none(), "nothing left to read");
        assert_eq!(b.look, 0);
        // A stream that ends costs its own length.
        let mut b = Budget::new(1 << 20);
        b.look = 100;
        assert!(b.take(&[3, 0, 9, 9, 9]).is_some());
        assert_eq!(b.look, 98);
    }

    #[test]
    fn parts_side_by_side() {
        let mut p = Parts::default();
        p.add(0, Part::Raw(0..1), 1);
        p.add(1, Part::Raw(1..2), 2);
        assert_eq!(p.finish(2).len(), 2, "nothing kept between or after");
    }

    #[test]
    fn a_gzip_member_with_no_trailer() {
        let mut f = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        f.extend_from_slice(&[1, 2, 0, 0xfd, 0xff, b'h', b'i']);
        let p = parts(&f, Kind::Gzip, &mut Budget::new(1 << 20));
        assert_eq!(p.len(), 2);
    }

    #[test]
    fn the_budget_runs_out() {
        // An empty deflate stream inflates to nothing; a stored one to "hi".
        let stored = [1, 2, 0, 0xfd, 0xff, b'h', b'i'];
        assert!(Budget::new(1).take(&stored).is_none());
        let mut b = Budget::new(2);
        assert!(b.take(&stored).is_some());
        assert!(b.take(&stored).is_none());
        assert!(b.take(&[3, 0]).is_some());
    }
}
