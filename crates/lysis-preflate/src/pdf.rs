//! Finding a PDF's FlateDecode streams by scanning the file, never by
//! reading its cross-reference table, so a damaged or incrementally updated
//! PDF still works.
//!
//! A lexer walks the file twice, once to look for `/Encrypt` and once to
//! prep, skipping comments and strings, and notes each dictionary. A `stream` keyword right after a dictionary starts a
//! stream; when that dictionary's filter is FlateDecode (alone, or first in
//! an array), the stream is zlib: its two header octets and its checksum are
//! kept, and the deflate stream between them is rebuilt. The stream's data
//! ends at its direct `/Length`, or else at the next `endstream`. Whatever
//! the scan misreads only means less of the file is prepped: every octet of
//! it ends up in a part, and the step undoes what it wrote before handing it
//! over.

use crate::scan::{Budget, Part, Parts};

/// The keyword that starts a stream's data.
const STREAM: &[u8] = b"stream";
/// The keyword that ends it.
const ENDSTREAM: &[u8] = b"endstream";
/// The keyword that ends an object: the lexer forgets any dictionary still
/// open there, so a stray `<<` doesn't hide the rest of the file.
const ENDOBJ: &[u8] = b"endobj";
/// The key whose presence anywhere outside stream data means the file is
/// encrypted. In an encrypted PDF it is in the trailer or a
/// cross-reference stream's dictionary, which are never compressed.
const ENCRYPT: &[u8] = b"/Encrypt";
/// The most white-space octets the scan skips between a keyword and the end
/// of line, or between a stream's data and `endstream`: the format asks for
/// an end of line, and a cap keeps a crafted run of spaces from being read
/// once per stream.
const MAX_GAP: usize = 4;
/// The most dictionaries open at once the lexer follows; past it, it starts
/// over, so a crafted file can't make it keep a long stack.
const MAX_DEPTH: usize = 64;

/// Whether `head` starts a PDF: `%PDF-`, a digit and a dot in its first
/// kilobyte, which is where readers look for the header.
#[must_use]
pub fn is_pdf(head: &[u8]) -> bool {
    const LOOK: usize = 1024;
    head[..head.len().min(LOOK)]
        .windows(7)
        .any(|w| w.starts_with(b"%PDF-") && w[5].is_ascii_digit() && w[6] == b'.')
}

/// Whether the name `raw` (`/` included) is `want`, with its `#xx` escapes
/// read as the octets they stand for.
fn name_is(raw: &[u8], want: &[u8]) -> bool {
    let hex = |b: u8| char::from(b).to_digit(16);
    let mut want = want.iter();
    let mut i = 0;
    while i < raw.len() {
        let b = match (
            raw[i],
            raw.get(i + 1).copied().and_then(hex),
            raw.get(i + 2).copied().and_then(hex),
        ) {
            (b'#', Some(h), Some(l)) => {
                i += 3;
                // Two hex digits are at most 255.
                u8::try_from(h << 4 | l).unwrap_or(0)
            }
            (b, ..) => {
                i += 1;
                b
            }
        };
        if want.next() != Some(&b) {
            return false;
        }
    }
    want.next().is_none()
}

fn is_space(b: u8) -> bool {
    matches!(b, 0 | 9 | 10 | 12 | 13 | 32)
}

fn is_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn is_regular(b: u8) -> bool {
    !is_space(b) && !is_delimiter(b)
}

/// A token, by where it is in the file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Token {
    DictOpen(usize),
    DictClose(usize),
    ArrayOpen,
    ArrayClose,
    /// A name, `/` included.
    Name(usize, usize),
    /// A number, a keyword, or a lone delimiter.
    Word(usize, usize),
}

/// The lexer, over `file[at..end]`.
#[derive(Clone, Copy, Debug)]
struct Lexer<'a> {
    file: &'a [u8],
    at: usize,
    end: usize,
}

impl<'a> Lexer<'a> {
    const fn new(file: &'a [u8], at: usize, end: usize) -> Self {
        Self { file, at, end }
    }

    fn get(&self, i: usize) -> Option<u8> {
        (i < self.end).then(|| self.file[i])
    }

    /// Skips a literal string from just past its `(`: nested parentheses
    /// count, and a backslash hides the octet after it.
    fn skip_string(&mut self) {
        let mut depth = 1usize;
        while let Some(b) = self.get(self.at) {
            self.at += 1;
            match b {
                b'\\' => self.at += 1,
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return;
                    }
                }
                _ => {}
            }
        }
        self.at = self.at.min(self.end);
    }

    fn next(&mut self) -> Option<Token> {
        loop {
            let b = self.get(self.at)?;
            let start = self.at;
            self.at += 1;
            match b {
                _ if is_space(b) => {}
                b'%' => {
                    while self.get(self.at).is_some_and(|c| c != b'\n' && c != b'\r') {
                        self.at += 1;
                    }
                }
                b'(' => self.skip_string(),
                b'<' if self.get(self.at) == Some(b'<') => {
                    self.at += 1;
                    return Some(Token::DictOpen(start));
                }
                b'<' => {
                    while self.get(self.at).is_some_and(|c| c != b'>') {
                        self.at += 1;
                    }
                    self.at = (self.at + 1).min(self.end);
                }
                b'>' if self.get(self.at) == Some(b'>') => {
                    self.at += 1;
                    return Some(Token::DictClose(self.at));
                }
                b'[' => return Some(Token::ArrayOpen),
                b']' => return Some(Token::ArrayClose),
                b'/' => {
                    while self.get(self.at).is_some_and(is_regular) {
                        self.at += 1;
                    }
                    return Some(Token::Name(start, self.at));
                }
                _ if is_regular(b) => {
                    while self.get(self.at).is_some_and(is_regular) {
                        self.at += 1;
                    }
                    return Some(Token::Word(start, self.at));
                }
                // A stray `)`, `>`, `{` or `}`.
                _ => return Some(Token::Word(start, self.at)),
            }
        }
    }
}

/// What a stream's dictionary says about its data.
#[derive(Debug, Default, Eq, PartialEq)]
struct Dict {
    /// Its filter is FlateDecode, alone or first.
    flate: bool,
    /// Its `/Length`, when that's a number and not a reference.
    length: Option<usize>,
}

/// Reads the top-level entries of the dictionary at `file[start..end]`.
fn dict(file: &[u8], start: usize, end: usize) -> Dict {
    let word = |s: usize, e: usize| &file[s..e];
    let mut lx = Lexer::new(file, start + 2, end - 2);
    let mut out = Dict::default();
    let mut depth = 0usize;
    while let Some(t) = lx.next() {
        match t {
            Token::DictOpen(_) | Token::ArrayOpen => depth += 1,
            Token::DictClose(_) | Token::ArrayClose => depth = depth.saturating_sub(1),
            Token::Name(s, e) if depth == 0 && name_is(word(s, e), b"/Filter") => {
                let mut ahead = lx;
                let first = match ahead.next() {
                    Some(Token::ArrayOpen) => ahead.next(),
                    other => other,
                };
                out.flate = matches!(
                    first,
                    Some(Token::Name(s, e))
                        if name_is(word(s, e), b"/FlateDecode") || name_is(word(s, e), b"/Fl")
                );
            }
            Token::Name(s, e) if depth == 0 && name_is(word(s, e), b"/Length") => {
                let mut ahead = lx;
                let n = match ahead.next() {
                    Some(Token::Word(s, e)) => std::str::from_utf8(word(s, e))
                        .ok()
                        .and_then(|n| n.parse::<usize>().ok()),
                    _ => None,
                };
                // `12 0 R` is a reference, not a length.
                let reference = matches!(
                    (ahead.next(), ahead.next()),
                    (Some(Token::Word(..)), Some(Token::Word(s, e))) if word(s, e) == b"R"
                );
                out.length = n.filter(|_| !reference);
            }
            _ => {}
        }
    }
    out
}

/// Where `needle` next starts in `file`, at or after `from`.
fn find(file: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    file.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| from + i)
}

/// The Adler-32 checksum of `data`.
fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    // The most octets before the sums need reducing.
    const RUN: usize = 5552;
    let (mut a, mut b) = (1u32, 0u32);
    for run in data.chunks(RUN) {
        for &x in run {
            a += u32::from(x);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    b << 16 | a
}

/// The zlib stream at `file[start..end]`, as a deflate part when preflate
/// rebuilds it and the checksum after it is the text's.
fn zlib(file: &[u8], start: usize, end: usize, budget: &mut Budget, out: &mut Parts) {
    const DEFLATE: u8 = 8;
    const PRESET_DICTIONARY: u8 = 0x20;
    const CHECK: usize = 4;
    let (Some(&cmf), Some(&flg)) = (file.get(start), file.get(start + 1)) else {
        return;
    };
    if start + 2 > end
        || cmf & 0x0f != DEFLATE
        || flg & PRESET_DICTIONARY != 0
        || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0
    {
        return;
    }
    let at = start + 2;
    let Some(s) = budget.take(&file[at..end]) else {
        return;
    };
    let stop = at + s.compressed_len;
    let check = file
        .get(stop..stop + CHECK)
        .filter(|_| stop + CHECK <= end)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
    if check == Some(adler32(&s.text)) {
        out.add(at, Part::Deflate(at..stop, s), stop);
    }
}

/// Every FlateDecode stream in `file`, in order. Nothing when the file is
/// encrypted, since its streams' data then isn't zlib: a first pass, which
/// rebuilds nothing, looks for that, so an encrypted file costs one lexer
/// pass and not preflate's work on every stream.
pub(crate) fn pdf(file: &[u8], budget: &mut Budget, out: &mut Parts) {
    if walk(file, &mut |_, _, _| {}) {
        return;
    }
    walk(file, &mut |data, end, d| {
        if d.flate {
            zlib(file, data, end, budget, out);
        }
    });
}

/// Where a stream's data starts, after the `stream` keyword that ends at
/// `e`: past white space (a few octets at most) and an end of line.
fn data_start(file: &[u8], e: usize) -> Option<usize> {
    let gap = file
        .get(e..)?
        .iter()
        .take(MAX_GAP)
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    let at = e + gap;
    match (file.get(at), file.get(at + 1)) {
        (Some(b'\r'), Some(b'\n')) => Some(at + 2),
        (Some(b'\n' | b'\r'), _) => Some(at + 1),
        _ => None,
    }
}

/// Lexes `file` once, calling `found` with each stream's data start, its
/// end and its dictionary, and skipping its data. Whether the file is
/// encrypted; it stops when it finds that.
// One function, not a generic one, for both passes.
fn walk(file: &[u8], found: &mut dyn FnMut(usize, usize, &Dict)) -> bool {
    let mut lx = Lexer::new(file, 0, file.len());
    let mut open: Vec<usize> = Vec::new();
    // The dictionary that ended just before the current token.
    let mut last: Option<(usize, usize)> = None;
    while let Some(t) = lx.next() {
        let before = last.take();
        match t {
            Token::DictOpen(at) => {
                if open.len() == MAX_DEPTH {
                    open.clear();
                }
                open.push(at);
            }
            Token::DictClose(end) => {
                if let Some(start) = open.pop()
                    && open.is_empty()
                {
                    last = Some((start, end));
                }
            }
            Token::Name(s, e) if name_is(&file[s..e], ENCRYPT) => return true,
            Token::Word(s, e) if &file[s..e] == ENDOBJ => open.clear(),
            Token::Word(s, e) if &file[s..e] == STREAM => {
                let Some(data) = data_start(file, e) else {
                    continue;
                };
                open.clear();
                let d = before.map(|(s, e)| dict(file, s, e)).unwrap_or_default();
                let end = stream_end(file, data, &d);
                found(data, end, &d);
                lx.at = end;
            }
            _ => {}
        }
    }
    false
}

/// Where the data of the stream that starts at `data` ends: at its direct
/// length, when `endstream` follows it within a few octets of white space;
/// else at the next `endstream`, or the end of the file.
fn stream_end(file: &[u8], data: usize, d: &Dict) -> usize {
    let direct = d.length.and_then(|n| data.checked_add(n)).filter(|&end| {
        file.get(end..).is_some_and(|rest| {
            let skip = rest
                .iter()
                .take(MAX_GAP)
                .take_while(|&&b| is_space(b))
                .count();
            rest[skip..].starts_with(ENDSTREAM)
        })
    });
    direct
        .or_else(|| find(file, data, ENDSTREAM))
        .unwrap_or(file.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(s: &[u8]) -> Vec<Token> {
        let mut lx = Lexer::new(s, 0, s.len());
        std::iter::from_fn(|| lx.next()).collect()
    }

    #[test]
    fn pdf_heads() {
        assert!(is_pdf(b"%PDF-1.7"));
        assert!(is_pdf(b"junk %PDF-1.4"));
        assert!(!is_pdf(b"PDF-1.7"));
        assert!(!is_pdf(b"the %PDF- header"));
        assert!(!is_pdf(b"%PDF-x."));
        let mut far = vec![b' '; 1024];
        far.extend_from_slice(b"%PDF-1.7");
        assert!(!is_pdf(&far), "past the first kilobyte");
    }

    #[test]
    fn the_lexer_skips_comments_and_strings() {
        let t = tokens(b"% a << comment\n(a (<<) \\) str) <3c3c> /N 1 [ ] ) {");
        assert_eq!(
            t,
            vec![
                Token::Name(38, 40),
                Token::Word(41, 42),
                Token::ArrayOpen,
                Token::ArrayClose,
                Token::Word(47, 48),
                Token::Word(49, 50),
            ]
        );
        assert!(tokens(b"(never ends \\").is_empty());
        assert!(tokens(b"<never ends").is_empty());
        assert_eq!(tokens(b"%no end"), vec![]);
    }

    #[test]
    fn dictionaries() {
        let d = |s: &[u8]| dict(s, 0, s.len());
        assert_eq!(
            d(b"<< /Length 12 /Filter /FlateDecode >>"),
            Dict {
                flate: true,
                length: Some(12)
            }
        );
        assert_eq!(
            d(b"<< /Length 3 0 R /Filter [/FlateDecode /DCTDecode] >>"),
            Dict {
                flate: true,
                length: None
            }
        );
        assert!(!d(b"<< /Filter [/DCTDecode /FlateDecode] >>").flate);
        assert!(!d(b"<< /Filter 5 0 R >>").flate);
        assert!(d(b"<< /Filter /Fl >>").flate);
        assert_eq!(d(b"<< /Length /Oops >>").length, None);
        assert_eq!(d(b"<< /Length 99999999999999999999999 >>").length, None);
        assert_eq!(d(b"<< /Length 4 >>").length, Some(4));
        // Keys in nested dictionaries aren't the stream's.
        assert_eq!(
            d(b"<< /D << /Length 9 /Filter /FlateDecode >> >>"),
            Dict::default()
        );
    }

    #[test]
    fn names_with_escapes() {
        assert!(name_is(b"/Encrypt", ENCRYPT));
        assert!(name_is(b"/Encr#79pt", ENCRYPT));
        assert!(name_is(b"/#45ncrypt", ENCRYPT));
        assert!(!name_is(b"/EncryptMetadata", ENCRYPT));
        assert!(!name_is(b"/Encryp", ENCRYPT));
        assert!(!name_is(b"/Encr#7", ENCRYPT), "an escape cut short");
        assert!(!name_is(b"/Encr#zzpt", ENCRYPT), "not hex");
    }

    #[test]
    fn where_data_starts() {
        assert_eq!(data_start(b"stream\n", 6), Some(7));
        assert_eq!(data_start(b"stream\r\n", 6), Some(8));
        assert_eq!(data_start(b"stream\r", 6), Some(7));
        assert_eq!(data_start(b"stream \t\n", 6), Some(9));
        assert_eq!(data_start(b"stream     \n", 6), None, "past the gap");
        assert_eq!(data_start(b"stream x\n", 6), None);
        assert_eq!(data_start(b"stream", 6), None);
    }

    /// A PDF holding a zlib stream of `text` after `dict`, with `between`
    /// written between the dictionary and the `stream` keyword.
    fn one_stream(dict: &str, between: &str, z: &[u8], before: &str, after: &str) -> Vec<u8> {
        let mut f = format!("%PDF-1.7\n{before}1 0 obj\n{dict}{between}stream\n").into_bytes();
        f.extend_from_slice(z);
        f.extend_from_slice(format!("\nendstream\nendobj\n{after}").as_bytes());
        f
    }

    fn deflates(f: &[u8]) -> usize {
        let mut b = Budget::new(1 << 20);
        let mut out = Parts::default();
        pdf(f, &mut b, &mut out);
        out.finish(f.len())
            .iter()
            .filter(|p| matches!(p, Part::Deflate(..)))
            .count()
    }

    // `hello hello hello`, zlib at level 6.
    const Z: &[u8] = &[
        0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x90, 0x00, 0x3a, 0x2e, 0x06,
        0x7d,
    ];

    #[test]
    fn streams_in_whole_files() {
        let flate = |len: usize| format!("<< /Length {len} /Filter /FlateDecode >>");
        assert_eq!(deflates(&one_stream(&flate(Z.len()), "\n", Z, "", "")), 1);
        // A comment between the dictionary and the keyword.
        assert_eq!(
            deflates(&one_stream(&flate(Z.len()), " % note\n", Z, "", "")),
            1
        );
        // A wrong length, short or long but within the file, falls back to
        // the next `endstream`.
        assert_eq!(deflates(&one_stream(&flate(3), "\n", Z, "", "")), 1);
        assert_eq!(
            deflates(&one_stream(&flate(Z.len() + 9), "\n", Z, "", "")),
            1
        );
        // `stream` with no dictionary before it.
        assert_eq!(deflates(&one_stream("", "", Z, "", "")), 0);
        // A checksum that isn't the text's.
        let mut bad = Z.to_vec();
        *bad.last_mut().expect("octet") ^= 1;
        assert_eq!(
            deflates(&one_stream(&flate(Z.len()), "\n", &bad, "", "")),
            0
        );
        // `endobj` forgets a dictionary left open before it.
        assert_eq!(
            deflates(&one_stream(
                &flate(Z.len()),
                "\n",
                Z,
                "0 obj << /A endobj\n",
                ""
            )),
            1
        );
        // `/Encrypt` in a string or a comment isn't the key.
        let after = "trailer (/Encrypt) % /Encrypt\n<< /Root 1 0 R >>\n";
        assert_eq!(
            deflates(&one_stream(&flate(Z.len()), "\n", Z, "", after)),
            1
        );
        // The key, even escaped, and even after the streams.
        let after = "trailer << /Encr#79pt 9 0 R >>\n";
        assert_eq!(
            deflates(&one_stream(&flate(Z.len()), "\n", Z, "", after)),
            0
        );
        // A run of spaces after a stream's data isn't read once per stream.
        let mut f = b"%PDF-1.7\n".to_vec();
        for _ in 0..2000 {
            f.extend_from_slice(b"<< /Length 50000 >>\nstream\nx\nendstream\n");
        }
        f.extend(std::iter::repeat_n(b' ', 1 << 20));
        let t = std::time::Instant::now();
        assert_eq!(deflates(&f), 0);
        assert!(
            t.elapsed() < std::time::Duration::from_secs(1),
            "{:?}",
            t.elapsed()
        );
    }

    #[test]
    fn checksums() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        assert_eq!(adler32(&vec![0xff; 100_000]), 0x149a_302c);
    }

    #[test]
    fn keywords_that_dont_start_a_stream() {
        let mut b = Budget::new(1 << 20);
        let mut out = Parts::default();
        // `stream` with no end of line after it, and an unbalanced `>>`.
        let f = b"%PDF-1.7\n>> << /A 1 >> streamx stream";
        pdf(f, &mut b, &mut out);
        assert_eq!(out.finish(f.len()).len(), 1);
        // Dictionaries past the depth the lexer follows.
        let mut deep = b"%PDF-1.7\n".to_vec();
        deep.extend(std::iter::repeat_n(b"<<".as_slice(), MAX_DEPTH + 1).flatten());
        let mut out = Parts::default();
        pdf(&deep, &mut b, &mut out);
        assert_eq!(out.finish(deep.len()).len(), 1);
    }

    #[test]
    fn a_zlib_stream_cut_short_or_with_another_checksum_is_kept() {
        let mut b = Budget::new(1 << 20);
        // An empty deflate stream, then the empty text's checksum.
        let good = [0x78, 0x9c, 3, 0, 0, 0, 0, 1];
        let mut out = Parts::default();
        zlib(&good, 0, good.len(), &mut b, &mut out);
        assert_eq!(out.finish(good.len()).len(), 3);
        for (data, end) in [
            (&[0x78, 0x9c, 3, 0, 0, 0, 0, 2][..], 8),
            (&[0x78, 0x9c, 3, 0, 0, 0, 0, 1], 7),
            (&[0x78, 0x9c, 3, 0, 0, 0, 0, 1], 1),
            (&[0x78], 1),
            (&[0x79, 0x9c, 3, 0], 4),
            (&[0x78, 0x9d, 3, 0], 4),
            (&[0x78, 0xbb, 3, 0], 4),
            (&[0x78, 0x9c, 0xff], 3),
        ] {
            let mut out = Parts::default();
            zlib(data, 0, end, &mut b, &mut out);
            assert_eq!(out.finish(data.len()).len(), 1, "{data:?} to {end}");
        }
    }
}
