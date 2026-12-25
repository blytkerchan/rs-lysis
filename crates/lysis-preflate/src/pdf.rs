//! Finding a PDF's FlateDecode streams by scanning the file, never by
//! reading its cross-reference table, so a damaged or incrementally updated
//! PDF still works.
//!
//! A lexer walks the file once, skipping comments and strings, and notes
//! each dictionary. A `stream` keyword right after a dictionary starts a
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
/// The key whose presence anywhere means the file is encrypted.
const ENCRYPT: &[u8] = b"/Encrypt";
/// The most dictionaries open at once the lexer follows; past it, it starts
/// over, so a crafted file can't make it keep a long stack.
const MAX_DEPTH: usize = 64;

/// Whether `head` starts a PDF: `%PDF-` in its first kilobyte, which is
/// where readers look for it.
#[must_use]
pub fn is_pdf(head: &[u8]) -> bool {
    const LOOK: usize = 1024;
    head[..head.len().min(LOOK)]
        .windows(5)
        .any(|w| w == b"%PDF-")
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
            Token::Name(s, e) if depth == 0 => match word(s, e) {
                b"/Filter" => {
                    let mut ahead = lx;
                    let first = match ahead.next() {
                        Some(Token::ArrayOpen) => ahead.next(),
                        other => other,
                    };
                    out.flate = matches!(
                        first,
                        Some(Token::Name(s, e)) if matches!(word(s, e), b"/FlateDecode" | b"/Fl")
                    );
                }
                b"/Length" => {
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
            },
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
/// encrypted, since its streams' data then isn't zlib.
pub(crate) fn pdf(file: &[u8], budget: &mut Budget, out: &mut Parts) {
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
            Token::Name(s, e) if &file[s..e] == ENCRYPT => {
                *out = Parts::default();
                return;
            }
            Token::Word(s, e) if &file[s..e] == ENDOBJ => open.clear(),
            Token::Word(s, e) if &file[s..e] == STREAM => {
                let data = match (file.get(e), file.get(e + 1)) {
                    (Some(b'\r'), Some(b'\n')) => e + 2,
                    (Some(b'\n' | b'\r'), _) => e + 1,
                    _ => continue,
                };
                open.clear();
                lx.at = stream(file, data, before, budget, out);
            }
            _ => {}
        }
    }
}

/// The stream whose data starts at `data`, after the dictionary at `d`;
/// where the lexer goes on from.
fn stream(
    file: &[u8],
    data: usize,
    d: Option<(usize, usize)>,
    budget: &mut Budget,
    out: &mut Parts,
) -> usize {
    let d = d.map(|(s, e)| dict(file, s, e)).unwrap_or_default();
    // The direct length, when the data it gives ends where `endstream`
    // follows; else up to the next `endstream`, or the end of the file.
    let direct = d.length.and_then(|n| data.checked_add(n)).filter(|&end| {
        file.get(end..).is_some_and(|rest| {
            let skip = rest.iter().take_while(|&&b| is_space(b)).count();
            rest[skip..].starts_with(ENDSTREAM)
        })
    });
    let end = direct
        .or_else(|| find(file, data, ENDSTREAM))
        .unwrap_or(file.len());
    if d.flate {
        zlib(file, data, end, budget, out);
    }
    end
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
