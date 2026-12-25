//! Writing a prepped stream from a file's parts, and undoing one.
//!
//! Undoing reads what an archive holds, so it trusts nothing in it: every
//! length is checked against the params, the body and the size the host
//! asked for before anything is rebuilt, and every rebuilt stream against
//! the length and CRC its header records.

use der::asn1::OctetString;
use der::{Decode, Encode};

use crate::format::{Chunk, Deflate, Header, Idat, Inner, Params, Segment, VERSION};
use crate::scan::{InnerPart, Part};
use crate::stream::{Stream, rebuild};

/// The prepped stream and params for `file`'s `parts`.
///
/// # Errors
/// When the header can't be encoded.
pub fn write(file: &[u8], parts: &[Part]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut w = Writer::default();
    for p in parts {
        match p {
            Part::Raw(r) => {
                w.segments.push(Segment::Raw(r.len() as u64));
                w.body.extend_from_slice(&file[r.clone()]);
            }
            Part::Deflate(r, s) => {
                let d = w.deflate(&file[r.clone()], s)?;
                w.segments.push(Segment::Deflate(d));
            }
            Part::Idat(i) => {
                let mut inner = Vec::with_capacity(i.inner.len());
                for p in &i.inner {
                    inner.push(match p {
                        InnerPart::Raw(b) => {
                            w.body.extend_from_slice(b);
                            Inner::Raw(b.len() as u64)
                        }
                        InnerPart::Deflate(b, s) => Inner::Deflate(w.deflate(b, s)?),
                    });
                }
                let run: u64 = i.chunks.iter().map(|c| u64::from(c.0)).sum();
                w.largest_run = w.largest_run.max(run);
                let chunks = i
                    .chunks
                    .iter()
                    .map(|&(length, crc)| {
                        Ok(Chunk {
                            length,
                            crc: OctetString::new(crc.to_vec()).map_err(der_error)?,
                        })
                    })
                    .collect::<Result<_, String>>()?;
                w.segments.push(Segment::Idat(Idat { chunks, inner }));
            }
        }
    }
    let header = Header {
        version: VERSION,
        segments: w.segments,
    };
    let parts = header.parts() as u64;
    let mut data = header.to_der().map_err(der_error)?;
    data.extend_from_slice(&w.body);
    let params = Params {
        prepped_size: data.len() as u64,
        original_size: file.len() as u64,
        largest_text: w.largest_text,
        largest_compressed: w.largest_compressed,
        largest_run: w.largest_run,
        parts,
    }
    .to_der()
    .map_err(der_error)?;
    Ok((params, data))
}

#[allow(clippy::needless_pass_by_value)]
fn der_error(e: der::Error) -> String {
    format!("DER: {e}")
}

#[derive(Default)]
struct Writer {
    segments: Vec<Segment>,
    body: Vec<u8>,
    largest_text: u64,
    largest_compressed: u64,
    largest_run: u64,
}

impl Writer {
    /// Record the stream `s`, whose octets in the file are `compressed`.
    fn deflate(&mut self, compressed: &[u8], s: &Stream) -> Result<Deflate, String> {
        self.body.extend_from_slice(&s.text);
        self.largest_text = self.largest_text.max(s.text.len() as u64);
        self.largest_compressed = self.largest_compressed.max(compressed.len() as u64);
        Ok(Deflate {
            text_length: s.text.len() as u64,
            compressed_length: compressed.len() as u64,
            compressed_crc: crc32fast::hash(compressed),
            corrections: OctetString::new(s.corrections.clone()).map_err(der_error)?,
        })
    }
}

/// The length of a chunk's framing: its length, type and CRC.
const FRAMING: u64 = 12;

/// The params `params`, decoded.
///
/// # Errors
/// When they aren't format 1 params.
pub fn params(params: &[u8]) -> Result<Params, String> {
    Params::from_der(params).map_err(|e| format!("params this plugin didn't write: {e}"))
}

/// Undo the prepped stream `data`, written with `params`, giving exactly
/// `output_size` octets.
///
/// # Errors
/// When anything in it doesn't add up, or a stream doesn't rebuild.
pub fn undo(params: &[u8], data: &[u8], output_size: u64) -> Result<Vec<u8>, String> {
    let p = self::params(params)?;
    if p.prepped_size != data.len() as u64 {
        return Err("the params give another size for the prepped stream".into());
    }
    if p.original_size != output_size {
        return Err("the params give another size for the original".into());
    }
    if count_parts(data) != Some(p.parts) {
        return Err("the params give another part count than the header".into());
    }
    let (header, body) =
        Header::from_der_partial(data).map_err(|e| format!("a damaged header: {e}"))?;
    if header.version != VERSION {
        return Err(format!(
            "a header of version {}, which this plugin doesn't read",
            header.version
        ));
    }
    if header.parts() as u64 != p.parts {
        return Err("the params give another part count than the header".into());
    }
    check(&header, &p, body.len() as u64, output_size)?;
    let mut out = Vec::new();
    out.try_reserve_exact(usize::try_from(output_size).map_err(|_| "too large")?)
        .map_err(|_| "not enough memory for the output")?;
    let mut body = Body { rest: body };
    for s in &header.segments {
        match s {
            Segment::Raw(n) => out.extend_from_slice(body.take(*n)),
            Segment::Deflate(d) => out.extend_from_slice(&rebuild(body.take(d.text_length), d)?),
            Segment::Idat(i) => idat(i, &mut body, &mut out)?,
        }
    }
    Ok(out)
}

/// One DER TLV at the start of `d`: its tag, its value and what follows.
fn tlv(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = d.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 8 {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(n)?;
        let len = bytes.iter().try_fold(0usize, |a, &b| {
            a.checked_mul(256)?.checked_add(usize::from(b))
        })?;
        (len, rest)
    };
    let (value, rest) = rest.split_at_checked(len)?;
    Some((tag, value, rest))
}

/// How many elements a run of TLVs holds.
fn elements(mut d: &[u8]) -> Option<u64> {
    let mut n = 0;
    while !d.is_empty() {
        d = tlv(d)?.2;
        n += 1;
    }
    Some(n)
}

/// The header's part count, as [`Header::parts`] counts them, found by
/// walking its TLVs without decoding it: decoding builds every segment, so
/// the count is checked against the params first.
fn count_parts(data: &[u8]) -> Option<u64> {
    const IDAT: u8 = 0xa2;
    let (_, header, _) = tlv(data)?;
    let (_, _version, rest) = tlv(header)?;
    let (_, mut segments, _) = tlv(rest)?;
    let mut n = 0u64;
    while !segments.is_empty() {
        let (tag, value, rest) = tlv(segments)?;
        n += 1;
        if tag == IDAT {
            let (_, _chunks, inner) = tlv(value)?;
            n = n.checked_add(elements(tlv(inner)?.1)?)?;
        }
        segments = rest;
    }
    Some(n)
}

/// Rebuild a run of IDAT chunks.
fn idat(i: &Idat, body: &mut Body<'_>, out: &mut Vec<u8>) -> Result<(), String> {
    let mut data = Vec::new();
    for p in &i.inner {
        match p {
            Inner::Raw(n) => data.extend_from_slice(body.take(*n)),
            Inner::Deflate(d) => data.extend_from_slice(&rebuild(body.take(d.text_length), d)?),
        }
    }
    let mut at = 0;
    for c in &i.chunks {
        let len = c.length as usize;
        out.extend_from_slice(&c.length.to_be_bytes());
        out.extend_from_slice(b"IDAT");
        out.extend_from_slice(&data[at..at + len]);
        out.extend_from_slice(c.crc.as_bytes());
        at += len;
    }
    Ok(())
}

/// The body's octets not yet used.
struct Body<'a> {
    rest: &'a [u8],
}

impl<'a> Body<'a> {
    fn take(&mut self, n: u64) -> &'a [u8] {
        // `check` has already made sure the body holds every part.
        let (a, b) = self.rest.split_at(n as usize);
        self.rest = b;
        a
    }
}

/// Make sure the header's lengths add up: the body holds exactly every
/// part, the parts make exactly `output_size` octets, no stream is past
/// what the params said (so the memory estimate holds for a stream this plugin wrote), and every chunk is
/// framed as a chunk.
fn check(h: &Header, p: &Params, body: u64, output_size: u64) -> Result<(), String> {
    let mut sizes = Sizes::default();
    for s in &h.segments {
        match s {
            Segment::Raw(n) => sizes.raw(*n)?,
            Segment::Deflate(d) => sizes.deflate(d, p)?,
            Segment::Idat(i) => {
                let before = sizes.out;
                for p2 in &i.inner {
                    match p2 {
                        Inner::Raw(n) => sizes.raw(*n)?,
                        Inner::Deflate(d) => sizes.deflate(d, p)?,
                    }
                }
                let data = sizes.out - before;
                let mut framed = 0u64;
                for c in &i.chunks {
                    if c.crc.as_bytes().len() != 4 {
                        return Err("a chunk CRC that isn't four octets".into());
                    }
                    framed = add(framed, u64::from(c.length))?;
                    sizes.out = add(sizes.out, FRAMING)?;
                }
                if framed != data {
                    return Err("IDAT chunks that don't hold their data".into());
                }
                if data > p.largest_run {
                    return Err("an IDAT run past what the params say".into());
                }
            }
        }
    }
    if sizes.body != body || sizes.out != output_size {
        return Err("the header's lengths don't add up".into());
    }
    Ok(())
}

#[derive(Default)]
struct Sizes {
    body: u64,
    out: u64,
}

fn add(a: u64, b: u64) -> Result<u64, String> {
    a.checked_add(b)
        .ok_or_else(|| "the header's lengths don't add up".into())
}

impl Sizes {
    fn raw(&mut self, n: u64) -> Result<(), String> {
        self.body = add(self.body, n)?;
        self.out = add(self.out, n)?;
        Ok(())
    }

    fn deflate(&mut self, d: &Deflate, p: &Params) -> Result<(), String> {
        if d.text_length > p.largest_text || d.compressed_length > p.largest_compressed {
            return Err("a deflate stream past what the params say".into());
        }
        self.body = add(self.body, d.text_length)?;
        self.out = add(self.out, d.compressed_length)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Idat as IdatPart;
    use crate::stream::take_apart;

    /// A final stored deflate block holding "hi".
    const STORED: [u8; 7] = [1, 2, 0, 0xfd, 0xff, b'h', b'i'];

    fn stream() -> Stream {
        take_apart(&STORED, 1 << 20).expect("stored")
    }

    /// A PNG-like file: one IDAT chunk holding a zlib stream of "hi".
    fn idat_file() -> (Vec<u8>, Vec<Part>) {
        let mut z = vec![0x78, 0x01];
        z.extend_from_slice(&STORED);
        z.extend_from_slice(&[0, 0, 0, 0]);
        let mut file = (z.len() as u32).to_be_bytes().to_vec();
        file.extend_from_slice(b"IDAT");
        file.extend_from_slice(&z);
        file.extend_from_slice(&[9, 9, 9, 9]);
        let parts = vec![Part::Idat(IdatPart {
            chunks: vec![(z.len() as u32, [9, 9, 9, 9])],
            inner: vec![
                InnerPart::Raw(z[..2].to_vec()),
                InnerPart::Deflate(STORED.to_vec(), stream()),
                InnerPart::Raw(z[9..].to_vec()),
            ],
        })];
        (file, parts)
    }

    /// `f` applied to the header of `file`'s prepped stream, then undone.
    fn undo_edited(
        file: &[u8],
        parts: &[Part],
        f: impl FnOnce(&mut Header),
    ) -> Result<Vec<u8>, String> {
        let (params, data) = write(file, parts).expect("write");
        let (mut h, body) = Header::from_der_partial(&data).expect("header");
        f(&mut h);
        let mut out = h.to_der().expect("der");
        out.extend_from_slice(body);
        let mut p = Params::from_der(&params).expect("params");
        p.prepped_size = out.len() as u64;
        p.parts = h.parts() as u64;
        undo(&p.to_der().expect("der"), &out, file.len() as u64)
    }

    fn idat(h: &mut Header) -> &mut Idat {
        match &mut h.segments[0] {
            Segment::Idat(i) => i,
            _ => panic!("not an IDAT run"),
        }
    }

    #[test]
    fn parts_are_counted_without_decoding() {
        let (file, parts) = idat_file();
        let (_, data) = write(&file, &parts).expect("write");
        let (h, _) = Header::from_der_partial(&data).expect("header");
        assert_eq!(count_parts(&data), Some(h.parts() as u64));
        assert_eq!(count_parts(&data[..3]), None);
        assert_eq!(count_parts(&[0x30, 0x80]), None, "indefinite length");
        assert_eq!(count_parts(&[0x30, 0x89]), None, "a length past 8 octets");
        assert_eq!(count_parts(&[0x30, 0x81, 3, 2, 1, 1]), None, "no segments");
        let huge = [0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(count_parts(&huge), None);
        assert_eq!(elements(&[4, 5]), None, "an element cut short");
    }

    #[test]
    fn an_idat_run_round_trips() {
        let (file, parts) = idat_file();
        assert_eq!(undo_edited(&file, &parts, |_| {}).expect("undo"), file);
    }

    #[test]
    fn idat_framing_that_doesnt_add_up_is_refused() {
        let (file, parts) = idat_file();
        let e = undo_edited(&file, &parts, |h| {
            idat(h).chunks[0].crc = OctetString::new(vec![9; 3]).expect("octets");
        });
        assert!(e.expect_err("crc").contains("four octets"));
        let e = undo_edited(&file, &parts, |h| idat(h).chunks[0].length -= 1);
        assert!(e.expect_err("framing").contains("hold their data"));
        let e = undo_edited(&file, &parts, |h| {
            idat(h).chunks[0].length = u32::MAX;
            let extra = idat(h).chunks[0].clone();
            idat(h).chunks.extend(std::iter::repeat_n(extra, 3));
        });
        assert!(e.is_err());
    }

    #[test]
    fn a_stream_past_the_params_is_refused() {
        let (file, parts) = idat_file();
        let (params, data) = write(&file, &parts).expect("write");
        let mut p = Params::from_der(&params).expect("params");
        p.largest_text -= 1;
        let e = undo(&p.to_der().expect("der"), &data, file.len() as u64);
        assert!(e.expect_err("past").contains("past what the params say"));
        p.largest_text += 1;
        p.largest_compressed -= 1;
        assert!(undo(&p.to_der().expect("der"), &data, file.len() as u64).is_err());
    }

    #[test]
    fn lengths_past_counting_are_refused() {
        let (file, parts) = idat_file();
        let e = undo_edited(&file, &parts, |h| {
            h.segments.push(Segment::Raw(u64::MAX));
            h.segments.push(Segment::Raw(u64::MAX));
        });
        assert!(e.expect_err("overflow").contains("don't add up"));
        let e = undo_edited(&file, &parts, |h| {
            h.segments.insert(0, Segment::Raw(u64::MAX));
            if let Segment::Idat(i) = &mut h.segments[1] {
                i.chunks.push(i.chunks[0].clone());
            }
        });
        assert!(e.is_err());
    }

    #[test]
    fn a_part_count_or_run_past_the_params_is_refused() {
        let (file, parts) = idat_file();
        let (params, data) = write(&file, &parts).expect("write");
        let mut p = Params::from_der(&params).expect("params");
        p.parts += 1;
        assert!(undo(&p.to_der().expect("der"), &data, file.len() as u64).is_err());
        p.parts -= 1;
        p.largest_run -= 1;
        let e = undo(&p.to_der().expect("der"), &data, file.len() as u64);
        assert!(e.expect_err("run").contains("IDAT run past"));
    }

    #[test]
    fn a_header_that_doesnt_fill_the_output_is_refused() {
        // The body adds up but the output doesn't: a raw part becomes a
        // stream's worth longer in the output only.
        let (file, parts) = idat_file();
        let (params, data) = write(&file, &parts).expect("write");
        let e = undo(&params, &data, file.len() as u64 + 1);
        assert!(e.is_err());
        let mut p = Params::from_der(&params).expect("params");
        p.original_size += 1;
        let e = undo(&p.to_der().expect("der"), &data, file.len() as u64 + 1);
        assert!(e.expect_err("output").contains("don't add up"));
    }
}
