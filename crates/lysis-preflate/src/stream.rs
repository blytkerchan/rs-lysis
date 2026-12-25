//! One deflate stream through preflate: taken apart into its text and
//! corrections, and rebuilt from them.

use std::panic::{AssertUnwindSafe, catch_unwind};

use preflate_rs::{PreflateConfig, PreflateStreamProcessor, recreate_whole_deflate_stream};

use crate::format::Deflate;

/// A deflate stream preflate can rebuild exactly.
#[derive(Debug)]
pub struct Stream {
    /// Its inflated text.
    pub text: Vec<u8>,
    /// What rebuilds it from the text.
    pub corrections: Vec<u8>,
    /// How many octets of the input the stream takes.
    pub compressed_len: usize,
}

/// The deflate stream at the start of `data`, when it ends within `data`,
/// inflates to at most `text_limit` octets, and preflate rebuilds it
/// exactly; otherwise `None`.
#[must_use]
pub fn take_apart(data: &[u8], text_limit: usize) -> Option<Stream> {
    // preflate checks its own work as it goes, so a stream it returns is
    // rebuilt exactly. A panic in it is a stream it can't take, never a
    // crashed plugin.
    catch_unwind(|| {
        let mut p = PreflateStreamProcessor::new(&PreflateConfig {
            plain_text_limit: text_limit,
            ..PreflateConfig::default()
        });
        let r = p.decompress(data).ok()?;
        // Past the text limit, or cut short, preflate stops at the last
        // whole block and isn't done: the stream stays as it is.
        if !p.is_done() {
            return None;
        }
        Some(Stream {
            text: p.detach_plain_text().text().to_vec(),
            corrections: r.corrections,
            compressed_len: r.compressed_size,
        })
    })
    .ok()
    .flatten()
}

/// Rebuild the stream `d` describes from its `text`.
///
/// # Errors
/// When preflate can't, or what it rebuilds isn't the length and CRC the
/// header recorded.
pub fn rebuild(text: &[u8], d: &Deflate) -> Result<Vec<u8>, String> {
    let corrections = d.corrections.as_bytes();
    let out = catch_unwind(AssertUnwindSafe(|| {
        recreate_whole_deflate_stream(text, corrections)
    }))
    .map_err(|_| "preflate couldn't rebuild a deflate stream".to_string())?
    .map_err(|e| format!("preflate couldn't rebuild a deflate stream: {e}"))?;
    if out.len() as u64 != d.compressed_length || crc32fast::hash(&out) != d.compressed_crc {
        return Err("a rebuilt deflate stream isn't the one the header records".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use der::asn1::OctetString;

    use super::*;

    const STORED: [u8; 7] = [1, 2, 0, 0xfd, 0xff, b'h', b'i'];

    #[test]
    fn a_stream_that_doesnt_end_is_left_alone() {
        // The same block, not marked final: preflate stops after it.
        let mut open = STORED;
        open[0] = 0;
        assert!(take_apart(&open, 1 << 20).is_none());
        assert!(take_apart(&[0xff; 4], 1 << 20).is_none(), "not deflate");
    }

    #[test]
    fn a_stream_that_rebuilds_to_other_octets_is_refused() {
        let s = take_apart(&STORED, 1 << 20).expect("stored");
        let mut d = Deflate {
            text_length: 2,
            compressed_length: STORED.len() as u64,
            compressed_crc: crc32fast::hash(&STORED),
            corrections: OctetString::new(s.corrections).expect("octets"),
        };
        assert_eq!(rebuild(b"hi", &d).expect("rebuild"), STORED);
        d.compressed_crc ^= 1;
        assert!(rebuild(b"hi", &d).is_err(), "another CRC");
        d.compressed_crc ^= 1;
        d.compressed_length += 1;
        assert!(rebuild(b"hi", &d).is_err(), "another length");
        d.corrections = OctetString::new(vec![0xff; 3]).expect("octets");
        assert!(rebuild(b"hi", &d).is_err(), "corrections it can't read");
    }
}
