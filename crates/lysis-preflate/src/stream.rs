//! One deflate stream through preflate: taken apart into its text and
//! corrections, and rebuilt from them.

use std::panic::{AssertUnwindSafe, catch_unwind};

use preflate_rs::{
    PreflateConfig, PreflateStreamProcessor, TokenPredictorParameters,
    recreate_whole_deflate_stream,
};

use crate::format::Deflate;

/// The longest hash chain preflate may follow, when taking a stream apart
/// and so in any corrections this plugin writes.
const MAX_CHAIN: u32 = 4096;

/// Whether `corrections` start with parameters a deflate encoder could have
/// used. preflate doesn't check the ones it reads back, and some make it
/// loop (no tokens per block) or fail on an out-of-range shift, so the
/// plugin checks them before handing preflate anything, and checks the ones
/// it writes the same way, so what it writes it always reads. The coded
/// corrections after them can't be checked before preflate reads them: a
/// crafted stream can still make it loop or allocate, and the host's limits
/// stop that.
fn sane(corrections: &[u8]) -> bool {
    // The corrections are preflate's `ReconstructionData`, its parameters
    // and then the coded corrections, which bitcode encodes as this pair.
    let Ok((p, _)) = bitcode::decode::<(TokenPredictorParameters, Vec<u8>)>(corrections) else {
        return false;
    };
    // deflate's limits: a 32 KiB window at most, matches of 258 octets at
    // most, and some tokens in every block.
    const MAX_WINDOW_BITS: u32 = 15;
    const MAX_MATCH: u32 = 258;
    const WINDOW: u32 = 1 << MAX_WINDOW_BITS;
    p.window_bits <= MAX_WINDOW_BITS
        && p.nice_length <= MAX_MATCH
        && p.min_len <= MAX_MATCH
        && p.max_token_count > 0
        && p.max_chain <= MAX_CHAIN
        && p.max_dist_3_matches <= WINDOW
}

/// The text of preflate's error `e`: its exit code alone, since its message
/// names source files on the machine that built it.
#[allow(clippy::needless_pass_by_value)]
fn preflate_error(e: preflate_rs::PreflateError) -> String {
    format!(
        "preflate couldn't rebuild a deflate stream ({:?})",
        e.exit_code()
    )
}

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
            max_chain_length: MAX_CHAIN,
            verify_compression: true,
        });
        let r = p.decompress(data).ok()?;
        // Past the text limit, or cut short, preflate stops at the last
        // whole block and isn't done: the stream stays as it is.
        if !p.is_done() || !sane(&r.corrections) {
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
/// When its parameters are out of range, preflate can't rebuild it, or what
/// it rebuilds isn't the length and CRC the header recorded.
pub fn rebuild(text: &[u8], d: &Deflate) -> Result<Vec<u8>, String> {
    let corrections = d.corrections.as_bytes();
    if !sane(corrections) {
        return Err("a deflate stream's parameters are out of range".into());
    }
    let out = catch_unwind(AssertUnwindSafe(|| {
        recreate_whole_deflate_stream(text, corrections)
    }))
    .map_err(|_| "preflate couldn't rebuild a deflate stream".to_string())?
    .map_err(preflate_error)?;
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

    /// The stored stream's corrections, with its parameters changed by `f`.
    fn with(f: impl FnOnce(&mut TokenPredictorParameters)) -> Vec<u8> {
        let s = take_apart(&STORED, 1 << 20).expect("stored");
        let (mut p, c): (TokenPredictorParameters, Vec<u8>) =
            bitcode::decode(&s.corrections).expect("decode");
        f(&mut p);
        bitcode::encode(&(p, c))
    }

    #[test]
    fn parameters_out_of_range_are_refused_before_preflate_sees_them() {
        assert!(sane(&with(|_| {})));
        assert!(
            !sane(&with(|p| p.max_token_count = 0)),
            "no tokens per block"
        );
        assert!(!sane(&with(|p| p.window_bits = 16)));
        assert!(!sane(&with(|p| p.nice_length = 259)));
        assert!(!sane(&with(|p| p.min_len = 259)));
        assert!(!sane(&with(|p| p.max_chain = MAX_CHAIN + 1)));
        assert!(!sane(&with(|p| p.max_dist_3_matches = (1 << 15) + 1)));
        let d = Deflate {
            text_length: 2,
            compressed_length: STORED.len() as u64,
            compressed_crc: crc32fast::hash(&STORED),
            corrections: OctetString::new(with(|p| p.max_token_count = 0)).expect("octets"),
        };
        assert!(
            rebuild(b"hi", &d)
                .expect_err("refused")
                .contains("out of range")
        );
    }

    #[test]
    fn preflate_errors_name_no_paths() {
        let d = Deflate {
            text_length: 3,
            compressed_length: STORED.len() as u64,
            compressed_crc: crc32fast::hash(&STORED),
            corrections: OctetString::new(with(|_| {})).expect("octets"),
        };
        // Text that doesn't fit the corrections.
        if let Err(e) = rebuild(b"hi!", &d) {
            assert!(!e.contains('/'), "{e}");
        }
    }
}
