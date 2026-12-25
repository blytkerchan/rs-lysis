//! The preflate prep step for Lysis, as a plugin.
//!
//! It finds the deflate streams in gzip, ZIP and PNG files by reading each
//! format's own structure, and replaces each stream that preflate rebuilds
//! exactly with its inflated text and the corrections that rebuild it, so
//! the codec after it compresses the text itself. Undoing the step gives
//! back the original file, byte for byte. [`format`] describes the prepped
//! stream.
//!
//! The plugin is its own program, released separately from Lysis: preflate
//! depends on the LGPL-3.0-or-later `cabac` crate, which never goes into the
//! Lysis binary.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod format;
pub mod prep;
pub mod scan;
pub mod stream;

use der::asn1::ObjectIdentifier;
use lysis_plugin::proto::{Forwarded, Offer};
use lysis_plugin::serve::Transform;

/// The plugin's id.
pub const PLUGIN_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.1");
/// The preflate prep step.
pub const PREP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.1.2.1");
/// The format it writes and reads.
pub const FORMAT: u64 = 1;
/// The most prepped octets per input octet: deflate's own bound on how far
/// a stream inflates is 1,032 to 1.
pub const MAX_EXPANSION: u64 = 1032;

/// The preflate-rs release this plugin is built with, pinned exactly in its
/// manifest: its corrections are format 1's.
const PREFLATE_RS: &str = "0.7.6";

/// The most inflated text one file may have: preflate counts positions in
/// 32 bits, signed.
const MAX_TEXT: u64 = 1 << 30;

/// What undoing needs beyond its buffers: the program, the allocator and
/// preflate's predictor tables.
const OVERHEAD: u64 = 64 << 20;

/// The plugin: the preflate prep step, format 1.
#[derive(Debug, Default)]
pub struct Preflate;

impl Transform for Preflate {
    fn hello(&self) -> (String, Vec<Offer>) {
        (
            format!(
                "lysis-preflate {}; preflate-rs {PREFLATE_RS}",
                env!("CARGO_PKG_VERSION")
            ),
            vec![Offer {
                id: PREP,
                writes: FORMAT,
                reads: vec![FORMAT],
                max_expansion: Some(MAX_EXPANSION),
            }],
        )
    }

    fn takes(&mut self, _: &ObjectIdentifier, _: &str, head: &[u8]) -> bool {
        scan::kind(head).is_some()
    }

    /// The prepped stream and the output both, each stream's text and
    /// rebuilt octets twice over (preflate copies them as it works), and
    /// [`OVERHEAD`].
    fn memory(&mut self, _: &ObjectIdentifier, _: u64, params: &[u8]) -> Result<u64, String> {
        let p = prep::params(params)?;
        [
            p.prepped_size,
            p.original_size,
            p.largest_text,
            p.largest_text,
            p.largest_compressed,
            p.largest_compressed,
            OVERHEAD,
        ]
        .into_iter()
        .try_fold(0u64, u64::checked_add)
        .ok_or_else(|| "more memory than can be counted".into())
    }

    fn forward(
        &mut self,
        _: &ObjectIdentifier,
        input: Vec<u8>,
        output_limit: u64,
    ) -> Result<Forwarded, String> {
        let Some(kind) = scan::kind(&input) else {
            return Ok(Forwarded::Declined);
        };
        let limit = output_limit.min(MAX_EXPANSION.saturating_mul(input.len() as u64));
        let mut budget = scan::Budget::new(usize::try_from(limit.min(MAX_TEXT)).unwrap_or(0));
        let parts = scan::parts(&input, kind, &mut budget);
        if !parts.iter().any(|p| !matches!(p, scan::Part::Raw(_))) {
            return Ok(Forwarded::Declined);
        }
        let (params, data) = prep::write(&input, &parts)?;
        drop(parts);
        // Undo it here too, so a prepped stream that doesn't round-trip is
        // never handed over.
        if data.len() as u64 > limit
            || prep::undo(&params, &data, input.len() as u64).ok() != Some(input)
        {
            return Ok(Forwarded::Declined);
        }
        Ok(Forwarded::Output { params, data })
    }

    fn inverse(
        &mut self,
        _: &ObjectIdentifier,
        _: u64,
        params: &[u8],
        input: Vec<u8>,
        output_size: u64,
    ) -> Result<Vec<u8>, String> {
        prep::undo(params, &input, output_size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prepped_stream_past_the_limit_is_declined() {
        // Two octets of text, then more kept octets than the limit.
        let mut f = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        f.extend_from_slice(&[1, 2, 0, 0xfd, 0xff, b'h', b'i']);
        f.extend_from_slice(&[0; 100]);
        let got = Preflate.forward(&PREP, f.clone(), 50).expect("forward");
        assert!(matches!(got, Forwarded::Declined));
        let got = Preflate.forward(&PREP, f, 1 << 20).expect("forward");
        assert!(matches!(got, Forwarded::Output { .. }));
    }

    #[test]
    fn the_impl_names_the_pinned_preflate() {
        let manifest = include_str!("../Cargo.toml");
        assert!(manifest.contains(&format!("preflate-rs = \"={PREFLATE_RS}\"")));
    }

    #[test]
    fn memory_past_counting_is_refused() {
        let p = format::Params {
            prepped_size: u64::MAX,
            original_size: 1,
            largest_text: 0,
            largest_compressed: 0,
        };
        let params = der::Encode::to_der(&p).expect("der");
        assert!(Preflate.memory(&PREP, FORMAT, &params).is_err());
    }
}
