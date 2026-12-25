//! The preflate prep step for Lysis, as a plugin.
//!
//! It finds the deflate streams in gzip, ZIP and PNG files by reading each
//! format's own structure, and replaces each stream that preflate rebuilds
//! exactly with its inflated text and the corrections that rebuild it, so
//! the codec after it compresses the text itself. A second step, [`PDF`],
//! does the same for a PDF's FlateDecode streams, which [`pdf`] finds.
//! Undoing either step gives back the original file, byte for byte.
//! [`format`] describes the prepped stream, the same for both.
//!
//! The plugin is its own program, released separately from Lysis: preflate
//! depends on the LGPL-3.0-or-later `cabac` crate, which never goes into the
//! Lysis binary.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod format;
pub mod pdf;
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
/// The preflate PDF prep step.
pub const PDF: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.1.2.2");
/// The format each step writes and reads: both write the same layout, each
/// as its own step's format 1.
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

/// Copies of a stream's text preflate holds while it rebuilds the stream,
/// counting a growing buffer's spare room: the body's, its own, and the
/// room its buffer doubles into.
const TEXT_COPIES: u64 = 3;

/// The octets preflate keeps per text octet in the tokens it rebuilds: one
/// token (four octets) per octet at worst, for text that is all literals.
const TOKEN_OCTETS: u64 = 4;

/// Copies of a rebuilt stream: preflate's output, its buffer's spare room,
/// and the copy into the output.
const COMPRESSED_COPIES: u64 = 3;

/// The steps, each with whether it takes a file of that kind.
fn step_takes(step: &ObjectIdentifier, kind: scan::Kind) -> bool {
    if *step == PDF {
        kind == scan::Kind::Pdf
    } else {
        *step == PREP && kind != scan::Kind::Pdf
    }
}

/// Refuses a step or format version this plugin doesn't write: both steps
/// share format 1's layout, so the check is the only thing that tells them
/// apart when undoing.
fn check_step(step: &ObjectIdentifier, format: u64) -> Result<(), String> {
    if (*step != PREP && *step != PDF) || format != FORMAT {
        return Err(format!(
            "this plugin doesn't read format {format} of {step}"
        ));
    }
    Ok(())
}

/// The plugin: the preflate prep step and the preflate PDF prep step, each
/// format 1.
#[derive(Debug, Default)]
pub struct Preflate;

impl Transform for Preflate {
    fn hello(&self) -> (String, Vec<Offer>) {
        (
            format!(
                "lysis-preflate {}; preflate-rs {PREFLATE_RS}",
                env!("CARGO_PKG_VERSION")
            ),
            [PREP, PDF]
                .into_iter()
                .map(|id| Offer {
                    id,
                    writes: FORMAT,
                    reads: vec![FORMAT],
                    max_expansion: Some(MAX_EXPANSION),
                })
                .collect(),
        )
    }

    fn takes(&mut self, step: &ObjectIdentifier, _: &str, head: &[u8]) -> bool {
        scan::kind(head).is_some_and(|k| step_takes(step, k))
    }

    /// An estimate for a stream this plugin wrote: the prepped stream and
    /// the output both; the largest stream's text in [`TEXT_COPIES`] and
    /// its tokens; [`COMPRESSED_COPIES`] of the largest rebuilt stream; the
    /// largest IDAT run's joined data; the decoded header; and
    /// [`OVERHEAD`]. Undoing 30 MB of text that is all literals measured
    /// about two thirds of it. A crafted stream can need more, and the
    /// host's memory limit stops it.
    fn memory(
        &mut self,
        step: &ObjectIdentifier,
        format: u64,
        params: &[u8],
    ) -> Result<u64, String> {
        check_step(step, format)?;
        let p = prep::params(params)?;
        let part = std::mem::size_of::<format::Segment>() as u64;
        [
            Some(p.prepped_size),
            Some(p.original_size),
            p.largest_text.checked_mul(TEXT_COPIES + TOKEN_OCTETS),
            p.largest_compressed.checked_mul(COMPRESSED_COPIES),
            Some(p.largest_run),
            p.parts.checked_mul(part),
            Some(OVERHEAD),
        ]
        .into_iter()
        .try_fold(0u64, |a, b| a.checked_add(b?))
        .ok_or_else(|| "more memory than can be counted".into())
    }

    fn forward(
        &mut self,
        step: &ObjectIdentifier,
        input: Vec<u8>,
        output_limit: u64,
    ) -> Result<Forwarded, String> {
        let Some(kind) = scan::kind(&input).filter(|&k| step_takes(step, k)) else {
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
        step: &ObjectIdentifier,
        format: u64,
        params: &[u8],
        input: Vec<u8>,
        output_size: u64,
    ) -> Result<Vec<u8>, String> {
        check_step(step, format)?;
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
    fn other_steps_and_formats_are_refused() {
        let other = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.1.2.3");
        let params = der::Encode::to_der(&format::Params {
            prepped_size: 1,
            original_size: 1,
            largest_text: 0,
            largest_compressed: 0,
            largest_run: 0,
            parts: 1,
        })
        .expect("der");
        for step in [PREP, PDF] {
            assert!(Preflate.memory(&step, FORMAT, &params).is_ok());
        }
        for (step, format) in [(other, FORMAT), (PREP, 2), (PDF, 0)] {
            let e = Preflate
                .memory(&step, format, &params)
                .expect_err("another step");
            assert!(e.contains("doesn't read format"), "{e}");
            let e = Preflate
                .inverse(&step, format, &[], vec![], 0)
                .expect_err("another step");
            assert!(e.contains("doesn't read format"), "{e}");
        }
        assert!(matches!(
            Preflate.forward(&other, b"%PDF-1.7".to_vec(), 1 << 20),
            Ok(Forwarded::Declined)
        ));
        assert!(!Preflate.takes(&other, "a.gz", b"\x1f\x8b\x08"));
    }

    #[test]
    fn the_impl_names_the_pinned_preflate() {
        let manifest = include_str!("../Cargo.toml");
        assert!(manifest.contains(&format!("preflate-rs = \"={PREFLATE_RS}\"")));
    }

    #[test]
    fn memory_past_counting_is_refused() {
        let base = format::Params {
            prepped_size: 1,
            original_size: 1,
            largest_text: 0,
            largest_compressed: 0,
            largest_run: 0,
            parts: 1,
        };
        for p in [
            format::Params {
                largest_text: u64::MAX,
                ..base
            },
            format::Params {
                largest_compressed: u64::MAX,
                ..base
            },
            format::Params {
                parts: u64::MAX,
                ..base
            },
        ] {
            let params = der::Encode::to_der(&p).expect("der");
            assert!(Preflate.memory(&PREP, FORMAT, &params).is_err());
        }
        let p = format::Params {
            prepped_size: u64::MAX,
            original_size: 1,
            largest_text: 0,
            largest_compressed: 0,
            largest_run: 0,
            parts: 1,
        };
        let params = der::Encode::to_der(&p).expect("der");
        assert!(Preflate.memory(&PREP, FORMAT, &params).is_err());
    }
}
