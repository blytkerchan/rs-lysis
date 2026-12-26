//! Format 1 of the preflate prep step: what the prepped stream and its
//! params hold.
//!
//! A prepped stream is a DER [`Header`] followed by the body: every part's
//! octets in file order, the octets kept as they are and each deflate
//! stream's inflated text alike. The corrections, dense and near random,
//! stay in the header, so the codec after this step sees the text together.
//!
//! ```text
//! PrepHeader ::= SEQUENCE {
//!     version   INTEGER (1),
//!     segments  SEQUENCE OF Segment }
//! Segment ::= CHOICE {
//!     raw      [0] IMPLICIT INTEGER,  -- this many octets, kept as they are
//!     deflate  [1] IMPLICIT Deflate,
//!     idat     [2] IMPLICIT Idat }
//! Deflate ::= SEQUENCE {
//!     textLength        INTEGER,       -- octets of inflated text in the body
//!     compressedLength  INTEGER,       -- octets of the rebuilt stream
//!     compressedCrc     INTEGER,       -- its CRC-32
//!     corrections       OCTET STRING } -- preflate's, to rebuild it
//! Idat ::= SEQUENCE {                  -- a PNG's run of IDAT chunks
//!     chunks  SEQUENCE OF Chunk,
//!     inner   SEQUENCE OF Inner }      -- what the chunks' data holds
//! Chunk ::= SEQUENCE { length INTEGER, crc OCTET STRING (SIZE (4)) }
//! Inner ::= CHOICE { raw [0] IMPLICIT INTEGER, deflate [1] IMPLICIT Deflate }
//!
//! PrepParams ::= SEQUENCE {
//!     preppedSize        INTEGER,
//!     originalSize       INTEGER,
//!     largestText        INTEGER,
//!     largestCompressed  INTEGER,
//!     largestRun         INTEGER,    -- the longest IDAT run's data
//!     parts              INTEGER }   -- segments and inner parts, all told
//! ```
//!
//! The params let the plugin estimate how much memory undoing needs before
//! it sees the prepped stream; undoing checks them against the stream. The
//! estimate holds for a stream this plugin wrote; for a crafted one, the
//! host's memory limit is the bound.

use der::asn1::OctetString;
use der::{Choice, Sequence};

/// The version in a format 1 header.
pub const VERSION: u64 = 1;

/// A prepped stream's header.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Header {
    /// Always [`VERSION`].
    pub version: u64,
    /// The file's parts, in order.
    pub segments: Vec<Segment>,
}

/// One part of the file.
#[derive(Clone, Debug, Eq, PartialEq, Choice)]
pub enum Segment {
    /// This many octets, kept as they are.
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    Raw(u64),
    /// A deflate stream, rebuilt from its text.
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", constructed = "true")]
    Deflate(Deflate),
    /// A PNG's run of IDAT chunks, whose data holds a zlib stream.
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", constructed = "true")]
    Idat(Idat),
}

/// A deflate stream.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Deflate {
    /// Octets of inflated text in the body.
    pub text_length: u64,
    /// Octets of the rebuilt stream.
    pub compressed_length: u64,
    /// The rebuilt stream's CRC-32.
    pub compressed_crc: u32,
    /// What preflate needs to rebuild the stream from its text.
    pub corrections: OctetString,
}

/// A PNG's run of consecutive IDAT chunks.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Idat {
    /// Each chunk's data length and CRC, in order.
    pub chunks: Vec<Chunk>,
    /// What the chunks' data, joined, holds.
    pub inner: Vec<Inner>,
}

/// One IDAT chunk's framing.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Chunk {
    /// Its data's length.
    pub length: u32,
    /// Its CRC, as the file had it: four octets.
    pub crc: OctetString,
}

/// A part of a PNG's image data.
#[derive(Clone, Debug, Eq, PartialEq, Choice)]
pub enum Inner {
    /// This many octets, kept as they are.
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    Raw(u64),
    /// A deflate stream, rebuilt from its text.
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", constructed = "true")]
    Deflate(Deflate),
}

/// The params recorded with a prepped stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Sequence)]
pub struct Params {
    /// The prepped stream's size.
    pub prepped_size: u64,
    /// The original file's size.
    pub original_size: u64,
    /// The longest inflated text of one deflate stream.
    pub largest_text: u64,
    /// The longest rebuilt deflate stream.
    pub largest_compressed: u64,
    /// The longest IDAT run's joined data.
    pub largest_run: u64,
    /// How many parts the header lists: segments, and each IDAT run's
    /// inner parts.
    pub parts: u64,
}

impl Header {
    /// How many parts the header lists, as [`Params::parts`] counts them.
    #[must_use]
    pub fn parts(&self) -> usize {
        self.segments
            .iter()
            .map(|s| match s {
                Segment::Idat(i) => 1 + i.inner.len(),
                _ => 1,
            })
            .sum()
    }

    /// How many deflate streams the header lists.
    #[must_use]
    pub fn deflate_parts(&self) -> usize {
        self.segments
            .iter()
            .map(|s| match s {
                Segment::Raw(_) => 0,
                Segment::Deflate(_) => 1,
                Segment::Idat(i) => i
                    .inner
                    .iter()
                    .filter(|p| matches!(p, Inner::Deflate(_)))
                    .count(),
            })
            .sum()
    }
}
