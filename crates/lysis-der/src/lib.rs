//! The DER that Lysis writes by hand, on top of the `der` crate.
//!
//! `der_derive` 0.8 can't express a few things the Lysis format needs, so
//! they are written here once, and every crate uses these helpers:
//!
//! - **Context-tagged DEFAULT fields.** The derive has no DEFAULT for a
//!   field with a context tag, and its decoder takes a default that was
//!   written out, which DER forbids. [`non_default`] leaves the default out;
//!   [`read_default`] refuses it when it is there.
//! - **EXPLICIT choices.** The derived `Choice` encodes an explicit tag as a
//!   primitive one. [`explicit`] wraps a value in `[n] EXPLICIT`,
//!   [`choice_number`] reads which alternative comes next, and
//!   [`decode_explicit`] reads its value.
//! - **ENUMERATED values** read and written as an INTEGER under another
//!   tag, so every DER rule on the integer still holds.
//! - **Lengths and framing past `der`'s limits.** A blob record's payload
//!   can be larger than `der` handles, so its length octets and the tag and
//!   length of its fields are read and written here.
//!
//! - **Times with a fraction.** `der`'s `GeneralizedTime` has no fraction
//!   of a second; [`Time`] has one, to the nanosecond, by DER's rules.
//!
//! Nothing here encodes a tag, length or integer by itself where `der` can:
//! the helpers only arrange `der`'s own types.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

mod time;

use std::fmt;
use std::io::{self, Read};

pub use time::Time;

use der::asn1::{Any, ContextSpecific, ContextSpecificRef};
use der::{Decode, Encode, EncodeValue, Header, Length, Reader, Tag, TagMode, TagNumber, Writer};

/// What breaks DER in a tag or a length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Malformed {
    /// A tag of the high-tag-number form, which Lysis never uses.
    HighTagNumber,
    /// The indefinite length form, which DER forbids.
    Indefinite,
    /// More length octets than the reader takes.
    LengthTooLong {
        /// The most length octets taken.
        max: u8,
    },
    /// A length not in its shortest form.
    NotMinimal,
    /// The input ends before the element does.
    CutShort,
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HighTagNumber => f.write_str("a high-tag-number tag"),
            Self::Indefinite => f.write_str("an indefinite length"),
            Self::LengthTooLong { max } => {
                let words = [
                    "one", "two", "three", "four", "five", "six", "seven", "eight",
                ];
                match words.get(usize::from(*max).wrapping_sub(1)) {
                    Some(w) => write!(f, "a length of more than {w} octets"),
                    None => write!(f, "a length of more than {max} octets"),
                }
            }
            Self::NotMinimal => f.write_str("a length not in its shortest form"),
            Self::CutShort => f.write_str("an element cut short"),
        }
    }
}

/// Why a length or a tag and length couldn't be read from a stream.
#[derive(Debug)]
pub enum FramingError {
    /// Reading the stream failed, or it ended early.
    Io(io::Error),
    /// The octets break a DER rule.
    Malformed(Malformed),
}

impl fmt::Display for FramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Malformed(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for FramingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Malformed(_) => None,
        }
    }
}

impl From<io::Error> for FramingError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Malformed> for FramingError {
    fn from(m: Malformed) -> Self {
        Self::Malformed(m)
    }
}

/// The identifier and length octets of one element.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    /// The identifier octet.
    pub tag: u8,
    /// How many octets the identifier and length take.
    pub header_len: u64,
    /// How many octets the value takes.
    pub len: u64,
}

/// The head of the element that starts `buf`, once all of it is in `buf`;
/// `None` while more of it is needed. Takes at most `max_len_octets` length
/// octets after the first (at most 8), and refuses a high-tag-number tag,
/// the indefinite form and a length not in its shortest form as soon as the
/// octets that show it are in `buf`.
///
/// # Errors
/// The first DER rule the head breaks.
pub fn peek_head(buf: &[u8], max_len_octets: u8) -> Result<Option<Head>, Malformed> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    if tag & 0x1f == 0x1f {
        return Err(Malformed::HighTagNumber);
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    if first < 0x80 {
        return Ok(Some(Head {
            tag,
            header_len: 2,
            len: u64::from(first),
        }));
    }
    let n = first & 0x7f;
    if n == 0 {
        return Err(Malformed::Indefinite);
    }
    let max = max_len_octets.min(8);
    if n > max {
        return Err(Malformed::LengthTooLong { max });
    }
    let n = usize::from(n);
    let Some(octets) = buf.get(2..2 + n) else {
        return Ok(None);
    };
    if octets[0] == 0 {
        return Err(Malformed::NotMinimal);
    }
    let len = octets.iter().fold(0u64, |a, &o| a << 8 | u64::from(o));
    if len < 0x80 {
        return Err(Malformed::NotMinimal);
    }
    Ok(Some(Head {
        tag,
        header_len: 2 + n as u64,
        len,
    }))
}

/// Read the head of one element from a stream, an octet at a time until
/// [`peek_head`] has all it needs, so nothing past the head is read. Returns
/// the head and its octets.
///
/// # Errors
/// [`FramingError::Malformed`] as [`peek_head`], as soon as the octets that
/// show it are read; [`FramingError::Io`] when the stream fails or ends.
pub fn read_head(r: &mut dyn Read, max_len_octets: u8) -> Result<(Head, Vec<u8>), FramingError> {
    let mut buf = Vec::with_capacity(10);
    loop {
        if let Some(head) = peek_head(&buf, max_len_octets)? {
            return Ok((head, buf));
        }
        let mut octet = [0u8; 1];
        r.read_exact(&mut octet)?;
        buf.push(octet[0]);
    }
}

/// One element read from a slice: its identifier octet, its value and its
/// whole encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tlv<'a> {
    /// The identifier octet.
    pub tag: u8,
    /// The value octets.
    pub value: &'a [u8],
    /// The identifier, length and value octets.
    pub whole: &'a [u8],
}

/// Read one element from the front of `input`, with at most
/// `max_len_octets` length octets after the first; return it and what
/// follows it.
///
/// # Errors
/// The first DER rule it breaks, or [`Malformed::CutShort`] when `input`
/// ends first.
pub fn read_tlv(input: &[u8], max_len_octets: u8) -> Result<(Tlv<'_>, &[u8]), Malformed> {
    let head = peek_head(input, max_len_octets)?.ok_or(Malformed::CutShort)?;
    let start = usize::try_from(head.header_len).map_err(|_| Malformed::CutShort)?;
    let end = usize::try_from(head.len)
        .ok()
        .and_then(|l| start.checked_add(l))
        .filter(|e| *e <= input.len())
        .ok_or(Malformed::CutShort)?;
    Ok((
        Tlv {
            tag: head.tag,
            value: &input[start..end],
            whole: &input[..end],
        },
        &input[end..],
    ))
}

/// Every element in `value`, in order, read as [`read_tlv`] reads them.
///
/// # Errors
/// As [`read_tlv`], for the first element that breaks a rule.
pub fn elements(mut value: &[u8], max_len_octets: u8) -> Result<Vec<Tlv<'_>>, Malformed> {
    let mut out = Vec::new();
    while !value.is_empty() {
        let (t, rest) = read_tlv(value, max_len_octets)?;
        out.push(t);
        value = rest;
    }
    Ok(out)
}

/// Whether the elements of a SET OF are in the ascending order of their
/// encodings, as DER requires.
#[must_use]
pub fn in_der_order(items: &[Tlv<'_>]) -> bool {
    items.windows(2).all(|w| w[0].whole <= w[1].whole)
}

/// Whether `t` is a DER INTEGER: tagged as one, not empty, and minimally
/// encoded.
#[must_use]
pub fn is_der_integer(t: &Tlv<'_>) -> bool {
    t.tag == 0x02
        && match t.value {
            [] => false,
            [0x00, b, ..] => b & 0x80 != 0,
            [0xff, b, ..] => b & 0x80 == 0,
            _ => true,
        }
}

/// The DER length octets for `len`, in their shortest form, for any length
/// up to `u64::MAX`.
///
/// # Panics
/// Never: a length takes at most eight octets after the first.
#[must_use]
pub fn encode_length(len: u64) -> Vec<u8> {
    if len < 0x80 {
        return vec![u8::try_from(len).expect("checked above")];
    }
    let bytes = len.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let mut out = vec![0x80 | u8::try_from(8 - skip).expect("at most eight")];
    out.extend_from_slice(&bytes[skip..]);
    out
}

/// Read DER length octets from a stream, refusing the indefinite form,
/// more than eight length octets and any form that isn't the shortest.
/// Returns the length and how many octets it took.
///
/// # Errors
/// [`FramingError::Malformed`] for a length DER forbids,
/// [`FramingError::Io`] when the stream fails or ends early.
pub fn read_length(r: &mut dyn Read) -> Result<(u64, u64), FramingError> {
    // A tag the length belongs to, so `peek_head` can read the octets.
    let mut buf = vec![0u8, 0];
    r.read_exact(&mut buf[1..])?;
    if buf[1] > 0x80 && buf[1] <= 0x88 {
        let n = usize::from(buf[1] & 0x7f);
        buf.resize(2 + n, 0);
        r.read_exact(&mut buf[2..])?;
    }
    let head = peek_head(&buf, 8)?.expect("every octet the head needs was read");
    Ok((head.len, head.header_len - 1))
}

/// Read the identifier octet and length octets at `pos` in `buf`, for
/// values longer than `der` handles. Returns the identifier octet, the
/// header's length and the content's length.
///
/// # Errors
/// [`FramingError::Malformed`] when nothing is left at `pos`, the head is
/// cut short, or it breaks a DER rule.
pub fn tlv_header(buf: &[u8], pos: usize) -> Result<(u8, u64, u64), FramingError> {
    let rest = buf.get(pos..).unwrap_or_default();
    let head = peek_head(rest, 8)?.ok_or(Malformed::CutShort)?;
    Ok((head.tag, head.header_len, head.len))
}

/// `inner` behind the identifier octet `tag` and its length octets.
#[must_use]
pub fn wrap(tag: u8, inner: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(encode_length(inner.len() as u64));
    out.extend_from_slice(inner);
    out
}

/// `value` under `[tag] EXPLICIT`, or nothing when it is the default, as
/// DER requires of a field with a DEFAULT.
#[must_use]
pub fn non_default(tag: u32, value: u64, default: u64) -> Option<ContextSpecific<u64>> {
    (value != default).then_some(ContextSpecific {
        tag_number: TagNumber(tag),
        tag_mode: TagMode::Explicit,
        value,
    })
}

/// Read `[tag] EXPLICIT INTEGER DEFAULT default`: the default when the field
/// is absent, and an error when the default is written out.
///
/// # Errors
/// `Noncanonical` for a written-out default, and what reading the field
/// gives.
pub fn read_default<'a, R: Reader<'a>>(reader: &mut R, tag: u32, default: u64) -> der::Result<u64> {
    match reader.context_specific::<u64>(TagNumber(tag), TagMode::Explicit)? {
        None => Ok(default),
        Some(v) if v == default => Err(der::ErrorKind::Noncanonical { tag: Tag::Integer }.into()),
        Some(v) => Ok(v),
    }
}

/// `value` under `[n] EXPLICIT`: one alternative of an explicitly tagged
/// CHOICE.
#[must_use]
pub fn explicit<T>(n: u32, value: &T) -> ContextSpecificRef<'_, T> {
    ContextSpecificRef {
        tag_number: TagNumber(n),
        tag_mode: TagMode::Explicit,
        value,
    }
}

/// The context tag number of the next value, when it is a constructed
/// context tag in `numbers`. Reads nothing.
///
/// # Errors
/// `TagUnexpected` for any other tag.
pub fn choice_number<'a, R: Reader<'a>>(reader: &mut R, numbers: &[u32]) -> der::Result<u32> {
    match Tag::peek(reader)? {
        Tag::ContextSpecific {
            constructed: true,
            number,
        } if numbers.contains(&number.0) => Ok(number.0),
        tag => Err(der::ErrorKind::TagUnexpected {
            expected: None,
            actual: tag,
        }
        .into()),
    }
}

/// Read a value under an explicit context tag, which [`choice_number`] has
/// already checked.
///
/// # Errors
/// What decoding the tagged value gives.
pub fn decode_explicit<'a, T, R>(reader: &mut R) -> der::Result<T>
where
    T: Decode<'a>,
    R: Reader<'a>,
    ContextSpecific<T>: Decode<'a, Error = der::Error>,
{
    Ok(ContextSpecific::<T>::decode(reader)?.value)
}

/// Write `v` as an ENUMERATED.
///
/// # Errors
/// If writing fails.
pub fn encode_enumerated(v: u32, writer: &mut impl Writer) -> der::Result<()> {
    Header::new(Tag::Enumerated, v.value_len()?).encode(writer)?;
    v.encode_value(writer)
}

/// The encoded length of `v` as an ENUMERATED: the same as an INTEGER's.
///
/// # Errors
/// Never in practice: a `u32` always has a length.
pub fn enumerated_len(v: u32) -> der::Result<Length> {
    v.encoded_len()
}

/// Read an ENUMERATED held in `any` as an INTEGER, so every DER rule on it
/// holds. `None` for a value above `u32`, which is above any value a reader
/// knows.
///
/// # Errors
/// For a negative value or one not in its shortest form.
pub fn decode_enumerated(any: &Any) -> der::Result<Option<u32>> {
    let v: i128 = Any::new(Tag::Integer, any.value())?.decode_as()?;
    if v < 0 {
        return Err(der::ErrorKind::Value {
            tag: Tag::Enumerated,
        }
        .into());
    }
    Ok(u32::try_from(v).ok())
}
