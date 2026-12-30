//! The hand-written DER helpers, against encodings worked out by hand from
//! X.690.

use std::io::Cursor;

use der::asn1::{Any, ObjectIdentifier};
use der::{
    Decode, DecodeValue, Encode, EncodeValue, FixedTag, Header, Length, Reader, Tag, Writer,
};
use lysis_der::{
    FramingError, Head, Malformed, Tlv, choice_number, decode_enumerated, decode_explicit,
    elements, encode_enumerated, encode_length, enumerated_len, explicit, in_der_order,
    is_der_integer, non_default, peek_head, read_default, read_head, read_length, read_tlv,
    tlv_header, wrap,
};

#[test]
fn lengths_take_their_shortest_form() {
    assert_eq!(encode_length(0), [0]);
    assert_eq!(encode_length(127), [127]);
    assert_eq!(encode_length(128), [0x81, 0x80]);
    assert_eq!(encode_length(256), [0x82, 1, 0]);
    assert_eq!(
        encode_length(u64::MAX),
        [0x88, 255, 255, 255, 255, 255, 255, 255, 255]
    );
}

#[test]
fn lengths_read_back_with_their_octet_count() {
    for n in [0u64, 5, 127, 128, 255, 256, 70_000, u64::MAX] {
        let enc = encode_length(n);
        let (len, octets) = read_length(&mut Cursor::new(&enc)).expect("reads");
        assert_eq!((len, octets), (n, enc.len() as u64));
    }
}

#[test]
fn a_length_der_forbids_is_refused() {
    for (bytes, want) in [
        (&[0x80][..], Malformed::Indefinite),
        (
            &[0x89, 1, 1, 1, 1, 1, 1, 1, 1, 1][..],
            Malformed::LengthTooLong { max: 8 },
        ),
        (&[0x81, 0x05][..], Malformed::NotMinimal),
        (&[0x82, 0x00, 0x90][..], Malformed::NotMinimal),
    ] {
        match read_length(&mut Cursor::new(bytes)) {
            Err(FramingError::Malformed(m)) => assert_eq!(m, want, "{bytes:?}"),
            other => panic!("{bytes:?}: {other:?}"),
        }
    }
    for cut in [&[0x82, 1][..], &[][..]] {
        assert!(matches!(
            read_length(&mut Cursor::new(cut)),
            Err(FramingError::Io(_))
        ));
    }
}

#[test]
fn a_head_is_read_once_its_octets_are_there() {
    assert_eq!(peek_head(&[], 4), Ok(None));
    assert_eq!(peek_head(&[4], 4), Ok(None));
    assert_eq!(peek_head(&[4, 0x82, 1], 4), Ok(None));
    assert_eq!(
        peek_head(&[4, 5], 4),
        Ok(Some(Head {
            tag: 4,
            header_len: 2,
            len: 5
        }))
    );
    assert_eq!(
        peek_head(&[4, 0x82, 1, 0], 4),
        Ok(Some(Head {
            tag: 4,
            header_len: 4,
            len: 256
        }))
    );
    for (bytes, want) in [
        (&[0x1f][..], Malformed::HighTagNumber),
        (&[4, 0x80][..], Malformed::Indefinite),
        (&[4, 0x85][..], Malformed::LengthTooLong { max: 4 }),
        (&[4, 0x81, 0x7f][..], Malformed::NotMinimal),
        (&[4, 0x82, 0, 0x80][..], Malformed::NotMinimal),
    ] {
        assert_eq!(peek_head(bytes, 4), Err(want), "{bytes:?}");
    }
    // At most eight length octets, whatever the caller asks.
    assert_eq!(
        peek_head(&[4, 0x89], 20),
        Err(Malformed::LengthTooLong { max: 8 })
    );
}

#[test]
fn a_head_is_read_from_a_stream_and_nothing_past_it() {
    let mut r = Cursor::new([4u8, 0x82, 1, 0, 9, 9]);
    let (head, octets) = read_head(&mut r, 4).expect("reads");
    assert_eq!((head.header_len, head.len), (4, 256));
    assert_eq!(octets, [4, 0x82, 1, 0]);
    assert_eq!(r.position(), 4);
    let (head, octets) = read_head(&mut Cursor::new([4u8, 1, 7]), 4).expect("short form");
    assert_eq!((head.len, octets), (1, vec![4, 1]));
    for cut in [&[][..], &[4][..], &[4, 0x82, 1][..]] {
        assert!(matches!(
            read_head(&mut Cursor::new(cut), 4),
            Err(FramingError::Io(_))
        ));
    }
    // Refused as soon as the octet that shows it is read.
    let mut r = Cursor::new([4u8, 0x85, 0, 0, 0, 0, 0]);
    assert!(matches!(
        read_head(&mut r, 4),
        Err(FramingError::Malformed(Malformed::LengthTooLong { max: 4 }))
    ));
    assert_eq!(r.position(), 2);
}

#[test]
fn a_full_eight_octet_length_reads_and_a_leading_zero_does_not() {
    let max = [4u8, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(
        peek_head(&max, 8).expect("ok").expect("whole").len,
        u64::MAX
    );
    let zero = [4u8, 0x88, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(peek_head(&zero, 8), Err(Malformed::NotMinimal));
    let e = tlv_header(&[0x1f, 0], 0).expect_err("high tag");
    assert!(e.to_string().contains("high-tag-number"), "{e}");
}

#[test]
fn malformed_heads_say_what_is_wrong() {
    for (m, want) in [
        (Malformed::HighTagNumber, "a high-tag-number tag"),
        (Malformed::Indefinite, "an indefinite length"),
        (
            Malformed::LengthTooLong { max: 4 },
            "a length of more than four octets",
        ),
        (
            Malformed::LengthTooLong { max: 8 },
            "a length of more than eight octets",
        ),
        (
            Malformed::LengthTooLong { max: 0 },
            "a length of more than 0 octets",
        ),
        (Malformed::NotMinimal, "a length not in its shortest form"),
        (Malformed::CutShort, "an element cut short"),
    ] {
        assert_eq!(m.to_string(), want);
    }
}

#[test]
fn a_tag_and_length_are_read_from_a_buffer() {
    let buf = [0x00, 0x04, 0x81, 0x80];
    assert_eq!(tlv_header(&buf, 1).expect("reads"), (0x04, 3, 128));
    for (buf, pos) in [(&buf[..], 4), (&buf[..], 9), (&[0x04][..], 0)] {
        match tlv_header(buf, pos) {
            Err(FramingError::Malformed(Malformed::CutShort)) => {}
            other => panic!("{other:?}"),
        }
    }
    let e = tlv_header(&[0x04, 0x80], 0).expect_err("indefinite");
    assert!(e.to_string().contains("indefinite"), "{e}");
}

#[test]
fn elements_are_read_from_a_slice() {
    let (t, rest) = read_tlv(&[0x04, 0x01, 0xaa, 0x05], 4).expect("reads");
    assert_eq!(
        (t.tag, t.value, t.whole),
        (0x04, &[0xaa][..], &[0x04, 0x01, 0xaa][..])
    );
    assert_eq!(rest, [0x05]);
    let mut long = vec![0x04, 0x82, 0x01, 0x00];
    long.extend([0; 256]);
    assert_eq!(read_tlv(&long, 4).expect("long").0.value.len(), 256);
    for bad in [&[][..], &[0x04], &[0x04, 0x02, 0x00], &[0x04, 0x82, 0x01]] {
        assert_eq!(read_tlv(bad, 4), Err(Malformed::CutShort), "{bad:02x?}");
    }
    let two = elements(&[0x02, 0x01, 0x01, 0x02, 0x01, 0x02], 4).expect("two");
    assert_eq!(two.len(), 2);
    assert!(in_der_order(&two));
    let backwards = elements(&[0x02, 0x01, 0x02, 0x02, 0x01, 0x01], 4).expect("two");
    assert!(!in_der_order(&backwards));
    assert!(elements(&[0x02, 0x05], 4).is_err());
}

#[test]
fn integers_are_minimal() {
    let int = |v: &'static [u8]| Tlv {
        tag: 0x02,
        value: v,
        whole: &[],
    };
    for good in [&[0x00][..], &[0x00, 0x80], &[0xff, 0x00], &[0x7f]] {
        assert!(is_der_integer(&int(good)), "{good:?}");
    }
    for bad in [&[][..], &[0x00, 0x01], &[0xff, 0x80]] {
        assert!(!is_der_integer(&int(bad)), "{bad:?}");
    }
    assert!(!is_der_integer(&Tlv {
        tag: 0x04,
        value: &[1],
        whole: &[]
    }));
}

#[test]
fn a_value_is_wrapped_in_its_tag_and_length() {
    assert_eq!(wrap(0xa1, b"ab"), [0xa1, 2, b'a', b'b']);
    let long = vec![7u8; 200];
    let w = wrap(0x30, &long);
    assert_eq!(&w[..3], [0x30, 0x81, 200]);
    assert_eq!(&w[3..], &long[..]);
}

#[test]
fn framing_errors_say_what_went_wrong() {
    let io = FramingError::from(std::io::Error::other("gone"));
    assert_eq!(io.to_string(), "gone");
    let bad = FramingError::from(Malformed::Indefinite);
    assert_eq!(bad.to_string(), "an indefinite length");
    assert!(std::error::Error::source(&io).is_some());
    assert!(std::error::Error::source(&bad).is_none());
}

/// `T ::= SEQUENCE { a INTEGER, b [0] INTEGER DEFAULT 5 }`.
#[derive(Debug, PartialEq)]
struct WithDefault {
    a: u64,
    b: u64,
}

impl FixedTag for WithDefault {
    const TAG: Tag = Tag::Sequence;
}

impl EncodeValue for WithDefault {
    fn value_len(&self) -> der::Result<Length> {
        self.a.encoded_len()? + non_default(0, self.b, 5).encoded_len()?
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        self.a.encode(writer)?;
        non_default(0, self.b, 5).encode(writer)
    }
}

impl<'a> DecodeValue<'a> for WithDefault {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, _header: Header) -> der::Result<Self> {
        Ok(Self {
            a: u64::decode(reader)?,
            b: read_default(reader, 0, 5)?,
        })
    }
}

#[test]
fn a_default_is_left_out_and_refused_when_written() {
    let d = WithDefault { a: 1, b: 5 };
    assert_eq!(d.to_der().expect("der"), [0x30, 3, 2, 1, 1]);
    assert_eq!(
        WithDefault::from_der(&[0x30, 3, 2, 1, 1]).expect("decodes"),
        d
    );
    let other = WithDefault { a: 1, b: 9 };
    let der = other.to_der().expect("der");
    assert_eq!(der, [0x30, 8, 2, 1, 1, 0xa0, 3, 2, 1, 9]);
    assert_eq!(WithDefault::from_der(&der).expect("decodes"), other);
    let written = [0x30, 8, 2, 1, 1, 0xa0, 3, 2, 1, 5];
    let e = WithDefault::from_der(&written).expect_err("written default");
    assert!(
        matches!(e.kind(), der::ErrorKind::Noncanonical { .. }),
        "{e}"
    );
}

/// `C ::= CHOICE { a [0] OBJECT IDENTIFIER, b [1] INTEGER }`, explicitly
/// tagged.
#[derive(Debug, PartialEq)]
enum Choice {
    A(ObjectIdentifier),
    B(u64),
}

impl Encode for Choice {
    fn encoded_len(&self) -> der::Result<Length> {
        match self {
            Self::A(v) => explicit(0, v).encoded_len(),
            Self::B(v) => explicit(1, v).encoded_len(),
        }
    }

    fn encode(&self, writer: &mut impl Writer) -> der::Result<()> {
        match self {
            Self::A(v) => explicit(0, v).encode(writer),
            Self::B(v) => explicit(1, v).encode(writer),
        }
    }
}

impl<'a> Decode<'a> for Choice {
    type Error = der::Error;

    fn decode<R: Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        Ok(if choice_number(reader, &[0, 1])? == 0 {
            Self::A(decode_explicit(reader)?)
        } else {
            Self::B(decode_explicit(reader)?)
        })
    }
}

#[test]
fn an_explicit_choice_wraps_its_value() {
    let b = Choice::B(7);
    assert_eq!(b.to_der().expect("der"), [0xa1, 3, 2, 1, 7]);
    assert_eq!(Choice::from_der(&[0xa1, 3, 2, 1, 7]).expect("decodes"), b);
    let a = Choice::A(ObjectIdentifier::new_unwrap("1.2.3"));
    let der = a.to_der().expect("der");
    assert_eq!(der, [0xa0, 4, 6, 2, 0x2a, 3]);
    assert_eq!(Choice::from_der(&der).expect("decodes"), a);
    // Another number, a primitive tag, or no tag at all.
    for bad in [&[0xa2, 3, 2, 1, 7][..], &[0x81, 1, 7][..], &[2, 1, 7][..]] {
        let e = Choice::from_der(bad).expect_err("refused");
        assert!(
            matches!(e.kind(), der::ErrorKind::TagUnexpected { .. }),
            "{e}"
        );
    }
}

#[test]
fn an_enumerated_value_reads_back() {
    let mut buf = [0u8; 16];
    let mut w = der::SliceWriter::new(&mut buf);
    encode_enumerated(300, &mut w).expect("encode");
    let out = w.finish().expect("finish").to_vec();
    assert_eq!(out, [0x0a, 2, 1, 0x2c]);
    assert_eq!(enumerated_len(300).expect("len"), Length::new(4));
    let any = Any::from_der(&out).expect("any");
    assert_eq!(decode_enumerated(&any).expect("decodes"), Some(300));
    // Above u32: a value this version doesn't know.
    let big = Any::from_der(&[0x0a, 5, 1, 0, 0, 0, 0]).expect("any");
    assert_eq!(decode_enumerated(&big).expect("decodes"), None);
    // Negative, or not in its shortest form.
    for bad in [&[0x0a, 1, 0xff][..], &[0x0a, 2, 0, 1][..]] {
        let any = Any::from_der(bad).expect("any");
        assert!(decode_enumerated(&any).is_err(), "{bad:?}");
    }
}
