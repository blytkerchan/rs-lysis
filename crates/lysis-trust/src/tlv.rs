//! A small strict DER reader for the CMS and timestamp structures, where a
//! SET OF must be read as it stands: der 0.8 sorts a SET OF when it decodes
//! it, which would hide a non-canonical encoding and change the octets a
//! signature covers.

use crate::error::{Error, ErrorKind, Result, damaged};

/// One DER element: its tag octet, its value and the whole encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) value: &'a [u8],
    pub(crate) whole: &'a [u8],
}

/// Read one element from the front of `input`; return it and the rest. Only
/// low tag numbers and definite, minimal lengths of at most four octets.
pub(crate) fn read(input: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    let bad = || Error::new(ErrorKind::Damaged, "a timestamp or CRL isn't DER");
    let (&tag, rest) = input.split_first().ok_or_else(bad)?;
    if tag & 0x1f == 0x1f {
        return Err(bad());
    }
    let (&first, mut rest) = rest.split_first().ok_or_else(bad)?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
            return Err(bad());
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |l, b| (l << 8) | usize::from(*b));
        if len < 0x80 {
            return Err(bad());
        }
        rest = &rest[n..];
        len
    };
    if rest.len() < len {
        return Err(bad());
    }
    let header = input.len() - rest.len();
    Ok((
        Tlv {
            tag,
            value: &rest[..len],
            whole: &input[..header + len],
        },
        &rest[len..],
    ))
}

/// Read exactly one element of `tag`, with nothing after it.
pub(crate) fn only(input: &[u8], tag: u8) -> Result<Tlv<'_>> {
    let (t, rest) = read(input)?;
    if t.tag != tag || !rest.is_empty() {
        return damaged("a timestamp or CRL isn't DER of its type");
    }
    Ok(t)
}

/// Whether `t` is a DER INTEGER: present and minimally encoded.
pub(crate) fn is_integer(t: &Tlv<'_>) -> bool {
    t.tag == 0x02
        && match t.value {
            [] => false,
            [0x00, b, ..] => b & 0x80 != 0,
            [0xff, b, ..] => b & 0x80 == 0,
            _ => true,
        }
}

/// Every element in `value`, in order.
pub(crate) fn elements(mut value: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !value.is_empty() {
        let (t, rest) = read(value)?;
        out.push(t);
        value = rest;
    }
    Ok(out)
}

/// Every element of a SET OF, which DER requires in ascending order of
/// their encodings.
pub(crate) fn set_of(value: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let items = elements(value)?;
    if items.windows(2).any(|w| w[0].whole > w[1].whole) {
        return damaged("a SET OF in a timestamp isn't in DER order");
    }
    Ok(items)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn reads_short_and_long_lengths() {
        let (t, rest) = read(&[0x04, 0x01, 0xaa, 0x05]).unwrap();
        assert_eq!(
            (t.tag, t.value, t.whole),
            (0x04, &[0xaa][..], &[0x04, 0x01, 0xaa][..])
        );
        assert_eq!(rest, [0x05]);
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend([0; 128]);
        assert_eq!(read(&long).unwrap().0.value.len(), 128);
        let mut longer = vec![0x04, 0x82, 0x01, 0x00];
        longer.extend([0; 256]);
        assert_eq!(read(&longer).unwrap().0.value.len(), 256);
    }

    #[test]
    fn refuses_what_isnt_der() {
        for bad in [
            &[][..],
            &[0x04],
            &[0x1f, 0x01, 0x00],
            &[0x04, 0x80],
            &[0x04, 0x81, 0x05, 0, 0, 0, 0, 0],
            &[0x04, 0x82, 0x00, 0x80],
            &[0x04, 0x85, 1, 1, 1, 1, 1],
            &[0x04, 0x02, 0x00],
            &[0x04, 0x82, 0x01],
        ] {
            assert!(read(bad).is_err(), "{bad:02x?}");
        }
        assert!(only(&[0x04, 0x00, 0x05, 0x00], 0x04).is_err());
        assert!(only(&[0x05, 0x00], 0x04).is_err());
        assert!(only(&[0x04, 0x00], 0x04).is_ok());
    }

    #[test]
    fn integers_are_minimal() {
        let int = |v: &'static [u8]| Tlv {
            tag: 0x02,
            value: v,
            whole: &[],
        };
        assert!(is_integer(&int(&[0x00])));
        assert!(is_integer(&int(&[0x00, 0x80])));
        assert!(is_integer(&int(&[0xff, 0x00])));
        assert!(!is_integer(&int(&[])));
        assert!(!is_integer(&int(&[0x00, 0x01])));
        assert!(!is_integer(&int(&[0xff, 0x80])));
        assert!(!is_integer(&Tlv {
            tag: 0x04,
            value: &[1],
            whole: &[]
        }));
    }

    #[test]
    fn sets_must_be_in_order() {
        assert_eq!(
            set_of(&[0x02, 0x01, 0x01, 0x02, 0x01, 0x02]).unwrap().len(),
            2
        );
        assert!(set_of(&[0x02, 0x01, 0x02, 0x02, 0x01, 0x01]).is_err());
        assert!(elements(&[0x02, 0x05]).is_err());
    }
}
