//! One message on the pipe: a DER value whose tag and length are read, and
//! checked against [`MAX_MESSAGE`], before its value is.

use std::io::{ErrorKind as IoKind, Read, Write};

use der::{Decode, Encode};

use crate::error::{Error, ErrorKind, Result};

/// The largest message, tag and length included: a 1 MiB chunk and 256
/// octets more. Fixed by the protocol.
pub const MAX_MESSAGE: usize = (1 << 20) + 256;

fn eof(e: &std::io::Error) -> bool {
    e.kind() == IoKind::UnexpectedEof
}

fn read_exact(r: &mut dyn Read, buf: &mut [u8]) -> Result<()> {
    r.read_exact(buf).map_err(|e| {
        if eof(&e) {
            Error::new(ErrorKind::Exited("it closed its output".into()))
        } else {
            e.into()
        }
    })
}

/// How long the message that starts `buf` is, tag and length included,
/// once its tag and length are in `buf`; `None` while more of them is
/// needed. Refuses a high-tag-number tag, an indefinite length, a length of
/// more than four octets or a message longer than [`MAX_MESSAGE`].
fn total_len(buf: &[u8]) -> Result<Option<usize>> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    if tag & 0x1f == 0x1f {
        return Err(Error::protocol("a message with a high-tag-number tag"));
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    let (len, extra) = match first {
        n @ 0..=0x7f => (usize::from(n), 0),
        0x80 => return Err(Error::protocol("a message with an indefinite length")),
        n @ 0x81..=0x84 => {
            let n = usize::from(n & 0x7f);
            let Some(octets) = buf.get(2..2 + n) else {
                return Ok(None);
            };
            let len = octets.iter().fold(0u64, |a, &o| a << 8 | u64::from(o));
            (usize::try_from(len).unwrap_or(usize::MAX), n)
        }
        _ => return Err(Error::protocol("a message length of more than four octets")),
    };
    let total = len.saturating_add(2 + extra);
    if total > MAX_MESSAGE {
        return Err(Error::protocol(format!(
            "a message of {len} octets, longer than the protocol's {MAX_MESSAGE}"
        )));
    }
    Ok(Some(total))
}

/// Read one message: its tag, its length and then its value, refusing a
/// high-tag-number tag, an indefinite length, a length of more than four
/// octets or a message longer than [`MAX_MESSAGE`] before reading the value.
///
/// # Errors
/// [`ErrorKind::Exited`] when the other side closed the pipe,
/// [`ErrorKind::Protocol`] for a bad tag or length, [`ErrorKind::Io`] for any
/// other read error.
pub fn read_message(r: &mut dyn Read) -> Result<Vec<u8>> {
    let mut msg = vec![0u8; 2];
    read_exact(r, &mut msg)?;
    let total = match total_len(&msg)? {
        Some(t) => t,
        None => {
            // A long-form length, whose octets come next.
            msg.resize(2 + usize::from(msg[1] & 0x7f), 0);
            read_exact(r, &mut msg[2..])?;
            total_len(&msg)?.unwrap_or(msg.len())
        }
    };
    let have = msg.len();
    msg.resize(total, 0);
    read_exact(r, &mut msg[have..])?;
    Ok(msg)
}

/// How long the first message in `buf` is, once `buf` holds all of it. Its
/// tag and length are checked as soon as they are in `buf`, as
/// [`read_message`] checks them, before the rest of it is waited for.
///
/// # Errors
/// [`ErrorKind::Protocol`] for a bad tag or length.
pub fn whole_len(buf: &[u8]) -> Result<Option<usize>> {
    Ok(total_len(buf)?.filter(|&total| buf.len() >= total))
}

/// Take the first whole message out of `buf`, if `buf` holds one, checked
/// as [`whole_len`] checks it.
///
/// # Errors
/// [`ErrorKind::Protocol`] for a bad tag or length.
pub fn take_message(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    Ok(whole_len(buf)?.map(|total| {
        let rest = buf.split_off(total);
        std::mem::replace(buf, rest)
    }))
}

/// Read one message and decode it as `T`, naming `what` in the error.
///
/// # Errors
/// As [`read_message`], and [`ErrorKind::Protocol`] when it isn't a DER `T`.
pub fn read<T: for<'a> Decode<'a>>(r: &mut dyn Read, what: &str) -> Result<T> {
    let msg = read_message(r)?;
    T::from_der(&msg).map_err(|e| Error::protocol(format!("{what} is not DER of its type: {e}")))
}

/// Encode `msg` and write it, then flush.
///
/// # Errors
/// [`ErrorKind::Protocol`] when it encodes longer than [`MAX_MESSAGE`] (or
/// not at all), [`ErrorKind::Io`] when writing fails.
pub fn write(w: &mut dyn Write, msg: &impl Encode) -> Result<()> {
    write_der(w, msg.to_der())
}

/// `msg` encoded, as [`write`] writes it.
pub(crate) fn encode(msg: &impl Encode) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write(&mut out, msg)?;
    Ok(out)
}

fn write_der(w: &mut dyn Write, der: der::Result<Vec<u8>>) -> Result<()> {
    let der = der.map_err(|e| Error::protocol(format!("a message doesn't encode: {e}")))?;
    if der.len() > MAX_MESSAGE {
        return Err(Error::protocol(format!(
            "a message of {} octets, longer than the protocol's {MAX_MESSAGE}",
            der.len()
        )));
    }
    w.write_all(&der)?;
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::asn1::OctetString;

    fn read_bytes(b: &[u8]) -> Result<Vec<u8>> {
        read_message(&mut &b[..])
    }

    #[test]
    fn a_short_and_a_long_form_message_read_whole() {
        assert_eq!(read_bytes(&[4, 1, 7, 9]).expect("short"), [4, 1, 7]);
        let long = OctetString::new(vec![1u8; 300])
            .expect("o")
            .to_der()
            .expect("der");
        let mut buf = long.clone();
        buf.push(0);
        assert_eq!(read_bytes(&buf).expect("long"), long);
        let o: OctetString = read(&mut &long[..], "x").expect("decode");
        assert_eq!(o.as_bytes().len(), 300);
    }

    #[test]
    fn bad_headers_are_refused_before_the_value_is_read() {
        let err = |b: &[u8]| read_bytes(b).expect_err("bad").to_string();
        assert!(err(&[0x1f, 1]).contains("high-tag-number"));
        assert!(err(&[4, 0x80]).contains("indefinite"));
        assert!(err(&[4, 0x85, 0, 0, 0, 0, 0]).contains("more than four"));
        assert!(err(&[4, 0x83, 0x20, 0, 0]).contains("of 2097152 octets"));
        // The largest message that fits is read.
        let fits = MAX_MESSAGE - 5;
        let mut buf = vec![4, 0x83];
        buf.extend_from_slice(&u32::try_from(fits).expect("fits").to_be_bytes()[1..]);
        buf.resize(MAX_MESSAGE, 0);
        assert_eq!(read_bytes(&buf).expect("fits").len(), MAX_MESSAGE);
        let mut over = vec![4, 0x83];
        over.extend_from_slice(&u32::try_from(fits + 1).expect("fits").to_be_bytes()[1..]);
        assert!(err(&over).contains("longer than"));
    }

    #[test]
    fn a_closed_pipe_is_an_exit_and_other_errors_are_io() {
        for b in [&[][..], &[4][..], &[4, 2, 1][..], &[4, 0x82, 1][..]] {
            assert!(matches!(
                read_bytes(b).expect_err("eof").kind(),
                ErrorKind::Exited(_)
            ));
        }
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("broken"))
            }
        }
        assert!(matches!(
            read_message(&mut Broken).expect_err("io").kind(),
            ErrorKind::Io(_)
        ));
        let not_octets = [2u8, 1, 1];
        let e = read::<OctetString>(&mut &not_octets[..], "the thing").expect_err("type");
        assert!(e.to_string().contains("the thing is not DER"), "{e}");
    }

    #[test]
    fn whole_messages_are_taken_out_of_a_buffer_one_at_a_time() {
        let mut buf = vec![4, 1, 7, 4];
        assert_eq!(take_message(&mut buf).expect("one"), Some(vec![4, 1, 7]));
        assert_eq!(buf, [4]);
        // Half a header, then a header without its value: nothing yet.
        assert_eq!(take_message(&mut buf).expect("half"), None);
        buf.extend([0x82, 1]);
        assert_eq!(take_message(&mut buf).expect("long form"), None);
        buf.push(0);
        assert_eq!(take_message(&mut buf).expect("value"), None);
        buf.resize(4 + 256, 9);
        let m = take_message(&mut buf).expect("whole").expect("some");
        assert_eq!((m.len(), &m[..4]), (260, &[4, 0x82, 1, 0][..]));
        assert!(buf.is_empty());
        assert_eq!(take_message(&mut buf).expect("empty"), None);
    }

    #[test]
    fn a_bad_header_in_a_buffer_is_refused_before_its_value_arrives() {
        let err = |b: &[u8]| take_message(&mut b.to_vec()).expect_err("bad").to_string();
        assert!(err(&[0x1f]).contains("high-tag-number"));
        assert!(err(&[4, 0x80]).contains("indefinite"));
        assert!(err(&[4, 0x85]).contains("more than four"));
        assert!(err(&[4, 0x83, 0x20, 0, 0]).contains("of 2097152 octets"));
        let mut fits = vec![4, 0x83];
        let len = u32::try_from(MAX_MESSAGE - 5).expect("fits");
        fits.extend_from_slice(&len.to_be_bytes()[1..]);
        assert_eq!(take_message(&mut fits).expect("fits"), None);
    }

    #[test]
    fn writing_refuses_a_message_past_the_ceiling() {
        let mut out = Vec::new();
        write(&mut out, &OctetString::new(vec![0u8; 10]).expect("o")).expect("write");
        assert_eq!(out.len(), 12);
        let big = OctetString::new(vec![0u8; MAX_MESSAGE]).expect("o");
        let e = write(&mut Vec::new(), &big).expect_err("big");
        assert!(e.to_string().contains("longer than"), "{e}");
        let e = write_der(&mut Vec::new(), Err(der::ErrorKind::Overflow.into())).expect_err("enc");
        assert!(e.to_string().contains("doesn't encode"), "{e}");
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let one = OctetString::new(vec![1]).expect("o");
        assert!(matches!(
            write(&mut Full, &one).expect_err("io").kind(),
            ErrorKind::Io(_)
        ));
    }
}
