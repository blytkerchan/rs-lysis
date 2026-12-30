//! Sealed records: a payload in STREAM segments (Hoang, Reyhanitabar, Rogaway
//! and Vizár, 2015), each sealed with the record's key and the associated
//! data, so a reader checks every segment before it releases a byte of it.
//!
//! Segment *i*'s nonce is the record's 7-octet nonce prefix, *i* as a 4-octet
//! big-endian counter, and one octet that is 1 for the last segment and 0
//! otherwise. Every segment but the last holds exactly the segment size of
//! plaintext; the last holds 1 octet to the segment size, or 0 when the
//! payload is empty, and is then the only segment.

use std::io::{self, Read, Write};

use aes_gcm_siv::Aes256GcmSiv;
use aes_gcm_siv::aead::{Aead as _, KeyInit as _, Payload};
use zeroize::Zeroizing;

use super::{Aead, RecordKey};

/// The smallest segment size the format allows.
pub const SEGMENT_MIN: u64 = 4096;
/// The largest segment size the format allows: 16 MiB.
pub const SEGMENT_MAX: u64 = 16 << 20;
/// The tag each segment carries.
pub const TAG_LEN: u64 = 16;
/// The most segments a record may have.
pub const MAX_SEGMENTS: u64 = 1 << 32;

pub(crate) fn segment_size(size: u64, err: fn(String) -> crate::Error) -> crate::Result<usize> {
    if !(SEGMENT_MIN..=SEGMENT_MAX).contains(&size) {
        return Err(err(format!(
            "the segment size must be {SEGMENT_MIN} to {SEGMENT_MAX} octets, not {size}"
        )));
    }
    usize::try_from(size).map_err(|_| err("the segment size".into()))
}

/// How long a sealed record of `plain` octets is, in segments of `segment`;
/// `None` for a segment size the format doesn't allow or more than 2^32
/// segments.
#[must_use]
pub fn sealed_len(plain: u64, segment: u64) -> Option<u64> {
    if !(SEGMENT_MIN..=SEGMENT_MAX).contains(&segment) {
        return None;
    }
    let n = plain.div_ceil(segment).max(1);
    if n > MAX_SEGMENTS {
        return None;
    }
    // At most 2^32 segments of at most 16 MiB and their 16-octet tags: well
    // inside u64, so the sum can't overflow.
    Some(plain + TAG_LEN * n)
}

/// How many segments a sealed record of `sealed` octets holds, refusing any
/// length the canonical framing doesn't give.
///
/// # Errors
/// `Format` for a segment size out of range, a length that leaves a
/// segment with no tag or stray octets, or more than 2^32 segments.
pub fn segment_count(sealed: u64, segment: u64) -> crate::Result<u64> {
    let full = segment_size(segment, crate::Error::Format)? as u64 + TAG_LEN;
    let n = sealed.div_ceil(full).max(1);
    let last = sealed - (n - 1) * full;
    // The last segment holds 1 to `segment` octets, or 0 when it is the
    // only one.
    if last < TAG_LEN || (last == TAG_LEN && n > 1) || n > MAX_SEGMENTS {
        return Err(crate::Error::Format(format!(
            "a sealed record of {sealed} octets doesn't split into segments of {segment}"
        )));
    }
    Ok(n)
}

fn nonce(prefix: &[u8; 7], counter: u64, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..7].copy_from_slice(prefix);
    // Callers keep the counter below 2^32.
    n[7..11].copy_from_slice(&(counter as u32).to_be_bytes());
    n[11] = u8::from(last);
    n
}

fn cipher(aead: Aead, key: &RecordKey) -> Aes256GcmSiv {
    match aead {
        Aead::Aes256GcmSiv => Aes256GcmSiv::new(key.key_bytes().into()),
    }
}

/// Seals what is written to it, a segment at a time, into `out`. Call
/// [`SealWriter::finish`] to seal the last segment.
pub struct SealWriter<'a> {
    out: &'a mut dyn Write,
    cipher: Aes256GcmSiv,
    prefix: [u8; 7],
    aad: Vec<u8>,
    segment: usize,
    buf: Zeroizing<Vec<u8>>,
    counter: u64,
    written: u64,
    failed: bool,
}

/// What a writer or reader says once it has failed: its state no longer
/// matches the record, so it refuses to go on.
fn poisoned() -> io::Error {
    io::Error::other("an earlier error left this sealed record unusable")
}

impl<'a> SealWriter<'a> {
    /// A writer that seals into `out` with `key` and `aad`, in segments of
    /// `segment` plaintext octets.
    ///
    /// # Errors
    /// `Usage` for a segment size the format doesn't allow.
    pub fn new(
        out: &'a mut dyn Write,
        aead: Aead,
        key: &RecordKey,
        aad: &[u8],
        segment: u64,
    ) -> crate::Result<Self> {
        let segment = segment_size(segment, crate::Error::Usage)?;
        Ok(Self {
            out,
            cipher: cipher(aead, key),
            prefix: *key.nonce_prefix(),
            aad: aad.to_vec(),
            segment,
            buf: Zeroizing::new(Vec::with_capacity(segment)),
            counter: 0,
            written: 0,
            failed: false,
        })
    }

    fn seal(&mut self, last: bool) -> io::Result<()> {
        if self.failed {
            return Err(poisoned());
        }
        // Cleared again only once the segment is written in full.
        self.failed = true;
        if self.counter >= MAX_SEGMENTS {
            return Err(io::Error::other(
                "a sealed record can't have more than 2^32 segments",
            ));
        }
        let n = nonce(&self.prefix, self.counter, last);
        let sealed = self
            .cipher
            .encrypt(
                (&n).into(),
                Payload {
                    msg: &self.buf,
                    aad: &self.aad,
                },
            )
            .map_err(|_| io::Error::other("sealing a segment failed"))?;
        self.out.write_all(&sealed)?;
        self.written += sealed.len() as u64;
        self.counter += 1;
        self.buf.clear();
        self.failed = false;
        Ok(())
    }

    /// Seal the last segment and return how many octets were written.
    ///
    /// # Errors
    /// If writing fails.
    pub fn finish(mut self) -> crate::Result<u64> {
        self.seal(true)?;
        self.out.flush()?;
        Ok(self.written)
    }
}

impl Write for SealWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.failed {
            return Err(poisoned());
        }
        // A full segment is sealed only once more follows it, since the
        // last one is sealed differently.
        if self.buf.len() == self.segment && !data.is_empty() {
            self.seal(false)?;
        }
        let n = data.len().min(self.segment - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Opens a sealed record read from `src`, releasing a segment's plaintext
/// only once its tag has been checked.
pub struct OpenReader<'a> {
    src: &'a mut dyn Read,
    cipher: Aes256GcmSiv,
    prefix: [u8; 7],
    aad: Vec<u8>,
    segment: u64,
    segments: u64,
    sealed: u64,
    index: u64,
    plain: Zeroizing<Vec<u8>>,
    pos: usize,
    /// The first error, said again by every later read: a caller that
    /// reads on after it, as one that checks a payload at the end does,
    /// still learns why.
    failed: Option<(io::ErrorKind, String)>,
}

impl<'a> OpenReader<'a> {
    /// A reader of the `sealed` octets that `src` holds, sealed with `key`
    /// and `aad` in segments of `segment`.
    ///
    /// # Errors
    /// `Format` for a segment size or length the framing doesn't allow.
    pub fn new(
        src: &'a mut dyn Read,
        aead: Aead,
        key: &RecordKey,
        aad: &[u8],
        segment: u64,
        sealed: u64,
    ) -> crate::Result<Self> {
        let segments = segment_count(sealed, segment)?;
        Ok(Self {
            src,
            cipher: cipher(aead, key),
            prefix: *key.nonce_prefix(),
            aad: aad.to_vec(),
            segment,
            segments,
            sealed,
            index: 0,
            plain: Zeroizing::new(Vec::new()),
            pos: 0,
            failed: None,
        })
    }

    fn next_segment(&mut self) -> io::Result<()> {
        let last = self.index + 1 == self.segments;
        let len = if last {
            self.sealed - self.index * (self.segment + TAG_LEN)
        } else {
            self.segment + TAG_LEN
        };
        let mut sealed = vec![0u8; usize::try_from(len).map_err(io::Error::other)?];
        self.src.read_exact(&mut sealed)?;
        let n = nonce(&self.prefix, self.index, last);
        let plain = self
            .cipher
            .decrypt(
                (&n).into(),
                Payload {
                    msg: &sealed,
                    aad: &self.aad,
                },
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("sealed segment {} failed its check", self.index),
                )
            })?;
        self.plain = Zeroizing::new(plain);
        self.pos = 0;
        self.index += 1;
        Ok(())
    }
}

impl Read for OpenReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some((kind, why)) = &self.failed {
            return Err(io::Error::new(*kind, why.clone()));
        }
        while self.pos == self.plain.len() {
            if self.index == self.segments {
                return Ok(0);
            }
            if let Err(e) = self.next_segment() {
                self.failed = Some((e.kind(), e.to_string()));
                return Err(e);
            }
        }
        let n = buf.len().min(self.plain.len() - self.pos);
        buf[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
