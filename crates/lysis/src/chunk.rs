//! Content-defined chunking: cutting a stream with FastCDC (the `fastcdc`
//! crate's `v2020` chunker) so runs of octets two files share are stored
//! once ("Deduplication" in `docs/design.md`).

use std::io::Read;

use fastcdc::v2020;

use crate::format::{ChunkingAlgorithm, ChunkingParams, Digest};
use crate::hash::{Digester, HashAlgorithm};
use crate::{Error, Result};

/// The info string of an encrypted epoch's gear table.
const GEAR_INFO: &[u8] = b"Lysis gear table";

/// The gear tables a stream is cut with: `fastcdc`'s own, or, in an
/// encrypted archive, 256 entries derived with HKDF from the epoch's
/// chunker key, so where chunks end says nothing a plain chunker would say
/// about the same octets. A keyed table predicts where chunks end, so it is
/// wiped when dropped.
pub(crate) struct Gear {
    gear: Box<[u64; 256]>,
    gear_ls: Box<[u64; 256]>,
    keyed: bool,
}

impl Drop for Gear {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.gear.zeroize();
        self.gear_ls.zeroize();
    }
}

impl std::fmt::Debug for Gear {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Gear {{ keyed: {} }}", self.keyed)
    }
}

impl Gear {
    /// `fastcdc`'s own tables.
    pub(crate) fn plain() -> Self {
        let (gear, gear_ls) = v2020::get_gear_with_seed(0);
        Self {
            gear: Box::new(gear.as_ref().try_into().expect("256 entries")),
            gear_ls: Box::new(gear_ls.as_ref().try_into().expect("256 entries")),
            keyed: false,
        }
    }

    /// Tables from an epoch's chunker key: HKDF-Expand with the epoch's
    /// hash, the key as the pseudorandom key and `"Lysis gear table"` as
    /// the info, to 2048 octets, read as 256 big-endian 64-bit entries;
    /// each shifted entry is the entry shifted left by one, as `fastcdc`'s
    /// own are.
    ///
    /// # Errors
    /// If HKDF refuses the key: one shorter than the hash's output, which an
    /// epoch's chunker key never is.
    pub(crate) fn keyed(hash: HashAlgorithm, chunker_key: &[u8]) -> Result<Self> {
        let okm = crate::crypt::hkdf_expand(hash, chunker_key, GEAR_INFO, 256 * 8)?;
        let mut gear = Box::new([0u64; 256]);
        let (words, _) = okm.bytes().as_chunks::<8>();
        for (g, b) in gear.iter_mut().zip(words) {
            *g = u64::from_be_bytes(*b);
        }
        let mut gear_ls = Box::new([0u64; 256]);
        for (s, g) in gear_ls.iter_mut().zip(gear.iter()) {
            *s = g << 1;
        }
        Ok(Self {
            gear,
            gear_ls,
            keyed: true,
        })
    }

    /// The algorithm the manifest records for these tables.
    pub(crate) fn algorithm(&self) -> ChunkingAlgorithm {
        if self.keyed {
            ChunkingAlgorithm::FastCdc2020Keyed
        } else {
            ChunkingAlgorithm::FastCdc2020
        }
    }
}

/// The `impl` the manifest records for the chunker: the crate and its exact
/// version, pinned in `Cargo.toml`.
pub const CHUNKER_IMPL: &str = "fastcdc 5.0.0";

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;

/// The most a largest chunk may be, as a multiple of the smallest: the
/// chunker moves up to a largest chunk's worth of its buffer for every
/// chunk, so the ratio bounds how many times over a stream is copied.
pub const MAX_CHUNK_RATIO: u64 = 64;

/// When a stream is cut into chunks, and how large they are.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkSizes {
    /// A stream smaller than this is one chunk.
    pub threshold: u64,
    /// No chunk is smaller, except the last.
    pub min: u64,
    /// The average chunk the chunker aims for.
    pub avg: u64,
    /// No chunk is larger.
    pub max: u64,
}

impl Default for ChunkSizes {
    /// 4 MiB, 256 KiB, 1 MiB and 4 MiB: favouring compression over finding
    /// more duplicates, since each chunk is compressed on its own.
    fn default() -> Self {
        Self {
            threshold: 4 * MIB,
            min: 256 * KIB,
            avg: MIB,
            max: 4 * MIB,
        }
    }
}

impl ChunkSizes {
    /// Check the sizes against what the chunker takes: a smallest chunk of
    /// 64 octets to 1 MiB, an average of 256 octets to 4 MiB, a largest of
    /// 1 KiB to 16 MiB, all even, `min <= avg <= max`, and a largest at
    /// most [`MAX_CHUNK_RATIO`] times the smallest.
    ///
    /// # Errors
    /// [`Error::Usage`] naming the first that isn't.
    pub fn check(&self) -> Result<()> {
        let range = |v: u64, lo: usize, hi: usize| (lo as u64..=hi as u64).contains(&v);
        let usage = |m: &str| Err(Error::Usage(m.into()));
        if self.threshold == 0 {
            return usage("the chunk threshold must be at least 1 octet");
        }
        if !range(self.min, v2020::MINIMUM_MIN, v2020::MINIMUM_MAX) {
            return usage("the smallest chunk must be 64 octets to 1 MiB");
        }
        if !range(self.avg, v2020::AVERAGE_MIN, v2020::AVERAGE_MAX) {
            return usage("the average chunk must be 256 octets to 4 MiB");
        }
        if !range(self.max, v2020::MAXIMUM_MIN, v2020::MAXIMUM_MAX) {
            return usage("the largest chunk must be 1 KiB to 16 MiB");
        }
        if [self.min, self.avg, self.max].iter().any(|v| v % 2 != 0) {
            return usage("chunk sizes must be even");
        }
        if !(self.min <= self.avg && self.avg <= self.max) {
            return usage("chunk sizes must satisfy min <= avg <= max");
        }
        if self.max > self.min.saturating_mul(MAX_CHUNK_RATIO) {
            return usage("the largest chunk can be at most 64 times the smallest");
        }
        Ok(())
    }

    /// The manifest's record of these sizes.
    #[must_use]
    pub fn params(&self) -> ChunkingParams {
        ChunkingParams {
            algorithm: ChunkingAlgorithm::FastCdc2020,
            implementation: CHUNKER_IMPL.into(),
            threshold: self.threshold,
            min_size: self.min,
            avg_size: self.avg,
            max_size: self.max,
        }
    }
}

/// Whether a writer cuts streams into chunks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Chunking {
    /// Never: every content is one part (whole-file dedup only).
    Off,
    /// Streams at or above the threshold are cut with these sizes.
    On(ChunkSizes),
}

/// One chunk of a stream: where it is and its key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Cut {
    pub(crate) offset: u64,
    pub(crate) len: u64,
    pub(crate) key: Digest,
}

/// Reads on through interruptions, which the chunker would take as a
/// failure.
struct Retry<'a>(&'a mut dyn Read);

impl Read for Retry<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                r => return r,
            }
        }
    }
}

/// Cut `source` into chunks with `sizes` (already checked) over `gear`,
/// each keyed by its digest with `digester`, and check that the chunks are
/// the stream that `whole` names: its digest, made the same way, and its
/// size. Reads the stream once into one buffer of a largest chunk, as
/// `fastcdc`'s `StreamCDC` does, with its normalisation (level 1), so the
/// plain tables cut where `StreamCDC` cuts. `None` when the stream would
/// take more than `max_chunks` chunks, which it stops reading at.
///
/// # Errors
/// [`Error::Io`] when reading fails, or when the stream isn't the one
/// `whole` names: it changed since it was hashed.
pub(crate) fn cut(
    source: &mut dyn Read,
    sizes: &ChunkSizes,
    (digester, gear): (&Digester, &Gear),
    whole: (&Digest, u64),
    max_chunks: u64,
) -> Result<Option<Vec<Cut>>> {
    // Checked sizes fit in the chunker's own bounds, which fit a usize.
    let size = |v: u64| usize::try_from(v).map_err(|_| Error::Usage("a chunk size".into()));
    let (min, avg, max) = (size(sizes.min)?, size(sizes.avg)?, size(sizes.max)?);
    let (mask_s, mask_l) = v2020::select_masks(avg, v2020::Normalization::Level1);
    let mut source = Retry(source);
    let mut buf = vec![0u8; max];
    let mut filled = 0usize;
    let mut eof = false;
    let mut all = digester.hasher();
    let mut len = 0u64;
    let mut cuts = Vec::new();
    loop {
        while !eof && filled < max {
            match source.read(&mut buf[filled..])? {
                0 => eof = true,
                n => filled += n,
            }
        }
        if filled == 0 {
            break;
        }
        let (_, n) = v2020::cut_gear(
            &buf[..filled],
            min,
            avg,
            max,
            mask_s,
            mask_l,
            mask_s << 1,
            mask_l << 1,
            &gear.gear[..],
            &gear.gear_ls[..],
        );
        if cuts.len() as u64 >= max_chunks {
            return Ok(None);
        }
        let data = &buf[..n];
        all.update(data);
        cuts.push(Cut {
            offset: len,
            len: n as u64,
            key: digester.digest(data),
        });
        len += n as u64;
        buf.copy_within(n..filled, 0);
        filled -= n;
    }
    if len != whole.1 || digester.wrap(all.finalize()) != *whole.0 {
        return Err(Error::Io(std::io::Error::other(
            "the stream changed while it was read",
        )));
    }
    Ok(Some(cuts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_plain_tables_cut_where_streamcdc_cuts() {
        let data: Vec<u8> = (0..300_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let sizes = ChunkSizes {
            threshold: 1,
            min: 4096,
            avg: 8192,
            max: 32768,
        };
        let hash = HashAlgorithm::Sha2_256;
        let whole = Digest::of(hash, &data);
        let ours: Vec<u64> = cut(
            &mut &data[..],
            &sizes,
            (&Digester::Plain(hash), &Gear::plain()),
            (&whole, data.len() as u64),
            u64::MAX,
        )
        .expect("cut")
        .expect("within the limit")
        .iter()
        .map(|c| c.len)
        .collect();
        let theirs: Vec<u64> = v2020::StreamCDC::new(&data[..], 4096, 8192, 32768)
            .map(|c| c.expect("chunk").length as u64)
            .collect();
        assert_eq!(ours, theirs);
        assert!(ours.len() > 10);
        // A keyed table cuts elsewhere, the same way each time for one key.
        let k = Digester::keyed(hash, b"index");
        let wk = k.digest(&data);
        let keyed = |key: &[u8]| -> Vec<u64> {
            cut(
                &mut &data[..],
                &sizes,
                (&k, &Gear::keyed(hash, key).expect("gear")),
                (&wk, data.len() as u64),
                u64::MAX,
            )
            .expect("cut")
            .expect("within the limit")
            .iter()
            .map(|c| c.len)
            .collect()
        };
        let a = keyed(&[1; 32]);
        assert_eq!(a, keyed(&[1; 32]));
        assert_ne!(a, ours);
        assert_ne!(a, keyed(&[2; 32]));
        assert_eq!(a.iter().sum::<u64>(), data.len() as u64);
        let g = Gear::keyed(hash, &[1; 32]).expect("gear");
        assert_eq!(g.algorithm(), ChunkingAlgorithm::FastCdc2020Keyed);
        assert_eq!(Gear::plain().algorithm(), ChunkingAlgorithm::FastCdc2020);
        assert_eq!(format!("{g:?}"), "Gear { keyed: true }");
    }

    #[test]
    fn the_impl_names_the_pinned_chunker() {
        let manifest = include_str!("../Cargo.toml");
        let version = CHUNKER_IMPL.strip_prefix("fastcdc ").expect("name");
        assert!(manifest.contains(&format!("fastcdc = {{ version = \"={version}\"")));
    }

    #[test]
    fn the_defaults_are_the_designs() {
        let d = ChunkSizes::default();
        assert!(d.check().is_ok());
        assert_eq!(
            (d.threshold, d.min, d.avg, d.max),
            (4 << 20, 256 << 10, 1 << 20, 4 << 20)
        );
        let p = d.params();
        assert_eq!(p.implementation, CHUNKER_IMPL);
        assert!(p.sizes_ok());
    }

    const NO_LIMIT: u64 = u64::MAX;

    #[test]
    fn a_stream_cut_past_the_chunk_limit_is_refused() {
        let data = vec![7u8; 1 << 16];
        let hash = HashAlgorithm::default();
        let whole = Digest::of(hash, &data);
        let sizes = ChunkSizes {
            threshold: 1,
            min: 1024,
            avg: 1024,
            max: 1024,
        };
        let n = data.len() as u64;
        let over = cut(
            &mut &data[..],
            &sizes,
            (&Digester::Plain(hash), &Gear::plain()),
            (&whole, n),
            63,
        )
        .expect("over");
        assert!(over.is_none());
        let cuts = cut(
            &mut &data[..],
            &sizes,
            (&Digester::Plain(hash), &Gear::plain()),
            (&whole, n),
            64,
        )
        .expect("at limit")
        .expect("cut");
        assert_eq!(cuts.len(), 64);
    }

    #[test]
    fn cuts_cover_the_stream_in_order() {
        let data: Vec<u8> = (0..300_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let sizes = ChunkSizes {
            threshold: 1,
            min: 4096,
            avg: 8192,
            max: 32768,
        };
        let hash = HashAlgorithm::default();
        let whole = Digest::of(hash, &data);
        let n = data.len() as u64;
        let cuts = cut(
            &mut &data[..],
            &sizes,
            (&Digester::Plain(hash), &Gear::plain()),
            (&whole, n),
            NO_LIMIT,
        )
        .expect("cut")
        .expect("all");
        assert!(cuts.len() > 4);
        let mut at = 0;
        for c in &cuts {
            assert_eq!(c.offset, at);
            assert!(c.len <= 32768);
            let s = usize::try_from(c.offset).expect("small");
            let e = s + usize::try_from(c.len).expect("small");
            assert_eq!(c.key, Digest::of(hash, &data[s..e]));
            at += c.len;
        }
        assert_eq!(at, n);
        let empty = Digest::of(hash, b"");
        assert!(
            cut(
                &mut &[][..],
                &sizes,
                (&Digester::Plain(hash), &Gear::plain()),
                (&empty, 0),
                NO_LIMIT
            )
            .expect("cut")
            .expect("all")
            .is_empty()
        );
        // Another stream than the one hashed, or another size, is refused.
        let e = cut(
            &mut &data[..],
            &sizes,
            (&Digester::Plain(hash), &Gear::plain()),
            (&empty, n),
            NO_LIMIT,
        )
        .expect_err("other");
        assert!(e.to_string().contains("changed while it was read"), "{e}");
        let e = cut(
            &mut &data[..],
            &sizes,
            (&Digester::Plain(hash), &Gear::plain()),
            (&whole, 1),
            NO_LIMIT,
        )
        .expect_err("size");
        assert!(e.to_string().contains("changed while it was read"), "{e}");
    }

    #[test]
    fn a_read_that_fails_is_an_io_error() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("broken"))
            }
        }
        let hash = HashAlgorithm::default();
        let d = Digest::of(hash, b"");
        let e = cut(
            &mut Broken,
            &ChunkSizes::default(),
            (&Digester::Plain(hash), &Gear::plain()),
            (&d, 0),
            NO_LIMIT,
        )
        .expect_err("broken");
        assert!(matches!(e, Error::Io(_)), "{e}");
    }

    #[test]
    fn an_interrupted_read_is_tried_again() {
        struct Interrupted(bool, &'static [u8]);
        impl Read for Interrupted {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::replace(&mut self.0, false) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                self.1.read(buf)
            }
        }
        let hash = HashAlgorithm::default();
        let d = Digest::of(hash, b"hello");
        let mut src = Interrupted(true, b"hello");
        let cuts = cut(
            &mut src,
            &ChunkSizes::default(),
            (&Digester::Plain(hash), &Gear::plain()),
            (&d, 5),
            NO_LIMIT,
        )
        .expect("retried")
        .expect("all");
        assert_eq!(cuts.len(), 1);
    }

    #[test]
    fn a_largest_chunk_far_past_the_smallest_is_refused() {
        let s = ChunkSizes {
            threshold: 1,
            min: 64,
            avg: 256,
            max: 64 * MAX_CHUNK_RATIO + 2,
        };
        let e = s.check().expect_err("ratio");
        assert!(e.to_string().contains("at most 64 times"), "{e}");
        let ok = ChunkSizes {
            max: 64 * MAX_CHUNK_RATIO,
            ..s
        };
        assert!(ok.check().is_ok());
    }
}
