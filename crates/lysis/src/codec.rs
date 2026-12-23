//! The codecs Lysis tries on each content, how their output is recorded, and
//! how a payload is decoded within a reader's limits.
//!
//! Each codec's parameters are stored in `CodecInfo.params` as DER
//! (`ZstdParams`, `XzParams`), so a reader can check what a payload needs
//! before decoding it. The stored codec has no parameters.

use std::io::{self, Read, Write};

use der::{Decode, Encode, Sequence};

use crate::error::{Error, Result, format_err};
use crate::format::{Codec, CodecInfo};
use crate::limits::ReaderLimits;

/// The smallest zstd window, as a power of two (`ZSTD_WINDOWLOG_MIN`).
const ZSTD_WINDOW_LOG_MIN: u32 = 10;
/// The largest zstd window a writer may use, as a power of two. Readers
/// accept up to [`crate::limits::MAX_ZSTD_WINDOW_LOG`]'s ceiling.
pub const ZSTD_WINDOW_LOG_WRITER_CEILING: u32 = 30;
/// The highest zstd level (`ZSTD_maxCLevel`).
const ZSTD_MAX_LEVEL: u32 = 22;
/// The smallest LZMA2 dictionary (`LZMA_DICT_SIZE_MIN`).
const XZ_DICT_MIN: u32 = 4096;
/// The largest LZMA2 dictionary liblzma accepts (1.5 GiB).
const XZ_DICT_CEILING: u32 = 1536 << 20;

/// Whether a codec is experimental: one only wins by the margin (see
/// [`pick_winner`]).
#[must_use]
pub const fn is_experimental(codec: Codec) -> bool {
    matches!(codec, Codec::OpenZl | Codec::Cmix)
}

/// The name of a codec, as `--exclude-codec` and the config file spell it.
#[must_use]
pub const fn name(codec: Codec) -> &'static str {
    match codec {
        Codec::Stored => "stored",
        Codec::Zstd => "zstd",
        Codec::Xz => "xz",
        Codec::OpenZl => "openzl",
        Codec::Cmix => "cmix",
    }
}

/// The codec with this name.
///
/// # Errors
/// [`Error::Usage`] for an unknown name.
pub fn by_name(s: &str) -> Result<Codec> {
    [
        Codec::Stored,
        Codec::Zstd,
        Codec::Xz,
        Codec::OpenZl,
        Codec::Cmix,
    ]
    .into_iter()
    .find(|c| name(*c) == s)
    .ok_or_else(|| Error::Usage(format!("unknown codec {s:?}")))
}

/// An xz preset: a level from 0 to 9, optionally extreme (`9e`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XzPreset {
    /// 0 to 9.
    pub level: u32,
    /// The slower, sometimes smaller, extreme variant.
    pub extreme: bool,
}

/// The codec settings a writer uses (see "Configurable values").
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodecSettings {
    /// The zstd level of the ordinary zstd candidate.
    pub zstd_level: u32,
    /// The zstd level of the second candidate, which also uses
    /// long-distance matching.
    pub zstd_ultra_level: u32,
    /// The largest zstd window, as a power of two. A content's window is
    /// the smallest power of two that holds it, up to this.
    pub zstd_window_log_max: u32,
    /// The xz preset.
    pub xz_preset: XzPreset,
    /// The largest LZMA2 dictionary. A content's dictionary is the smallest
    /// power of two that holds it, up to this; it is also roughly the
    /// memory a reader needs to decode it.
    pub xz_dict_max: u32,
}

impl Default for CodecSettings {
    fn default() -> Self {
        Self {
            zstd_level: 19,
            zstd_ultra_level: 22,
            zstd_window_log_max: 27,
            xz_preset: XzPreset {
                level: 9,
                extreme: true,
            },
            xz_dict_max: 64 << 20,
        }
    }
}

impl CodecSettings {
    /// Check that every setting is in its range, and that what the writer
    /// produces stays within `reader` (normally the default reader limits),
    /// so a reader with those limits can open the archive.
    ///
    /// # Errors
    /// [`Error::Usage`] naming the first setting out of range.
    pub fn check(&self, reader: &ReaderLimits) -> Result<()> {
        let usage = |m: String| Err(Error::Usage(m));
        for (key, level) in [
            ("zstd-level", self.zstd_level),
            ("zstd-ultra-level", self.zstd_ultra_level),
        ] {
            if !(1..=ZSTD_MAX_LEVEL).contains(&level) {
                return usage(format!("{key} must be 1 to {ZSTD_MAX_LEVEL}"));
            }
        }
        let wl = self.zstd_window_log_max;
        if !(ZSTD_WINDOW_LOG_MIN..=ZSTD_WINDOW_LOG_WRITER_CEILING).contains(&wl) {
            return usage(format!(
                "zstd-window-log-max must be {ZSTD_WINDOW_LOG_MIN} to {ZSTD_WINDOW_LOG_WRITER_CEILING}"
            ));
        }
        if u64::from(wl) > reader.max_zstd_window_log {
            return usage(format!(
                "zstd-window-log-max {wl} is above the readers' max-zstd-window-log {}",
                reader.max_zstd_window_log
            ));
        }
        if self.xz_preset.level > 9 {
            return usage("xz-preset must be 0 to 9, optionally followed by e".into());
        }
        if !(XZ_DICT_MIN..=XZ_DICT_CEILING).contains(&self.xz_dict_max) {
            return usage(format!(
                "xz-dict-max must be {XZ_DICT_MIN} to {XZ_DICT_CEILING} bytes"
            ));
        }
        if u64::from(self.xz_dict_max) > reader.max_xz_memory {
            return usage(format!(
                "xz-dict-max {} is above the readers' max-xz-memory {}",
                self.xz_dict_max, reader.max_xz_memory
            ));
        }
        Ok(())
    }
}

/// `ZstdParams ::= SEQUENCE { level INTEGER, windowLog INTEGER,
/// longDistance BOOLEAN }`, the DER in a zstd blob's `CodecInfo.params`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Sequence)]
pub struct ZstdParams {
    /// The compression level.
    pub level: u32,
    /// The window, as a power of two: what the decoder must allow.
    pub window_log: u32,
    /// Whether long-distance matching was on.
    pub long_distance: bool,
}

/// `XzParams ::= SEQUENCE { preset INTEGER, extreme BOOLEAN,
/// dictSize INTEGER }`, the DER in an xz blob's `CodecInfo.params`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Sequence)]
pub struct XzParams {
    /// The preset level.
    pub preset: u32,
    /// Whether the extreme variant was used.
    pub extreme: bool,
    /// The LZMA2 dictionary size: roughly the memory a decoder needs.
    pub dict_size: u32,
}

/// One way of encoding a content, tried as a candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plan {
    /// Kept as it is.
    Stored,
    /// zstd at a level, with or without long-distance matching.
    Zstd {
        /// The level.
        level: u32,
        /// Long-distance matching.
        long_distance: bool,
    },
    /// xz with the settings' preset.
    Xz,
}

impl Plan {
    /// The codec this plan writes.
    #[must_use]
    pub const fn codec(self) -> Codec {
        match self {
            Self::Stored => Codec::Stored,
            Self::Zstd { .. } => Codec::Zstd,
            Self::Xz => Codec::Xz,
        }
    }
}

/// The candidates to try for one content, leaving out excluded codecs.
/// `stored` is always tried. The ultra zstd candidate is left out when its
/// level is the ordinary one's.
#[must_use]
pub fn plans(settings: &CodecSettings, exclude: &[Codec]) -> Vec<Plan> {
    let mut out = vec![Plan::Stored];
    if !exclude.contains(&Codec::Zstd) {
        out.push(Plan::Zstd {
            level: settings.zstd_level,
            long_distance: false,
        });
        if settings.zstd_ultra_level != settings.zstd_level {
            out.push(Plan::Zstd {
                level: settings.zstd_ultra_level,
                long_distance: true,
            });
        }
    }
    if !exclude.contains(&Codec::Xz) {
        out.push(Plan::Xz);
    }
    out
}

/// The smallest power of two (as its exponent) that is at least `size`,
/// within `min..=max`.
fn fit_log2(size: u64, min: u32, max: u32) -> u32 {
    let need = 64 - size.saturating_sub(1).leading_zeros();
    need.clamp(min, max)
}

/// The `impl` string of a zstd blob: the library and its exact version.
#[must_use]
pub fn zstd_impl() -> String {
    format!("zstd {}", zstd::zstd_safe::version_string())
}

/// The `impl` string of an xz blob: the library and its exact version.
#[must_use]
pub fn xz_impl() -> String {
    format!("xz {}", env!("LYSIS_XZ_VERSION"))
}

/// The `impl` string of a stored blob.
#[must_use]
pub fn stored_impl() -> String {
    crate::version_line()
}

/// Encode `input` (`size` bytes) with `plan` into `out`, and return the
/// `CodecInfo` to record. A stored plan copies the bytes.
///
/// # Errors
/// If reading, writing or the codec fails.
pub fn encode(
    plan: Plan,
    settings: &CodecSettings,
    size: u64,
    input: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<CodecInfo> {
    match plan {
        Plan::Stored => {
            io::copy(input, out)?;
            Ok(CodecInfo {
                codec: Codec::Stored,
                implementation: stored_impl(),
                params: None,
            })
        }
        Plan::Zstd {
            level,
            long_distance,
        } => {
            let window_log = fit_log2(size, ZSTD_WINDOW_LOG_MIN, settings.zstd_window_log_max);
            let mut enc = zstd::stream::write::Encoder::new(out, level.cast_signed())?;
            enc.include_contentsize(true)?;
            enc.set_pledged_src_size(Some(size))?;
            enc.window_log(window_log)?;
            enc.long_distance_matching(long_distance)?;
            io::copy(input, &mut enc)?;
            enc.finish()?;
            let params = ZstdParams {
                level,
                window_log,
                long_distance,
            };
            Ok(CodecInfo {
                codec: Codec::Zstd,
                implementation: zstd_impl(),
                params: Some(crate::container::octets(params.to_der()?)?),
            })
        }
        Plan::Xz => {
            let preset = settings.xz_preset;
            let dict_log = fit_log2(size, XZ_DICT_MIN.ilog2(), settings.xz_dict_max.ilog2());
            let dict_size = (1u32 << dict_log).min(settings.xz_dict_max);
            let flags = if preset.extreme {
                liblzma::stream::PRESET_EXTREME
            } else {
                0
            };
            let mut opts = liblzma::stream::LzmaOptions::new_preset(preset.level | flags)
                .map_err(|e| Error::Usage(format!("xz preset: {e}")))?;
            opts.dict_size(dict_size);
            let mut filters = liblzma::stream::Filters::new();
            filters.lzma2(&opts);
            let stream =
                liblzma::stream::Stream::new_stream_encoder(&filters, liblzma::stream::Check::None)
                    .map_err(|e| Error::Io(io::Error::other(e)))?;
            let mut enc = liblzma::write::XzEncoder::new_stream(out, stream);
            io::copy(input, &mut enc)?;
            enc.finish()?;
            let params = XzParams {
                preset: preset.level,
                extreme: preset.extreme,
                dict_size,
            };
            Ok(CodecInfo {
                codec: Codec::Xz,
                implementation: xz_impl(),
                params: Some(crate::container::octets(params.to_der()?)?),
            })
        }
    }
}

/// A writer that refuses to take more than `limit` bytes, so a payload that
/// decodes to more than its recorded size stops at once.
struct Capped<'a> {
    inner: &'a mut dyn Write,
    left: u64,
    over: bool,
}

impl Write for Capped<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.left {
            self.over = true;
            return Err(io::Error::other("decodes to more than its recorded size"));
        }
        let n = self.inner.write(buf)?;
        self.left -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn params<'a, T: Decode<'a>>(info: &'a CodecInfo, what: &str) -> Result<T> {
    let p = info
        .params
        .as_ref()
        .ok_or_else(|| Error::Format(format!("a {what} blob has no parameters")))?;
    T::from_der(p.as_bytes()).map_err(|e| Error::Format(format!("{what} parameters: {e}")))
}

/// Check what decoding a payload needs against `limits`, without decoding
/// it.
///
/// # Errors
/// [`Error::Limit`] when it needs more than the limits allow,
/// [`Error::Format`] when its parameters are malformed,
/// [`Error::Unsupported`] for a codec this version can't decode.
pub fn check_decodable(info: &CodecInfo, limits: &ReaderLimits) -> Result<()> {
    match info.codec {
        Codec::Stored => {
            if info.params.is_some() {
                return format_err("a stored blob has parameters");
            }
        }
        Codec::Zstd => {
            let p: ZstdParams = params(info, "zstd")?;
            if u64::from(p.window_log) > limits.max_zstd_window_log {
                return Err(Error::Limit(format!(
                    "the zstd window is 2^{}, above max-zstd-window-log {}",
                    p.window_log, limits.max_zstd_window_log
                )));
            }
        }
        Codec::Xz => {
            let p: XzParams = params(info, "xz")?;
            if u64::from(p.dict_size) > limits.max_xz_memory {
                return Err(Error::Limit(format!(
                    "the xz dictionary needs {} bytes of memory, above max-xz-memory {}",
                    p.dict_size, limits.max_xz_memory
                )));
            }
        }
        other => {
            return Err(Error::Unsupported(format!("the {} codec", name(other))));
        }
    }
    Ok(())
}

/// Decode a payload into `out`, which must receive exactly `decoded_size`
/// bytes. The payload must hold exactly one frame or stream and nothing
/// after it. The bytes in `out` are unverified until the caller has checked
/// them against the blob key.
///
/// # Errors
/// [`Error::Limit`] when the payload needs more memory than `limits`
/// allows, [`Error::Format`] when it doesn't decode, decodes to another
/// size or has bytes after its frame.
pub fn decode(
    info: &CodecInfo,
    decoded_size: u64,
    payload: &mut dyn Read,
    out: &mut dyn Write,
    limits: &ReaderLimits,
) -> Result<()> {
    check_decodable(info, limits)?;
    let mut capped = Capped {
        inner: out,
        left: decoded_size,
        over: false,
    };
    let what = name(info.codec);
    let rest = match info.codec {
        Codec::Zstd => {
            let mut dec = zstd::stream::read::Decoder::new(payload)?.single_frame();
            // The frame itself names its window; this makes libzstd hold it
            // to the limit too, whatever the parameters said.
            dec.window_log_max(u32::try_from(limits.max_zstd_window_log).unwrap_or(u32::MAX))?;
            let r = io::copy(&mut dec, &mut capped);
            decoded(r, &capped, what, true)?;
            trailing(dec.finish())?
        }
        Codec::Xz => {
            let stream = liblzma::stream::Stream::new_stream_decoder(limits.max_xz_memory, 0)
                .map_err(|e| Error::Io(io::Error::other(e)))?;
            let mut dec =
                liblzma::bufread::XzDecoder::new_stream(io::BufReader::new(payload), stream);
            let r = io::copy(&mut dec, &mut capped);
            decoded(r, &capped, what, false)?;
            trailing(dec.into_inner())?
        }
        _ => {
            io::copy(payload, &mut capped).map_err(|e| {
                if capped.over {
                    Error::Format(format!("a stored payload {e}"))
                } else {
                    Error::Io(e)
                }
            })?;
            0
        }
    };
    if rest != 0 {
        return format_err(format!("a {what} payload has bytes after its end"));
    }
    if capped.left != 0 {
        return format_err(format!(
            "a {what} payload decodes to fewer bytes than its recorded size"
        ));
    }
    Ok(())
}

/// Map a decoder's result to the library's errors.
fn decoded(r: io::Result<u64>, capped: &Capped<'_>, what: &str, zstd: bool) -> Result<()> {
    let Err(e) = r else { return Ok(()) };
    let text = e.to_string();
    if capped.over {
        return format_err(format!("a {what} payload {text}"));
    }
    let memory = if zstd {
        text.contains("too much memory") || text.contains("window")
    } else {
        text.contains("memory limit")
    };
    if memory {
        return Err(Error::Limit(format!(
            "decoding a {what} payload needs more memory than allowed: {text}"
        )));
    }
    format_err(format!("a {what} payload doesn't decode: {text}"))
}

/// Count what is left in a payload after its frame.
fn trailing(mut rest: impl Read) -> Result<u64> {
    Ok(io::copy(&mut rest, &mut io::sink())?)
}

/// One candidate's result: its codec and its encoded size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CandidateSize {
    /// The codec.
    pub codec: Codec,
    /// The encoded size in bytes.
    pub size: u64,
}

/// The order of candidates from best to worst, by the winner rule in
/// "Picking the winner": the smallest stable candidate is S, the smallest
/// experimental one E, and E is first only if E <= S x (1 - margin/100).
/// Among equal sizes, earlier candidates come first. The rest follow by
/// size, so a candidate that fails its round-trip check falls back to the
/// next one.
///
/// # Panics
/// If `margin_percent` is above 100.
#[must_use]
pub fn rank(candidates: &[CandidateSize], margin_percent: u32) -> Vec<usize> {
    assert!(margin_percent <= 100, "the margin is a percentage");
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    order.sort_by_key(|&i| (candidates[i].size, i));
    let best = |experimental: bool| {
        order
            .iter()
            .copied()
            .find(|&i| is_experimental(candidates[i].codec) == experimental)
    };
    if let (Some(s), Some(e)) = (best(false), best(true)) {
        let (s_size, e_size) = (
            u128::from(candidates[s].size),
            u128::from(candidates[e].size),
        );
        let first = if e_size * 100 <= s_size * u128::from(100 - margin_percent) {
            e
        } else {
            s
        };
        order.retain(|&i| i != first);
        order.insert(0, first);
    }
    order
}

/// The winner of [`rank`].
///
/// # Panics
/// If `candidates` is empty or `margin_percent` is above 100.
#[must_use]
pub fn pick_winner(candidates: &[CandidateSize], margin_percent: u32) -> usize {
    rank(candidates, margin_percent)[0]
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn text(n: usize) -> Vec<u8> {
        b"the quick brown fox jumps over the lazy dog. "
            .iter()
            .copied()
            .cycle()
            .take(n)
            .collect()
    }

    fn round_trip(plan: Plan, data: &[u8]) -> (CodecInfo, Vec<u8>) {
        let settings = CodecSettings::default();
        let mut out = Vec::new();
        let info = encode(
            plan,
            &settings,
            data.len() as u64,
            &mut Cursor::new(data),
            &mut out,
        )
        .expect("encode");
        let mut back = Vec::new();
        decode(
            &info,
            data.len() as u64,
            &mut Cursor::new(&out),
            &mut back,
            &ReaderLimits::default(),
        )
        .expect("decode");
        assert_eq!(back, data);
        (info, out)
    }

    #[test]
    fn every_plan_round_trips() {
        let data = text(100_000);
        for plan in plans(&CodecSettings::default(), &[]) {
            let (info, out) = round_trip(plan, &data);
            assert_eq!(info.codec, plan.codec());
            if plan != Plan::Stored {
                assert!(out.len() < data.len() / 10, "{plan:?}");
            }
        }
        round_trip(Plan::Xz, b"");
        round_trip(
            Plan::Zstd {
                level: 3,
                long_distance: false,
            },
            b"",
        );
    }

    #[test]
    fn the_parameters_say_what_a_reader_needs() {
        let (info, _) = round_trip(
            Plan::Zstd {
                level: 19,
                long_distance: true,
            },
            &text(5000),
        );
        let p = ZstdParams::from_der(info.params.expect("params").as_bytes()).expect("der");
        assert_eq!(
            p,
            ZstdParams {
                level: 19,
                window_log: 13,
                long_distance: true
            }
        );
        let (info, _) = round_trip(Plan::Xz, &text(5000));
        let p = XzParams::from_der(info.params.expect("params").as_bytes()).expect("der");
        assert_eq!(p.dict_size, 8192);
        assert!(p.extreme);
        assert!(info.implementation.starts_with("xz 5."));
        assert!(zstd_impl().starts_with("zstd 1."));
    }

    #[test]
    fn exclusion_leaves_out_codecs_but_never_stored() {
        let s = CodecSettings::default();
        assert_eq!(plans(&s, &[Codec::Zstd, Codec::Xz]), [Plan::Stored]);
        assert_eq!(plans(&s, &[Codec::Stored]).len(), 4);
        let same = CodecSettings {
            zstd_ultra_level: 19,
            ..s
        };
        assert_eq!(plans(&same, &[Codec::Xz]).len(), 2);
    }

    #[test]
    fn names_round_trip() {
        for c in [
            Codec::Stored,
            Codec::Zstd,
            Codec::Xz,
            Codec::OpenZl,
            Codec::Cmix,
        ] {
            assert_eq!(by_name(name(c)).expect("known"), c);
        }
        assert!(by_name("lz4").is_err());
    }

    #[test]
    fn settings_are_checked() {
        let r = ReaderLimits::default();
        CodecSettings::default().check(&r).expect("defaults");
        let bad = |f: fn(&mut CodecSettings)| {
            let mut s = CodecSettings::default();
            f(&mut s);
            s.check(&r).expect_err("bad").to_string()
        };
        assert!(bad(|s| s.zstd_level = 0).contains("zstd-level"));
        assert!(bad(|s| s.zstd_ultra_level = 23).contains("zstd-ultra-level"));
        assert!(bad(|s| s.zstd_window_log_max = 9).contains("zstd-window-log-max"));
        assert!(bad(|s| s.zstd_window_log_max = 28).contains("readers'"));
        assert!(bad(|s| s.xz_preset.level = 10).contains("xz-preset"));
        assert!(bad(|s| s.xz_dict_max = 1).contains("xz-dict-max"));
        let small = ReaderLimits {
            max_xz_memory: 1 << 20,
            ..r
        };
        assert!(
            CodecSettings::default()
                .check(&small)
                .expect_err("memory")
                .to_string()
                .contains("max-xz-memory")
        );
        let low = CodecSettings {
            xz_preset: XzPreset {
                level: 1,
                extreme: false,
            },
            ..CodecSettings::default()
        };
        let mut out = Vec::new();
        encode(Plan::Xz, &low, 3, &mut Cursor::new(b"abc"), &mut out).expect("xz 1");
    }

    fn decode_err(info: &CodecInfo, size: u64, payload: &[u8], limits: &ReaderLimits) -> Error {
        decode(
            info,
            size,
            &mut Cursor::new(payload),
            &mut Vec::new(),
            limits,
        )
        .expect_err("should fail")
    }

    #[test]
    fn decoding_checks_limits_sizes_and_framing() {
        let data = text(70_000);
        let lim = ReaderLimits::default();
        for plan in [
            Plan::Zstd {
                level: 19,
                long_distance: false,
            },
            Plan::Xz,
            Plan::Stored,
        ] {
            let (info, out) = round_trip(plan, &data);
            let n = data.len() as u64;
            assert!(matches!(
                decode_err(&info, n - 1, &out, &lim),
                Error::Format(m) if m.contains("more than its recorded size")
            ));
            assert!(matches!(
                decode_err(&info, n + 1, &out, &lim),
                Error::Format(m) if m.contains("fewer bytes")
            ));
            if plan != Plan::Stored {
                let mut extra = out.clone();
                extra.push(0);
                assert!(matches!(
                    decode_err(&info, n, &extra, &lim),
                    Error::Format(m) if m.contains("after its end")
                ));
                let mid = out.len() / 2;
                let mut bad = out.clone();
                bad[mid] ^= 0xff;
                // A changed byte may still decode (xz here keeps no check of
                // its own); the blob key catches it. It must never panic.
                let _ = decode(&info, n, &mut Cursor::new(&bad), &mut Vec::new(), &lim);
                assert!(matches!(
                    decode_err(&info, n, &out[..mid], &lim),
                    Error::Format(_)
                ));
            }
        }
        let (zinfo, zout) = round_trip(
            Plan::Zstd {
                level: 3,
                long_distance: false,
            },
            &data,
        );
        let small = ReaderLimits {
            max_zstd_window_log: 12,
            max_xz_memory: 4096,
            ..lim
        };
        assert!(matches!(
            decode_err(&zinfo, data.len() as u64, &zout, &small),
            Error::Limit(m) if m.contains("window")
        ));
        // Parameters that understate the window: libzstd still refuses.
        let lying = CodecInfo {
            params: Some(
                crate::container::octets(
                    ZstdParams {
                        level: 3,
                        window_log: 10,
                        long_distance: false,
                    }
                    .to_der()
                    .expect("der"),
                )
                .expect("octets"),
            ),
            ..zinfo.clone()
        };
        assert!(matches!(
            decode_err(&lying, data.len() as u64, &zout, &small),
            Error::Limit(_)
        ));
        let (xinfo, xout) = round_trip(Plan::Xz, &data);
        assert!(matches!(
            decode_err(&xinfo, data.len() as u64, &xout, &small),
            Error::Limit(m) if m.contains("memory")
        ));
        let xlying = CodecInfo {
            params: Some(
                crate::container::octets(
                    XzParams {
                        preset: 9,
                        extreme: true,
                        dict_size: 4096,
                    }
                    .to_der()
                    .expect("der"),
                )
                .expect("octets"),
            ),
            ..xinfo
        };
        assert!(matches!(
            decode_err(&xlying, data.len() as u64, &xout, &small),
            Error::Limit(_)
        ));
    }

    #[test]
    fn malformed_or_unknown_codec_info_is_refused() {
        let lim = ReaderLimits::default();
        let no_params = CodecInfo {
            codec: Codec::Zstd,
            implementation: zstd_impl(),
            params: None,
        };
        assert!(matches!(
            check_decodable(&no_params, &lim),
            Err(Error::Format(m)) if m.contains("no parameters")
        ));
        let junk = CodecInfo {
            params: Some(crate::container::octets(vec![1, 2]).expect("octets")),
            ..no_params.clone()
        };
        assert!(matches!(
            check_decodable(&junk, &lim),
            Err(Error::Format(m)) if m.contains("parameters")
        ));
        let stored_with = CodecInfo {
            codec: Codec::Stored,
            ..junk.clone()
        };
        assert!(check_decodable(&stored_with, &lim).is_err());
        let openzl = CodecInfo {
            codec: Codec::OpenZl,
            ..junk
        };
        assert!(matches!(
            check_decodable(&openzl, &lim),
            Err(Error::Unsupported(_))
        ));
    }

    fn sized(codec: Codec, size: u64) -> CandidateSize {
        CandidateSize { codec, size }
    }

    #[test]
    fn the_winner_rule() {
        let c = [
            sized(Codec::Stored, 1000),
            sized(Codec::Zstd, 400),
            sized(Codec::Xz, 400),
            sized(Codec::OpenZl, 360),
        ];
        assert_eq!(rank(&c, 10), [3, 1, 2, 0]);
        // The stable winner first, then the rest by size.
        assert_eq!(rank(&c, 11), [1, 3, 2, 0]);
        assert_eq!(pick_winner(&c[..3], 10), 1);
        assert_eq!(pick_winner(&[sized(Codec::OpenZl, 5)], 50), 0);
        assert_eq!(pick_winner(&[sized(Codec::Stored, 0)], 100), 0);
    }

    #[test]
    fn window_and_dictionary_fit_the_content() {
        assert_eq!(fit_log2(0, 10, 27), 10);
        assert_eq!(fit_log2(1024, 10, 27), 10);
        assert_eq!(fit_log2(1025, 10, 27), 11);
        assert_eq!(fit_log2(u64::MAX, 10, 27), 27);
    }
}
