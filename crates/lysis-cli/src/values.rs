//! Parsing and showing setting values: sizes such as `64MiB`, percentages,
//! xz presets such as `9e`, hash and codec names. The config file and the
//! command line take the same spellings.

use std::time::Duration;

use lysis::HashAlgorithm;
use lysis::codec::{self, XzPreset};
use lysis::format::Codec;

const UNITS: [(&str, u64); 4] = [
    ("TiB", 1 << 40),
    ("GiB", 1 << 30),
    ("MiB", 1 << 20),
    ("KiB", 1 << 10),
];

/// A size: a whole number of bytes, optionally with `KiB`, `MiB`, `GiB` or
/// `TiB`.
///
/// # Errors
/// A message for anything else, or a size over 2^64 - 1.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (digits, unit) = (&s[..split], s[split..].trim());
    let bad = || format!("{s:?} isn't a size; use bytes or KiB, MiB, GiB or TiB, as in 64MiB");
    let n: u64 = digits.parse().map_err(|_| bad())?;
    let scale = match unit {
        "" | "B" => 1,
        u => UNITS
            .iter()
            .find(|(name, _)| *name == u)
            .map(|(_, scale)| *scale)
            .ok_or_else(bad)?,
    };
    n.checked_mul(scale)
        .ok_or_else(|| format!("{s:?} is too large"))
}

/// A size in the largest unit that divides it, as [`parse_size`] reads it.
#[must_use]
pub fn show_size(n: u64) -> String {
    UNITS
        .iter()
        .find(|(_, scale)| n != 0 && n.is_multiple_of(*scale))
        .map_or_else(
            || n.to_string(),
            |(name, scale)| format!("{}{name}", n / scale),
        )
}

/// A whole number.
///
/// # Errors
/// A message for anything else.
pub fn parse_count(s: &str) -> Result<u64, String> {
    s.trim()
        .parse()
        .map_err(|_| format!("{s:?} isn't a whole number"))
}

/// A percentage: a whole number, optionally followed by `%`.
///
/// # Errors
/// A message for anything else.
pub fn parse_percent(s: &str) -> Result<u32, String> {
    let t = s.trim();
    t.strip_suffix('%')
        .unwrap_or(t)
        .trim()
        .parse()
        .map_err(|_| format!("{s:?} isn't a percentage such as 10%"))
}

/// An xz preset: a level, optionally followed by `e` for extreme.
///
/// # Errors
/// A message for anything else. The level's range is checked with the
/// other codec settings.
pub fn parse_preset(s: &str) -> Result<XzPreset, String> {
    let t = s.trim();
    let (digits, extreme) = t.strip_suffix('e').map_or((t, false), |d| (d, true));
    digits
        .parse()
        .map(|level| XzPreset { level, extreme })
        .map_err(|_| format!("{s:?} isn't an xz preset such as 9e"))
}

/// An xz preset as [`parse_preset`] reads it.
#[must_use]
pub fn show_preset(p: XzPreset) -> String {
    format!("{}{}", p.level, if p.extreme { "e" } else { "" })
}

/// A hash name, such as `sha2-256`.
///
/// # Errors
/// A message naming the hashes for an unknown one.
pub fn parse_hash(s: &str) -> Result<HashAlgorithm, String> {
    HashAlgorithm::by_name(s.trim()).map_err(|_| {
        let names: Vec<_> = HashAlgorithm::ALL.iter().map(|h| h.name()).collect();
        format!("unknown hash {s:?}; use one of {}", names.join(", "))
    })
}

/// A codec name, such as `zstd`.
///
/// # Errors
/// A message for an unknown one.
pub fn parse_codec(s: &str) -> Result<Codec, String> {
    codec::by_name(s.trim()).map_err(|e| e.to_string())
}

/// A list of codecs as the config file writes it.
#[must_use]
pub fn show_codecs(list: &[Codec]) -> String {
    let names: Vec<_> = list.iter().map(|c| codec::name(*c)).collect();
    format!("[{}]", names.join(", "))
}

const TIME_UNITS: [(&str, u64); 5] = [
    ("d", 86_400_000),
    ("h", 3_600_000),
    ("m", 60_000),
    ("s", 1_000),
    ("ms", 1),
];

/// A length of time: a whole number with `ms`, `s`, `m`, `h` or `d`; a bare
/// number is seconds.
///
/// # Errors
/// A message for anything else, or a time too long to hold.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (digits, unit) = (&s[..split], s[split..].trim());
    let bad = || format!("{s:?} isn't a time; use ms, s, m, h or d, as in 60s");
    let n: u64 = digits.parse().map_err(|_| bad())?;
    let unit = if unit.is_empty() { "s" } else { unit };
    let scale = TIME_UNITS
        .iter()
        .find(|(name, _)| *name == unit)
        .map(|(_, scale)| *scale)
        .ok_or_else(bad)?;
    n.checked_mul(scale)
        .map(Duration::from_millis)
        .ok_or_else(|| format!("{s:?} is too long"))
}

/// A length of time as [`parse_duration`] reads it: in whole days or hours
/// when it is one, else in seconds, or milliseconds when it isn't whole
/// seconds.
#[must_use]
pub fn show_duration(d: Duration) -> String {
    let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    let (name, scale) = TIME_UNITS
        .iter()
        .copied()
        .filter(|(name, _)| *name != "m")
        .find(|(_, scale)| ms >= *scale && ms.is_multiple_of(*scale))
        .unwrap_or(("s", 1_000));
    format!("{}{name}", ms / scale)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn times_take_units_and_seconds_by_default() {
        assert_eq!(parse_duration("60"), Ok(Duration::from_secs(60)));
        assert_eq!(parse_duration(" 5 m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_duration("250ms"), Ok(Duration::from_millis(250)));
        assert_eq!(parse_duration("7d"), Ok(Duration::from_secs(7 * 86_400)));
        assert_eq!(parse_duration("2h"), Ok(Duration::from_secs(7200)));
        for bad in ["", "s", "1.5s", "-1s", "5 minutes", "1w"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
        assert!(
            parse_duration("99999999999999999d")
                .unwrap_err()
                .contains("too long")
        );
        assert_eq!(show_duration(Duration::from_secs(60)), "60s");
        assert_eq!(show_duration(Duration::from_secs(300)), "300s");
        assert_eq!(show_duration(Duration::from_secs(7200)), "2h");
        assert_eq!(show_duration(Duration::from_millis(1500)), "1500ms");
        assert_eq!(show_duration(Duration::from_secs(7 * 86_400)), "7d");
        assert_eq!(show_duration(Duration::ZERO), "0s");
    }

    #[test]
    fn sizes_take_binary_units() {
        assert_eq!(parse_size("1024"), Ok(1024));
        assert_eq!(parse_size(" 64MiB "), Ok(64 << 20));
        assert_eq!(parse_size("2 GiB"), Ok(2 << 30));
        assert_eq!(parse_size("1TiB"), Ok(1 << 40));
        assert_eq!(parse_size("3B"), Ok(3));
        for bad in ["", "MiB", "64MB", "1.5GiB", "-1", "64mib"] {
            assert!(parse_size(bad).is_err(), "{bad}");
        }
        assert!(
            parse_size("99999999999TiB")
                .unwrap_err()
                .contains("too large")
        );
        assert_eq!(show_size(64 << 20), "64MiB");
        assert_eq!(show_size(1536), "1536");
        assert_eq!(show_size(0), "0");
        assert_eq!(show_size(1 << 40), "1TiB");
        assert_eq!(show_size(3 << 10), "3KiB");
    }

    #[test]
    fn counts_percents_and_presets() {
        assert_eq!(parse_count("27"), Ok(27));
        assert!(parse_count("27x").is_err());
        assert_eq!(parse_percent("10"), Ok(10));
        assert_eq!(parse_percent("10%"), Ok(10));
        assert_eq!(parse_percent(" 5 % "), Ok(5));
        assert!(parse_percent("ten").is_err());
        let p = parse_preset("9e").expect("9e");
        assert_eq!(
            p,
            XzPreset {
                level: 9,
                extreme: true
            }
        );
        assert_eq!(show_preset(p), "9e");
        let p = parse_preset("6").expect("6");
        assert_eq!(show_preset(p), "6");
        assert!(parse_preset("e").is_err());
        assert!(parse_preset("9x").is_err());
    }

    #[test]
    fn hash_and_codec_names() {
        assert_eq!(parse_hash("sha3-512"), Ok(HashAlgorithm::Sha3_512));
        assert!(parse_hash("md5").unwrap_err().contains("sha2-256"));
        assert_eq!(parse_codec("xz"), Ok(Codec::Xz));
        assert!(parse_codec("lz4").is_err());
        assert_eq!(show_codecs(&[]), "[]");
        assert_eq!(show_codecs(&[Codec::Zstd, Codec::Xz]), "[zstd, xz]");
    }
}
