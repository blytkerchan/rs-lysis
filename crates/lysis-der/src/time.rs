//! A `GeneralizedTime` with a fraction of a second, which `der`'s own type
//! doesn't take: `YYYYMMDDHHMMSS`, then `.` and 1 to 9 digits with no
//! trailing zero when the fraction isn't zero, then `Z`, as DER asks. The
//! fraction stops at the nanosecond, the finest a system records.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use der::{
    DateTime, DecodeValue, EncodeValue, ErrorKind, FixedTag, Header, Length, Reader, Tag, Writer,
};

/// A time to the nanosecond, encoded as a DER `GeneralizedTime`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Time(Duration);

/// The most digits a fraction takes: nanoseconds.
const MAX_FRACTION: usize = 9;

/// `YYYYMMDDHHMMSS`.
const WHOLE: usize = 14;

impl Time {
    /// The time `since` the Unix epoch.
    ///
    /// # Errors
    /// When it is past the year 9999, which `GeneralizedTime` can't hold.
    pub fn from_unix_duration(since: Duration) -> der::Result<Self> {
        DateTime::from_unix_duration(Duration::from_secs(since.as_secs()))?;
        Ok(Self(since))
    }

    /// `when`, which must be at or after the Unix epoch.
    ///
    /// # Errors
    /// When it is before 1970 or past the year 9999.
    pub fn from_system_time(when: SystemTime) -> der::Result<Self> {
        let since = when
            .duration_since(UNIX_EPOCH)
            .map_err(|_| der::Error::from(ErrorKind::DateTime))?;
        Self::from_unix_duration(since)
    }

    /// How long after the Unix epoch it is.
    #[must_use]
    pub const fn to_unix_duration(self) -> Duration {
        self.0
    }

    /// As a `SystemTime`.
    #[must_use]
    pub fn to_system_time(self) -> SystemTime {
        UNIX_EPOCH + self.0
    }

    /// The text of the encoding.
    fn text(self) -> der::Result<String> {
        let d = DateTime::from_unix_duration(Duration::from_secs(self.0.as_secs()))?;
        let mut s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}",
            d.year(),
            d.month(),
            d.day(),
            d.hour(),
            d.minutes(),
            d.seconds()
        );
        let nanos = self.0.subsec_nanos();
        if nanos != 0 {
            let digits = format!("{nanos:09}");
            s.push('.');
            s.push_str(digits.trim_end_matches('0'));
        }
        s.push('Z');
        Ok(s)
    }

    /// Read the text of an encoding, by DER's rules.
    fn parse(text: &[u8]) -> der::Result<Self> {
        let bad = || der::Error::from(ErrorKind::DateTime);
        let Some((&b'Z', text)) = text.split_last() else {
            return Err(bad());
        };
        let (body, rest) = text.split_at_checked(WHOLE).ok_or_else(bad)?;
        if !body.iter().all(u8::is_ascii_digit) {
            return Err(bad());
        }
        let num = |at: usize, len: usize| -> u32 {
            body[at..at + len]
                .iter()
                .fold(0, |n, d| n * 10 + u32::from(d - b'0'))
        };
        let nanos = match rest {
            [] => 0,
            [b'.', digits @ ..]
                if (1..=MAX_FRACTION).contains(&digits.len())
                    && digits.iter().all(u8::is_ascii_digit)
                    && digits.last() != Some(&b'0') =>
            {
                let n = digits
                    .iter()
                    .fold(0u32, |n, d| n * 10 + u32::from(d - b'0'));
                n * 10u32.pow(u32::try_from(MAX_FRACTION - digits.len()).map_err(|_| bad())?)
            }
            _ => return Err(bad()),
        };
        let year = u16::try_from(num(0, 4)).map_err(|_| bad())?;
        let part = |at: usize| u8::try_from(num(at, 2)).map_err(|_| bad());
        let d = DateTime::new(year, part(4)?, part(6)?, part(8)?, part(10)?, part(12)?)?;
        Ok(Self(
            d.unix_duration() + Duration::from_nanos(u64::from(nanos)),
        ))
    }
}

impl FixedTag for Time {
    const TAG: Tag = Tag::GeneralizedTime;
}

impl EncodeValue for Time {
    fn value_len(&self) -> der::Result<Length> {
        Length::try_from(self.text()?.len())
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        writer.write(self.text()?.as_bytes())
    }
}

impl<'a> DecodeValue<'a> for Time {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> der::Result<Self> {
        let len = usize::try_from(header.length())?;
        // The longest text: 14 digits, a point, 9 digits and Z.
        if len > WHOLE + 1 + MAX_FRACTION + 1 {
            return Err(ErrorKind::DateTime.into());
        }
        let mut buf = [0u8; WHOLE + 1 + MAX_FRACTION + 1];
        let text = reader.read_into(&mut buf[..len])?;
        Self::parse(text)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use der::{Decode, Encode};

    use super::*;

    fn at(secs: u64, nanos: u32) -> Time {
        Time::from_unix_duration(Duration::new(secs, nanos)).expect("time")
    }

    #[test]
    fn times_round_trip_with_the_shortest_fraction() {
        for (t, text) in [
            (at(1_766_102_400, 0), "20251219000000Z"),
            (at(1_766_102_400, 500_000_000), "20251219000000.5Z"),
            (at(1_766_102_400, 123_456_789), "20251219000000.123456789Z"),
            (at(1_766_102_400, 1_000), "20251219000000.000001Z"),
        ] {
            let der = t.to_der().expect("encode");
            assert_eq!(&der[2..], text.as_bytes());
            assert_eq!(der[0], 0x18);
            assert_eq!(Time::from_der(&der).expect("decode"), t);
            assert_eq!(Time::from_unix_duration(t.to_unix_duration()), Ok(t));
        }
        // Windows keeps a time to 100 ns, so a SystemTime round trip is
        // checked at that grain.
        let t = at(1_766_102_400, 123_456_700);
        assert_eq!(Time::from_system_time(t.to_system_time()), Ok(t));
    }

    #[test]
    fn times_that_break_der_are_refused() {
        let wrap = |text: &str| {
            let mut v = vec![0x18, u8::try_from(text.len()).expect("short")];
            v.extend_from_slice(text.as_bytes());
            v
        };
        for bad in [
            "20251219000000",
            "20251219000000.Z",
            "20251219000000.50Z",
            "20251219000000.1234567891Z",
            "20251219000000,5Z",
            "2025121900000Z",
            "2025121900000aZ",
            "20251219000000.5aZ",
            "20251319000000Z",
            "20251219000000+0100",
            "20251219000000.123456789012345678Z",
            "20251219000000.1234567890123Z",
        ] {
            assert!(Time::from_der(&wrap(bad)).is_err(), "{bad}");
        }
        assert!(Time::from_system_time(UNIX_EPOCH - Duration::from_secs(1)).is_err());
        assert!(Time::from_unix_duration(Duration::from_secs(300_000_000_000)).is_err());
    }
}
