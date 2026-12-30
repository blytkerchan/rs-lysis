//! Errors returned by the library.

use std::fmt;

/// Result type used throughout the library.
pub type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong while writing or reading an archive.
#[derive(Debug)]
pub enum Error {
    /// Reading or writing the underlying file failed.
    Io(std::io::Error),
    /// A record is not valid DER, or doesn't match the ASN.1 module.
    Der(der::Error),
    /// The file is DER but breaks a rule of the Lysis format.
    Format(String),
    /// The archive uses something this version of Lysis doesn't know.
    Unsupported(String),
    /// A stored digest doesn't match the bytes it covers.
    DigestMismatch(String),
    /// The caller asked for something the archive doesn't allow.
    Usage(String),
    /// Reading the archive would go past a limit the reader was given.
    Limit(String),
    /// The content needs a plugin step that no installed plugin offers.
    NeedsPlugin(String),
    /// A plugin that undoes a step failed, or couldn't be run.
    Plugin(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Der(e) => write!(f, "DER error: {e}"),
            Self::Format(m) => write!(f, "not a valid Lysis archive: {m}"),
            Self::Unsupported(m) => write!(f, "needs a newer lysis: {m}"),
            Self::DigestMismatch(m) => write!(f, "digest mismatch: {m}"),
            Self::Usage(m) => write!(f, "{m}"),
            Self::Limit(m) => write!(f, "over a reader limit: {m}"),
            Self::NeedsPlugin(m) => write!(f, "needs a plugin: {m}"),
            Self::Plugin(m) => write!(f, "a plugin failed: {m}"),
        }
    }
}

impl Error {
    /// The same error again, for a result that is kept and handed out more
    /// than once. An I/O error keeps its kind and message.
    #[must_use]
    pub fn again(&self) -> Self {
        match self {
            Self::Io(e) => Self::Io(std::io::Error::new(e.kind(), e.to_string())),
            Self::Der(e) => Self::Der(*e),
            Self::Format(m) => Self::Format(m.clone()),
            Self::Unsupported(m) => Self::Unsupported(m.clone()),
            Self::DigestMismatch(m) => Self::DigestMismatch(m.clone()),
            Self::Usage(m) => Self::Usage(m.clone()),
            Self::Limit(m) => Self::Limit(m.clone()),
            Self::NeedsPlugin(m) => Self::NeedsPlugin(m.clone()),
            Self::Plugin(m) => Self::Plugin(m.clone()),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Der(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<lysis_der::FramingError> for Error {
    fn from(e: lysis_der::FramingError) -> Self {
        match e {
            lysis_der::FramingError::Io(e) => Self::Io(e),
            lysis_der::FramingError::Malformed(m) => Self::Format(format!("a record has {m}")),
        }
    }
}

impl From<der::Error> for Error {
    fn from(e: der::Error) -> Self {
        Self::Der(e)
    }
}

pub(crate) fn format_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Format(msg.into()))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn every_error_says_what_kind_it_is() {
        let io = Error::from(std::io::Error::other("disk"));
        assert_eq!(io.to_string(), "I/O error: disk");
        assert!(io.source().is_some());
        let d = Error::from(der::Error::from(der::ErrorKind::Overflow));
        assert!(d.to_string().starts_with("DER error: "));
        assert!(d.source().is_some());
        let f = Error::Format("x".into());
        assert_eq!(f.to_string(), "not a valid Lysis archive: x");
        assert!(f.source().is_none());
        assert_eq!(
            Error::Unsupported("y".into()).to_string(),
            "needs a newer lysis: y"
        );
        assert_eq!(
            Error::DigestMismatch("z".into()).to_string(),
            "digest mismatch: z"
        );
        assert_eq!(Error::Usage("u".into()).to_string(), "u");
        assert_eq!(
            Error::Limit("l".into()).to_string(),
            "over a reader limit: l"
        );
        assert_eq!(
            Error::NeedsPlugin("p".into()).to_string(),
            "needs a plugin: p"
        );
        assert_eq!(Error::Plugin("q".into()).to_string(), "a plugin failed: q");
        assert!(format_err::<()>("m").is_err());
        for e in [
            io,
            d,
            f,
            Error::Unsupported("y".into()),
            Error::DigestMismatch("z".into()),
            Error::Usage("u".into()),
            Error::Limit("l".into()),
            Error::NeedsPlugin("p".into()),
            Error::Plugin("q".into()),
        ] {
            assert_eq!(e.again().to_string(), e.to_string());
        }
    }
}
