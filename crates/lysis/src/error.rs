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

impl From<der::Error> for Error {
    fn from(e: der::Error) -> Self {
        Self::Der(e)
    }
}

pub(crate) fn format_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Format(msg.into()))
}
