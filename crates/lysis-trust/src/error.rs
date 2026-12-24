//! Why a plugin was refused.

use std::fmt;

/// What kind of refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    /// The manifest or a certificate isn't the DER it should be.
    Damaged,
    /// Over one of the [`crate::TrustLimits`].
    Limit,
    /// Something this build doesn't support yet (a newer interface version,
    /// a loader).
    Unsupported,
    /// No signature's path reaches a built-in root.
    Untrusted,
    /// A signature's path reaches a built-in root, but a check failed.
    Refused,
}

/// A refusal, with a message for people.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

/// A result with this crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// A refusal of `kind`.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// The kind of refusal.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The message alone.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

pub(crate) fn damaged<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::new(ErrorKind::Damaged, message))
}

pub(crate) fn refused<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::new(ErrorKind::Refused, message))
}

pub(crate) fn limit<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::new(ErrorKind::Limit, message))
}

pub(crate) fn unsupported<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::new(ErrorKind::Unsupported, message))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn shows_its_message_and_kind() {
        let e = Error::new(ErrorKind::Limit, "too big");
        assert_eq!(e.to_string(), "too big");
        assert_eq!(e.message(), "too big");
        assert_eq!(e.kind(), ErrorKind::Limit);
        assert_eq!(damaged::<()>("d").unwrap_err().kind(), ErrorKind::Damaged);
        assert_eq!(refused::<()>("r").unwrap_err().kind(), ErrorKind::Refused);
        assert_eq!(limit::<()>("l").unwrap_err().kind(), ErrorKind::Limit);
        assert_eq!(
            unsupported::<()>("u").unwrap_err().kind(),
            ErrorKind::Unsupported
        );
    }
}
