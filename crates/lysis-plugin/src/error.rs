//! What can go wrong talking to a plugin.

use std::fmt;

/// What went wrong, without what the plugin wrote on standard error.
#[derive(Debug)]
pub enum ErrorKind {
    /// The host refused to send a request: the plugin doesn't offer that
    /// step or read that format. The plugin is still running.
    Refused(String),
    /// The plugin answered a request with `failed`. It is still running.
    Failed(String),
    /// The plugin broke the protocol. It has been killed.
    Protocol(String),
    /// The plugin ran past its time limit. It has been killed.
    TimedOut(std::time::Duration),
    /// The plugin exited, or closed its output, before it answered.
    Exited(String),
    /// The plugin was already stopped by an earlier error.
    Stopped,
    /// Starting the plugin, or a pipe to it, failed.
    Io(std::io::Error),
}

/// A plugin error, with what the plugin wrote on standard error (escaped,
/// and at most the host's limit of it) when it was stopped.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    stderr: Vec<u8>,
}

/// A result with an [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// An error with nothing from standard error.
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            stderr: Vec::new(),
        }
    }

    /// A protocol error.
    #[must_use]
    pub fn protocol(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Protocol(msg.into()))
    }

    /// The same error, with what the plugin wrote on standard error.
    #[must_use]
    pub fn with_stderr(mut self, stderr: Vec<u8>) -> Self {
        self.stderr = stderr;
        self
    }

    /// What went wrong.
    #[must_use]
    pub const fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    /// What the plugin wrote on standard error, as kept (not escaped).
    #[must_use]
    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }

    /// Whether the plugin is still running after this error.
    #[must_use]
    pub const fn plugin_running(&self) -> bool {
        matches!(self.kind, ErrorKind::Refused(_) | ErrorKind::Failed(_))
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::new(ErrorKind::Io(e))
    }
}

/// Text from a plugin with everything but printable ASCII escaped (control
/// characters as `\n` or `\u{1b}`, anything else as `\u{...}`, octets that
/// aren't UTF-8 as `\u{fffd}`), so a plugin can neither drive the terminal
/// nor reorder what it shows with bidirectional or invisible characters.
#[must_use]
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in String::from_utf8_lossy(bytes).chars() {
        if c == ' ' || c.is_ascii_graphic() {
            out.push(c);
        } else if c.is_ascii() {
            out.extend(c.escape_debug());
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::Refused(m) => write!(f, "not sent to the plugin: {m}")?,
            ErrorKind::Failed(m) => write!(f, "the plugin failed: {}", escape(m.as_bytes()))?,
            ErrorKind::Protocol(m) => write!(f, "the plugin broke the protocol: {m}")?,
            ErrorKind::TimedOut(d) => write!(f, "the plugin timed out after {d:?}")?,
            ErrorKind::Exited(m) => write!(f, "the plugin exited before it answered ({m})")?,
            ErrorKind::Stopped => write!(f, "the plugin was stopped by an earlier error")?,
            ErrorKind::Io(e) => write!(f, "talking to the plugin: {e}")?,
        }
        if !self.stderr.is_empty() {
            write!(f, "; it wrote: {}", escape(&self.stderr))?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_shows_control_characters_and_bad_utf8() {
        assert_eq!(escape(b"a\x1b[31m\n\xff'b"), "a\\u{1b}[31m\\n\\u{fffd}'b");
        assert_eq!(
            escape("é\u{202e}\u{200b}".as_bytes()),
            "\\u{e9}\\u{202e}\\u{200b}"
        );
    }

    #[test]
    fn every_kind_displays() {
        let io = std::io::Error::other("pipe");
        let cases = [
            (ErrorKind::Refused("r".into()), "not sent"),
            (ErrorKind::Failed("f\x07".into()), "failed: f\\u{7}"),
            (ErrorKind::Protocol("p".into()), "broke the protocol: p"),
            (
                ErrorKind::TimedOut(std::time::Duration::from_secs(1)),
                "timed out after 1s",
            ),
            (ErrorKind::Exited("exit status: 2".into()), "exited before"),
            (ErrorKind::Stopped, "earlier error"),
            (ErrorKind::Io(io), "pipe"),
        ];
        for (kind, want) in cases {
            let running = matches!(kind, ErrorKind::Refused(_) | ErrorKind::Failed(_));
            let e = Error::new(kind);
            assert_eq!(e.plugin_running(), running);
            assert!(e.to_string().contains(want), "{e}");
            assert!(e.stderr().is_empty());
        }
        let e = Error::protocol("x").with_stderr(b"oops\x1b".to_vec());
        assert!(e.to_string().ends_with("; it wrote: oops\\u{1b}"), "{e}");
        assert!(matches!(e.kind(), ErrorKind::Protocol(_)));
        let e: Error = std::io::Error::other("y").into();
        assert!(matches!(e.kind(), ErrorKind::Io(_)));
    }
}
