//! The plugin host's view of a child's pipes: start a child with its three
//! pipes, then wait, by a deadline, until one is ready and move what is.
//!
//! One module per platform, behind the same interface, so the host drives a
//! process the same way on every system and starts no thread:
//!
//! - on Unix, [`Pipes::turn`] polls non-blocking pipes (and, on Linux, a
//!   pidfd for the child's exit), with safe code;
//! - on Windows, it waits on overlapped reads and writes (and the child's
//!   process handle) with `WaitForMultipleObjects`. That needs `unsafe`,
//!   which the rest of the workspace forbids; it stays in this crate's
//!   Windows module.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use std::io;
use std::process::Child;
use std::time::Duration;

#[cfg(unix)]
#[forbid(unsafe_code)]
mod unix;
#[cfg(unix)]
pub use unix::{Pipes, spawn};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{Pipes, spawn};

/// How much a turn reads from, or writes to, a pipe at most.
pub const CHUNK: usize = 64 << 10;

/// How long a turn sleeps when it has nothing to wait on and no deadline.
const IDLE: Duration = Duration::from_millis(5);

/// What a turn waits for.
#[derive(Clone, Copy, Debug, Default)]
pub struct Want<'a> {
    /// Octets to write to the child's standard input; empty for none. On
    /// Windows a write started in an earlier turn may still be under way:
    /// pass the same octets until [`Events::written`] says how many went.
    pub write: &'a [u8],
    /// Read the child's standard output.
    pub stdout: bool,
    /// Read the child's standard error.
    pub stderr: bool,
    /// Wake when the child exits, where the system can say so (a pidfd on
    /// Linux, the process handle on Windows). Elsewhere the caller looks for
    /// the exit itself, with a short timeout.
    pub exit: Option<&'a Child>,
}

/// What a turn moved. A read of 0 octets is the end of that pipe; the
/// octets read are [`Pipes::stdout_data`] or [`Pipes::stderr_data`].
#[derive(Debug, Default)]
pub struct Events {
    /// How much of [`Want::write`] was written, or why nothing can be.
    pub written: Option<io::Result<usize>>,
    /// How much was read from standard output.
    pub stdout: Option<io::Result<usize>>,
    /// How much was read from standard error.
    pub stderr: Option<io::Result<usize>>,
    /// The child may have exited: look.
    pub exited: bool,
}
