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
//!
//! It also starts a plugin's checked copy ([`Program`]) and holds it in the
//! sandbox ([`command`]): on Linux, between fork and exec, which needs
//! `unsafe` too and stays in the `exec` module; on Windows, with
//! `CreateProcessW`'s attribute list (an AppContainer, a job object and
//! only the three pipes), in the `winproc` module.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use std::io;
use std::time::Duration;

#[forbid(unsafe_code)]
mod program;
pub use program::Program;

#[cfg(unix)]
#[forbid(unsafe_code)]
mod unix;
#[cfg(unix)]
pub use unix::{Pipes, spawn};

#[cfg(unix)]
mod exec;
#[cfg(unix)]
pub use exec::command;
/// A started child: on Unix, the standard library's.
#[cfg(unix)]
pub use std::process::{Child, Command};

#[cfg(any(windows, test))]
#[forbid(unsafe_code)]
mod profile_name;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod winproc;
#[cfg(windows)]
pub use windows::{Pipes, spawn};
#[cfg(windows)]
pub use winproc::{Child, Command, PROFILE, command};

/// Remove what Lysis's sandbox left on the system, if anything: on
/// Windows, the shared AppContainer profile (`Vlinder.Lysis.Plugin`) an
/// earlier build made, and every per-start profile whose run of Lysis is
/// gone (killed before it could remove its own; each run's first
/// sandboxed start also sweeps them, once, so a long-lived host calls this
/// to sweep again). A profile whose run still goes on, or can't be told,
/// is kept. Elsewhere there is nothing.
///
/// # Errors
/// When there is something and it can't be removed.
pub fn remove_sandbox_profile() -> io::Result<()> {
    #[cfg(windows)]
    {
        winproc::remove_profile()
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// How a plugin is held when it starts.
#[derive(Clone, Copy, Debug)]
pub struct Sandbox {
    /// Whether it runs in the sandbox: no files, no network, no processes.
    /// Where Lysis has no sandbox, [`command`] refuses to start it with
    /// this set.
    pub enabled: bool,
    /// Its address-space limit, in octets, from its first instruction (on
    /// Linux; on Windows the job object's memory limit).
    pub max_memory: u64,
    /// Whether the sandbox adds Landlock where the kernel has it: always,
    /// in Lysis. Off only to test the seccomp filter on its own, as on a
    /// kernel without Landlock; never off outside tests.
    #[doc(hidden)]
    pub landlock: bool,
}

/// Whether Lysis has a plugin sandbox on this system: Linux (on x86-64,
/// AArch64 and RISC-V 64) and Windows.
#[must_use]
pub const fn sandbox_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        exec::sandbox_available()
    }
    #[cfg(windows)]
    {
        true
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        false
    }
}

/// Whether the sandbox can add Landlock to its seccomp filter here (Linux
/// 5.13 and later, where it is turned on). Without it, a sandboxed plugin
/// still can't open a file or a socket, but the caller should say once that
/// Landlock is missing.
#[must_use]
pub fn landlock_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        exec::landlock_available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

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
