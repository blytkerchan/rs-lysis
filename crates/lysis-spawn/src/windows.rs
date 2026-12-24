//! The Windows loop: overlapped pipes, waited on with
//! `WaitForMultipleObjects`.
//!
//! [`pipe`] makes a pipe the way Rust's standard library makes a child's:
//! a named pipe with a unique random name, its first and only instance,
//! refusing remote clients, whose other end is opened at once, so no other
//! process can join it. Unlike the standard library's, the host keeps its end
//! as an [`AsyncPipe`]: one read or write at a time is started on it and
//! finishes in the background, and [`wait_any`] waits for any of them, the
//! child's exit or a deadline. Dropping an [`AsyncPipe`] cancels what it has
//! started and waits for the cancel before the buffer and the `OVERLAPPED`
//! are freed.

#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::os::windows::io::{
    AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle,
};
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
    FILE_WRITE_ATTRIBUTES, OPEN_EXISTING, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, ReadFile,
    WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, WaitForMultipleObjects, WaitForSingleObject,
};

use crate::{CHUNK, Events, IDLE, Want};

/// Which way the host's end of a pipe goes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Direction {
    /// The host reads: the child's standard output or error.
    Read,
    /// The host writes: the child's standard input.
    Write,
}

/// What an [`AsyncPipe`] is doing.
#[derive(Debug)]
enum State {
    Idle,
    Pending,
    Done(io::Result<usize>),
}

/// The host's end of a pipe, doing one overlapped read or write at a time.
pub(crate) struct AsyncPipe {
    handle: OwnedHandle,
    event: OwnedHandle,
    direction: Direction,
    // Boxed so their addresses stay put while the system writes to them.
    overlapped: Box<OVERLAPPED>,
    buf: Box<[u8]>,
    state: State,
}

// SAFETY: the raw pointer in `overlapped` is the event handle this value owns;
// the system may finish the I/O whatever thread owns the value, and the boxes
// keep the addresses the system holds while it is moved.
unsafe impl Send for AsyncPipe {}

impl std::fmt::Debug for AsyncPipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncPipe")
            .field("direction", &self.direction)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

fn last_error() -> u32 {
    // SAFETY: no arguments; reads the calling thread's last error.
    unsafe { GetLastError() }
}

/// A unique pipe name: this process, a counter and a random number.
fn name() -> Vec<u16> {
    static N: AtomicU64 = AtomicU64::new(0);
    let random = RandomState::new().build_hasher().finish();
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!(r"\\.\pipe\lysis-{}-{n}-{random:016x}", std::process::id())
        .encode_utf16()
        .chain(Some(0))
        .collect()
}

fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `h` is a valid handle the call that returned it gave this
    // process to own, and nothing else closes it.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
}

/// Make a pipe for a child: the host's end, going `direction`, with a
/// buffer of `size` octets for each read or write, and the child's end, for
/// `std::process::Stdio::from` (which makes an inheritable copy of it).
///
/// # Errors
/// When the system can't make the pipe, its event or its buffer.
pub(crate) fn pipe(direction: Direction, size: usize) -> io::Result<(AsyncPipe, OwnedHandle)> {
    let name = name();
    let size = size.clamp(1, u32::MAX as usize);
    let (access, theirs) = match direction {
        Direction::Read => (PIPE_ACCESS_INBOUND, GENERIC_WRITE | FILE_READ_ATTRIBUTES),
        Direction::Write => (PIPE_ACCESS_OUTBOUND, GENERIC_READ | FILE_WRITE_ATTRIBUTES),
    };
    // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call;
    // no security attributes, so the default ones, as the standard library's.
    let ours = owned(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            access | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            ptr::null(),
        )
    })?;
    // SAFETY: as above; no sharing, no security attributes, synchronous I/O
    // for the child.
    let theirs = owned(unsafe {
        CreateFileW(
            name.as_ptr(),
            theirs,
            0,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    })?;
    // SAFETY: no security attributes, manual reset, not signalled, no name.
    let event = owned(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })?;
    let pipe = AsyncPipe {
        handle: ours,
        event,
        direction,
        overlapped: Box::default(),
        buf: vec![0; size].into_boxed_slice(),
        state: State::Idle,
    };
    Ok((pipe, theirs))
}

/// Whether `code` says the other end of the pipe is closed.
const fn closed(code: u32) -> bool {
    code == ERROR_BROKEN_PIPE || code == ERROR_HANDLE_EOF
}

impl AsyncPipe {
    /// The result of an operation that failed with `code`: the end of the
    /// pipe, for a read, when the other end is closed.
    fn failed(&self, code: u32) -> io::Result<usize> {
        if self.direction == Direction::Read && closed(code) {
            Ok(0)
        } else {
            Err(io::Error::from_raw_os_error(code as i32))
        }
    }

    fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle() as HANDLE
    }

    /// Start a read or write of `len` octets of the buffer, unless one is
    /// started or finished and not yet taken.
    fn start(&mut self, len: usize) {
        if !matches!(self.state, State::Idle) {
            return;
        }
        *self.overlapped = OVERLAPPED::default();
        self.overlapped.hEvent = self.event.as_raw_handle() as HANDLE;
        let len = u32::try_from(len.min(self.buf.len())).unwrap_or(u32::MAX);
        let ok = match self.direction {
            // SAFETY: the handle is open; the buffer and the OVERLAPPED are
            // boxed and outlive the read: `Drop` cancels it and waits.
            Direction::Read => unsafe {
                ReadFile(
                    self.raw(),
                    self.buf.as_mut_ptr(),
                    len,
                    ptr::null_mut(),
                    &raw mut *self.overlapped,
                )
            },
            // SAFETY: as for the read.
            Direction::Write => unsafe {
                WriteFile(
                    self.raw(),
                    self.buf.as_ptr(),
                    len,
                    ptr::null_mut(),
                    &raw mut *self.overlapped,
                )
            },
        };
        // Finished at once or not, the event is set when it finishes.
        let code = if ok == 0 {
            last_error()
        } else {
            ERROR_IO_PENDING
        };
        self.state = if code == ERROR_IO_PENDING {
            State::Pending
        } else {
            State::Done(self.failed(code))
        };
    }

    /// Start reading into the buffer, unless a read is started already.
    pub(crate) fn start_read(&mut self) {
        debug_assert_eq!(self.direction, Direction::Read);
        self.start(self.buf.len());
    }

    /// Start writing the start of `data`, as much as the buffer holds, unless
    /// a write is started already; how much of `data` it writes (0 when one
    /// was started already).
    pub(crate) fn start_write(&mut self, data: &[u8]) -> usize {
        debug_assert_eq!(self.direction, Direction::Write);
        if !matches!(self.state, State::Idle) || data.is_empty() {
            return 0;
        }
        let n = data.len().min(self.buf.len());
        self.buf[..n].copy_from_slice(&data[..n]);
        self.start(n);
        n
    }

    /// The event to wait on while a read or write is under way.
    #[must_use]
    pub(crate) fn event(&self) -> Option<BorrowedHandle<'_>> {
        match self.state {
            State::Pending => Some(self.event.as_handle()),
            _ => None,
        }
    }

    /// Whether a read or write is started and not yet taken.
    #[must_use]
    pub(crate) const fn busy(&self) -> bool {
        !matches!(self.state, State::Idle)
    }

    /// The result of the read or write, once it has finished, without
    /// waiting: how many octets moved (0 at the end of a pipe being read).
    /// A read's octets are at the start of [`Self::data`]. After this the
    /// pipe is free for the next one.
    pub(crate) fn take(&mut self) -> Option<io::Result<usize>> {
        if matches!(self.state, State::Pending) {
            let mut n = 0u32;
            // SAFETY: the handle is open and the OVERLAPPED is the one the
            // pending operation was started with; don't wait.
            let ok =
                unsafe { GetOverlappedResult(self.raw(), &raw const *self.overlapped, &mut n, 0) };
            if ok != 0 {
                self.state = State::Done(Ok(n as usize));
            } else {
                let code = last_error();
                if code == ERROR_IO_INCOMPLETE {
                    return None;
                }
                self.state = State::Done(self.failed(code));
            }
        }
        match std::mem::replace(&mut self.state, State::Idle) {
            State::Done(r) => Some(r),
            s => {
                self.state = s;
                None
            }
        }
    }

    /// The buffer a read fills.
    #[must_use]
    pub(crate) fn data(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for AsyncPipe {
    fn drop(&mut self) {
        if matches!(self.state, State::Pending) {
            let mut n = 0u32;
            // SAFETY: the handle is open and the OVERLAPPED is the pending
            // one's. Cancel it, then wait until it has finished, so the
            // system no longer writes to the buffer or the OVERLAPPED when
            // they are freed. A cancel of an operation that has just finished
            // fails harmlessly, and the wait returns at once.
            unsafe {
                CancelIoEx(self.raw(), &raw const *self.overlapped);
                GetOverlappedResult(self.raw(), &raw const *self.overlapped, &mut n, 1);
            }
        }
    }
}

/// Wait until one of `events` is set or `timeout` passes (`None`: no
/// timeout). With no events, sleep for the timeout, or `idle` without one.
///
/// # Errors
/// When the wait fails.
pub(crate) fn wait_any(
    events: &[BorrowedHandle<'_>],
    timeout: Option<Duration>,
    idle: Duration,
) -> io::Result<()> {
    if events.is_empty() {
        std::thread::sleep(timeout.unwrap_or(idle));
        return Ok(());
    }
    let handles: Vec<HANDLE> = events.iter().map(|h| h.as_raw_handle() as HANDLE).collect();
    // Round up, so a wait for less than a millisecond isn't a busy loop.
    let ms = timeout.map_or(INFINITE, |t| {
        u32::try_from(t.as_micros().div_ceil(1000)).map_or(INFINITE - 1, |m| m.min(INFINITE - 1))
    });
    let count = u32::try_from(handles.len()).unwrap_or(u32::MAX);
    // SAFETY: `handles` holds `count` open event handles borrowed for the
    // call; wait for any one of them.
    let r = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, ms) };
    if r == WAIT_FAILED {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The host's ends of a child's three pipes.
#[derive(Debug)]
pub struct Pipes {
    stdin: AsyncPipe,
    stdout: AsyncPipe,
    stderr: AsyncPipe,
}

/// Start `cmd` with its three pipes, the host's ends overlapped.
///
/// # Errors
/// When the pipes can't be made or the child started.
pub fn spawn(mut cmd: Command) -> io::Result<(Child, Pipes)> {
    let (stdin, theirs_in) = pipe(Direction::Write, CHUNK)?;
    let (stdout, theirs_out) = pipe(Direction::Read, CHUNK)?;
    let (stderr, theirs_err) = pipe(Direction::Read, CHUNK)?;
    cmd.stdin(Stdio::from(theirs_in))
        .stdout(Stdio::from(theirs_out))
        .stderr(Stdio::from(theirs_err));
    let child = cmd.spawn()?;
    // The command holds the child's ends; drop them, so the host sees the end
    // of a pipe when the child closes it.
    drop(cmd);
    Ok((
        child,
        Pipes {
            stdin,
            stdout,
            stderr,
        },
    ))
}

/// Whether `child` has exited, without waiting.
fn gone(child: &Child) -> bool {
    // SAFETY: the process handle is open for as long as `child` is borrowed.
    unsafe { WaitForSingleObject(child.as_raw_handle() as HANDLE, 0) == WAIT_OBJECT_0 }
}

impl Pipes {
    /// Wait up to `timeout` (`None`: no limit) until a pipe `want` names is
    /// ready, or the child exits, then move what is.
    ///
    /// # Errors
    /// When the wait itself fails.
    pub fn turn(&mut self, want: Want<'_>, timeout: Option<Duration>) -> io::Result<Events> {
        self.stdin.start_write(want.write);
        if want.stdout {
            self.stdout.start_read();
        }
        if want.stderr {
            self.stderr.start_read();
        }
        let pipes = [&self.stdin, &self.stdout, &self.stderr];
        // One that finished as it started needs no wait.
        if !pipes.iter().any(|p| p.busy() && p.event().is_none()) {
            let mut events: Vec<_> = pipes.iter().filter_map(|p| p.event()).collect();
            if let Some(c) = want.exit {
                events.push(c.as_handle());
            }
            wait_any(&events, timeout, IDLE)?;
        }
        Ok(Events {
            written: self.stdin.take(),
            stdout: self.stdout.take(),
            stderr: self.stderr.take(),
            exited: want.exit.is_some_and(gone),
        })
    }

    /// What the last turn read from standard output.
    #[must_use]
    pub fn stdout_data(&self) -> &[u8] {
        self.stdout.data()
    }

    /// What the last turn read from standard error.
    #[must_use]
    pub fn stderr_data(&self) -> &[u8] {
        self.stderr.data()
    }
}
