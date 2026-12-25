//! The Windows loop: overlapped pipes, waited on with
//! `WaitForMultipleObjects`.
//!
//! [`pipe`] makes a pipe the way Rust's standard library makes a child's: an
//! unnamed pipe on the named-pipe file system (`NtCreateNamedPipeFile` with no
//! name), allowing one client, whose other end is opened from its handle at
//! once. It has no name, so no other process can find or open it. Unlike the
//! standard library's, the host keeps its end as an [`AsyncPipe`]: one read or
//! write at a time is started on it and finishes in the background, and
//! [`wait_any`] waits for any of them, the child's exit or a deadline.
//! Dropping an [`AsyncPipe`] cancels what it has started and waits for the
//! cancel before the buffer and the `OVERLAPPED` are freed.

#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use std::io;
use std::os::windows::io::{
    AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle,
};
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::time::Duration;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_PIPE_BYTE_STREAM_MODE, FILE_PIPE_BYTE_STREAM_TYPE,
    FILE_PIPE_QUEUE_OPERATION, FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING,
    ERROR_OPERATION_ABORTED, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, RtlNtStatusToDosError, UNICODE_STRING, WAIT_FAILED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, ReadFile, SYNCHRONIZE, WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, IO_STATUS_BLOCK, OVERLAPPED,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, WaitForMultipleObjects, WaitForSingleObject,
};
use windows_sys::core::NTSTATUS;

windows_link::link!("ntdll.dll" "system" fn NtCreateNamedPipeFile(
    filehandle: *mut HANDLE,
    desiredaccess: u32,
    objectattributes: *const OBJECT_ATTRIBUTES,
    iostatusblock: *mut IO_STATUS_BLOCK,
    shareaccess: u32,
    createdisposition: u32,
    createoptions: u32,
    namedpipetype: u32,
    readmode: u32,
    completionmode: u32,
    maximuminstances: u32,
    inboundquota: u32,
    outboundquota: u32,
    defaulttimeout: *const i64
) -> NTSTATUS);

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
    /// How much the last finished read read.
    last: usize,
}

// SAFETY: the raw pointer in `overlapped` is the event handle this value owns;
// the system may finish the I/O whatever thread owns the value, and the boxes
// keep the addresses the system holds while it is moved. Windows cancels the
// I/O a thread started when that thread exits; `take` then lets the next turn
// start it again.
unsafe impl Send for AsyncPipe {}

// SAFETY: a shared reference only reads the state, the event handle and,
// through `data`, the buffer of a finished read, which nothing writes.
unsafe impl Sync for AsyncPipe {}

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

fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `h` is a valid handle the call that returned it gave this
    // process to own, and nothing else closes it.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
}

/// The error for an NT status that isn't success.
fn nt(status: NTSTATUS) -> io::Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        // SAFETY: a pure conversion of a status code.
        let code = unsafe { RtlNtStatusToDosError(status) };
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

/// Make a pipe for a child: the host's end, going `direction`, with a
/// buffer of `size` octets for each read or write, and the child's end, for
/// `std::process::Stdio::from` (which makes an inheritable copy of it).
///
/// # Errors
/// When the system can't make the pipe or its event.
pub(crate) fn pipe(direction: Direction, size: usize) -> io::Result<(AsyncPipe, OwnedHandle)> {
    // The capacity Rust's standard library gives a child's pipes.
    const CAPACITY: u32 = 64 * 1024;
    let size = size.clamp(1, u32::MAX as usize);
    let mut io_status = IO_STATUS_BLOCK::default();
    let mut attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ..OBJECT_ATTRIBUTES::default()
    };
    let fs_path: Vec<u16> = PIPE_FS.encode_utf16().collect();
    let fs_ustr = UNICODE_STRING {
        Length: (fs_path.len() * 2) as u16,
        MaximumLength: (fs_path.len() * 2) as u16,
        Buffer: fs_path.as_ptr().cast_mut(),
    };
    attrs.ObjectName = &raw const fs_ustr;
    let mut raw = ptr::null_mut();
    // SAFETY: every pointer is to a live local for the call; open the
    // named-pipe file system for synchronous access, as the standard library.
    nt(unsafe {
        NtOpenFile(
            &mut raw,
            SYNCHRONIZE | GENERIC_READ,
            &attrs,
            &mut io_status,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_SYNCHRONOUS_IO_NONALERT,
        )
    })?;
    let pipe_fs = owned(raw)?;
    // From here on the pipes are named by handle, with an empty name.
    let empty = UNICODE_STRING::default();
    attrs.ObjectName = &raw const empty;
    attrs.RootDirectory = pipe_fs.as_raw_handle() as HANDLE;
    let (ours_access, share, theirs_access) = match direction {
        Direction::Read => (
            GENERIC_READ,
            FILE_SHARE_WRITE,
            GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        ),
        Direction::Write => (GENERIC_WRITE, FILE_SHARE_READ, GENERIC_READ),
    };
    // Relative, in units of 100 ns: 50 ms, as `CreateNamedPipeW`'s default.
    let timeout: i64 = -50 * 10_000;
    let mut raw = ptr::null_mut();
    // SAFETY: as above. No name under the pipe file system's root makes an
    // unnamed pipe; no create options, so the host's end is overlapped; one
    // instance only.
    nt(unsafe {
        NtCreateNamedPipeFile(
            &mut raw,
            SYNCHRONIZE | ours_access,
            &attrs,
            &mut io_status,
            share,
            FILE_CREATE,
            0,
            FILE_PIPE_BYTE_STREAM_TYPE,
            FILE_PIPE_BYTE_STREAM_MODE,
            FILE_PIPE_QUEUE_OPERATION,
            1,
            CAPACITY,
            CAPACITY,
            &timeout,
        )
    })?;
    let ours = owned(raw)?;
    // The child's end, opened from the host's handle; synchronous, not
    // inheritable (`Stdio::from` makes the inheritable copy).
    attrs.RootDirectory = ours.as_raw_handle() as HANDLE;
    let mut raw = ptr::null_mut();
    // SAFETY: as above.
    nt(unsafe {
        NtOpenFile(
            &mut raw,
            SYNCHRONIZE | theirs_access,
            &attrs,
            &mut io_status,
            0,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        )
    })?;
    let theirs = owned(raw)?;
    // SAFETY: no security attributes, manual reset, not signalled, no name.
    let event = owned(unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) })?;
    let pipe = AsyncPipe {
        handle: ours,
        event,
        direction,
        overlapped: Box::default(),
        buf: vec![0; size].into_boxed_slice(),
        state: State::Idle,
        last: 0,
    };
    Ok((pipe, theirs))
}

/// The named-pipe file system.
const PIPE_FS: &str = r"\Device\NamedPipe\";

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
        self.last = 0;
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
    /// A read's octets are then [`Self::data`]. After this the pipe is free
    /// for the next one.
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
                match last_error() {
                    ERROR_IO_INCOMPLETE => return None,
                    // Cancelled because the thread that started it exited:
                    // the next turn starts it again.
                    ERROR_OPERATION_ABORTED => {
                        self.state = State::Idle;
                        return None;
                    }
                    code => self.state = State::Done(self.failed(code)),
                }
            }
        }
        match std::mem::replace(&mut self.state, State::Idle) {
            State::Done(r) => {
                self.last = match (&r, self.direction) {
                    (Ok(n), Direction::Read) => *n,
                    _ => 0,
                };
                Some(r)
            }
            s => {
                self.state = s;
                None
            }
        }
    }

    /// What the last finished read read; nothing while a read is under way,
    /// since the system may be writing the buffer.
    pub(crate) fn data(&self) -> &[u8] {
        match self.state {
            State::Idle => &self.buf[..self.last],
            _ => &[],
        }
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

/// The command that starts the checked copy `program` with `args` and only
/// `env`.
///
/// # Errors
/// When sandboxed: Lysis has no sandbox on Windows yet.
pub fn command(
    program: &crate::Program,
    args: &[&std::ffi::OsStr],
    env: &[(&std::ffi::OsStr, &std::ffi::OsStr)],
    sandbox: crate::Sandbox,
) -> io::Result<Command> {
    if sandbox.enabled {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Lysis has no sandbox for plugins on this system; the config file can turn it off for a plugin it trusts",
        ));
    }
    let mut cmd = Command::new(program.path());
    cmd.args(args).env_clear().envs(env.iter().copied());
    Ok(cmd)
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

    /// What the last turn read from standard output, as many octets as
    /// [`Events::stdout`] said.
    #[must_use]
    pub fn stdout_data(&self) -> &[u8] {
        self.stdout.data()
    }

    /// What the last turn read from standard error, as many octets as
    /// [`Events::stderr`] said.
    #[must_use]
    pub fn stderr_data(&self) -> &[u8] {
        self.stderr.data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::time::Instant;

    fn cmd(script: &str) -> Command {
        let mut c = Command::new("cmd.exe");
        // Delayed expansion, so `!line!` is read after `set /p` sets it.
        c.args(["/D", "/V:ON", "/C"]).raw_arg(script);
        c
    }

    #[test]
    fn a_turn_moves_both_ways_and_sees_the_ends_and_the_exit() {
        let (mut child, mut pipes) =
            spawn(cmd("set /p line=& echo out !line!& echo err>&2")).expect("spawn");
        let mut input: &[u8] = b"hi\r\n";
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (mut out_open, mut err_open, mut exited) = (true, true, false);
        let start = Instant::now();
        while out_open || err_open || !exited {
            assert!(start.elapsed() < Duration::from_secs(20), "stuck");
            let want = Want {
                write: input,
                stdout: out_open,
                stderr: err_open,
                exit: Some(&child),
            };
            let ev = pipes
                .turn(want, Some(Duration::from_secs(1)))
                .expect("turn");
            if let Some(n) = ev.written {
                input = &input[n.expect("write")..];
            }
            match ev.stdout.map(|r| r.expect("read")) {
                Some(0) => out_open = false,
                Some(n) => {
                    assert_eq!(n, pipes.stdout_data().len());
                    out.extend_from_slice(pipes.stdout_data());
                }
                None => {}
            }
            match ev.stderr.map(|r| r.expect("read")) {
                Some(0) => err_open = false,
                Some(n) => {
                    assert_eq!(n, pipes.stderr_data().len());
                    err.extend_from_slice(pipes.stderr_data());
                }
                None => {}
            }
            exited |= ev.exited;
        }
        assert!(input.is_empty());
        let out = String::from_utf8_lossy(&out);
        let err = String::from_utf8_lossy(&err);
        assert!(out.contains("out hi"), "{out:?}");
        assert!(err.contains("err"), "{err:?}");
        assert!(child.wait().expect("wait").success());
    }

    #[test]
    fn dropping_a_pipe_cancels_a_read_a_process_still_holds_open() {
        let (mut child, mut pipes) = spawn(cmd("ping -n 30 127.0.0.1 >nul")).expect("spawn");
        let want = Want {
            stdout: true,
            ..Want::default()
        };
        let ev = pipes
            .turn(want, Some(Duration::from_millis(100)))
            .expect("turn");
        assert!(ev.stdout.is_none(), "nothing written yet");
        // Nothing to show while the read is under way.
        assert!(pipes.stdout_data().is_empty());
        let start = Instant::now();
        drop(pipes);
        assert!(start.elapsed() < Duration::from_secs(5), "drop waited");
        let _ = child.kill();
        child.wait().expect("wait");
    }

    #[test]
    fn a_write_to_a_child_that_exited_fails_and_a_turn_with_nothing_sleeps() {
        let (mut child, mut pipes) = spawn(cmd("exit 0")).expect("spawn");
        child.wait().expect("wait");
        let want = Want {
            write: b"x",
            ..Want::default()
        };
        let start = Instant::now();
        let e = loop {
            assert!(start.elapsed() < Duration::from_secs(10), "stuck");
            let ev = pipes
                .turn(want, Some(Duration::from_millis(100)))
                .expect("turn");
            if let Some(Err(e)) = ev.written {
                break e;
            }
        };
        assert!(e.raw_os_error().is_some(), "{e}");
        let ev = pipes.turn(Want::default(), None).expect("idle");
        assert!(ev.written.is_none() && ev.stdout.is_none() && ev.stderr.is_none());
        let want = Want {
            stdout: true,
            ..Want::default()
        };
        let ev = pipes.turn(want, Some(Duration::MAX)).expect("eof");
        assert_eq!(ev.stdout.expect("eof").expect("read"), 0);
    }
}
