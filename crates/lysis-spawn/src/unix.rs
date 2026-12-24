//! The Unix loop: non-blocking pipes, waited on with `poll`.

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

use crate::{CHUNK, Events, IDLE, Want};

/// The host's ends of a child's three pipes.
#[derive(Debug)]
pub struct Pipes {
    stdin: ChildStdin,
    stdout: ChildStdout,
    stderr: ChildStderr,
    /// Readable once the child has exited (Linux only).
    exit: Option<OwnedFd>,
    out_buf: Box<[u8]>,
    err_buf: Box<[u8]>,
    /// How much the last turn read from each.
    out_len: usize,
    err_len: usize,
}

fn nonblocking(fd: impl AsFd) -> io::Result<()> {
    let flags = fcntl_getfl(&fd)?;
    fcntl_setfl(&fd, flags | OFlags::NONBLOCK)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn exit_fd(child: &Child) -> Option<OwnedFd> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    // Older kernels have no pidfd: the host then looks for the exit itself.
    pidfd_open(Pid::from_child(child), PidfdFlags::empty()).ok()
}

#[cfg(not(target_os = "linux"))]
const fn exit_fd(_: &Child) -> Option<OwnedFd> {
    None
}

/// Start `cmd` with its three pipes, the host's ends non-blocking.
///
/// # Errors
/// When the child can't be started or its pipes set up; the child is then
/// killed.
pub fn spawn(mut cmd: Command) -> io::Result<(Child, Pipes)> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    // All three are piped above.
    let pipes = Pipes {
        stdin: child.stdin.take().expect("piped"),
        stdout: child.stdout.take().expect("piped"),
        stderr: child.stderr.take().expect("piped"),
        exit: exit_fd(&child),
        out_buf: vec![0; CHUNK].into_boxed_slice(),
        err_buf: vec![0; CHUNK].into_boxed_slice(),
        out_len: 0,
        err_len: 0,
    };
    let set = nonblocking(&pipes.stdin)
        .and_then(|()| nonblocking(&pipes.stdout))
        .and_then(|()| nonblocking(&pipes.stderr));
    if let Err(e) = set {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    Ok((child, pipes))
}

/// A read or write's result, with a pipe that isn't ready taken as nothing
/// moved.
fn moved(r: io::Result<usize>) -> Option<io::Result<usize>> {
    match r {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            None
        }
        r => Some(r),
    }
}

/// How many octets a read read.
fn len(r: Option<&io::Result<usize>>) -> usize {
    match r {
        Some(Ok(n)) => *n,
        _ => 0,
    }
}

impl Pipes {
    /// Wait up to `timeout` (`None`: no limit) until a pipe `want` names is
    /// ready, then move what is.
    ///
    /// # Errors
    /// When the wait itself fails.
    pub fn turn(&mut self, want: Want<'_>, timeout: Option<Duration>) -> io::Result<Events> {
        let write = !want.write.is_empty();
        let exit = want.exit.and(self.exit.as_ref());
        let mut fds = Vec::with_capacity(4);
        let mut slots = [None; 4];
        for (i, (on, fd, flags)) in [
            (write, self.stdin.as_fd(), PollFlags::OUT),
            (want.stdout, self.stdout.as_fd(), PollFlags::IN),
            (want.stderr, self.stderr.as_fd(), PollFlags::IN),
        ]
        .into_iter()
        .chain(exit.map(|e| (true, e.as_fd(), PollFlags::IN)))
        .enumerate()
        {
            if on {
                slots[i] = Some(fds.len());
                fds.push(PollFd::from_borrowed_fd(fd, flags));
            }
        }
        let timeout = match timeout {
            None if fds.is_empty() => Some(IDLE),
            t => t,
        };
        // A timeout too long to count is no timeout.
        let ts = timeout.and_then(|t| Timespec::try_from(t).ok());
        match poll(&mut fds, ts.as_ref()) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
        let ready: Vec<bool> = slots
            .iter()
            .map(|s| s.is_some_and(|i| !fds[i].revents().is_empty()))
            .collect();
        drop(fds);
        let mut ev = Events {
            exited: ready[3],
            ..Events::default()
        };
        if ready[0] {
            ev.written = moved(self.stdin.write(want.write));
        }
        self.out_len = 0;
        self.err_len = 0;
        if ready[1] {
            ev.stdout = moved(self.stdout.read(&mut self.out_buf));
            self.out_len = len(ev.stdout.as_ref());
        }
        if ready[2] {
            ev.stderr = moved(self.stderr.read(&mut self.err_buf));
            self.err_len = len(ev.stderr.as_ref());
        }
        Ok(ev)
    }

    /// What the last turn read from standard output, as many octets as
    /// [`Events::stdout`] said.
    #[must_use]
    pub fn stdout_data(&self) -> &[u8] {
        &self.out_buf[..self.out_len]
    }

    /// What the last turn read from standard error, as many octets as
    /// [`Events::stderr`] said.
    #[must_use]
    pub fn stderr_data(&self) -> &[u8] {
        &self.err_buf[..self.err_len]
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn a_turn_moves_both_ways_and_sees_the_ends_and_the_exit() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "read line; echo \"out $line\"; echo err >&2"]);
        let (mut child, mut pipes) = spawn(cmd).expect("spawn");
        let mut input: &[u8] = b"hi\n";
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (mut out_open, mut err_open, mut exited) = (true, true, false);
        let start = std::time::Instant::now();
        while out_open || err_open || !exited {
            assert!(start.elapsed() < Duration::from_secs(10), "stuck");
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
            // Without a pidfd, look for the exit at each turn.
            exited |= ev.exited || child.try_wait().expect("wait").is_some();
        }
        assert!(input.is_empty());
        assert_eq!((&out[..], &err[..]), (&b"out hi\n"[..], &b"err\n"[..]));
        assert!(child.wait().expect("wait").success());
    }

    #[test]
    fn a_turn_with_nothing_to_wait_on_sleeps_briefly() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 0"]);
        let (mut child, mut pipes) = spawn(cmd).expect("spawn");
        let ev = pipes.turn(Want::default(), None).expect("turn");
        assert!(ev.written.is_none() && ev.stdout.is_none() && ev.stderr.is_none());
        // A timeout too long to count waits for the pipe instead.
        let want = Want {
            stdout: true,
            ..Want::default()
        };
        let ev = pipes.turn(want, Some(Duration::MAX)).expect("turn");
        assert_eq!(ev.stdout.expect("eof").expect("read"), 0);
        child.wait().expect("wait");
    }

    #[test]
    fn a_closed_input_is_an_error_on_write() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exec 0<&-; sleep 1"]);
        let (mut child, mut pipes) = spawn(cmd).expect("spawn");
        let want = Want {
            write: b"x",
            ..Want::default()
        };
        let start = std::time::Instant::now();
        let e = loop {
            assert!(start.elapsed() < Duration::from_secs(5), "stuck");
            if let Some(Err(e)) = pipes
                .turn(want, Some(Duration::from_millis(100)))
                .expect("turn")
                .written
            {
                break e;
            }
        };
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        let _ = child.kill();
        child.wait().expect("wait");
    }
}
