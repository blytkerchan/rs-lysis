//! A plugin's three pipes and what is on its way through them.
//!
//! [`Pipes`] owns the pipes, the octets waiting to be written, the octets
//! read but not yet taken as a message, and the standard error kept so far.
//! The host's loop drives it one [`Pipes::turn`] at a time: wait, by a
//! deadline, until a pipe is ready or the plugin exits, then move what is
//! ready. No thread owns a pipe, or anything else. `lysis-spawn` does the
//! waiting, one way per platform.

use std::collections::VecDeque;
use std::io;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::Duration;

use der::asn1::Null;

use crate::error::Result;
use crate::frame::{self, encode};
use crate::proto::{Data, MAX_CHUNK, octets};

/// What is queued to be written.
enum Job {
    /// One encoded message.
    Message(Vec<u8>),
    /// Input, from this offset on, as chunks and an end.
    Input(Arc<[u8]>, usize),
}

/// What is waiting to be written to the plugin. Input is encoded one chunk
/// at a time, as it is written.
#[derive(Default)]
pub(crate) struct Outgoing {
    now: Vec<u8>,
    at: usize,
    queue: VecDeque<Job>,
}

impl Outgoing {
    /// Queue one encoded message.
    pub(crate) fn message(&mut self, m: Vec<u8>) {
        self.queue.push_back(Job::Message(m));
    }

    /// Queue `input` as chunks and an end.
    pub(crate) fn input(&mut self, input: Arc<[u8]>) {
        self.queue.push_back(Job::Input(input, 0));
    }

    /// Whether everything queued has been written.
    pub(crate) fn is_empty(&self) -> bool {
        self.at == self.now.len() && self.queue.is_empty()
    }

    /// The octets to write next; empty when nothing is queued.
    pub(crate) fn next(&mut self) -> Result<&[u8]> {
        while self.at == self.now.len() {
            let Some(job) = self.queue.front_mut() else {
                break;
            };
            self.now = match job {
                Job::Message(m) => {
                    let m = std::mem::take(m);
                    self.queue.pop_front();
                    m
                }
                Job::Input(input, at) if *at < input.len() => {
                    let end = input.len().min(*at + MAX_CHUNK);
                    let chunk = encode(&Data::Chunk(octets(&input[*at..end])?))?;
                    *at = end;
                    chunk
                }
                Job::Input(..) => {
                    self.queue.pop_front();
                    encode(&Data::End(Null))?
                }
            };
            self.at = 0;
        }
        Ok(&self.now[self.at..])
    }

    /// Mark `n` octets of [`Self::next`] as written.
    pub(crate) fn advance(&mut self, n: usize) {
        self.at = self.now.len().min(self.at + n);
    }
}

/// The state the platform's turn moves octets in and out of.
pub(crate) struct Io {
    pub(crate) out: Outgoing,
    /// Read and not yet taken, from `read_at` on.
    read: Vec<u8>,
    read_at: usize,
    stderr: Vec<u8>,
    max_stderr: usize,
    stdin_broken: bool,
    stdout_closed: bool,
    stderr_closed: bool,
}

impl Io {
    fn new(max_stderr: usize) -> Self {
        Self {
            out: Outgoing::default(),
            read: Vec::new(),
            read_at: 0,
            stderr: Vec::new(),
            max_stderr,
            stdin_broken: false,
            stdout_closed: false,
            stderr_closed: false,
        }
    }

    /// Add what was read, dropping what was taken: once per read, not once
    /// per message.
    fn add_read(&mut self, data: &[u8]) {
        self.read.drain(..self.read_at);
        self.read_at = 0;
        self.read.extend_from_slice(data);
    }

    /// The next whole message read, if one is.
    fn message(&mut self) -> Result<Option<Vec<u8>>> {
        let rest = &self.read[self.read_at..];
        Ok(frame::whole_len(rest)?.map(|n| {
            self.read_at += n;
            rest[..n].to_vec()
        }))
    }

    /// Keep what fits of `b` under the standard error limit.
    fn keep_stderr(&mut self, b: &[u8]) {
        let room = self.max_stderr.saturating_sub(self.stderr.len());
        self.stderr.extend_from_slice(&b[..b.len().min(room)]);
    }
}

/// A plugin's pipes, owned by the plugin object.
pub(crate) struct Pipes {
    sys: lysis_spawn::Pipes,
    pub(crate) io: Io,
}

impl Pipes {
    /// Start `cmd` with its three pipes; it is dropped once started, so the
    /// host holds no copy of the child's ends.
    pub(crate) fn spawn(cmd: Command, max_stderr: usize) -> io::Result<(Child, Self)> {
        let (child, sys) = lysis_spawn::spawn(cmd)?;
        Ok((
            child,
            Self {
                sys,
                io: Io::new(max_stderr),
            },
        ))
    }

    /// One turn of the loop: wait up to `timeout` (`None`: no limit) for a
    /// pipe to be ready, or for `exit` to exit, then write what is queued,
    /// read standard error and, when `read`, read standard output.
    pub(crate) fn turn(
        &mut self,
        read: bool,
        exit: Option<&Child>,
        timeout: Option<Duration>,
    ) -> Result<()> {
        let io = &mut self.io;
        let write = if io.stdin_broken {
            &[][..]
        } else {
            io.out.next()?
        };
        let want = lysis_spawn::Want {
            write,
            stdout: read && !io.stdout_closed,
            stderr: !io.stderr_closed,
            exit,
        };
        let ev = self.sys.turn(want, timeout)?;
        match ev.written {
            Some(Ok(n)) => io.out.advance(n),
            Some(Err(_)) => io.stdin_broken = true,
            None => {}
        }
        // Standard error first, so what it said is kept even when reading
        // standard output fails.
        match ev.stderr {
            Some(Ok(0) | Err(_)) => io.stderr_closed = true,
            Some(Ok(_)) => io.keep_stderr(self.sys.stderr_data()),
            None => {}
        }
        // On Windows a read started earlier may finish in a turn that didn't
        // ask for output; it is kept all the same.
        match ev.stdout.transpose()? {
            Some(0) => io.stdout_closed = true,
            Some(_) => io.add_read(self.sys.stdout_data()),
            None => {}
        }
        Ok(())
    }

    /// The next whole message read, if one is.
    pub(crate) fn message(&mut self) -> Result<Option<Vec<u8>>> {
        self.io.message()
    }

    pub(crate) const fn stdin_broken(&self) -> bool {
        self.io.stdin_broken
    }

    pub(crate) const fn stdout_closed(&self) -> bool {
        self.io.stdout_closed
    }

    pub(crate) const fn stderr_closed(&self) -> bool {
        self.io.stderr_closed
    }

    /// The standard error kept so far.
    pub(crate) fn take_stderr(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.io.stderr)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use der::Decode;

    /// Write everything queued, `step` octets at a time.
    fn drain(out: &mut Outgoing, step: usize) -> Vec<u8> {
        let mut all = Vec::new();
        loop {
            let next = out.next().expect("next");
            if next.is_empty() {
                return all;
            }
            let n = next.len().min(step);
            all.extend_from_slice(&next[..n]);
            out.advance(n);
        }
    }

    #[test]
    fn input_goes_out_after_its_request_as_chunks_and_an_end() {
        let mut out = Outgoing::default();
        assert!(out.is_empty());
        out.message(vec![5, 0]);
        let input: Arc<[u8]> = vec![7u8; MAX_CHUNK + 3].into();
        out.input(input);
        assert!(!out.is_empty());
        let mut all = drain(&mut out, 1000);
        assert!(out.is_empty());
        assert_eq!(&all[..2], [5, 0]);
        all.drain(..2);
        let mut sizes = Vec::new();
        loop {
            let m = frame::take_message(&mut all)
                .expect("frame")
                .expect("whole");
            match Data::from_der(&m).expect("data") {
                Data::Chunk(c) => sizes.push(c.as_bytes().len()),
                Data::End(_) => break,
                Data::Failed(_) => unreachable!(),
            }
        }
        assert_eq!(sizes, [MAX_CHUNK, 3]);
        assert!(all.is_empty());
    }

    #[test]
    fn empty_input_is_just_an_end() {
        let mut out = Outgoing::default();
        out.input(Arc::from(&[][..]));
        let all = drain(&mut out, usize::MAX);
        assert_eq!(all, encode(&Data::End(Null)).expect("end"));
        // Advancing past the end stays at the end.
        out.advance(10);
        assert!(out.is_empty());
    }

    #[test]
    fn messages_are_taken_from_what_was_read_across_reads() {
        let mut io = Io::new(0);
        io.add_read(&[4, 1, 7, 4, 2, 8]);
        assert_eq!(io.message().expect("one"), Some(vec![4, 1, 7]));
        assert_eq!(io.message().expect("half"), None);
        // The next read drops what was taken and completes the second.
        io.add_read(&[9, 4]);
        assert_eq!(io.read, [4, 2, 8, 9, 4]);
        assert_eq!(io.message().expect("two"), Some(vec![4, 2, 8, 9]));
        assert_eq!(io.message().expect("rest"), None);
        io.add_read(&[0x80]);
        let e = io.message().expect_err("indefinite");
        assert!(e.to_string().contains("indefinite"), "{e}");
    }

    #[test]
    fn standard_error_is_kept_up_to_its_limit() {
        let mut io = Io::new(4);
        io.keep_stderr(b"abc");
        io.keep_stderr(b"def");
        assert_eq!(io.stderr, b"abcd");
    }
}
