//! The host's side: start a plugin, talk to it, hold it to its limits.
//!
//! The host never blocks on a pipe. A reader thread owns the plugin's
//! standard output, a writer thread its standard input, and a third thread
//! drains its standard error; the host waits on them with a deadline, so a
//! plugin, or a process it started that holds its pipes, can't keep the host
//! past its time limit. On a timeout or a protocol error the host kills the
//! plugin's process group and leaves those threads to end when the pipes
//! close.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use der::asn1::{Null, ObjectIdentifier};
use der::{Decode, Encode};

use crate::error::{Error, ErrorKind, Result};
use crate::frame;
use crate::proto::{
    Answer, Data, Forward, Forwarded, HostHello, Inverse, MAX_CHUNK, MAX_HEAD, MAX_NAME,
    MAX_PARAMS, Memory, Offer, PluginHello, Request, Takes, octets,
};

const MIB: u64 = 1 << 20;

/// How often the host looks whether a plugin has exited after `bye`.
const EXIT_POLL: Duration = Duration::from_millis(5);

/// How many messages the reader thread reads ahead of the host, so a plugin
/// that floods its output can't make the host hold more than this many.
const READ_AHEAD: usize = 2;

/// The limits a host holds a plugin to (see "Holding a plugin to its
/// limits" in `docs/design.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PluginLimits {
    /// `plugin-max-memory`: the plugin's address space, in octets, per
    /// process. Set on Linux only, so far.
    pub max_memory: u64,
    /// `plugin-time-per-mib`: the time a request may take for each MiB, or
    /// part, of its input and the output received so far.
    pub time_per_mib: Duration,
    /// `plugin-max-stderr`: how much of the plugin's standard error is kept.
    pub max_stderr: usize,
    /// `plugin-exit-grace`: how long, once the plugin is stopped, the host
    /// waits for the rest of its standard error.
    pub exit_grace: Duration,
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            max_memory: 1 << 30,
            time_per_mib: Duration::from_secs(60),
            max_stderr: 64 << 10,
            exit_grace: Duration::from_secs(1),
        }
    }
}

impl PluginLimits {
    /// The time for a request that moves `octets`, at least one MiB's worth.
    #[must_use]
    pub fn budget(&self, octets: u64) -> Duration {
        let mib = octets.div_ceil(MIB).max(1);
        self.time_per_mib
            .saturating_mul(u32::try_from(mib).unwrap_or(u32::MAX))
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The child, and whether it has been waited for (after which its process
/// id, and so its group, may belong to someone else).
struct ChildState {
    child: Child,
    reaped: bool,
}

/// The plugin's process, shared with nothing but the host.
struct Proc(Mutex<ChildState>);

impl Proc {
    /// Kill the plugin and its process group, unless it was reaped.
    fn kill(&self) {
        let mut s = lock(&self.0);
        if s.reaped {
            return;
        }
        #[cfg(unix)]
        {
            let pid = rustix::process::Pid::from_child(&s.child);
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = s.child.kill();
    }

    /// Kill the group, then wait for the plugin; its exit status. The group
    /// is killed first, while the unreaped plugin still holds its id, so no
    /// process it started outlives it in the group.
    fn reap(&self) -> std::io::Result<std::process::ExitStatus> {
        self.kill();
        let mut s = lock(&self.0);
        let status = s.child.wait();
        s.reaped = true;
        status
    }

    /// Whether the plugin has exited, without reaping it on Unix.
    fn exited(&self) -> bool {
        #[cfg(unix)]
        let s = lock(&self.0);
        #[cfg(not(unix))]
        let mut s = lock(&self.0);
        if s.reaped {
            return true;
        }
        #[cfg(unix)]
        {
            use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
            let pid = Pid::from_child(&s.child);
            let opts = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
            matches!(waitid(WaitId::Pid(pid), opts), Ok(Some(_)) | Err(_))
        }
        #[cfg(not(unix))]
        {
            let gone = !matches!(s.child.try_wait(), Ok(None));
            s.reaped |= gone;
            gone
        }
    }
}

/// What the writer thread writes.
enum Job {
    /// One encoded message.
    Message(Vec<u8>),
    /// Input, as chunks and an end.
    Input(Arc<[u8]>),
}

/// When a request must be done by: its budget grows with the output
/// received, so a size the archive claims never sets it.
struct Deadline {
    start: Instant,
    octets: u64,
}

impl Deadline {
    fn new(octets: u64) -> Self {
        Self {
            start: Instant::now(),
            octets,
        }
    }

    /// The time left, or `None` when the budget is too large to count.
    fn left(&self, limits: &PluginLimits) -> Option<Duration> {
        let until = self.start.checked_add(limits.budget(self.octets))?;
        Some(until.saturating_duration_since(Instant::now()))
    }
}

/// A running plugin.
pub struct Plugin {
    proc: Arc<Proc>,
    jobs: Sender<Job>,
    written: Receiver<Result<()>>,
    pending: usize,
    messages: Receiver<Result<Vec<u8>>>,
    stderr: Arc<Mutex<Vec<u8>>>,
    stderr_done: Receiver<()>,
    hello: PluginHello,
    limits: PluginLimits,
    stopped: bool,
}

/// Keeps the first `max` octets written to it and drops the rest.
struct Capped<'a> {
    kept: &'a Mutex<Vec<u8>>,
    max: usize,
}

impl Write for Capped<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut k = lock(self.kept);
        let room = self.max.saturating_sub(k.len());
        k.extend_from_slice(&buf[..buf.len().min(room)]);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn write_job(stdin: &mut ChildStdin, job: Job) -> Result<()> {
    match job {
        Job::Message(m) => {
            stdin.write_all(&m)?;
            stdin.flush()?;
            Ok(())
        }
        Job::Input(input) => {
            for c in input.chunks(MAX_CHUNK) {
                frame::write(stdin, &Data::Chunk(octets(c)?))?;
            }
            frame::write(stdin, &Data::End(Null))
        }
    }
}

fn writer(mut stdin: ChildStdin, jobs: Receiver<Job>, written: Sender<Result<()>>) {
    for job in jobs {
        let r = write_job(&mut stdin, job);
        let ok = r.is_ok();
        let _ = written.send(r);
        if !ok {
            return;
        }
    }
}

fn reader(mut stdout: ChildStdout, messages: SyncSender<Result<Vec<u8>>>) {
    loop {
        let m = frame::read_message(&mut stdout);
        let failed = m.is_err();
        if messages.send(m).is_err() || failed {
            return;
        }
    }
}

/// The error for an answer that isn't the one expected: the plugin's own
/// failure, or a protocol error.
fn unexpected(what: &str, a: Answer) -> Error {
    match a {
        Answer::Failed(m) => Error::new(ErrorKind::Failed(m)),
        a => Error::protocol(format!(
            "expected an answer of kind {what}, got {}",
            a.kind()
        )),
    }
}

/// Take one output message into `data`: at most `limit` octets in all, and
/// exactly `limit` when `exact`. Whether it was the end.
fn take_output(msg: &[u8], data: &mut Vec<u8>, limit: u64, exact: bool) -> Result<bool> {
    let d = Data::from_der(msg)
        .map_err(|e| Error::protocol(format!("the plugin's output is not DER of its type: {e}")))?;
    d.check()?;
    match d {
        Data::Chunk(c) => {
            if data.len() as u64 + c.as_bytes().len() as u64 > limit {
                return Err(Error::protocol(if exact {
                    "the plugin wrote past its output size"
                } else {
                    "the plugin wrote past its output limit"
                }));
            }
            data.extend_from_slice(c.as_bytes());
            Ok(false)
        }
        Data::End(_) if exact && (data.len() as u64) < limit => {
            Err(Error::protocol("the plugin ended short of its output size"))
        }
        Data::End(_) => Ok(true),
        Data::Failed(m) => Err(Error::new(ErrorKind::Failed(m))),
    }
}

/// Read a plugin's output from `out` up to its end, as the host does: at
/// most `limit` octets, and exactly `limit` when `exact`. For the fuzz
/// targets and hosts that read a pipe themselves.
///
/// # Errors
/// A protocol error for output past the limit, short of an exact size or
/// out of range; the plugin's `failed`; a closed pipe.
pub fn read_output(out: &mut dyn Read, limit: u64, exact: bool) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    while !take_output(&frame::read_message(out)?, &mut data, limit, exact)? {}
    Ok(data)
}

impl Plugin {
    /// Start `program` with `args`, an empty environment, only its three
    /// pipes, its own process group and its own folder as its working
    /// folder, and exchange hellos.
    ///
    /// # Errors
    /// When it can't be started, or its hello breaks the protocol, comes too
    /// late or doesn't come; the plugin is then stopped.
    pub fn start(program: &Path, args: &[&OsStr], limits: PluginLimits) -> Result<Self> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !program.is_absolute() {
            return Err(Self::refuse("a plugin is started by its absolute path"));
        }
        cmd.current_dir(program.parent().unwrap_or(program));
        // Under coverage only, so a plugin built from this workspace writes
        // its profile where the rest goes.
        #[cfg(coverage_nightly)]
        cmd.envs(std::env::var_os("LLVM_PROFILE_FILE").map(|p| ("LLVM_PROFILE_FILE", p)));
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let mut child = cmd.spawn()?;
        // All three are piped above.
        let stdin = child.stdin.take().expect("piped");
        let stdout = child.stdout.take().expect("piped");
        let err = child.stderr.take().expect("piped");
        let proc = Arc::new(Proc(Mutex::new(ChildState {
            child,
            reaped: false,
        })));
        let (jobs, job_rx) = channel();
        let (written_tx, written) = channel();
        let (msg_tx, messages) = sync_channel(READ_AHEAD);
        let (err_tx, stderr_done) = channel();
        let stderr = Arc::new(Mutex::new(Vec::new()));
        std::thread::spawn(move || writer(stdin, job_rx, written_tx));
        std::thread::spawn(move || reader(stdout, msg_tx));
        let kept = Arc::clone(&stderr);
        let max = limits.max_stderr;
        std::thread::spawn(move || {
            let mut e = err;
            let _ = std::io::copy(&mut e, &mut Capped { kept: &kept, max });
            let _ = err_tx.send(());
        });
        let mut p = Self {
            proc,
            jobs,
            written,
            pending: 0,
            messages,
            stderr,
            stderr_done,
            hello: PluginHello {
                version: 0,
                implementation: String::new(),
                offers: Vec::new(),
            },
            limits,
            stopped: false,
        };
        #[cfg(target_os = "linux")]
        {
            let pid = rustix::process::Pid::from_child(&lock(&p.proc.0).child);
            let limit = rustix::process::Rlimit {
                current: Some(limits.max_memory),
                maximum: Some(limits.max_memory),
            };
            match rustix::process::prlimit(Some(pid), rustix::process::Resource::As, limit) {
                // Already gone: the hello below says how it ended.
                Ok(_) | Err(rustix::io::Errno::SRCH) => {}
                Err(e) => return Err(p.fail(std::io::Error::from(e).into())),
            }
        }
        let host = HostHello::new();
        let mut hello = None;
        p.run(&mut |p| {
            let d = Deadline::new(0);
            p.send(Job::Message(encode(&host)?))?;
            let m = p.recv(&d)?;
            let h = PluginHello::from_der(&m).map_err(|e| {
                Error::protocol(format!("the plugin's hello is not DER of its type: {e}"))
            })?;
            h.check(&host)?;
            p.written(&d)?;
            hello = Some(h);
            Ok(())
        })?;
        p.hello = hello.unwrap_or(p.hello.clone());
        Ok(p)
    }

    /// What the plugin said in its hello.
    #[must_use]
    pub const fn hello(&self) -> &PluginHello {
        &self.hello
    }

    /// Whether the plugin is still running.
    pub fn running(&mut self) -> bool {
        !self.proc.exited()
    }

    /// Stop the plugin and make `e` the error, with its standard error.
    fn fail(&mut self, e: Error) -> Error {
        self.stopped = true;
        let status = self
            .proc
            .reap()
            .map_or_else(|e| e.to_string(), |st| st.to_string());
        // The rest of standard error, unless a process the plugin started
        // still holds the pipe.
        let _ = self.stderr_done.recv_timeout(self.limits.exit_grace);
        let stderr = std::mem::take(&mut *lock(&self.stderr));
        let e = if let ErrorKind::Exited(m) = e.kind() {
            Error::new(ErrorKind::Exited(format!("{m}; {status}")))
        } else {
            e
        };
        e.with_stderr(stderr)
    }

    /// Run `f`. A protocol error, an exit or a timeout stops the plugin; a
    /// refusal or a `failed` answer doesn't.
    fn run(&mut self, f: &mut dyn FnMut(&mut Self) -> Result<()>) -> Result<()> {
        if self.stopped {
            return Err(Error::new(ErrorKind::Stopped));
        }
        match f(self) {
            Ok(()) => Ok(()),
            Err(e) if e.plugin_running() => Err(e),
            Err(e) => Err(self.fail(e)),
        }
    }

    /// Hand `job` to the writer thread.
    fn send(&mut self, job: Job) -> Result<()> {
        let r = self.jobs.send(job);
        self.pending += usize::from(r.is_ok());
        r.map_err(|_| Error::new(ErrorKind::Exited("it stopped reading".into())))
    }

    /// The next message from the plugin, by the deadline.
    fn recv(&self, d: &Deadline) -> Result<Vec<u8>> {
        let r = match d.left(&self.limits) {
            Some(left) => self.messages.recv_timeout(left),
            None => self
                .messages
                .recv()
                .map_err(|_| RecvTimeoutError::Disconnected),
        };
        match r {
            Ok(m) => m,
            Err(RecvTimeoutError::Timeout) => Err(self.timed_out(d)),
            Err(RecvTimeoutError::Disconnected) => {
                Err(Error::new(ErrorKind::Exited("it closed its output".into())))
            }
        }
    }

    fn timed_out(&self, d: &Deadline) -> Error {
        Error::new(ErrorKind::TimedOut(self.limits.budget(d.octets)))
    }

    /// Wait, by the deadline, until everything sent has been written: a
    /// plugin reads all of a request before it answers.
    fn written(&mut self, d: &Deadline) -> Result<()> {
        while self.pending > 0 {
            let r = match d.left(&self.limits) {
                Some(left) => self.written.recv_timeout(left),
                None => self
                    .written
                    .recv()
                    .map_err(|_| RecvTimeoutError::Disconnected),
            };
            match r {
                Ok(Ok(())) => self.pending -= 1,
                Ok(Err(_)) | Err(RecvTimeoutError::Disconnected) => {
                    return Err(Error::protocol("the plugin stopped reading its input"));
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(Error::protocol(
                        "the plugin answered before it read all its input",
                    ));
                }
            }
        }
        Ok(())
    }

    fn answer(&self, d: &Deadline) -> Result<Answer> {
        let m = self.recv(d)?;
        let a = Answer::from_der(&m).map_err(|e| {
            Error::protocol(format!("the plugin's answer is not DER of its type: {e}"))
        })?;
        a.check()?;
        Ok(a)
    }

    /// Read output up to its end; the deadline grows with what arrives.
    fn output(&self, d: &mut Deadline, limit: u64, exact: bool) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        loop {
            let m = self.recv(d)?;
            let before = data.len();
            let end = take_output(&m, &mut data, limit, exact)?;
            d.octets = d.octets.saturating_add((data.len() - before) as u64);
            if end {
                return Ok(data);
            }
        }
    }

    fn offer(&self, id: &ObjectIdentifier) -> Result<&Offer> {
        self.hello
            .offer(id)
            .ok_or_else(|| Self::refuse(&format!("the plugin doesn't offer {id}")))
    }

    fn reads(&self, id: &ObjectIdentifier, format_version: u64) -> Result<()> {
        if self.offer(id)?.reads(format_version) {
            Ok(())
        } else {
            Err(Self::refuse(&format!(
                "the plugin doesn't read format {format_version} of {id}"
            )))
        }
    }

    fn refuse(what: &str) -> Error {
        Error::new(ErrorKind::Refused(what.to_owned()))
    }

    /// Send `req` and wait for its one-message answer.
    fn ask(&mut self, req: &Request) -> Result<Answer> {
        let msg = encode(req)?;
        let mut got = None;
        self.run(&mut |p| {
            let d = Deadline::new(0);
            p.send(Job::Message(msg.clone()))?;
            let a = p.answer(&d)?;
            p.written(&d)?;
            got = Some(a);
            Ok(())
        })?;
        got.ok_or_else(|| Error::new(ErrorKind::Stopped))
    }

    /// Ask prep step `id` whether it takes the stream named `name` that starts with
    /// `head`.
    ///
    /// # Errors
    /// See [`ErrorKind`].
    pub fn takes(&mut self, id: &ObjectIdentifier, name: &str, head: &[u8]) -> Result<bool> {
        self.offer(id)?;
        if name.len() > MAX_NAME || head.len() > MAX_HEAD {
            return Err(Self::refuse("a name or head past the protocol's limits"));
        }
        let req = Request::Takes(Takes {
            id: *id,
            name: name.to_owned(),
            head: octets(head)?,
        });
        match self.ask(&req)? {
            Answer::Takes(b) => Ok(b),
            a => Err(self.wrong("takes", a)),
        }
    }

    /// Ask how much memory undoing `id`'s format `format_version` with
    /// `params` needs, in octets.
    ///
    /// # Errors
    /// See [`ErrorKind`].
    pub fn memory(
        &mut self,
        id: &ObjectIdentifier,
        format_version: u64,
        params: &[u8],
    ) -> Result<u64> {
        self.reads(id, format_version)?;
        if params.len() > MAX_PARAMS {
            return Err(Self::refuse("params past the protocol's limit"));
        }
        let req = Request::Memory(Memory {
            id: *id,
            format_version,
            params: octets(params)?,
        });
        match self.ask(&req)? {
            Answer::Memory(n) => Ok(n),
            a => Err(self.wrong("memory", a)),
        }
    }

    /// The error for an answer of the wrong kind: the plugin's `failed`
    /// leaves it running, anything else stops it.
    fn wrong(&mut self, what: &str, a: Answer) -> Error {
        let e = unexpected(what, a);
        if e.plugin_running() { e } else { self.fail(e) }
    }

    /// Send `req` and `input`, then read the start of the answer and, if it
    /// starts output, the output.
    fn stream(
        &mut self,
        req: &Request,
        input: &[u8],
        limit: u64,
        exact: bool,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let msg = encode(req)?;
        let input: Arc<[u8]> = Arc::from(input);
        let mut got = None;
        self.run(&mut |p| {
            let mut d = Deadline::new(input.len() as u64);
            p.send(Job::Message(msg.clone()))?;
            p.send(Job::Input(Arc::clone(&input)))?;
            let r = match p.answer(&d)? {
                Answer::Start(params) if exact && !params.as_bytes().is_empty() => {
                    Err(Error::protocol("an inverse's start carries params"))
                }
                Answer::Start(params) => p
                    .output(&mut d, limit, exact)
                    .map(|out| Some((params.as_bytes().to_vec(), out))),
                Answer::Declined(_) if !exact => Ok(None),
                a => Err(unexpected("start", a)),
            };
            // A plugin reads all of a request before it answers, even one
            // it fails; a protocol error stops it at once.
            if r.as_ref().is_ok() || r.as_ref().is_err_and(Error::plugin_running) {
                p.written(&d)?;
            }
            got = Some(r?);
            Ok(())
        })?;
        Ok(got.flatten())
    }

    /// Prep or compress `input` with `id`, taking at most `output_limit`
    /// octets of output.
    ///
    /// # Errors
    /// See [`ErrorKind`].
    pub fn forward(
        &mut self,
        id: &ObjectIdentifier,
        input: &[u8],
        output_limit: u64,
    ) -> Result<Forwarded> {
        self.offer(id)?;
        let req = Request::Forward(Forward {
            id: *id,
            input_size: input.len() as u64,
            output_limit,
        });
        Ok(self.stream(&req, input, output_limit, false)?.map_or(
            Forwarded::Declined,
            |(params, data)| Forwarded::Output { params, data },
        ))
    }

    /// Undo `input`, written by `id` in format `format_version` with
    /// `params`, into exactly `output_size` octets.
    ///
    /// # Errors
    /// See [`ErrorKind`].
    pub fn inverse(
        &mut self,
        id: &ObjectIdentifier,
        format_version: u64,
        params: &[u8],
        input: &[u8],
        output_size: u64,
    ) -> Result<Vec<u8>> {
        self.reads(id, format_version)?;
        if params.len() > MAX_PARAMS {
            return Err(Self::refuse("params past the protocol's limit"));
        }
        let req = Request::Inverse(Inverse {
            id: *id,
            format_version,
            params: octets(params)?,
            input_size: input.len() as u64,
            output_size,
        });
        Ok(self
            .stream(&req, input, output_size, true)?
            .map(|(_, d)| d)
            .unwrap_or_default())
    }

    /// Send `bye` and wait for the plugin to exit; then kill whatever it
    /// left in its process group.
    ///
    /// # Errors
    /// When it was stopped already, doesn't exit in time or exits with a
    /// failure.
    pub fn finish(mut self) -> Result<()> {
        let mut success = false;
        self.run(&mut |p| {
            let d = Deadline::new(0);
            p.send(Job::Message(encode(&Request::Bye(Null))?))?;
            p.written(&d)?;
            while !p.proc.exited() {
                if d.left(&p.limits).is_some_and(|l| l.is_zero()) {
                    return Err(p.timed_out(&d));
                }
                std::thread::sleep(EXIT_POLL);
            }
            success = p.proc.reap().is_ok_and(|st| st.success());
            Ok(())
        })?;
        if success {
            self.stopped = true;
            Ok(())
        } else {
            Err(self.fail(Error::new(ErrorKind::Exited("after bye".into()))))
        }
    }
}

fn encode(msg: &impl Encode) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    frame::write(&mut out, msg)?;
    Ok(out)
}

impl std::fmt::Debug for Plugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plugin")
            .field("impl", &self.hello.implementation)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Drop for Plugin {
    fn drop(&mut self) {
        let _ = self.proc.reap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_budget_counts_whole_mib_and_never_overflows() {
        let l = PluginLimits {
            time_per_mib: Duration::from_secs(2),
            ..PluginLimits::default()
        };
        assert_eq!(l.budget(0), Duration::from_secs(2));
        assert_eq!(l.budget(MIB), Duration::from_secs(2));
        assert_eq!(l.budget(MIB + 1), Duration::from_secs(4));
        assert!(
            Deadline::new(MIB)
                .left(&l)
                .is_some_and(|t| t <= Duration::from_secs(2))
        );
        let huge = PluginLimits {
            time_per_mib: Duration::MAX,
            ..PluginLimits::default()
        };
        assert_eq!(huge.budget(u64::MAX), Duration::MAX);
        // Too far to count: no deadline rather than a panic.
        assert!(Deadline::new(u64::MAX).left(&huge).is_none());
    }

    #[test]
    fn output_is_taken_up_to_its_limit() {
        let msg = |d: &Data| d.to_der().expect("der");
        let chunk = |b: &[u8]| msg(&Data::Chunk(octets(b).expect("o")));
        let mut data = Vec::new();
        assert!(!take_output(&chunk(b"ab"), &mut data, 2, true).expect("chunk"));
        assert!(take_output(&msg(&Data::End(Null)), &mut data, 2, true).expect("end"));
        assert_eq!(data, b"ab");
        let e = take_output(&[4, 0], &mut Vec::new(), 2, false).expect_err("type");
        assert!(e.to_string().contains("not DER"), "{e}");
        let mut stream = chunk(b"xyz");
        stream.extend(msg(&Data::End(Null)));
        assert_eq!(
            read_output(&mut &stream[..], 3, true).expect("read"),
            b"xyz"
        );
        let e = read_output(&mut &stream[..], 2, false).expect_err("limit");
        assert!(e.to_string().contains("past its output limit"), "{e}");
        let e = read_output(&mut &[][..], 2, false).expect_err("closed");
        assert!(matches!(e.kind(), ErrorKind::Exited(_)));
    }

    #[test]
    fn standard_error_is_kept_up_to_its_limit() {
        let kept = Mutex::new(Vec::new());
        let mut c = Capped {
            kept: &kept,
            max: 4,
        };
        assert_eq!(c.write(b"abc").expect("w"), 3);
        assert_eq!(c.write(b"def").expect("w"), 3);
        c.flush().expect("flush");
        assert_eq!(*lock(&kept), b"abcd");
    }

    #[test]
    fn a_plugin_is_started_by_its_absolute_path() {
        let e = Plugin::start(Path::new("relative"), &[], PluginLimits::default())
            .expect_err("relative");
        assert!(e.to_string().contains("absolute path"), "{e}");
    }
}
