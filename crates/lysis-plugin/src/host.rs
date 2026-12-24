//! The host's side: start a plugin, talk to it, hold it to its limits.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use der::asn1::{Null, ObjectIdentifier};

use crate::error::{Error, ErrorKind, Result};
use crate::frame;
use crate::proto::{
    Answer, Data, Forward, Forwarded, HostHello, Inverse, MAX_CHUNK, MAX_HEAD, MAX_NAME,
    MAX_PARAMS, Memory, Offer, PluginHello, Request, Takes, octets,
};

const MIB: u64 = 1 << 20;

/// How often the host looks whether a plugin has exited after `bye`.
const EXIT_POLL: Duration = Duration::from_millis(5);

/// The limits a host holds a plugin to (see "Holding a plugin to its
/// limits" in `docs/design.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PluginLimits {
    /// `plugin-max-memory`: the plugin's address space, in octets. Set on
    /// Linux only, so far.
    pub max_memory: u64,
    /// `plugin-time-per-mib`: the time a request may take for each MiB, or
    /// part, of the larger of its input and its output.
    pub time_per_mib: Duration,
    /// `plugin-max-stderr`: how much of the plugin's standard error is kept.
    pub max_stderr: usize,
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            max_memory: 1 << 30,
            time_per_mib: Duration::from_secs(60),
            max_stderr: 64 << 10,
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

/// Kills the plugin and its process group, from any thread.
#[derive(Clone)]
struct Killer(Arc<Mutex<ChildState>>);

impl Killer {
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

    /// Kill the plugin and wait for it; its exit status.
    fn reap(&self) -> String {
        self.kill();
        let mut s = lock(&self.0);
        let status = s.child.wait();
        s.reaped = true;
        status.map_or_else(|e| e.to_string(), |st| st.to_string())
    }

    /// The exit status, if it has exited; reaped then.
    fn try_reap(&self) -> Option<std::process::ExitStatus> {
        let mut s = lock(&self.0);
        let st = s.child.try_wait().ok().flatten();
        if st.is_some() {
            s.reaped = true;
        }
        st
    }
}

#[derive(Default)]
struct Dog {
    deadline: Option<Instant>,
    fired: bool,
    quit: bool,
}

/// Kills the plugin when a request runs past its deadline.
struct Watchdog {
    shared: Arc<(Mutex<Dog>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    fn start(killer: Killer) -> Self {
        let shared = Arc::new((Mutex::new(Dog::default()), Condvar::new()));
        let s = Arc::clone(&shared);
        let thread = std::thread::spawn(move || {
            let (m, cv) = &*s;
            let mut d = lock(m);
            while !d.quit {
                match d.deadline {
                    None => d = cv.wait(d).unwrap_or_else(PoisonError::into_inner),
                    Some(at) => {
                        let now = Instant::now();
                        if now >= at {
                            d.fired = true;
                            d.deadline = None;
                            killer.kill();
                        } else {
                            d = cv
                                .wait_timeout(d, at - now)
                                .unwrap_or_else(PoisonError::into_inner)
                                .0;
                        }
                    }
                }
            }
        });
        Self {
            shared,
            thread: Some(thread),
        }
    }

    fn arm(&self, budget: Duration) {
        let (m, cv) = &*self.shared;
        let mut d = lock(m);
        d.deadline = Some(Instant::now() + budget);
        d.fired = false;
        cv.notify_one();
    }

    /// Stop the clock; whether it ran out.
    fn disarm(&self) -> bool {
        let (m, cv) = &*self.shared;
        let mut d = lock(m);
        d.deadline = None;
        cv.notify_one();
        std::mem::take(&mut d.fired)
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        {
            let (m, cv) = &*self.shared;
            lock(m).quit = true;
            cv.notify_one();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A running plugin.
pub struct Plugin {
    killer: Killer,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<JoinHandle<Vec<u8>>>,
    dog: Watchdog,
    hello: PluginHello,
    limits: PluginLimits,
    last_budget: Duration,
}

/// Read all of `r`, keeping the first `max` octets.
fn drain(mut r: impl Read, max: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 8192];
    while let Ok(n @ 1..) = r.read(&mut buf) {
        let room = max.saturating_sub(kept.len());
        kept.extend_from_slice(&buf[..n.min(room)]);
    }
    kept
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

fn read_answer(out: &mut dyn Read) -> Result<Answer> {
    let a: Answer = frame::read(out, "the plugin's answer")?;
    a.check()?;
    Ok(a)
}

/// Send `input` as chunks and an end.
fn send_input(stdin: &mut dyn Write, input: &[u8]) -> Result<()> {
    for c in input.chunks(MAX_CHUNK) {
        frame::write(stdin, &Data::Chunk(octets(c)?))?;
    }
    frame::write(stdin, &Data::End(Null))
}

/// Read a plugin's output chunks up to an end: at most `limit` octets, and
/// exactly `limit` when `exact`. Public for the fuzz targets.
///
/// # Errors
/// A protocol error for output past the limit, short of an exact size or
/// out of range; the plugin's `failed`; a closed pipe.
pub fn read_output(out: &mut dyn Read, limit: u64, exact: bool) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    loop {
        let d: Data = frame::read(out, "the plugin's output")?;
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
            }
            Data::End(_) if exact && (data.len() as u64) < limit => {
                return Err(Error::protocol("the plugin ended short of its output size"));
            }
            Data::End(_) => return Ok(data),
            Data::Failed(m) => return Err(Error::new(ErrorKind::Failed(m))),
        }
    }
}

impl Plugin {
    /// Start `program` with `args`, an empty environment and only its three
    /// pipes, and exchange hellos.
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
        // Under coverage only, so a plugin built from this workspace writes
        // its profile where the rest goes.
        #[cfg(coverage_nightly)]
        if let Some(p) = std::env::var_os("LLVM_PROFILE_FILE") {
            cmd.env("LLVM_PROFILE_FILE", p);
        }
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take().map(|e| {
            let max = limits.max_stderr;
            std::thread::spawn(move || drain(e, max))
        });
        let killer = Killer(Arc::new(Mutex::new(ChildState {
            child,
            reaped: false,
        })));
        let dog = Watchdog::start(killer.clone());
        let mut p = Self {
            killer,
            stdin,
            stdout,
            stderr,
            dog,
            hello: PluginHello {
                version: 0,
                implementation: String::new(),
                offers: Vec::new(),
            },
            limits,
            last_budget: Duration::ZERO,
        };
        #[cfg(target_os = "linux")]
        {
            let pid = rustix::process::Pid::from_child(&lock(&p.killer.0).child);
            let limit = rustix::process::Rlimit {
                current: Some(limits.max_memory),
                maximum: Some(limits.max_memory),
            };
            match rustix::process::prlimit(Some(pid), rustix::process::Resource::As, limit) {
                // Already gone: the hello below says how it ended.
                Ok(_) | Err(rustix::io::Errno::SRCH) => {}
                Err(e) => return Err(p.fail(std::io::Error::from(e).into(), false)),
            }
        }
        let host = HostHello::new();
        let mut hello = None;
        p.exchange(p.limits.budget(0), &mut |stdin, stdout| {
            frame::write(stdin, &host)?;
            let h: PluginHello = frame::read(stdout, "the plugin's hello")?;
            h.check(&host)?;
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
        self.stdin.is_some() && self.killer.try_reap().is_none()
    }

    /// Stop the plugin and make `e` the error, with its standard error.
    fn fail(&mut self, e: Error, timed_out: bool) -> Error {
        self.stdin = None;
        self.stdout = None;
        let status = self.killer.reap();
        let stderr = self
            .stderr
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_default();
        let e = if timed_out {
            Error::new(ErrorKind::TimedOut(self.dog_budget()))
        } else if let ErrorKind::Exited(m) = e.kind() {
            Error::new(ErrorKind::Exited(format!("{m}; {status}")))
        } else {
            e
        };
        e.with_stderr(stderr)
    }

    fn dog_budget(&self) -> Duration {
        self.last_budget
    }

    /// Run `f` on the pipes under `budget`. A protocol error, an exit or a
    /// timeout stops the plugin; a refusal or a `failed` answer doesn't.
    fn exchange(
        &mut self,
        budget: Duration,
        f: &mut dyn FnMut(&mut ChildStdin, &mut ChildStdout) -> Result<()>,
    ) -> Result<()> {
        let (Some(stdin), Some(stdout)) = (self.stdin.as_mut(), self.stdout.as_mut()) else {
            return Err(Error::new(ErrorKind::Stopped));
        };
        self.last_budget = budget;
        self.dog.arm(budget);
        let r = f(stdin, stdout);
        let fired = self.dog.disarm();
        match r {
            Ok(()) if !fired => Ok(()),
            Err(e) if !fired && e.plugin_running() => Err(e),
            r => {
                let e = r.err().unwrap_or_else(|| Error::new(ErrorKind::Stopped));
                Err(self.fail(e, fired))
            }
        }
    }

    fn offer(&self, id: &ObjectIdentifier) -> Result<&Offer> {
        self.hello
            .offer(id)
            .ok_or_else(|| Error::new(ErrorKind::Refused(format!("the plugin doesn't offer {id}"))))
    }

    fn reads(&self, id: &ObjectIdentifier, format_version: u64) -> Result<()> {
        if self.offer(id)?.reads(format_version) {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Refused(format!(
                "the plugin doesn't read format {format_version} of {id}"
            ))))
        }
    }

    fn refuse(what: &str) -> Error {
        Error::new(ErrorKind::Refused(what.to_owned()))
    }

    /// Ask prep step `id` whether it takes the file `name` that starts with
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
        let mut yes = false;
        self.exchange(self.limits.budget(0), &mut |stdin, stdout| {
            frame::write(stdin, &req)?;
            match read_answer(stdout)? {
                Answer::Takes(b) => {
                    yes = b;
                    Ok(())
                }
                a => Err(unexpected("takes", a)),
            }
        })?;
        Ok(yes)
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
        let mut needed = 0;
        self.exchange(self.limits.budget(0), &mut |stdin, stdout| {
            frame::write(stdin, &req)?;
            match read_answer(stdout)? {
                Answer::Memory(n) => {
                    needed = n;
                    Ok(())
                }
                a => Err(unexpected("memory", a)),
            }
        })?;
        Ok(needed)
    }

    /// Send `req` and `input`, and run `read` on the answer while the input
    /// is still being written.
    fn stream(
        &mut self,
        req: &Request,
        input: &[u8],
        moved: u64,
        read: &mut dyn FnMut(&mut ChildStdout) -> Result<()>,
    ) -> Result<()> {
        let killer = self.killer.clone();
        self.exchange(self.limits.budget(moved), &mut |stdin, stdout| {
            frame::write(stdin, req)?;
            std::thread::scope(|s| {
                let writer = s.spawn(|| send_input(stdin, input));
                let r = read(stdout);
                if r.as_ref().is_err_and(|e| !e.plugin_running()) {
                    // The writer may be stuck on a plugin that stopped reading.
                    killer.kill();
                }
                let w = writer
                    .join()
                    .unwrap_or_else(|p| std::panic::resume_unwind(p));
                r.and(w.map_err(|_| Error::protocol("the plugin stopped reading its input")))
            })
        })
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
        let moved = (input.len() as u64).max(output_limit);
        let mut got = Forwarded::Declined;
        self.stream(
            &req,
            input,
            moved,
            &mut |stdout| match read_answer(stdout)? {
                Answer::Start(p) => {
                    let data = read_output(stdout, output_limit, false)?;
                    got = Forwarded::Output {
                        params: p.as_bytes().to_vec(),
                        data,
                    };
                    Ok(())
                }
                Answer::Declined(_) => Ok(()),
                a => Err(unexpected("start", a)),
            },
        )?;
        Ok(got)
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
        let moved = (input.len() as u64).max(output_size);
        let mut got = Vec::new();
        self.stream(
            &req,
            input,
            moved,
            &mut |stdout| match read_answer(stdout)? {
                Answer::Start(p) if p.as_bytes().is_empty() => {
                    got = read_output(stdout, output_size, true)?;
                    Ok(())
                }
                Answer::Start(_) => Err(Error::protocol("an inverse's start carries params")),
                a => Err(unexpected("start", a)),
            },
        )?;
        Ok(got)
    }

    /// Send `bye` and wait for the plugin to exit.
    ///
    /// # Errors
    /// When it was stopped already, doesn't exit in time or exits with a
    /// failure.
    pub fn finish(mut self) -> Result<()> {
        let killer = self.killer.clone();
        let budget = self.limits.budget(0);
        let mut success = false;
        self.exchange(budget, &mut |stdin, _| {
            frame::write(stdin, &Request::Bye(Null))?;
            // Until it exits, or the watchdog kills it at the end of the
            // budget.
            loop {
                if let Some(st) = killer.try_reap() {
                    success = st.success();
                    return Ok(());
                }
                std::thread::sleep(EXIT_POLL);
            }
        })?;
        self.stdin = None;
        if success {
            Ok(())
        } else {
            Err(self.fail(Error::new(ErrorKind::Exited("after bye".into())), false))
        }
    }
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
        self.stdin = None;
        self.stdout = None;
        let _ = self.killer.reap();
    }
}
