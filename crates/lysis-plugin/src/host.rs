//! The host's side: start a plugin, talk to it, hold it to its limits.
//!
//! The host never blocks on a pipe, and starts no thread. The plugin object
//! owns the plugin's process and its three pipes; one loop drives them,
//! waiting with a deadline until a pipe is ready, so a plugin, or a process
//! it started that holds its pipes, can't keep the host past its time limit.
//! On a timeout or a protocol error the host kills the plugin's process
//! group, and closes its pipes when the plugin object is dropped.

use lysis_spawn::Child;
use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use der::Decode;
use der::asn1::{Null, ObjectIdentifier};

use crate::error::{Error, ErrorKind, Result};
use crate::frame::{self, encode};
use crate::pipes::Pipes;
use crate::proto::{
    Answer, Data, Forward, Forwarded, HostHello, Inverse, MAX_HEAD, MAX_NAME, MAX_PARAMS, Memory,
    Offer, PluginHello, Request, Takes, octets,
};
use crate::set::InstalledPlugin;
use lysis_trust::AcceptedPlugin;

const MIB: u64 = 1 << 20;

/// How often the host looks whether a plugin has exited after `bye`.
const EXIT_POLL: Duration = Duration::from_millis(5);

/// The limits a host holds a plugin to (see "Holding a plugin to its
/// limits" in `docs/design.md`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PluginLimits {
    /// `plugin-max-memory`: the plugin's memory, in octets, from its first
    /// instruction: its address space on Linux, its job's memory on
    /// Windows; none elsewhere, so far.
    pub max_memory: u64,
    /// `plugin-time-per-mib`: the time a request may take for each MiB, or
    /// part, of its input and the output received so far.
    pub time_per_mib: Duration,
    /// `plugin-max-stderr`: how much of the plugin's standard error is kept.
    pub max_stderr: usize,
    /// `plugin-exit-grace`: how long, once the plugin is stopped, the host
    /// waits for the rest of its standard error.
    pub exit_grace: Duration,
    /// Whether the plugin runs in the sandbox (no files, no network, no
    /// processes): on unless the config file's `plugin-sandbox-off` names
    /// it. Where Lysis has no sandbox (so far, every system but Linux and
    /// Windows), a plugin runs only with this off.
    pub sandbox: bool,
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            max_memory: 1 << 30,
            time_per_mib: Duration::from_secs(60),
            max_stderr: 64 << 10,
            exit_grace: Duration::from_secs(1),
            sandbox: true,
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

/// The plugin's process, and whether it has been waited for (after which
/// its process id, and so its group, may belong to someone else).
struct Proc {
    child: Child,
    reaped: bool,
}

impl Proc {
    /// Kill the plugin and its process group, unless it was reaped.
    fn kill(&mut self) {
        if self.reaped {
            return;
        }
        #[cfg(unix)]
        {
            let pid = rustix::process::Pid::from_child(&self.child);
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = self.child.kill();
    }

    /// Kill the group, then wait for the plugin; its exit status. The group
    /// is killed first, while the unreaped plugin still holds its id, so no
    /// process it started outlives it in the group.
    fn reap(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.kill();
        let status = self.child.wait();
        self.reaped = true;
        status
    }

    /// Whether the plugin has exited, without reaping it on Unix.
    fn exited(&mut self) -> bool {
        if self.reaped {
            return true;
        }
        #[cfg(unix)]
        {
            use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
            let pid = Pid::from_child(&self.child);
            let opts = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
            matches!(waitid(WaitId::Pid(pid), opts), Ok(Some(_)) | Err(_))
        }
        #[cfg(not(unix))]
        {
            let gone = !matches!(self.child.try_wait(), Ok(None));
            self.reaped |= gone;
            gone
        }
    }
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

/// A running plugin: it owns the plugin's process and pipes.
pub struct Plugin {
    proc: Proc,
    pipes: Pipes,
    hello: PluginHello,
    limits: PluginLimits,
    stopped: bool,
    /// The checked copy it runs, kept until the plugin is gone (dropped
    /// last: fields drop in order).
    _program: lysis_spawn::Program,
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
            // A forward's output grows as it comes; memory it can't get is
            // a refusal, not an abort.
            data.try_reserve(c.as_bytes().len())
                .map_err(|_| Plugin::refuse("no memory for the plugin's output"))?;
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

/// Where a plugin's output goes: for an inverse, whose size is known
/// exactly, room for all of it at once, so it never grows by doubling; or
/// a refusal when that memory isn't there, rather than an abort.
fn output_buffer(limit: u64, exact: bool) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    if exact {
        usize::try_from(limit)
            .ok()
            .and_then(|n| data.try_reserve_exact(n).ok())
            .ok_or_else(|| Plugin::refuse("no memory for the plugin's output"))?;
    }
    Ok(data)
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

/// Whether a plugin's hello matches its signed manifest: the same interface
/// version and exactly the same offers, in any order.
fn matches_manifest(hello: &PluginHello, accepted: &AcceptedPlugin) -> Result<()> {
    let m = accepted.manifest();
    let mut said: Vec<(&ObjectIdentifier, u64, &[u64], Option<u64>)> = hello
        .offers
        .iter()
        .map(|o| (&o.id, o.writes, o.reads.as_slice(), o.max_expansion))
        .collect();
    let mut signed: Vec<(&ObjectIdentifier, u64, &[u64], Option<u64>)> = m
        .transforms
        .iter()
        .map(|t| (&t.id, t.writes, t.reads.as_slice(), t.max_expansion))
        .collect();
    said.sort_unstable();
    signed.sort_unstable();
    if (hello.version, said) != (m.interface_version, signed) {
        return Err(Error::protocol(format!(
            "the plugin's hello doesn't match the signed manifest of {}",
            m.name
        )));
    }
    Ok(())
}

/// Copy `plugin`'s program and check the copy against its signed manifest.
fn checked_copy(plugin: &InstalledPlugin) -> Result<lysis_spawn::Program> {
    let refuse = |why: String| Error::new(ErrorKind::Refused(why));
    let file = crate::set::open_regular(plugin.program())
        .map_err(|e| refuse(format!("can't read its program: {e}")))?;
    let name = plugin
        .program()
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let mut h = plugin.accepted().digest_algorithm().hasher();
    let program = lysis_spawn::Program::copy(file, &name, plugin.max_program(), &mut |b| {
        h.update(b);
    })
    .map_err(|e| refuse(format!("can't read its program: {e}")))?;
    if h.finalize() != plugin.digest() {
        return Err(refuse(
            "its program's digest doesn't match its signed manifest".to_owned(),
        ));
    }
    Ok(program)
}

impl Plugin {
    /// Start an accepted plugin's program with `args` (none in normal use),
    /// an empty environment, only its three pipes, its own process group
    /// and its own folder as its working folder, and exchange hellos. It
    /// runs a copy of its program, made now and checked against its signed
    /// manifest's digest, never the file in its folder, and in the sandbox
    /// unless `limits` turn it off. Its hello must match its signed manifest
    /// exactly: the interface version and every offer.
    ///
    /// # Errors
    /// When its program can't be read or no longer matches its manifest,
    /// it can't be started (or, sandboxed, this system has no sandbox), or
    /// its hello breaks the protocol, doesn't match its signed manifest,
    /// comes too late or doesn't come; the plugin is then stopped.
    // On Linux the plugin is killed when the thread that started it ends
    // (see `lysis_spawn::command`): start, use and finish it on one thread.
    pub fn start(plugin: &InstalledPlugin, args: &[&OsStr], limits: PluginLimits) -> Result<Self> {
        let program = checked_copy(plugin)?;
        let mut p = Self::spawn(program, plugin.program(), args, limits)?;
        if let Err(e) = matches_manifest(&p.hello, plugin.accepted()) {
            return Err(p.fail(e));
        }
        Ok(p)
    }

    fn spawn(
        program: lysis_spawn::Program,
        path: &Path,
        args: &[&OsStr],
        limits: PluginLimits,
    ) -> Result<Self> {
        if limits.sandbox && !lysis_spawn::sandbox_available() {
            return Err(Self::refuse(
                "Lysis has no sandbox for plugins on this system; the config file can turn it off for a plugin it trusts",
            ));
        }
        // Under coverage only, so a plugin built from this workspace writes
        // its profile where the rest goes (unsandboxed: a sandboxed plugin
        // can't open it).
        #[cfg(coverage_nightly)]
        let profile = std::env::var_os("LLVM_PROFILE_FILE");
        #[cfg(coverage_nightly)]
        let env: Vec<(&OsStr, &OsStr)> = profile
            .iter()
            .map(|p| (OsStr::new("LLVM_PROFILE_FILE"), p.as_os_str()))
            .collect();
        #[cfg(not(coverage_nightly))]
        let env: Vec<(&OsStr, &OsStr)> = Vec::new();
        let sandbox = lysis_spawn::Sandbox {
            enabled: limits.sandbox,
            max_memory: limits.max_memory,
            landlock: true,
        };
        #[cfg_attr(windows, allow(unused_mut))]
        let mut cmd =
            lysis_spawn::command(&program, args, &env, path.parent().unwrap_or(path), sandbox)?;
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let (child, pipes) = Pipes::spawn(cmd, limits.max_stderr)?;
        let mut p = Self {
            proc: Proc {
                child,
                reaped: false,
            },
            pipes,
            hello: PluginHello {
                version: 0,
                implementation: String::new(),
                offers: Vec::new(),
            },
            limits,
            stopped: false,
            _program: program,
        };
        let host = HostHello::new();
        let mut hello = None;
        p.run(&mut |p| {
            let d = Deadline::new(0);
            p.send(encode(&host)?)?;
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
        let until = Instant::now().checked_add(self.limits.exit_grace);
        while !self.pipes.stderr_closed() {
            let left = until.map(|u| u.saturating_duration_since(Instant::now()));
            if left.is_some_and(|l| l.is_zero()) || self.pipes.turn(false, None, left).is_err() {
                break;
            }
        }
        let stderr = self.pipes.take_stderr();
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

    /// Queue an encoded message.
    fn send(&mut self, msg: Vec<u8>) -> Result<()> {
        if self.pipes.stdin_broken() {
            return Err(Error::new(ErrorKind::Exited("it stopped reading".into())));
        }
        self.pipes.io.out.message(msg);
        Ok(())
    }

    /// The next message from the plugin, by the deadline; what is queued is
    /// written meanwhile.
    fn recv(&mut self, d: &Deadline) -> Result<Vec<u8>> {
        loop {
            if let Some(m) = self.pipes.message()? {
                return Ok(m);
            }
            if self.pipes.stdout_closed() {
                return Err(Error::new(ErrorKind::Exited("it closed its output".into())));
            }
            let left = d.left(&self.limits);
            if left.is_some_and(|l| l.is_zero()) {
                return Err(self.timed_out(d));
            }
            self.pipes.turn(true, None, left)?;
        }
    }

    fn timed_out(&self, d: &Deadline) -> Error {
        Error::new(ErrorKind::TimedOut(self.limits.budget(d.octets)))
    }

    /// Write, by the deadline, everything queued: a plugin reads all of a
    /// request before it answers.
    fn written(&mut self, d: &Deadline) -> Result<()> {
        while !self.pipes.io.out.is_empty() {
            if self.pipes.stdin_broken() {
                return Err(Error::protocol("the plugin stopped reading its input"));
            }
            let left = d.left(&self.limits);
            if left.is_some_and(|l| l.is_zero()) {
                return Err(Error::protocol(
                    "the plugin answered before it read all its input",
                ));
            }
            self.pipes.turn(false, None, left)?;
        }
        Ok(())
    }

    fn answer(&mut self, d: &Deadline) -> Result<Answer> {
        let m = self.recv(d)?;
        let a = Answer::from_der(&m).map_err(|e| {
            Error::protocol(format!("the plugin's answer is not DER of its type: {e}"))
        })?;
        a.check()?;
        Ok(a)
    }

    /// Read output up to its end; the deadline grows with what arrives.
    fn output(&mut self, d: &mut Deadline, limit: u64, exact: bool) -> Result<Vec<u8>> {
        let mut data = output_buffer(limit, exact)?;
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
            p.send(msg.clone())?;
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
            p.send(msg.clone())?;
            p.pipes.io.out.input(Arc::clone(&input));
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
            p.send(encode(&Request::Bye(Null))?)?;
            p.written(&d)?;
            while !p.proc.exited() {
                let left = d.left(&p.limits);
                if left.is_some_and(|l| l.is_zero()) {
                    return Err(p.timed_out(&d));
                }
                // Standard error is read meanwhile. Where the system can't
                // wake the loop when the plugin exits, it looks again soon.
                let wait = left.map_or(EXIT_POLL, |l| l.min(EXIT_POLL));
                p.pipes.turn(false, Some(&p.proc.child), Some(wait))?;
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
    use der::Encode;

    #[test]
    fn an_exact_output_is_reserved_whole_or_refused() {
        assert_eq!(output_buffer(64, true).expect("small").capacity(), 64);
        assert_eq!(output_buffer(64, false).expect("forward").capacity(), 0);
        let e = output_buffer(u64::MAX, true).expect_err("huge");
        assert!(e.to_string().contains("no memory"), "{e}");
    }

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
}
