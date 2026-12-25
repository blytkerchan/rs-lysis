//! Starting a plugin's checked copy on Unix: the work done in the child
//! between `fork` and `exec`, which needs `unsafe` (`pre_exec` and the
//! system calls behind it).
//!
//! What runs in the child must be async-signal-safe: no allocation, no
//! lock. So everything it needs (the arguments, the environment, the
//! Landlock rule set, the seccomp filter) is built in the parent first, and
//! the child only makes system calls with it.
//!
//! On Linux the child:
//!
//! 1. sets the plugin's address-space limit, and no core file;
//! 2. when sandboxed: sets `no_new_privs`, and restricts itself with a
//!    Landlock rule set that allows no file and no network access (where
//!    Landlock is missing, the seccomp filter still refuses every way to
//!    open a file or a socket);
//! 3. marks every descriptor but its three pipes close-on-exec;
//! 4. when sandboxed: installs the seccomp filter, which allows what a
//!    Rust program needs to run and refuses the rest with `ENOSYS`;
//! 5. runs the sealed copy with `execveat`, the one `exec` the filter lets
//!    through.
//!
//! Elsewhere on Unix it marks every descriptor but the pipes close-on-exec
//! and runs the copy by its path; there is no sandbox.

#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use std::io;
#[cfg(not(target_os = "linux"))]
use std::{ffi::OsStr, os::unix::process::CommandExt, process::Command};

#[cfg(not(target_os = "linux"))]
use crate::{Program, Sandbox};

/// The error for a sandbox this system doesn't have.
pub fn no_sandbox() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "Lysis has no sandbox for plugins on this system; the config file can turn it off for a plugin it trusts",
    )
}

/// Mark every descriptor from 3 on close-on-exec, one at a time: for
/// systems (and Linux before 5.11) without `close_range`'s flag.
// Runs only in the child, which execs before its coverage counters could
// be written; the sandbox scenarios test what it does.
#[cfg_attr(coverage_nightly, coverage(off))]
fn cloexec_each() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes the limit to `lim`, which is ours.
    // The hard limit: a descriptor opened before the soft limit was lowered
    // can sit above it.
    let max = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim) } == 0 {
        lim.rlim_max
    } else {
        1 << 16
    };
    // At most 2^20, the kernel's default `nr_open`; a system that raised it
    // and runs a kernel before 5.11 could leave higher descriptors open.
    let max = libc::c_int::try_from(max.min(1 << 20)).unwrap_or(1 << 20);
    for fd in 3..max {
        // SAFETY: setting a flag on a descriptor number, open or not, only
        // changes that flag or fails with EBADF.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
}

/// The command that starts `program` with `args` and only `env`, in `cwd`.
///
/// # Errors
/// When an argument holds a NUL, the sandbox can't be built, or (sandboxed)
/// this system has none.
#[cfg(not(target_os = "linux"))]
pub fn command(
    program: &Program,
    args: &[&OsStr],
    env: &[(&OsStr, &OsStr)],
    cwd: &std::path::Path,
    sandbox: Sandbox,
) -> io::Result<Command> {
    if sandbox.enabled {
        return Err(no_sandbox());
    }
    let mut cmd = Command::new(program.path());
    cmd.args(args)
        .env_clear()
        .envs(env.iter().copied())
        .current_dir(cwd);
    // SAFETY: the closure only makes system calls, which are
    // async-signal-safe.
    unsafe {
        cmd.pre_exec(
            #[cfg_attr(coverage_nightly, coverage(off))]
            || {
                cloexec_each();
                Ok(())
            },
        );
    }
    Ok(cmd)
}

#[cfg(target_os = "linux")]
pub use linux::{command, landlock_available, sandbox_available};

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::ffi::{CString, OsStr, c_char};
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen as Len, SeccompCmpOp as Op, SeccompCondition,
        SeccompFilter, SeccompRule,
    };

    use super::{cloexec_each, no_sandbox};
    use crate::{Program, Sandbox};

    /// The architecture the seccomp filter checks for, where Lysis has one.
    const ARCH: Option<seccompiler::TargetArch> = if cfg!(target_arch = "x86_64") {
        Some(seccompiler::TargetArch::x86_64)
    } else if cfg!(target_arch = "aarch64") {
        Some(seccompiler::TargetArch::aarch64)
    } else if cfg!(target_arch = "riscv64") {
        Some(seccompiler::TargetArch::riscv64)
    } else {
        None
    };

    /// Whether Lysis has a plugin sandbox on this system: a seccomp filter
    /// for its architecture.
    #[must_use]
    pub const fn sandbox_available() -> bool {
        ARCH.is_some()
    }

    /// Whether the kernel has Landlock, which the sandbox adds to its
    /// seccomp filter where it can.
    #[must_use]
    pub fn landlock_available() -> bool {
        ruleset().is_ok_and(|r| r.is_some())
    }

    /// The system calls a sandboxed plugin may make whatever their
    /// arguments: memory, threads' waiting, its own signal handling, time,
    /// randomness, and reading and writing the descriptors it has.
    const ALLOWED: &[libc::c_long] = &[
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_ppoll,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_mprotect,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_gettimeofday,
        libc::SYS_sched_yield,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_rseq,
        libc::SYS_exit,
        libc::SYS_exit_group,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_poll,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_arch_prctl,
    ];

    fn cond(arg: u8, len: Len, op: Op, value: u64) -> io::Result<SeccompCondition> {
        SeccompCondition::new(arg, len, op, value).map_err(io::Error::other)
    }

    fn rule(conds: Vec<SeccompCondition>) -> io::Result<Vec<SeccompRule>> {
        Ok(vec![SeccompRule::new(conds).map_err(io::Error::other)?])
    }

    /// The seccomp filter: [`ALLOWED`], and with conditions a thread (never
    /// a process), reading its own limits and CPUs (never another
    /// process's, never setting them), naming a thread, a few `fcntl`
    /// commands (never one that makes the kernel signal a process, such as
    /// `F_SETOWN` with `O_ASYNC`), and running the sealed copy at `memfd`.
    /// Everything else fails with `ENOSYS`, so a program that can do
    /// without a call falls back as it would on an older kernel.
    ///
    /// The filter can't read the path `execveat` is given, and an absolute
    /// path ignores the descriptor: so where Landlock is missing, a plugin
    /// could start another program on the system by its path (still under
    /// this filter, its limits and `no_new_privs`). Landlock refuses that.
    fn filter(memfd: RawFd) -> io::Result<BpfProgram> {
        let arch = ARCH.ok_or_else(no_sandbox)?;
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
            ALLOWED.iter().map(|&n| (n, Vec::new())).collect();
        let thread = u64::try_from(libc::CLONE_THREAD).unwrap_or(0);
        rules.insert(
            libc::SYS_clone,
            rule(vec![cond(0, Len::Qword, Op::MaskedEq(thread), thread)?])?,
        );
        // Its own limits only (pid 0), and only reading them.
        rules.insert(
            libc::SYS_prlimit64,
            rule(vec![
                cond(0, Len::Dword, Op::Eq, 0)?,
                cond(2, Len::Qword, Op::Eq, 0)?,
            ])?,
        );
        rules.insert(
            libc::SYS_sched_getaffinity,
            rule(vec![cond(0, Len::Dword, Op::Eq, 0)?])?,
        );
        let fcntl = |c: libc::c_int| u64::try_from(c).unwrap_or(u64::MAX);
        let is = |c: libc::c_int| cond(1, Len::Dword, Op::Eq, fcntl(c));
        let no_async = u64::try_from(libc::O_ASYNC).unwrap_or(0);
        rules.insert(
            libc::SYS_fcntl,
            vec![
                SeccompRule::new(vec![is(libc::F_GETFD)?]).map_err(io::Error::other)?,
                SeccompRule::new(vec![is(libc::F_SETFD)?]).map_err(io::Error::other)?,
                SeccompRule::new(vec![is(libc::F_GETFL)?]).map_err(io::Error::other)?,
                SeccompRule::new(vec![is(libc::F_DUPFD_CLOEXEC)?]).map_err(io::Error::other)?,
                SeccompRule::new(vec![
                    is(libc::F_SETFL)?,
                    cond(2, Len::Dword, Op::MaskedEq(no_async), 0)?,
                ])
                .map_err(io::Error::other)?,
            ],
        );
        rules.insert(
            libc::SYS_prctl,
            rule(vec![cond(
                0,
                Len::Dword,
                Op::Eq,
                u64::try_from(libc::PR_SET_NAME).unwrap_or(0),
            )?])?,
        );
        let empty = u64::try_from(libc::AT_EMPTY_PATH).unwrap_or(0);
        rules.insert(
            libc::SYS_execveat,
            rule(vec![
                cond(
                    0,
                    Len::Dword,
                    Op::Eq,
                    u64::try_from(memfd).unwrap_or(u64::MAX),
                )?,
                cond(4, Len::Dword, Op::MaskedEq(empty), empty)?,
            ])?,
        );
        let f = SeccompFilter::new(
            rules,
            SeccompAction::Errno(u32::try_from(libc::ENOSYS).unwrap_or(38)),
            SeccompAction::Allow,
            arch,
        )
        .map_err(io::Error::other)?;
        f.try_into().map_err(io::Error::other)
    }

    /// A Landlock rule set that handles every file and network access and
    /// scope the kernel knows, with no rule allowing any: `None` without
    /// Landlock.
    fn ruleset() -> io::Result<Option<OwnedFd>> {
        use landlock::{
            ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr, Scope,
        };
        let abi = ABI::V6;
        let r = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(abi))
            .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
            .and_then(|r| r.scope(Scope::from_all(abi)))
            .and_then(Ruleset::create)
            .map_err(io::Error::other)?;
        let fd: Option<OwnedFd> = r.into();
        // Never on standard input, output or error (see `Program::copy`).
        fd.map(|fd| {
            if fd.as_raw_fd() < 3 {
                rustix::io::fcntl_dupfd_cloexec(&fd, 3).map_err(io::Error::from)
            } else {
                Ok(fd)
            }
        })
        .transpose()
    }

    fn c_string(s: &OsStr) -> io::Result<CString> {
        CString::new(s.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "an argument holds a NUL"))
    }

    /// What the child needs, built in the parent.
    struct Prepared {
        memfd: RawFd,
        _argv: Vec<CString>,
        argv: Vec<*const c_char>,
        _envp: Vec<CString>,
        envp: Vec<*const c_char>,
        max_memory: libc::rlim_t,
        /// The process that starts the child: the child dies with it.
        parent: libc::pid_t,
        sandboxed: bool,
        ruleset: Option<OwnedFd>,
        filter: Option<BpfProgram>,
    }

    // SAFETY: the pointers point into the `CString`s the same value owns,
    // which are never changed; the child reads them after `fork`.
    unsafe impl Send for Prepared {}
    // SAFETY: as for `Send`; nothing is ever written through them.
    unsafe impl Sync for Prepared {}

    impl Prepared {
        /// In the child: hold it and run the copy. Returns only on failure.
        // Runs only in the child, which execs before its coverage counters
        // could be written; the sandbox scenarios test what it does.
        #[cfg_attr(coverage_nightly, coverage(off))]
        fn exec(&self) -> io::Result<()> {
            // Killed when its parent goes, even by SIGKILL, so a plugin
            // never outlives the lysis that started it; and if the parent
            // went before this was set, stop now.
            // SAFETY: plain system calls.
            unsafe {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != self.parent {
                    return Err(io::Error::other("the process that started it is gone"));
                }
            }
            let as_limit = libc::rlimit {
                rlim_cur: self.max_memory,
                rlim_max: self.max_memory,
            };
            let no_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: plain system calls on values on our stack.
            unsafe {
                if libc::setrlimit(libc::RLIMIT_AS, &raw const as_limit) != 0
                    || libc::setrlimit(libc::RLIMIT_CORE, &raw const no_core) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            if self.sandboxed {
                // No new user or network namespace: the seccomp filter
                // refuses sockets anyway, and on Ubuntu 24.04 an
                // unprivileged user namespace moves the process into an
                // AppArmor profile that refuses to run the memfd.
                // SAFETY: a plain system call.
                unsafe {
                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if let Some(r) = &self.ruleset {
                    // SAFETY: a system call on a rule set descriptor we own.
                    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, r.as_raw_fd(), 0) }
                        != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
            // SAFETY: setting close-on-exec on a range of descriptors.
            let marked = unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    3,
                    libc::c_uint::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                )
            };
            if marked != 0 {
                cloexec_each();
            }
            if let Some(f) = &self.filter
                && seccompiler::apply_filter(f).is_err()
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the arrays are NUL-terminated arrays of pointers to
            // NUL-terminated strings, alive in `self`.
            unsafe {
                libc::syscall(
                    libc::SYS_execveat,
                    self.memfd,
                    c"".as_ptr(),
                    self.argv.as_ptr(),
                    self.envp.as_ptr(),
                    libc::AT_EMPTY_PATH,
                );
            }
            Err(io::Error::last_os_error())
        }
    }

    /// The child is killed when the thread that starts it ends (Linux's
    /// `PR_SET_PDEATHSIG` follows the thread, not the process), so start it
    /// from a thread that outlives it, and stop it on that thread.
    ///
    /// The command that starts the sealed copy `program` with `args` and
    /// only `env`, in `cwd`, held as `sandbox` says. The command's own program and
    /// environment are never used: the child runs the copy itself.
    ///
    /// # Errors
    /// When an argument holds a NUL, or the sandbox can't be built.
    pub fn command(
        program: &Program,
        args: &[&OsStr],
        env: &[(&OsStr, &OsStr)],
        cwd: &std::path::Path,
        sandbox: Sandbox,
    ) -> io::Result<Command> {
        let memfd = program.fd().as_raw_fd();
        let argv = std::iter::once(OsStr::new(program.name()))
            .chain(args.iter().copied())
            .map(c_string)
            .collect::<io::Result<Vec<_>>>()?;
        let envp = env
            .iter()
            .map(|(k, v)| {
                let mut kv = k.to_os_string();
                kv.push("=");
                kv.push(v);
                c_string(&kv)
            })
            .collect::<io::Result<Vec<_>>>()?;
        let pointers = |v: &[CString]| {
            v.iter()
                .map(|s| s.as_ptr())
                .chain(std::iter::once(std::ptr::null()))
                .collect::<Vec<_>>()
        };
        let (ruleset, filter) = if sandbox.enabled {
            let ruleset = if sandbox.landlock { ruleset()? } else { None };
            (ruleset, Some(filter(memfd)?))
        } else {
            (None, None)
        };
        // Never above the hard limit Lysis itself runs under, which the
        // child couldn't raise.
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `getrlimit` writes the limit to `lim`, which is ours.
        let hard = if unsafe { libc::getrlimit(libc::RLIMIT_AS, &raw mut lim) } == 0 {
            lim.rlim_max
        } else {
            libc::RLIM_INFINITY
        };
        let prepared = Prepared {
            memfd,
            argv: pointers(&argv),
            _argv: argv,
            envp: pointers(&envp),
            _envp: envp,
            max_memory: sandbox.max_memory.min(hard),
            // SAFETY: a plain system call.
            parent: unsafe { libc::getpid() },
            sandboxed: sandbox.enabled,
            ruleset,
            filter,
        };
        let mut cmd = Command::new(program.name());
        cmd.env_clear().current_dir(cwd);
        // SAFETY: the closure only makes system calls on what `prepared`
        // holds: no allocation and no lock, as between fork and exec.
        unsafe {
            cmd.pre_exec(
                #[cfg_attr(coverage_nightly, coverage(off))]
                move || prepared.exec(),
            );
        }
        Ok(cmd)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    #[test]
    fn the_sandbox_reports_what_it_has() {
        // Landlock depends on the kernel; asking must not fail either way.
        let _ = crate::landlock_available();
        assert_eq!(crate::sandbox_available(), cfg!(target_os = "linux"));
    }
}
