//! A program for the sandbox's own tests, never for archives: its first
//! argument names a system call the sandbox must refuse, which it makes
//! directly (no library in between), and it prints `<probe> allowed` or
//! `<probe> denied <errno>`. Its second argument is the sealed copy's
//! descriptor, its third a process of the same user to aim at (the test
//! itself), which the kernel would let it reach without the sandbox. See
//! `tests/sandbox.rs`.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
// It runs in a sandboxed child, which can't write its profile.
#![cfg_attr(coverage_nightly, coverage(off))]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

/// The outcome of a call that returns -1 and sets errno on failure.
#[cfg(target_os = "linux")]
fn done(r: libc::c_long) -> Result<(), i32> {
    if r == -1 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn fcntl(cmd: libc::c_long, arg: libc::c_long) -> Result<(), i32> {
    // SAFETY: a plain system call on standard input, ours.
    done(unsafe { libc::syscall(libc::SYS_fcntl, 0, cmd, arg) })
}

/// `F_SETOWN_EX` and `F_SETSIG` (the same on every Linux architecture),
/// which the libc crate doesn't name for musl.
#[cfg(target_os = "linux")]
const F_SETOWN_EX: libc::c_long = 15;
#[cfg(target_os = "linux")]
const F_SETSIG: libc::c_long = 10;

#[cfg(target_os = "linux")]
fn probe(name: &str, memfd: libc::c_int, peer: libc::pid_t) -> Result<(), i32> {
    let l = libc::c_long::from;
    match name {
        // Ask the kernel to signal a process when the pipe is ready.
        "sigio-owner" => fcntl(l(libc::F_SETOWN), l(peer)),
        "sigio-async" => fcntl(l(libc::F_SETFL), l(libc::O_ASYNC)),
        // Every other command the filter must refuse: the first that
        // isn't refused with ENOSYS is the outcome.
        "fcntl-refused" => {
            let async_nonblock = l(libc::O_ASYNC | libc::O_NONBLOCK);
            for (cmd, arg) in [
                (F_SETOWN_EX, 0),
                (F_SETSIG, l(libc::SIGKILL)),
                (l(libc::F_SETLEASE), l(libc::F_RDLCK)),
                (l(libc::F_NOTIFY), 0),
                (l(libc::F_SETPIPE_SZ), 1 << 20),
                (l(libc::F_DUPFD), 10),
                (l(libc::F_SETFL), async_nonblock),
                // The command's high bits set: the kernel reads 32 bits.
                ((1 << 32) | l(libc::F_SETFL), l(libc::O_ASYNC)),
            ] {
                match fcntl(cmd, arg) {
                    Err(libc::ENOSYS) => {}
                    other => return other.and(Err(0)),
                }
            }
            Err(libc::ENOSYS)
        }
        // What a plugin may do.
        "setfl-nonblock" => fcntl(l(libc::F_SETFL), l(libc::O_NONBLOCK)),
        "dupfd-cloexec" => fcntl(l(libc::F_DUPFD_CLOEXEC), 10),
        // A process, not a thread.
        "fork" => {
            // SAFETY: a plain system call; a child that starts ends at once.
            let pid = unsafe { libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0) };
            if pid == 0 {
                // SAFETY: ending the child.
                unsafe { libc::_exit(0) };
            }
            done(pid)
        }
        // Another process's limits and CPUs, and its own.
        "prlimit-other" | "prlimit-own" => {
            let pid = if name == "prlimit-own" { 0 } else { peer };
            let mut lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: a plain system call writing to `lim`, ours.
            done(unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    pid,
                    libc::RLIMIT_NOFILE,
                    std::ptr::null::<libc::rlimit>(),
                    &raw mut lim,
                )
            })
        }
        "affinity-other" => {
            let mut set = [0u64; 16];
            // SAFETY: a plain system call writing to `set`, ours.
            done(unsafe {
                libc::syscall(
                    libc::SYS_sched_getaffinity,
                    peer,
                    size_of_val(&set),
                    set.as_mut_ptr(),
                )
            })
        }
        // Another program, by its path, through the one exec the filter
        // lets through: Landlock refuses it. If it runs, this one is gone
        // and prints nothing.
        "exec-path" => {
            let argv = [
                c"sh".as_ptr(),
                c"-c".as_ptr(),
                c"exit 0".as_ptr(),
                std::ptr::null(),
            ];
            let envp = [std::ptr::null::<libc::c_char>()];
            // SAFETY: a plain system call on NUL-terminated arrays of
            // NUL-terminated strings, ours.
            done(unsafe {
                libc::syscall(
                    libc::SYS_execveat,
                    memfd,
                    c"/bin/sh".as_ptr(),
                    argv.as_ptr(),
                    envp.as_ptr(),
                    libc::AT_EMPTY_PATH,
                )
            })
        }
        _ => unreachable!("probe {name}"),
    }
}

/// A name for the errnos the tests expect.
#[cfg(target_os = "linux")]
fn errno_name(e: i32) -> String {
    match e {
        libc::ENOSYS => "ENOSYS".to_owned(),
        libc::EACCES => "EACCES".to_owned(),
        libc::EPERM => "EPERM".to_owned(),
        libc::ENOENT => "ENOENT".to_owned(),
        e => format!("errno {e}"),
    }
}

/// Start a sandboxed copy of this program that sleeps for a minute, print
/// its process id, and exit without stopping it: a host that is killed.
#[cfg(target_os = "linux")]
fn orphan_parent() {
    use std::ffi::OsStr;
    let me = std::fs::File::open("/proc/self/exe").expect("self");
    let program = match lysis_spawn::Program::copy(me, "probe", 64 << 20, &mut |_| {}) {
        Ok(p) => p,
        Err(e) if e.to_string().contains("statically linked") => {
            println!("skipped");
            return;
        }
        Err(e) => panic!("copy: {e}"),
    };
    let sandbox = lysis_spawn::Sandbox {
        enabled: true,
        max_memory: 256 << 20,
        landlock: true,
    };
    let mut cmd = lysis_spawn::command(
        &program,
        &[OsStr::new("orphan-sleep")],
        &[],
        std::path::Path::new("/"),
        sandbox,
    )
    .expect("command");
    // Not this program's output, or the test would wait for the child.
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let child = cmd.spawn().expect("spawn");
    println!("child {}", child.id());
    std::process::exit(0);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let name = args.first().cloned().unwrap_or_default();
    #[cfg(target_os = "linux")]
    match name.as_str() {
        "orphan-parent" => return orphan_parent(),
        "orphan-sleep" => return std::thread::sleep(std::time::Duration::from_secs(60)),
        _ => {}
    }
    #[cfg(target_os = "linux")]
    {
        let memfd = args.get(1).and_then(|a| a.parse().ok()).expect("memfd");
        let peer = args.get(2).and_then(|a| a.parse().ok()).expect("peer");
        match probe(&name, memfd, peer) {
            Ok(()) => println!("{name} allowed"),
            Err(e) => println!("{name} denied {}", errno_name(e)),
        }
    }
    #[cfg(not(target_os = "linux"))]
    println!("{name} unsupported");
}
