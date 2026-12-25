//! A program for the sandbox's own tests, never for archives: its first
//! argument names a system call the sandbox must refuse, which it makes
//! directly (no library in between), and it prints `<probe> allowed` or
//! `<probe> denied`. See `tests/sandbox.rs`.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
// It runs in a sandboxed child, which can't write its profile.
#![cfg_attr(coverage_nightly, coverage(off))]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

#[cfg(target_os = "linux")]
fn probe(name: &str, memfd: libc::c_int) -> bool {
    match name {
        // Ask the kernel to signal a process when the pipe is ready.
        "sigio-owner" => {
            // SAFETY: a plain system call on our own arguments.
            unsafe { libc::fcntl(0, libc::F_SETOWN, libc::getpid()) == 0 }
        }
        "sigio-async" => {
            // SAFETY: a plain system call on our own arguments.
            unsafe { libc::fcntl(0, libc::F_SETFL, libc::O_ASYNC) == 0 }
        }
        // What a plugin may do: make its pipe non-blocking.
        "setfl-nonblock" => {
            // SAFETY: a plain system call on our own arguments.
            unsafe { libc::fcntl(0, libc::F_SETFL, libc::O_NONBLOCK) == 0 }
        }
        // A process, not a thread.
        "fork" => {
            // SAFETY: a plain system call on our own arguments.
            let pid = unsafe { libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0) };
            if pid == 0 {
                // SAFETY: a plain system call on our own arguments.
                unsafe { libc::_exit(0) };
            }
            pid > 0
        }
        // Another process's limits and CPUs (pid 1).
        "prlimit-other" => {
            let mut lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: a plain system call on our own arguments.
            unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    1,
                    libc::RLIMIT_NOFILE,
                    std::ptr::null::<libc::rlimit>(),
                    &raw mut lim,
                ) == 0
            }
        }
        "prlimit-own" => {
            let mut lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: a plain system call on our own arguments.
            unsafe {
                libc::syscall(
                    libc::SYS_prlimit64,
                    0,
                    libc::RLIMIT_NOFILE,
                    std::ptr::null::<libc::rlimit>(),
                    &raw mut lim,
                ) == 0
            }
        }
        "affinity-other" => {
            let mut set = [0u64; 16];
            // SAFETY: a plain system call on our own arguments.
            unsafe {
                libc::syscall(
                    libc::SYS_sched_getaffinity,
                    1,
                    size_of_val(&set),
                    set.as_mut_ptr(),
                ) > 0
            }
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
            // SAFETY: a plain system call on our own arguments.
            unsafe {
                libc::syscall(
                    libc::SYS_execveat,
                    memfd,
                    c"/bin/sh".as_ptr(),
                    argv.as_ptr(),
                    envp.as_ptr(),
                    libc::AT_EMPTY_PATH,
                );
            }
            false
        }
        _ => unreachable!("probe {name}"),
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let name = args.next().unwrap_or_default();
    #[cfg(target_os = "linux")]
    {
        let memfd = args.next().and_then(|a| a.parse().ok()).unwrap_or(-1);
        let result = if probe(&name, memfd) {
            "allowed"
        } else {
            "denied"
        };
        println!("{name} {result}");
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        println!("{name} unsupported");
    }
}
