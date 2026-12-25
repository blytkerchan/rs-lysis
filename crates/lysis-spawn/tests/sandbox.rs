//! The Linux sandbox's seccomp filter and Landlock, tested call by call
//! with a probe that makes the system calls itself.

#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::os::fd::AsRawFd;

use lysis_spawn::{Program, Sandbox};

/// Run the probe sandboxed (Landlock as `landlock` says) and return what
/// it printed; `None` where the probe can't be sandboxed because this build
/// links it dynamically (a glibc build: the tests run on musl).
fn probe(name: &str, landlock: bool) -> Option<String> {
    let src = std::fs::File::open(env!("CARGO_BIN_EXE_lysis-sandbox-probe")).expect("probe");
    let program = match Program::copy(src, "lysis-sandbox-probe", 64 << 20, &mut |_| {}) {
        Err(e) if cfg!(target_env = "gnu") && e.to_string().contains("statically linked") => {
            eprintln!("skipped: build for x86_64-unknown-linux-musl to run this test");
            return None;
        }
        r => r.expect("copy"),
    };
    let memfd = program.fd().as_raw_fd().to_string();
    // A process the kernel would let the probe reach: this test's own.
    let peer = std::process::id().to_string();
    let sandbox = Sandbox {
        enabled: true,
        max_memory: 256 << 20,
        landlock,
    };
    let mut cmd = lysis_spawn::command(
        &program,
        &[OsStr::new(name), OsStr::new(&memfd), OsStr::new(&peer)],
        &[],
        std::path::Path::new("/"),
        sandbox,
    )
    .expect("command");
    cmd.stdin(std::process::Stdio::piped());
    let out = cmd.output().expect("run");
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn expect(name: &str, landlock: bool, want: &str) {
    if let Some(got) = probe(name, landlock) {
        assert_eq!(got, format!("{name} {want}"), "Landlock {landlock}");
    }
}

const SECCOMP: &str = "denied ENOSYS";

#[test]
fn a_plugin_can_make_the_kernel_signal_no_process() {
    for landlock in [true, false] {
        expect("sigio-owner", landlock, SECCOMP);
        expect("sigio-async", landlock, SECCOMP);
        expect("fcntl-refused", landlock, SECCOMP);
        expect("setfl-nonblock", landlock, "allowed");
        expect("dupfd-cloexec", landlock, "allowed");
    }
}

#[test]
fn a_plugin_can_start_no_process() {
    for landlock in [true, false] {
        expect("fork", landlock, SECCOMP);
    }
}

#[test]
fn a_plugin_reads_only_its_own_limits_and_cpus() {
    for landlock in [true, false] {
        expect("prlimit-other", landlock, SECCOMP);
        expect("affinity-other", landlock, SECCOMP);
        expect("prlimit-own", landlock, "allowed");
    }
}

#[test]
fn with_landlock_a_plugin_runs_no_other_program() {
    if lysis_spawn::landlock_available() {
        expect("exec-path", true, "denied EACCES");
    }
}

/// Whether the process `pid` is gone (or only a zombie waiting for init).
fn gone(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| {
        s.rsplit(')')
            .next()
            .is_some_and(|r| r.trim_start().starts_with('Z'))
    })
}

#[test]
fn a_plugin_dies_with_the_lysis_that_started_it() {
    // The probe, as a stand-in for lysis, starts a sandboxed copy of itself
    // that would sleep forever, prints its process id and exits without
    // stopping it, as a lysis that is killed would.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_lysis-sandbox-probe"))
        .arg("orphan-parent")
        .output()
        .expect("run");
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if text == "skipped" {
        eprintln!("skipped: build for x86_64-unknown-linux-musl to run this test");
        return;
    }
    let pid = text
        .strip_prefix("child ")
        .expect("the child's id")
        .to_owned();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !gone(&pid) {
        assert!(
            std::time::Instant::now() < deadline,
            "plugin {pid} outlived its host"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}
