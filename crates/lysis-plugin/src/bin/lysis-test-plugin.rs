//! A plugin for the host's tests, never for archives: its first argument
//! picks how it behaves, well or badly. See `tests/features`.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
// It runs in a child process, often killed, so its own profile can't be
// counted; `serve`, which it uses, is tested in the library itself.
#![cfg_attr(coverage_nightly, coverage(off))]

use std::io::{Read, Write};
use std::time::Duration;

use der::asn1::{Null, ObjectIdentifier};
use lysis_plugin::frame;
use lysis_plugin::proto::{
    Answer, Data, Forwarded, HostHello, Offer, PluginHello, Request, octets,
};
use lysis_plugin::serve::{Transform, send_data, serve};

const X: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.99.1.1");
const P: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.99.2.1");

fn offers() -> Vec<Offer> {
    vec![
        Offer {
            id: X,
            writes: 1,
            reads: vec![1, 2],
            max_expansion: Some(1),
        },
        Offer {
            id: P,
            writes: 1,
            reads: vec![1],
            max_expansion: Some(4),
        },
    ]
}

/// The keystream P undoes: the same every run, and the same as the CLI's
/// scenarios use to hide text in a file P takes.
fn keystream(n: usize) -> impl Iterator<Item = u8> {
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    (0..n).map(move |_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 32) as u8
    })
}

/// "PK" and then the rest xored with the keystream: P's forward with the
/// params "ks", and its own inverse.
fn unhide(input: &[u8]) -> Vec<u8> {
    let (head, rest) = input.split_at(input.len().min(2));
    let mut v = head.to_vec();
    v.extend(rest.iter().zip(keystream(rest.len())).map(|(a, b)| a ^ b));
    v
}

/// X xors every octet with 0x5a; P takes streams that start with "PK" and
/// undoes the keystream on what follows, except for a stream that starts
/// "PKfail" (fails), "PKdecline" (declined), "PKgrow" (twice as long,
/// within P's bound of 4) or "PKhuge" (five times as long, past it). A stream P is given that doesn't start with "PK"
/// passes through.
struct Test {
    implementation: String,
}

impl Transform for Test {
    fn hello(&self) -> (String, Vec<Offer>) {
        (self.implementation.clone(), offers())
    }

    fn takes(&mut self, _: &ObjectIdentifier, _: &str, head: &[u8]) -> bool {
        head.starts_with(b"PK")
    }

    fn memory(&mut self, _: &ObjectIdentifier, _: u64, params: &[u8]) -> Result<u64, String> {
        match params {
            b"fail" => Err("can't say".into()),
            b"ksbig" => Ok(2 << 30),
            _ => Ok(4096),
        }
    }

    fn forward(
        &mut self,
        id: &ObjectIdentifier,
        input: Vec<u8>,
        _: u64,
    ) -> Result<Forwarded, String> {
        match &input[..] {
            b"fail" => Err("asked to fail".into()),
            b"decline me" => Ok(Forwarded::Declined),
            b"allocate" => {
                let mut v = vec![0u8; 4 << 30];
                v[1 << 29] = 1;
                Ok(Forwarded::Output {
                    params: vec![],
                    data: v[..1].to_vec(),
                })
            }
            i if *id == P && i.starts_with(b"PKfail") => Err("asked to fail".into()),
            i if *id == P && i.starts_with(b"PKdecline") => Ok(Forwarded::Declined),
            i if *id == P && i.starts_with(b"PKgrow") => Ok(Forwarded::Output {
                params: vec![],
                data: [i, i].concat(),
            }),
            i if *id == P && i.starts_with(b"PKhuge") => Ok(Forwarded::Output {
                params: vec![],
                data: [i, i, i, i, i].concat(),
            }),
            i if *id == P && i.starts_with(b"PK") => {
                // A stream whose text starts "big" says undoing it needs
                // 2 GiB, more than a default reader allows.
                let data = unhide(i);
                let params = if data[2..].starts_with(b"big") {
                    b"ksbig".to_vec()
                } else {
                    b"ks".to_vec()
                };
                Ok(Forwarded::Output { params, data })
            }
            _ if *id == P => Ok(Forwarded::Output {
                params: vec![],
                data: input,
            }),
            _ => Ok(Forwarded::Output {
                params: b"x5a".to_vec(),
                data: input.iter().map(|b| b ^ 0x5a).collect(),
            }),
        }
    }

    fn inverse(
        &mut self,
        _: &ObjectIdentifier,
        _: u64,
        params: &[u8],
        input: Vec<u8>,
        _: u64,
    ) -> Result<Vec<u8>, String> {
        match params {
            b"x5a" => Ok(input.iter().map(|b| b ^ 0x5a).collect()),
            b"ks" | b"ksbig" => Ok(unhide(&input)),
            _ => Ok(input),
        }
    }
}

fn hang() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// A hello of this shape, sent after reading the host's.
fn hello(i: &mut dyn Read, o: &mut dyn Write, h: PluginHello) {
    let _: HostHello = frame::read(i, "host hello").expect("host hello");
    frame::write(o, &h).expect("hello");
}

fn good_hello() -> PluginHello {
    PluginHello {
        version: 1,
        implementation: "lysis-test-plugin 0.0.0".into(),
        offers: offers(),
    }
}

/// Answer the first forward or inverse badly, as `mode` says.
fn misbehave(mode: &str, i: &mut dyn Read, o: &mut dyn Write) {
    hello(i, o, good_hello());
    let req: Request = frame::read(i, "request").expect("request");
    let (size, limit) = match &req {
        Request::Forward(f) => (f.input_size, f.output_limit),
        Request::Inverse(v) => (v.input_size, v.output_size),
        _ => (0, 0),
    };
    if mode == "no-read" {
        frame::write(o, &Answer::Failed("early".into())).expect("failed");
        o.flush().expect("flush");
        hang();
    }
    if matches!(req, Request::Forward(_) | Request::Inverse(_)) {
        let mut got = 0;
        while got < size {
            match frame::read::<Data>(i, "data").expect("data") {
                Data::Chunk(c) => got += c.as_bytes().len() as u64,
                _ => break,
            }
        }
        let _: Data = frame::read(i, "end").expect("end");
    }
    let n = usize::try_from(limit).expect("small");
    match mode {
        "overflow" => {
            frame::write(o, &Answer::Start(octets(b"").expect("o"))).expect("start");
            send_data(o, &vec![1u8; n + 1]).expect("data");
            hang();
        }
        "short" => {
            frame::write(o, &Answer::Start(octets(b"").expect("o"))).expect("start");
            send_data(o, &vec![1u8; n - 1]).expect("data");
            hang();
        }
        "wrong-kind" => frame::write(o, &Answer::Declined(Null)).expect("answer"),
        "start-params" => frame::write(o, &Answer::Start(octets(b"p").expect("o"))).expect("start"),
        "fail-midway" => {
            frame::write(o, &Answer::Start(octets(b"").expect("o"))).expect("start");
            frame::write(o, &Data::Chunk(octets(b"ab").expect("o"))).expect("chunk");
            frame::write(o, &Data::Failed("gave up".into())).expect("failed");
            // Then keep serving: a memory request, then bye.
            let _: Request = frame::read(i, "memory").expect("memory");
            frame::write(o, &Answer::Memory(4096)).expect("answer");
            let _: Request = frame::read(i, "bye").expect("bye");
            std::process::exit(0);
        }
        "huge-frame" => o.write_all(&[0xa2, 0x83, 0x20, 0, 0]).expect("header"),
        "garbage" => o.write_all(&[0xa2, 0x02, 0xff, 0xff]).expect("garbage"),
        "hang" | "escape" => hang(),
        // Answers without reading the input past the request.
        "no-read" => {}
        "exit" => std::process::exit(3),
        "stderr" => {
            eprint!("red \x1b[31malert");
            let filler = vec![b'x'; 1 << 20];
            let _ = std::io::stderr().write_all(&filler);
            std::process::exit(4);
        }
        _ => unreachable!("mode {mode}"),
    }
    o.flush().expect("flush");
    hang();
}

/// Try what a sandbox forbids, as `mode` names it, before the hello:
/// "allowed" or "denied" ("refused" or not for memory; "none" or a count
/// for descriptors). The files it tries are in `folder`, one of the user's
/// own that the test made, holding `secret.txt`; `listener` is where the
/// test listens on loopback.
fn probe(mode: &str, folder: &std::path::Path, listener: &str) -> String {
    use std::fs;
    let ok = |r: bool| if r { "allowed" } else { "denied" };
    let result = match mode {
        "probe-read" => ok(fs::File::open(folder.join("secret.txt")).is_ok()).to_owned(),
        "probe-list" => ok(fs::read_dir(folder).is_ok()).to_owned(),
        "probe-write" => ok(fs::File::create(folder.join("probe.txt")).is_ok()).to_owned(),
        "probe-socket" => ok(std::net::UdpSocket::bind("127.0.0.1:0").is_ok()).to_owned(),
        "probe-connect" => ok(std::net::TcpStream::connect_timeout(
            &listener.parse().expect("address"),
            Duration::from_secs(2),
        )
        .is_ok())
        .to_owned(),
        // Its own temporary folder (on Windows, its AppContainer's).
        "probe-temp" => {
            let path = std::env::temp_dir().join(format!("lysis-probe-{}", std::process::id()));
            let made = fs::File::create(&path).is_ok();
            let _ = fs::remove_file(&path);
            ok(made).to_owned()
        }
        "probe-spawn" => ok(if cfg!(windows) {
            std::process::Command::new("cmd.exe")
                .args(["/D", "/C", "exit 0"])
                .stdin(std::process::Stdio::null())
                .status()
        } else {
            std::process::Command::new("/bin/sh")
                .args(["-c", "exit 0"])
                .stdin(std::process::Stdio::null())
                .status()
        }
        .is_ok_and(|s| s.success()))
        .to_owned(),
        // Listing opens one descriptor, the lowest free: 3 when the plugin
        // has only its pipes.
        "probe-fds" => {
            let dir = if cfg!(target_os = "linux") {
                "/proc/self/fd"
            } else {
                "/dev/fd"
            };
            let extra = fs::read_dir(dir)
                .expect("list descriptors")
                .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
                .filter(|&fd| fd > 2)
                .count();
            if extra <= 1 {
                "none".to_owned()
            } else {
                format!("{}", extra - 1)
            }
        }
        "probe-alloc" => {
            let mut v: Vec<u8> = Vec::new();
            if v.try_reserve_exact(128 << 20).is_err() {
                "refused"
            } else {
                "allowed"
            }
            .to_owned()
        }
        _ => unreachable!("probe {mode}"),
    };
    format!("{mode} {result}")
}

/// Start this program again in `mode`, in this process group or (`own`)
/// its own, inheriting standard output and error or not.
fn spawn_self(mode: &str, own_group: bool, inherit: bool) -> u32 {
    // It runs a copy with no path (on Linux, a memfd), so it starts its
    // program in its own folder, its working folder, by the name it was
    // started as.
    let name = std::env::args_os().next().expect("argv0");
    let mut cmd = std::process::Command::new(std::env::current_dir().expect("cwd").join(name));
    cmd.arg(mode).stdin(std::process::Stdio::null());
    if !inherit {
        cmd.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
    }
    #[cfg(unix)]
    if own_group {
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    }
    #[cfg(not(unix))]
    let _ = own_group;
    cmd.spawn().expect("spawn").id()
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    match mode.as_str() {
        // A child that outlives nothing it shouldn't: 30 s, then gone.
        "sleep" => {
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        // A child that escapes the group and holds the pipes, 10 s.
        "escape" => {
            spawn_self("sleep10", true, true);
        }
        "sleep10" => {
            std::thread::sleep(Duration::from_secs(10));
            return;
        }
        _ => {}
    }
    let mut i = std::io::stdin().lock();
    let mut o = std::io::stdout().lock();
    let h = good_hello();
    match mode.as_str() {
        // No mode: how a host that passes no arguments (the CLI) runs it.
        "" | "good" | "env" | "stay" | "bad-exit" | "fork" | "probe-read" | "probe-list"
        | "probe-write" | "probe-socket" | "probe-spawn" | "probe-fds" | "probe-alloc"
        | "probe-connect" | "probe-temp" => {
            let implementation = if mode.starts_with("probe-") {
                let folder = std::env::args_os().nth(2).unwrap_or_default();
                let listener = std::env::args().nth(3).unwrap_or_default();
                probe(&mode, std::path::Path::new(&folder), &listener)
            } else if mode == "fork" {
                format!("child {}", spawn_self("sleep", false, false))
            } else if mode == "env" {
                let mut names: Vec<String> = std::env::vars_os()
                    .map(|(k, _)| k.to_string_lossy().into_owned())
                    .filter(|k| {
                        // Coverage's own: the host passes the first under
                        // coverage only, and the profiler sets the second.
                        !k.contains("LLVM_PROFILE")
                    })
                    .collect();
                names.sort();
                let mut said = format!("env {}", names.join(","));
                said.truncate(120);
                said
            } else {
                h.implementation
            };
            if let Err(e) = serve(&mut i, &mut o, &mut Test { implementation }) {
                eprintln!("{e}");
                std::process::exit(1);
            }
            match mode.as_str() {
                "stay" => hang(),
                "bad-exit" => std::process::exit(5),
                _ => {}
            }
        }
        "hello-twice" => {
            let mut h = h;
            h.offers.push(h.offers[0].clone());
            hello(&mut i, &mut o, h);
            hang();
        }
        "hello-impl" => {
            hello(
                &mut i,
                &mut o,
                PluginHello {
                    implementation: "bad\u{7}".into(),
                    ..h
                },
            );
            hang();
        }
        "hello-version" => {
            hello(&mut i, &mut o, PluginHello { version: 9, ..h });
            hang();
        }
        "hello-none" => {
            hello(
                &mut i,
                &mut o,
                PluginHello {
                    offers: vec![],
                    ..h
                },
            );
            hang();
        }
        "hello-garbage" => {
            let _: HostHello = frame::read(&mut i, "host hello").expect("host hello");
            o.write_all(&[0x30, 0x02, 0xff, 0xff]).expect("garbage");
            o.flush().expect("flush");
            hang();
        }
        "hello-hang" => hang(),
        "hello-exit" => std::process::exit(2),
        m => misbehave(m, &mut i, &mut o),
    }
}
