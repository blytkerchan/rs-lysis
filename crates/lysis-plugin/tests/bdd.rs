//! BDD acceptance tests for the plugin host, run against the test plugin.
//! Feature files live in `tests/features/`. Run with
//! `cargo test -p lysis-plugin --test bdd`.

use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, Instant};

thread_local! {
    static START: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
}

fn mark() {
    START.with(|s| s.set(Instant::now()));
}

use cucumber::{World, given, then, when};
use der::asn1::ObjectIdentifier;
use lysis_plugin::Error;
use lysis_plugin::host::{Plugin, PluginLimits};
use lysis_plugin::proto::Forwarded;

#[derive(Debug, Default, World)]
struct HostWorld {
    plugin: Option<Plugin>,
    memory: Option<u64>,
    time: Option<Duration>,
    forwarded: Option<Forwarded>,
    error: Option<String>,
    stderr_len: usize,
    start_error: Option<String>,
    child: Option<u32>,
    took: Option<Duration>,
}

fn oid(s: &str) -> ObjectIdentifier {
    ObjectIdentifier::new(s).expect("oid")
}

fn limits(w: &HostWorld) -> PluginLimits {
    PluginLimits {
        max_memory: w.memory.unwrap_or(1 << 30),
        time_per_mib: w.time.unwrap_or(Duration::from_secs(3)),
        ..PluginLimits::default()
    }
}

fn start(w: &HostWorld, mode: &str) -> lysis_plugin::Result<Plugin> {
    Plugin::start(
        Path::new(env!("CARGO_BIN_EXE_lysis-test-plugin")),
        &[OsStr::new(mode)],
        limits(w),
    )
}

fn plugin(w: &mut HostWorld) -> &mut Plugin {
    w.plugin.as_mut().expect("a plugin")
}

fn record(w: &mut HostWorld, r: lysis_plugin::Result<()>) {
    if let Some(t) = w.took.as_mut() {
        *t = Instant::now().duration_since(START.with(std::cell::Cell::get));
    }
    if let Err(e) = r {
        w.stderr_len = e.stderr().len();
        w.error = Some(e.to_string());
    }
}

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

#[given(expr = "the test plugin in mode {string}")]
fn given_plugin(w: &mut HostWorld, mode: String) {
    w.plugin = Some(start(w, &mode).unwrap_or_else(|e| panic!("start: {e}")));
    let implementation = plugin(w).hello().implementation.clone();
    w.child = implementation
        .strip_prefix("child ")
        .and_then(|n| n.parse().ok());
}

#[given(expr = "the plugin memory limit is {int} MiB")]
fn memory_limit(w: &mut HostWorld, mib: u64) {
    w.memory = Some(mib << 20);
}

#[given("the plugin time limit is too large to count")]
fn huge_time(w: &mut HostWorld) {
    w.time = Some(Duration::MAX);
}

#[given("the host's own environment is not empty")]
fn host_env(_: &mut HostWorld) {
    assert!(std::env::vars_os().next().is_some());
}

#[when(expr = "the test plugin starts in mode {string}")]
fn starts(w: &mut HostWorld, mode: String) {
    match start(w, &mode) {
        Ok(p) => w.plugin = Some(p),
        Err(e) => w.start_error = Some(e.to_string()),
    }
}

#[when(expr = "the host forwards {string} through {string}")]
fn forwards(w: &mut HostWorld, data: String, id: String) {
    let r = plugin(w).forward(&oid(&id), data.as_bytes(), 1 << 20);
    match r {
        Ok(f) => w.forwarded = Some(f),
        Err(e) => record(w, Err(e)),
    }
}

#[when(expr = "the host forwards {string} through {string} with an output limit of {int}")]
fn forwards_limit(w: &mut HostWorld, data: String, id: String, limit: u64) {
    let r = plugin(w)
        .forward(&oid(&id), data.as_bytes(), limit)
        .map(|_| ());
    record(w, r);
}

#[when(expr = "the host forwards {int} KiB through {string}")]
fn forwards_kib(w: &mut HostWorld, kib: usize, id: String) {
    let r = plugin(w)
        .forward(&oid(&id), &vec![7u8; kib << 10], 1 << 20)
        .map(|_| ());
    record(w, r);
}

#[then(expr = "the request took at most {int} seconds")]
fn took(w: &mut HostWorld, secs: u64) {
    let t = w.took.expect("timed");
    assert!(t <= Duration::from_secs(secs), "{t:?}");
}

#[then("the plugin's child is gone")]
fn child_gone(w: &mut HostWorld) {
    let pid = w.child.expect("a child");
    let alive = || -> bool {
        #[cfg(unix)]
        {
            let pid =
                rustix::process::Pid::from_raw(i32::try_from(pid).expect("pid")).expect("pid");
            rustix::process::test_kill_process(pid).is_ok()
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            false
        }
    };
    let until = Instant::now() + Duration::from_secs(5);
    while alive() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!alive(), "the child {pid} still runs");
}

#[when(expr = "the host undoes {string} through {string} format {int} to {int} octets")]
fn undoes(w: &mut HostWorld, data: String, id: String, fv: u64, size: u64) {
    w.took = Some(Duration::ZERO);
    mark();
    let r = plugin(w)
        .inverse(&oid(&id), fv, b"", data.as_bytes(), size)
        .map(|_| ());
    record(w, r);
}

#[when(regex = r"^the host asks the plugin (.+)$")]
fn asks(w: &mut HostWorld, request: String) {
    let x = oid("1.3.6.1.4.1.49974.1.0.1.2.99.1.1");
    let p = oid("1.3.6.1.4.1.49974.1.0.1.2.99.2.1");
    let long = vec![0u8; 1025];
    let plugin = plugin(w);
    let r = match request.as_str() {
        "whether it takes \"a.zip\"" => plugin.takes(&p, "a.zip", b"PK").map(|_| ()),
        "how much memory undoing needs" => plugin.memory(&x, 1, b"").map(|_| ()),
        "to undo 8 octets" => plugin.inverse(&x, 1, b"", b"abcdefgh", 8).map(|_| ()),
        "how much memory undoing with params \"fail\" needs" => {
            plugin.memory(&x, 1, b"fail").map(|_| ())
        }
        "whether it takes a stream with a long head" => {
            plugin.takes(&p, "a", &vec![0u8; 65_537]).map(|_| ())
        }
        "whether it takes a stream with a long name" => {
            plugin.takes(&p, &"n".repeat(4097), b"").map(|_| ())
        }
        "how much memory undoing needs, with long params" => {
            plugin.memory(&x, 1, &long).map(|_| ())
        }
        "to undo 8 octets, with long params" => {
            plugin.inverse(&x, 1, &long, b"abcdefgh", 8).map(|_| ())
        }
        r => panic!("no such request: {r}"),
    };
    record(w, r);
}

#[then(expr = "finishing fails with {string}")]
fn finish_fails(w: &mut HostWorld, want: String) {
    let e = w
        .plugin
        .take()
        .expect("plugin")
        .finish()
        .expect_err("finish");
    assert!(e.to_string().contains(&want), "{e}");
}

#[then("the plugin shows its impl when it is debugged")]
fn debugged(w: &mut HostWorld) {
    let s = format!("{:?}", plugin(w));
    assert!(s.contains("lysis-test-plugin 0.0.0"), "{s}");
}

#[then(expr = "the forward answer has params {string}")]
fn has_params(w: &mut HostWorld, params: String) {
    match &w.forwarded {
        Some(Forwarded::Output { params: p, .. }) => assert_eq!(p, &hex(&params)),
        f => panic!("forwarded: {f:?} / {:?}", w.error),
    }
}

#[then(expr = "undoing it with format version {int} gives {string}")]
fn undo_gives(w: &mut HostWorld, fv: u64, want: String) {
    let Some(Forwarded::Output { params, data }) = w.forwarded.clone() else {
        panic!("no output");
    };
    let got = plugin(w)
        .inverse(
            &oid("1.3.6.1.4.1.49974.1.0.1.2.99.1.1"),
            fv,
            &params,
            &data,
            want.len() as u64,
        )
        .expect("inverse");
    assert_eq!(got, want.as_bytes());
}

#[then("the plugin exits cleanly after bye")]
fn exits(w: &mut HostWorld) {
    w.plugin.take().expect("plugin").finish().expect("finish");
}

#[then("the plugin declined")]
fn declined(w: &mut HostWorld) {
    assert_eq!(w.forwarded, Some(Forwarded::Declined), "{:?}", w.error);
}

#[then(expr = "the plugin speaks interface version {int}")]
fn speaks(w: &mut HostWorld, v: u64) {
    assert_eq!(plugin(w).hello().version, v);
}

#[then(expr = "the plugin's impl is {string}")]
fn impl_is(w: &mut HostWorld, s: String) {
    assert_eq!(plugin(w).hello().implementation, s);
}

#[then(expr = "the plugin offers {string} writing format {int} and reading formats {int}, {int}")]
fn offers(w: &mut HostWorld, id: String, writes: u64, a: u64, b: u64) {
    let o = plugin(w).hello().offer(&oid(&id)).expect("offer").clone();
    assert_eq!(o.writes, writes);
    assert_eq!(o.reads, [a, b]);
}

#[then(expr = "the plugin takes {string} starting with {string} for {string}")]
fn takes(w: &mut HostWorld, name: String, head: String, id: String) {
    assert!(
        plugin(w)
            .takes(&oid(&id), &name, head.as_bytes())
            .expect("takes")
    );
}

#[then(expr = "the plugin doesn't take {string} starting with {string} for {string}")]
fn doesnt_take(w: &mut HostWorld, name: String, head: String, id: String) {
    assert!(
        !plugin(w)
            .takes(&oid(&id), &name, head.as_bytes())
            .expect("takes")
    );
}

#[then(expr = "undoing {string} format {int} with params {string} needs {int} octets")]
fn needs(w: &mut HostWorld, id: String, fv: u64, params: String, n: u64) {
    assert_eq!(
        plugin(w)
            .memory(&oid(&id), fv, params.as_bytes())
            .expect("memory"),
        n
    );
}

#[then(expr = "the request fails with {string}")]
fn fails_with(w: &mut HostWorld, want: String) {
    let e = w
        .error
        .as_deref()
        .unwrap_or_else(|| panic!("no error; got {:?}", w.forwarded));
    assert!(e.contains(&want), "{e}");
}

#[then("the plugin is no longer running")]
fn not_running(w: &mut HostWorld) {
    assert!(!plugin(w).running());
    let e: Error = plugin(w)
        .memory(&oid("1.3.6.1.4.1.49974.1.0.1.2.99.1.1"), 1, b"")
        .expect_err("stopped");
    assert!(e.to_string().contains("stopped by an earlier error"), "{e}");
}

#[then(expr = "starting fails with {string}")]
fn start_fails(w: &mut HostWorld, want: String) {
    let e = w.start_error.as_deref().expect("a start error");
    assert!(e.contains(&want), "{e}");
}

#[then(expr = "the request's error is at most {int} KiB of standard error")]
fn stderr_cap(w: &mut HostWorld, kib: usize) {
    assert!(
        w.stderr_len > 0 && w.stderr_len <= kib << 10,
        "{}",
        w.stderr_len
    );
}

#[tokio::main]
async fn main() {
    HostWorld::cucumber()
        .fail_on_skipped()
        .filter_run_and_exit("tests/features", |_, _, sc| {
            (cfg!(target_os = "linux") || !sc.tags.iter().any(|t| t == "linux"))
                && (cfg!(unix) || !sc.tags.iter().any(|t| t == "unix"))
        })
        .await;
}
