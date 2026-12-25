//! BDD acceptance tests for the plugin host, run against the test plugin.
//! Feature files live in `tests/features/`. Run with
//! `cargo test -p lysis-plugin --test bdd`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

thread_local! {
    static START: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
}

fn mark() {
    START.with(|s| s.set(Instant::now()));
}

use cucumber::{World, given, then, when};
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use lysis_plugin::Error;
use lysis_plugin::host::{Plugin, PluginLimits};
use lysis_plugin::proto::Forwarded;
use lysis_plugin::set::{EXE_SUFFIX, InstalledPlugin, NotAvailable, PLATFORM, PluginSet, Trust};
use lysis_testkit::{CrlSpec, NOW, Revoked, SIGNED_AT, issuing, signed_der};
use lysis_trust::Roots;
use lysis_trust::asn1::{PluginManifest, SignedPluginManifest};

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
    folder: Option<tempfile::TempDir>,
    set: Option<PluginSet>,
    builtin_roots: bool,
    max_manifest: Option<usize>,
    max_program: Option<u64>,
    max_plugins: Option<usize>,
    min_version: Option<u64>,
    given_crl: bool,
    sandbox: Option<bool>,
}

/// Whether Lysis has a plugin sandbox on this system.
const HAS_SANDBOX: bool = cfg!(any(target_os = "linux", windows));

fn oid(s: &str) -> ObjectIdentifier {
    ObjectIdentifier::new(s).expect("oid")
}

fn limits(w: &HostWorld) -> PluginLimits {
    PluginLimits {
        max_memory: w.memory.unwrap_or(1 << 30),
        time_per_mib: w.time.unwrap_or(Duration::from_secs(3)),
        // On by default where Lysis has a sandbox, so the protocol's
        // scenarios run there sandboxed; elsewhere a plugin runs only with
        // it off.
        sandbox: w.sandbox.unwrap_or(HAS_SANDBOX),
        ..PluginLimits::default()
    }
}

/// The test plugin, installed once per run in a plugin folder with a
/// manifest signed under the test root, and accepted.
fn installed() -> &'static InstalledPlugin {
    static INSTALLED: OnceLock<(tempfile::TempDir, InstalledPlugin)> = OnceLock::new();
    let (_, p) = INSTALLED.get_or_init(|| {
        let dir = tempfile::tempdir().expect("temp dir");
        install(dir.path(), TEST_NAME, |m| signed_der(m, 0));
        let set = PluginSet::scan(dir.path(), &trust(), now()).expect("scan");
        assert!(set.refusals().is_empty(), "{:?}", set.refusals());
        let p = set.plugins()[0].clone();
        (dir, p)
    });
    p
}

const TEST_NAME: &str = "lysis-test-plugin";

fn trust() -> Trust {
    Trust {
        store: lysis_testkit::store(),
        ..Trust::default()
    }
}

/// The test certificates' clock: the standard timestamps and CRLs are
/// made for it.
fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(NOW)
}

/// A CRL in which issuing CA 0 revoked the standard signer a day before the
/// signing time.
fn revoking_crl() -> Vec<u8> {
    let spec = lysis_testkit::CertSpec::signer("Test Plugin Signer", &issuing(0).cn, Vec::new());
    let mut crl = CrlSpec::new(&issuing(0).cn);
    crl.number = Some(vec![2]);
    crl.revoked = vec![Revoked::of(&spec, SIGNED_AT - lysis_testkit::DAY)];
    crl.issue(&issuing(0).key)
}

/// Install the test plugin as `name` in `dir`, its manifest made by `make`.
fn install(dir: &Path, name: &str, make: impl FnOnce(&mut PluginManifest) -> Vec<u8>) -> PathBuf {
    lysis_testkit::install(
        dir,
        name,
        Path::new(env!("CARGO_BIN_EXE_lysis-test-plugin")),
        PLATFORM,
        EXE_SUFFIX,
        make,
    )
}

/// A folder of the user's own, holding `secret.txt`, for the probes to
/// try: made once per run.
fn probe_folder() -> &'static Path {
    static FOLDER: OnceLock<tempfile::TempDir> = OnceLock::new();
    FOLDER
        .get_or_init(|| {
            let dir = tempfile::tempdir().expect("temp dir");
            std::fs::write(dir.path().join("secret.txt"), "secret").expect("write");
            dir
        })
        .path()
}

/// Where the test listens on loopback for the probes, for the whole run.
fn listener() -> &'static str {
    static LISTENER: OnceLock<(std::net::TcpListener, String)> = OnceLock::new();
    &LISTENER
        .get_or_init(|| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
            let at = l.local_addr().expect("address").to_string();
            (l, at)
        })
        .1
}

fn start(w: &HostWorld, mode: &str) -> lysis_plugin::Result<Plugin> {
    let folder = probe_folder().as_os_str();
    let args: &[&OsStr] = if mode.starts_with("probe-") {
        &[OsStr::new(mode), folder, OsStr::new(listener())]
    } else {
        &[OsStr::new(mode)]
    };
    Plugin::start(installed(), args, limits(w))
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

#[given("the sandbox is off")]
fn sandbox_off(w: &mut HostWorld) {
    w.sandbox = Some(false);
}

#[given("the sandbox is on")]
fn sandbox_on(w: &mut HostWorld) {
    w.sandbox = Some(true);
}

/// A file the test process holds open with close-on-exec cleared, for the
/// rest of the run: every child the run starts would get it, unless the
/// host closes it.
#[cfg(unix)]
#[given("the host holds a descriptor that stays open across exec")]
fn inherited_fd(_: &mut HostWorld) {
    static HELD: OnceLock<std::fs::File> = OnceLock::new();
    let f = HELD.get_or_init(|| tempfile::tempfile().expect("temp file"));
    rustix::io::fcntl_setfd(f, rustix::io::FdFlags::empty()).expect("clear close-on-exec");
}

#[then(expr = "the probe folder holds no file {string}")]
fn no_file(_: &mut HostWorld, name: String) {
    assert!(!probe_folder().join(name).exists());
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

/// On Windows an AppContainer's start sets its own `LOCALAPPDATA`, `TEMP`
/// and `TMP` (folders of its own); Linux's sandbox sets nothing.
#[then("the plugin's environment holds only what its sandbox sets")]
fn sandbox_env(w: &mut HostWorld) {
    let allowed: &[&str] = if cfg!(windows) && HAS_SANDBOX {
        &["LOCALAPPDATA", "TEMP", "TMP"]
    } else {
        &[]
    };
    let said = plugin(w).hello().implementation.clone();
    let names = said.strip_prefix("env ").expect("env");
    for n in names.split(',').filter(|n| !n.is_empty()) {
        assert!(allowed.contains(&n), "{n} in {said}");
    }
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

// The plugin set.

fn folder(w: &HostWorld) -> &Path {
    w.folder.as_ref().expect("a plugin folder").path()
}

fn set(w: &HostWorld) -> &PluginSet {
    w.set.as_ref().expect("scanned")
}

fn plugin_name(p: &InstalledPlugin) -> &str {
    p.accepted().name()
}

#[given("an empty plugin folder")]
fn empty_folder(w: &mut HostWorld) {
    w.folder = Some(tempfile::tempdir().expect("temp dir"));
}

#[given(expr = "the test plugin is installed as {string} version {int}")]
fn installed_as(w: &mut HostWorld, name: String, version: u64) {
    install(folder(w), &name, |m| {
        m.version_number = version;
        signed_der(m, 0)
    });
}

#[given(
    expr = "the test plugin is installed as {string} version {int} reading formats {int}, {int}"
)]
fn installed_reading(w: &mut HostWorld, name: String, version: u64, a: u64, b: u64) {
    install(folder(w), &name, |m| {
        m.version_number = version;
        m.transforms[0].reads = vec![a, b];
        m.transforms[0].writes = a;
        signed_der(m, 0)
    });
}

#[given(expr = "the test plugin is installed as {string} offering {string}")]
fn installed_offering(w: &mut HostWorld, name: String, id: String) {
    install(folder(w), &name, |m| {
        m.transforms[0].id = oid(&id);
        signed_der(m, 0)
    });
}

#[given(expr = "a plugin {string} with id {string} offering {string}")]
fn nested_plugin(w: &mut HostWorld, name: String, plugin_id: String, id: String) {
    install(folder(w), &name, |m| {
        m.plugin_id = oid(&plugin_id);
        m.transforms.truncate(1);
        m.transforms[0].id = oid(&id);
        lysis_testkit::signed_der_wide(m, "1.3.6.1.4.1.99999")
    });
}

#[given(expr = "an unsigned folder {string} claiming the plugin id {string}")]
fn unsigned_claim(w: &mut HostWorld, name: String, plugin_id: String) {
    install(folder(w), &name, |m| {
        m.plugin_id = oid(&plugin_id);
        let mut s = SignedPluginManifest::from_der(&signed_der(m, 0)).expect("der");
        s.signatures.clear();
        s.to_der().expect("der")
    });
}

#[given(expr = "the manifest of {string} is cut short")]
fn manifest_cut(w: &mut HostWorld, name: String) {
    let path = folder(w).join(&name).join(format!("{name}.lysplugin"));
    let bytes = std::fs::read(&path).expect("read");
    std::fs::write(&path, &bytes[..bytes.len() / 2]).expect("write");
}

#[given(expr = "the trust policy asks for version {int} of the test plugin")]
fn min_version(w: &mut HostWorld, n: u64) {
    w.min_version = Some(n);
}

#[cfg(unix)]
#[given(expr = "a folder {string} whose manifest is a named pipe")]
fn piped(w: &mut HostWorld, name: String) {
    let dir = folder(w).join(&name);
    std::fs::create_dir(&dir).expect("mkdir");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dir.join(format!("{name}.lysplugin")),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("mkfifo");
}

#[cfg(unix)]
#[given(expr = "the program of {string} is a link to its real file")]
fn program_link(w: &mut HostWorld, name: String) {
    let dir = folder(w).join(&name);
    let program = dir.join(&name);
    let real = dir.join("real");
    std::fs::rename(&program, &real).expect("rename");
    std::os::unix::fs::symlink(&real, &program).expect("symlink");
}

#[given(expr = "the largest plugin program is {int} octets")]
fn max_program(w: &mut HostWorld, n: u64) {
    w.max_program = Some(n);
}

#[given(expr = "at most {int} plugin folder is read")]
fn max_plugins(w: &mut HostWorld, n: usize) {
    w.max_plugins = Some(n);
}

#[given(expr = "the test plugin is installed as {string} named {string} in its manifest")]
fn installed_named(w: &mut HostWorld, name: String, other: String) {
    install(folder(w), &name, |m| {
        m.name = other;
        signed_der(m, 0)
    });
}

#[given(expr = "the test plugin is installed as {string} with no binary for this platform")]
fn installed_no_binary(w: &mut HostWorld, name: String) {
    install(folder(w), &name, |m| {
        m.binaries[0].platform = "nowhere-unknown-none".into();
        signed_der(m, 0)
    });
}

#[given(expr = "the program of {string} is changed after it was signed")]
fn program_changed(w: &mut HostWorld, name: String) {
    let program = folder(w).join(&name).join(format!("{name}{EXE_SUFFIX}"));
    let mut bytes = std::fs::read(&program).expect("read");
    bytes.push(0);
    std::fs::write(&program, bytes).expect("write");
}

#[when(expr = "the program of {string} is changed after it was signed")]
fn program_changed_later(w: &mut HostWorld, name: String) {
    program_changed(w, name);
}

#[when(expr = "the program of {string} is removed")]
fn program_removed(w: &mut HostWorld, name: String) {
    let program = folder(w).join(&name).join(format!("{name}{EXE_SUFFIX}"));
    std::fs::remove_file(program).expect("remove");
}

#[given(expr = "the manifest of {string} is changed after it was signed")]
fn manifest_changed(w: &mut HostWorld, name: String) {
    let path = folder(w).join(&name).join(format!("{name}.lysplugin"));
    let mut s = SignedPluginManifest::from_der(&std::fs::read(&path).expect("read")).expect("der");
    s.plugin_manifest.version = "tampered".into();
    std::fs::write(&path, s.to_der().expect("der")).expect("write");
}

#[given(expr = "a folder {string} with no manifest")]
fn folder_no_manifest(w: &mut HostWorld, name: String) {
    std::fs::create_dir(folder(w).join(name)).expect("mkdir");
}

#[given(expr = "a file {string} in the plugin folder")]
fn a_file(w: &mut HostWorld, name: String) {
    std::fs::write(folder(w).join(name), b"x").expect("write");
}

#[given(expr = "a folder {string}")]
fn a_folder(w: &mut HostWorld, name: String) {
    std::fs::create_dir(folder(w).join(name)).expect("mkdir");
}

#[given(expr = "the largest plugin manifest is {int} octets")]
fn largest_manifest(w: &mut HostWorld, n: usize) {
    w.max_manifest = Some(n);
}

#[given("only the built-in roots are trusted")]
fn only_builtin(w: &mut HostWorld) {
    w.builtin_roots = true;
}

#[when("the plugin folder is scanned")]
fn scanned(w: &mut HostWorld) {
    let mut t = trust();
    if w.builtin_roots {
        t.store.roots = Roots::builtin();
    }
    if let Some(n) = w.max_manifest {
        t.limits.max_plugin_manifest = n;
    }
    if let Some(n) = w.max_program {
        t.max_program = n;
    }
    if let Some(n) = w.max_plugins {
        t.max_plugins = n;
    }
    if let Some(n) = w.min_version {
        t.policy.require_version(oid(lysis_testkit::TEST_PLUGIN), n);
    }
    if w.given_crl {
        t.store.crls.push(revoking_crl());
    }
    w.set = Some(PluginSet::scan(folder(w), &t, now()).expect("scan"));
}

#[then(expr = "{string} is accepted")]
fn is_accepted(w: &mut HostWorld, name: String) {
    assert!(
        set(w).plugins().iter().any(|p| plugin_name(p) == name),
        "{:?}",
        set(w).refusals()
    );
}

#[then(expr = "the folder {string} is refused because {string}")]
fn folder_refused(w: &mut HostWorld, name: String, why: String) {
    let r = set(w)
        .refusals()
        .iter()
        .find(|(f, _)| f.file_name().is_some_and(|n| n == name.as_str()))
        .unwrap_or_else(|| panic!("{name} wasn't refused: {:?}", set(w).refusals()));
    assert!(r.1.contains(&why), "{} doesn't say {why:?}", r.1);
}

#[then(expr = "format {int} of {string} is read by {string}")]
fn read_by(w: &mut HostWorld, format: u64, id: String, name: String) {
    let p = set(w).for_reading(&oid(&id), format).expect("a plugin");
    assert_eq!(plugin_name(p), name);
}

#[then(expr = "{string} is written by {string}")]
fn written_by(w: &mut HostWorld, id: String, name: String) {
    let p = set(w).for_writing(&oid(&id)).expect("a plugin");
    assert_eq!(plugin_name(p), name);
}

#[then(expr = "reading format {int} of {string} is missing because {string}")]
fn read_missing(w: &mut HostWorld, format: u64, id: String, why: String) {
    match set(w).for_reading(&oid(&id), format) {
        Err(NotAvailable::Missing(m)) => assert!(m.contains(&why), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[then(expr = "reading format {int} of {string} is refused because {string}")]
fn read_refused(w: &mut HostWorld, format: u64, id: String, why: String) {
    match set(w).for_reading(&oid(&id), format) {
        Err(NotAvailable::Refused(m)) => assert!(m.contains(&why), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[then(expr = "writing {string} is missing because {string}")]
fn write_missing(w: &mut HostWorld, id: String, why: String) {
    match set(w).for_writing(&oid(&id)) {
        Err(NotAvailable::Missing(m)) => assert!(m.contains(&why), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[then(expr = "writing {string} is refused because {string}")]
fn write_refused(w: &mut HostWorld, id: String, why: String) {
    match set(w).for_writing(&oid(&id)) {
        Err(NotAvailable::Refused(m)) => assert!(m.contains(&why), "{m}"),
        other => panic!("{other:?}"),
    }
}

fn the_installed<'a>(w: &'a HostWorld, name: &str) -> &'a InstalledPlugin {
    set(w)
        .plugins()
        .iter()
        .find(|p| plugin_name(p) == name)
        .unwrap_or_else(|| panic!("{name} isn't installed: {:?}", set(w).refusals()))
}

#[then(expr = "the installed {string} starts and speaks interface version {int}")]
fn installed_starts(w: &mut HostWorld, name: String, version: u64) {
    let mut p =
        Plugin::start(the_installed(w, &name), &[OsStr::new("good")], limits(w)).expect("start");
    assert_eq!(p.hello().version, version);
    assert!(p.running());
    p.finish().expect("bye");
}

#[then(expr = "the installed {string} fails to start because {string}")]
fn installed_fails(w: &mut HostWorld, name: String, why: String) {
    let e = Plugin::start(the_installed(w, &name), &[OsStr::new("good")], limits(w))
        .expect_err("refused");
    assert!(e.to_string().contains(&why), "{e}");
}

#[tokio::main]
async fn main() {
    HostWorld::cucumber()
        .fail_on_skipped()
        .filter_run_and_exit("tests/features", |_, _, sc| {
            (cfg!(target_os = "linux") || !sc.tags.iter().any(|t| t == "linux"))
                && (cfg!(unix) || !sc.tags.iter().any(|t| t == "unix"))
                && (!HAS_SANDBOX || !sc.tags.iter().any(|t| t == "no-sandbox"))
                && (HAS_SANDBOX || !sc.tags.iter().any(|t| t == "sandbox"))
        })
        .await;
}

#[given(expr = "a CRL beside {string} revokes its signer before it was signed")]
fn crl_beside(w: &mut HostWorld, name: String) {
    let dir = folder(w).join(&name);
    std::fs::write(dir.join("revoked.crl"), revoking_crl()).expect("write");
}

#[given(expr = "{int} CRL files beside {string}")]
fn many_crls(w: &mut HostWorld, n: usize, name: String) {
    let dir = folder(w).join(&name);
    let crl = CrlSpec::new(&issuing(0).cn).issue(&issuing(0).key);
    for i in 0..n {
        std::fs::write(dir.join(format!("{i:03}.crl")), &crl).expect("write");
    }
}

#[given(expr = "a CRL beside {string} is a link")]
fn crl_link(w: &mut HostWorld, name: String) {
    let dir = folder(w).join(&name);
    let target = dir.join(format!("{name}.lysplugin"));
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, dir.join("linked.crl")).expect("link");
    #[cfg(not(unix))]
    let _ = target;
}

#[given("the config gives a CRL that revokes the standard signer before it signed")]
fn config_crl(w: &mut HostWorld) {
    w.given_crl = true;
}

#[given(expr = "a CRL named {string} beside {string} revokes its signer before it was signed")]
fn named_crl_beside(w: &mut HostWorld, file: String, name: String) {
    let dir = folder(w).join(&name);
    std::fs::write(dir.join(file), revoking_crl()).expect("write");
}
