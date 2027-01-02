//! BDD acceptance tests. Feature files live in `tests/features/`.
//! Run with `cargo test --test bdd`. Each scenario runs `lysis` in its own
//! temp folder, with `HOME` pointing at a folder inside it and the
//! `LYSIS_*` variables cleared, so a developer's own config never applies.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use cucumber::{World, given, then, when};
use der::asn1::{GeneralizedTime, OctetString};
use lysis::HashAlgorithm;
use lysis::container::{ContainerReader, ContainerWriter};
use lysis::format::{
    ArchiveHeader, Codec, CodecInfo, Content, Digest, FileEntry, Manifest, PrepStep, StepId,
    Trailer, TransformUse, VERSION_V1,
};

#[derive(Debug, Default, World)]
struct CliWorld {
    dir: Option<tempfile::TempDir>,
    output: Option<Output>,
    /// The bytes of the crafted file in the last crafted archive.
    crafted: Vec<u8>,
}

impl CliWorld {
    fn dir(&mut self) -> PathBuf {
        self.dir
            .get_or_insert_with(|| tempfile::tempdir().expect("scenario folder"))
            .path()
            .to_owned()
    }

    fn home(&mut self) -> PathBuf {
        self.dir().join("home")
    }

    fn config_file(&mut self) -> PathBuf {
        self.home().join(".lysis").join("config.yml")
    }

    fn output(&self) -> &Output {
        self.output
            .as_ref()
            .expect("lysis has not been run in this scenario")
    }

    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.output().stdout).into_owned()
    }

    fn run(&mut self, args: &[&str]) {
        self.run_with(args, None);
    }

    /// Run lysis, with `LYSIS_CONFIG` set to `config` if given.
    fn run_with(&mut self, args: &[&str], config: Option<&Path>) {
        let dir = self.dir();
        let home = self.home();
        fs::create_dir_all(&home).expect("home");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_lysis"));
        cmd.args(args)
            .current_dir(&dir)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env_remove("LYSIS_CONFIG")
            .env_remove("LYSIS_HOME");
        if let Some(c) = config {
            cmd.env("LYSIS_CONFIG", c);
        }
        self.output = Some(cmd.output().expect("failed to start lysis"));
    }
}

/// Bytes that look random but are the same every run (xorshift64).
fn noise(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[0]
        })
        .collect()
}

fn text(n: usize) -> Vec<u8> {
    b"the quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

#[given(
    expr = "a folder {string} holding {string} with {int} bytes of text and {string} with {int} random bytes"
)]
fn a_folder(world: &mut CliWorld, folder: String, a: String, na: usize, b: String, nb: usize) {
    let root = world.dir().join(folder);
    for (name, data) in [(a, text(na)), (b, noise(nb))] {
        let path = root.join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, data).expect("write");
    }
}

#[given(
    expr = "a folder {string} holding {string} with {int} random bytes and {string}, a copy of it with {int} octets inserted at {int}"
)]
fn a_folder_with_a_copy(
    world: &mut CliWorld,
    folder: String,
    a: String,
    n: usize,
    b: String,
    inserted: usize,
    at: usize,
) {
    let root = world.dir().join(folder);
    fs::create_dir_all(&root).expect("mkdir");
    let data = noise(n);
    let mut copy = data.clone();
    copy.splice(
        at..at,
        (0..inserted).map(|i| u8::try_from(i % 251).expect("small")),
    );
    fs::write(root.join(a), data).expect("write");
    fs::write(root.join(b), copy).expect("write");
}

#[given(expr = "a config file holding {string}")]
fn a_config_file(world: &mut CliWorld, text: String) {
    let path = world.config_file();
    let dir = path.parent().expect("parent").to_owned();
    fs::create_dir_all(&dir).expect("mkdir");
    fs::write(&path, text.replace("\\n", "\n")).expect("write");
    private(&dir, 0o700);
    private(&path, 0o600);
}

#[given(expr = "a password file {string} holding {string}")]
fn a_password_file(world: &mut CliWorld, name: String, password: String) {
    let path = world.dir().join(name);
    fs::write(&path, format!("{password}\n")).expect("write");
    private(&world.dir(), 0o700);
    private(&path, 0o600);
}

#[given(expr = "a password file {string} holding {string} that others can read")]
fn an_open_password_file(world: &mut CliWorld, name: String, password: String) {
    a_password_file(world, name.clone(), password);
    private(&world.dir().join(name), 0o644);
}

#[given("no config file")]
fn no_config_file(world: &mut CliWorld) {
    assert!(!world.config_file().exists());
}

#[given("other users can write to the config file")]
fn others_can_write(world: &mut CliWorld) {
    private(&world.config_file(), 0o666);
}

#[cfg(unix)]
fn private(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

#[cfg(not(unix))]
fn private(_path: &Path, _mode: u32) {}

#[when(expr = "I run lysis with {string}")]
fn run_lysis(world: &mut CliWorld, args: String) {
    world.run(&args.split_whitespace().collect::<Vec<_>>());
}

#[when(expr = "I run lysis with {string} and LYSIS_CONFIG naming the config file")]
fn run_lysis_named(world: &mut CliWorld, args: String) {
    let config = world.config_file();
    world.run_with(&args.split_whitespace().collect::<Vec<_>>(), Some(&config));
}

#[cfg(unix)]
#[when(expr = "I run lysis with {string} under the umask {word}")]
fn run_lysis_umask(world: &mut CliWorld, args: String, umask: String) {
    let dir = world.dir();
    let home = world.home();
    fs::create_dir_all(&home).expect("home");
    let line = format!("umask {umask} && exec \"$0\" \"$@\"");
    let out = Command::new("sh")
        .arg("-c")
        .arg(line)
        .arg(env!("CARGO_BIN_EXE_lysis"))
        .args(args.split_whitespace())
        .current_dir(&dir)
        .env("HOME", &home)
        .env_remove("LYSIS_CONFIG")
        .env_remove("LYSIS_HOME")
        .output()
        .expect("failed to start lysis");
    world.output = Some(out);
}

#[when("I run lysis with no arguments")]
fn run_lysis_bare(world: &mut CliWorld) {
    world.run(&[]);
}

#[when(expr = "one byte in the middle of {string} is changed")]
fn change_a_byte(world: &mut CliWorld, name: String) {
    let path = world.dir().join(name);
    let mut bytes = fs::read(&path).expect("read");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x55;
    fs::write(&path, bytes).expect("write");
}

#[then("it succeeds")]
fn it_succeeds(world: &mut CliWorld) {
    let o = world.output();
    assert!(
        o.status.success(),
        "status: {:?}\nstderr: {}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    );
}

#[then(expr = "it fails with exit code {int}")]
fn it_fails_with(world: &mut CliWorld, code: i32) {
    let o = world.output();
    assert_eq!(
        o.status.code(),
        Some(code),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[when(expr = "{string} gets an append that replaces {string}, adds {string} and removes {string}")]
fn append_changes(
    world: &mut CliWorld,
    archive: String,
    replaced: String,
    added: String,
    removed: String,
) {
    use lysis::archive::{ArchiveWriter, FileMeta, Options};
    let path = world.dir().join(archive);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("archive");
    let mut w = ArchiveWriter::append(file, Options::default()).expect("append");
    w.add_reader(&replaced, &mut &b"new bytes"[..], FileMeta::default())
        .expect("replace");
    w.add_reader(&added, &mut &b"added bytes"[..], FileMeta::default())
        .expect("add");
    w.remove(&removed).expect("remove");
    w.finish().map_err(|e| e.error).expect("finish");
}

#[given(expr = "a folder {string} holding the empty folder {string}")]
#[when(expr = "a folder {string} holding the empty folder {string}")]
fn a_folder_with_empty(world: &mut CliWorld, folder: String, empty: String) {
    fs::create_dir_all(world.dir().join(folder).join(empty)).expect("mkdir");
}

#[cfg(unix)]
#[given(expr = "a link {string} to {string}")]
#[when(expr = "a link {string} to {string}")]
fn a_link(world: &mut CliWorld, path: String, target: String) {
    let p = world.dir().join(path);
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    std::os::unix::fs::symlink(target, p).expect("link");
}

#[cfg(unix)]
#[then(expr = "{string} is a link to {string}")]
fn is_link_to(world: &mut CliWorld, path: String, target: String) {
    let p = world.dir().join(path);
    let meta = fs::symlink_metadata(&p).expect("there");
    assert!(
        meta.file_type().is_symlink(),
        "{} isn't a link",
        p.display()
    );
    assert_eq!(
        fs::read_link(&p).expect("read"),
        std::path::Path::new(&target)
    );
}

#[cfg(unix)]
#[given(expr = "a pipe {string}")]
fn a_pipe(world: &mut CliWorld, path: String) {
    let p = world.dir().join(path);
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    let made = std::process::Command::new("mkfifo")
        .arg(&p)
        .status()
        .expect("mkfifo");
    assert!(made.success(), "mkfifo {}", p.display());
}

#[then(expr = "{string} is a file, not a link")]
fn is_plain_file(world: &mut CliWorld, path: String) {
    let p = world.dir().join(path);
    let meta = fs::symlink_metadata(&p).expect("there");
    assert!(meta.is_file(), "{} isn't a plain file", p.display());
}

#[then(expr = "{string} is an empty folder")]
fn is_empty_folder(world: &mut CliWorld, path: String) {
    let p = world.dir().join(path);
    assert!(p.is_dir(), "{} isn't a folder", p.display());
    assert_eq!(
        fs::read_dir(&p).expect("ls").count(),
        0,
        "{} isn't empty",
        p.display()
    );
}

#[when(expr = "{string} is deleted")]
fn deleted(world: &mut CliWorld, path: String) {
    let p = world.dir().join(path);
    // A link is deleted, never what it points at.
    if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
        fs::remove_dir_all(p).expect("delete");
    } else {
        fs::remove_file(p).expect("delete");
    }
}

#[then(expr = "the output has {int} line(s)")]
fn output_lines(world: &mut CliWorld, n: usize) {
    let stdout = world.stdout();
    assert_eq!(stdout.lines().count(), n, "stdout was: {stdout}");
}

#[then(expr = "append {int} of the history {word} {string}")]
fn history_line(world: &mut CliWorld, n: usize, change: String, path: String) {
    let stdout = world.stdout();
    let want = format!("{n}\t{change}\t{path}");
    assert!(stdout.lines().any(|l| l == want), "stdout was: {stdout}");
}

#[then(expr = "the output starts with {string}")]
fn output_starts_with(world: &mut CliWorld, prefix: String) {
    let stdout = world.stdout();
    assert!(stdout.starts_with(&prefix), "stdout was: {stdout}");
}

/// The archive is about one copy of the shared bytes, not two: the
/// chunks of the second file that differ add at most `n` largest chunks.
#[then(expr = "the archive holds the shared bytes once, give or take {int} largest chunks")]
fn stored_once(world: &mut CliWorld, n: u64) {
    let dir = world.dir();
    let archive = fs::metadata(dir.join("out.lys")).expect("archive").len();
    let one = fs::metadata(dir.join("in/a.bin")).expect("a.bin").len();
    assert!(
        archive <= one + n * 256 * 1024,
        "{archive} octets for two files of {one}"
    );
    assert!(archive < 2 * one, "{archive} octets for two files of {one}");
}

#[then(expr = "the output mentions {string}")]
fn output_mentions(world: &mut CliWorld, needle: String) {
    let stdout = world.stdout();
    assert!(stdout.contains(&needle), "stdout was: {stdout}");
}

#[then(expr = "the error output mentions {string}")]
fn stderr_mentions(world: &mut CliWorld, needle: String) {
    let stderr = String::from_utf8_lossy(&world.output().stderr);
    assert!(stderr.contains(&needle), "stderr was: {stderr}");
}

fn listed(world: &CliWorld, path: &str) -> Vec<String> {
    let stdout = world.stdout();
    let line = stdout
        .lines()
        .find(|l| l.split('\t').next() == Some(path))
        .unwrap_or_else(|| panic!("{path} isn't listed in:\n{stdout}"));
    line.split('\t').map(str::to_owned).collect()
}

#[then(expr = "the output lists {string} and {string}")]
fn output_lists(world: &mut CliWorld, a: String, b: String) {
    listed(world, &a);
    listed(world, &b);
}

#[then(expr = "the output lists {string} with the codec {string}")]
fn output_lists_with_codec(world: &mut CliWorld, path: String, codec: String) {
    let cols = listed(world, &path);
    assert_eq!(
        cols.get(2).map(String::as_str),
        Some(codec.as_str()),
        "{cols:?}"
    );
}

#[then(expr = "{string} holds the same bytes as {string}")]
fn same_bytes(world: &mut CliWorld, a: String, b: String) {
    let dir = world.dir();
    assert_eq!(
        fs::read(dir.join(&a)).expect("a"),
        fs::read(dir.join(&b)).expect("b"),
        "{a} and {b} differ"
    );
}

#[then(expr = "{string} doesn't exist")]
fn does_not_exist(world: &mut CliWorld, name: String) {
    // Not even as a link.
    assert!(
        fs::symlink_metadata(world.dir().join(&name)).is_err(),
        "{name} exists"
    );
}

/// The test plugin, which `cargo test --workspace` builds beside lysis.
fn test_plugin() -> PathBuf {
    let p = Path::new(env!("CARGO_BIN_EXE_lysis")).with_file_name(format!(
        "lysis-test-plugin{}",
        lysis_plugin::set::EXE_SUFFIX
    ));
    assert!(
        p.exists(),
        "{} is missing: build lysis-plugin's test plugin for this target first",
        p.display()
    );
    p
}

/// The plugin folder, and the folder for the test roots, in the scenario's
/// home.
fn plugin_dirs(world: &mut CliWorld) -> (PathBuf, PathBuf) {
    let lysis = world.home().join(".lysis");
    (lysis.join("plugins"), lysis.join("roots"))
}

fn write_config(world: &mut CliWorld, text: &str) {
    let path = world.config_file();
    fs::write(&path, text).expect("write");
    private(&path, 0o600);
}

#[given("the test plugin is installed and its roots are in the config file")]
fn plugin_installed(world: &mut CliWorld) {
    let (plugins, roots) = plugin_dirs(world);
    for d in [world.home().join(".lysis"), plugins.clone(), roots.clone()] {
        fs::create_dir_all(&d).expect("mkdir");
        private(&d, 0o700);
    }
    let folder = lysis_testkit::install(
        &plugins,
        "lysis-test-plugin",
        &test_plugin(),
        lysis_plugin::set::PLATFORM,
        lysis_plugin::set::EXE_SUFFIX,
        |m| lysis_testkit::signed_der(m, 0),
    );
    private(&folder, 0o700);
    let mut names = Vec::new();
    for (i, der) in lysis_testkit::root_ders().iter().enumerate() {
        let path = roots.join(format!("root{i}.der"));
        fs::write(&path, der).expect("root");
        names.push(path.display().to_string());
    }
    let list = names.join(", ");
    // The test CRLs are made for the test clock, not today's, so the CRL
    // check is off; the timestamps still count.
    write_config(
        world,
        &format!(
            "dev-plugin-roots: [{list}]\ndev-tsa-roots: [{list}]\nplugin-crl-required: false\n"
        ),
    );
}

#[given("a CRL past its next update from the test timestamp authority's CA is beside the plugin")]
fn stale_tsa_crl(world: &mut CliWorld) {
    let (plugins, _) = plugin_dirs(world);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let mut crl = lysis_testkit::CrlSpec::new(lysis_testkit::TSA_CA_CN[0]);
    crl.number = Some(vec![2]);
    crl.this_update = lysis_testkit::SIGNED_AT + lysis_testkit::DAY;
    crl.next_update = Some(now - lysis_testkit::DAY);
    let path = plugins.join("lysis-test-plugin").join("tsa.crl");
    fs::write(&path, crl.issue(&lysis_testkit::tsa_ca(0).key)).expect("crl");
    private(&path, 0o600);
}

#[given("the config file trusts no developer roots")]
fn no_dev_roots(world: &mut CliWorld) {
    write_config(world, "plugin-crl-required: false\n");
}

#[given("other users can write to the plugin folder")]
fn plugin_dir_open(world: &mut CliWorld) {
    let (plugins, _) = plugin_dirs(world);
    private(&plugins, 0o777);
}

const TEST_PLUGIN: &str = "1.3.6.1.4.1.49974.1.0.1.2.99";

/// Write an archive holding one file, `path`, with these bytes in its blob
/// and this codec, then give its manifest a table naming the test plugin's
/// `step` and `prep` for its content, as a writer with the plugin would.
/// A file to put in a crafted archive: its bytes, and its blob's bytes.
struct Crafted<'a> {
    path: &'a str,
    data: &'a [u8],
    blob: &'a [u8],
}

fn craft(
    world: &mut CliWorld,
    archive: &str,
    file: &Crafted<'_>,
    codec: CodecInfo,
    step: &str,
    prep: Vec<PrepStep>,
) {
    let header = ArchiveHeader {
        version: VERSION_V1,
        digest_algorithm: HashAlgorithm::default(),
        created: GeneralizedTime::from_system_time(std::time::SystemTime::now()).expect("time"),
        tool: Some(lysis::version_line()),
    };
    let mut w = ContainerWriter::create(Cursor::new(Vec::new()), &header).expect("create");
    let Crafted { path, data, blob } = *file;
    let key = Digest::of(w.hash(), data);
    w.write_blob(
        key.clone(),
        codec,
        data.len() as u64,
        &mut Cursor::new(blob),
    )
    .expect("blob");
    let prepped = (!prep.is_empty()).then_some(data.len() as u64);
    w.add_content(Content {
        original_digest: key.clone(),
        original_size: data.len() as u64,
        prep: vec![],
        parts: vec![key.clone()],
        restored_digest: None,
        prepped_size: None,
    })
    .expect("content");
    w.add_file(FileEntry {
        meta: None,
        path: path.into(),
        content: key,
        modified: None,
        mode: None,
        link_group: None,
    })
    .expect("file");
    let bytes = w.finish().expect("finish").into_inner();
    let r = ContainerReader::open(Cursor::new(bytes.clone())).expect("open");
    let offset = r.manifest_offset();
    let hash = r.header().digest_algorithm;
    let mut m: Manifest = r.manifest().clone();
    m.transforms_used = Some(vec![TransformUse {
        id: step.parse().expect("oid"),
        format_version: 1,
        implementation: "lysis-test-plugin 1.0.0".into(),
    }]);
    m.contents[0].prep = prep;
    m.contents[0].prepped_size = prepped;
    let rec = lysis::container::manifest_record(&m).expect("manifest");
    let mut out = bytes[..usize::try_from(offset).expect("small")].to_vec();
    out.extend(&rec);
    out.extend(Trailer::record(offset, Digest::of(hash, &rec)).expect("trailer"));
    let dir = world.dir();
    fs::write(dir.join(archive), out).expect("archive");
    world.crafted = data.to_vec();
}

#[given(expr = "an archive {string} holding {string} made by the test plugin's codec")]
fn archive_by_codec(world: &mut CliWorld, archive: String, path: String) {
    let data = format!("the bytes of {path}").into_bytes();
    // The test plugin's codec xors with 0x5a when its params say so.
    let blob: Vec<u8> = data.iter().map(|b| b ^ 0x5a).collect();
    let codec = CodecInfo {
        codec: StepId::Plugin(0),
        implementation: None,
        params: Some(OctetString::new(b"x5a".to_vec()).expect("params")),
    };
    let file = Crafted {
        path: &path,
        data: &data,
        blob: &blob,
    };
    craft(
        world,
        &archive,
        &file,
        codec,
        &format!("{TEST_PLUGIN}.1.1"),
        vec![],
    );
}

#[given(expr = "an archive {string} holding {string} prepped by the test plugin")]
fn archive_prepped(world: &mut CliWorld, archive: String, path: String) {
    let data = format!("the bytes of {path}").into_bytes();
    // The test plugin's prep step passes its stream through.
    let prep = vec![PrepStep {
        kind: StepId::Plugin(0),
        implementation: None,
        reversible: true,
        output_size: data.len() as u64,
        params: None,
    }];
    let codec = CodecInfo::builtin(Codec::Stored, lysis::version_line(), None);
    let blob = data.clone();
    let file = Crafted {
        path: &path,
        data: &data,
        blob: &blob,
    };
    craft(
        world,
        &archive,
        &file,
        codec,
        &format!("{TEST_PLUGIN}.2.1"),
        prep,
    );
}

/// The keystream the test plugin's prep step undoes (see the test plugin).
fn keystream(n: usize) -> impl Iterator<Item = u8> {
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    (0..n).map(move |_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 32) as u8
    })
}

fn write_in(world: &mut CliWorld, folder: &str, name: &str, data: &[u8]) {
    let path = world.dir().join(folder).join(name);
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, data).expect("write");
}

#[given(
    expr = "a folder {string} holding {string} with {int} octets the test plugin's prep step can shrink"
)]
fn a_folder_to_prep(world: &mut CliWorld, folder: String, name: String, n: usize) {
    let data = hidden(b"", n);
    write_in(world, &folder, &name, &data);
}

/// "PK", then `start` and text, hidden by the test plugin's keystream.
fn hidden(start: &[u8], n: usize) -> Vec<u8> {
    let mut rest = start.to_vec();
    rest.extend(text(n - 2 - start.len()));
    let mut data = b"PK".to_vec();
    data.extend(rest.iter().zip(keystream(rest.len())).map(|(a, b)| a ^ b));
    data
}

#[given(
    expr = "a folder {string} holding {string} with {int} octets the test plugin's prep step can shrink, but needs 2 GiB to undo"
)]
fn a_folder_to_prep_big(world: &mut CliWorld, folder: String, name: String, n: usize) {
    let data = hidden(b"big", n);
    write_in(world, &folder, &name, &data);
}

#[given(expr = "a folder {string} holding {string} that starts with {string}")]
#[when(expr = "a folder {string} holding {string} that starts with {string}")]
fn a_folder_starting(world: &mut CliWorld, folder: String, name: String, start: String) {
    let mut data = start.into_bytes();
    data.extend(noise(2000));
    write_in(world, &folder, &name, &data);
}

/// Words picked by a fixed generator: text that compresses about as much
/// as prose.
fn words(n: usize) -> Vec<u8> {
    const WORDS: &[&str] = &[
        "archive", "plugin", "stream", "deflate", "zstd", "window", "manifest", "blob", "content",
        "digest", "sandbox", "the", "a", "of", "and", "to", "in", "is", "that", "every", "file",
        "keeps", "smallest", "codec", "reader", "writer", "limit", "step", "prep", "table",
        "format", "version", "signed", "root", "chain", "trust", "time",
    ];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(n + 16);
    while out.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let w = WORDS[usize::try_from(x % WORDS.len() as u64).expect("small")];
        out.extend_from_slice(w.as_bytes());
        out.push(if x.is_multiple_of(11) { b'\n' } else { b' ' });
    }
    out.truncate(n);
    out
}

#[given(expr = "a folder {string} holding the gzip file {string} of {int} bytes of words")]
fn a_folder_gzip(world: &mut CliWorld, folder: String, name: String, n: usize) {
    use std::io::Write as _;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&words(n)).expect("gzip");
    let data = gz.finish().expect("gzip");
    write_in(world, &folder, &name, &data);
}

#[given(expr = "a folder {string} holding the PDF file {string} of {int} bytes of words")]
fn a_folder_pdf(world: &mut CliWorld, folder: String, name: String, n: usize) {
    use std::io::Write as _;
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&words(n)).expect("zlib");
    let data = z.finish().expect("zlib");
    let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
    pdf.extend_from_slice(
        format!(
            "2 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n",
            data.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&data);
    pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    write_in(world, &folder, &name, &pdf);
}

#[given(expr = "the config file also holds {string}")]
fn config_also(world: &mut CliWorld, line: String) {
    let path = world.config_file();
    let mut text = fs::read_to_string(&path).expect("config");
    text.push_str(&line.replace("\\n", "\n"));
    text.push('\n');
    write_config(world, &text);
}

#[then(expr = "the output lists {string} prepped by {string}")]
fn output_lists_prepped(world: &mut CliWorld, path: String, prep: String) {
    let cols = listed(world, &path);
    let steps = cols.get(2).expect("steps");
    assert!(
        steps.starts_with(&prep) && steps.contains(", then "),
        "{cols:?}"
    );
}

#[then(expr = "the output doesn't mention {string}")]
fn stdout_lacks(world: &mut CliWorld, needle: String) {
    let stdout = world.stdout();
    assert!(!stdout.contains(&needle), "stdout was: {stdout}");
}

#[then(expr = "the error output doesn't mention {string}")]
fn stderr_lacks(world: &mut CliWorld, needle: String) {
    let stderr = String::from_utf8_lossy(&world.output().stderr);
    assert!(!stderr.contains(&needle), "stderr was: {stderr}");
}

/// lysis-preflate, which `cargo test --workspace` builds beside lysis.
fn preflate_plugin() -> PathBuf {
    let p = Path::new(env!("CARGO_BIN_EXE_lysis"))
        .with_file_name(format!("lysis-preflate{}", lysis_plugin::set::EXE_SUFFIX));
    assert!(
        p.exists(),
        "{} is missing: build lysis-preflate for this target first",
        p.display()
    );
    p
}

#[given("lysis-preflate is installed and its roots are in the config file")]
fn preflate_installed(world: &mut CliWorld) {
    // The test plugin's folder and roots, then lysis-preflate beside it,
    // signed under the wide test CA for its own arc.
    plugin_installed(world);
    let (plugins, _) = plugin_dirs(world);
    const PREFLATE: &str = "1.3.6.1.4.1.49974.1.0.1.2.1";
    let folder = lysis_testkit::install(
        &plugins,
        "lysis-preflate",
        &preflate_plugin(),
        lysis_plugin::set::PLATFORM,
        lysis_plugin::set::EXE_SUFFIX,
        |m| {
            m.plugin_id = PREFLATE.parse().expect("oid");
            // The deflate step and the PDF step.
            m.transforms = ["2.1", "2.2"]
                .into_iter()
                .map(|step| lysis_trust::asn1::TransformOffer {
                    id: format!("{PREFLATE}.{step}").parse().expect("oid"),
                    writes: 1,
                    max_expansion: Some(1032),
                    reads: vec![1],
                })
                .collect();
            lysis_testkit::signed_der_wide(m, PREFLATE)
        },
    );
    private(&folder, 0o700);
}

#[then(expr = "{string} holds what was crafted")]
fn holds_crafted(world: &mut CliWorld, name: String) {
    let got = fs::read(world.dir().join(&name)).expect("read");
    assert_eq!(got, world.crafted);
}

// Times, owners and modes.

/// The time `iso` names, such as "2025-06-01T12:00:00.5Z".
fn at(iso: &str) -> std::time::SystemTime {
    use der::Decode;
    let text: Vec<u8> = iso.bytes().filter(|b| !b"-:T".contains(b)).collect();
    let mut der = vec![0x18, u8::try_from(text.len()).expect("short")];
    der.extend(&text);
    lysis::format::Time::from_der(&der)
        .expect("time")
        .to_system_time()
}

#[cfg(unix)]
fn timestamp(t: std::time::SystemTime) -> rustix::fs::Timespec {
    let d = t.duration_since(std::time::UNIX_EPOCH).expect("after 1970");
    rustix::fs::Timespec {
        tv_sec: i64::try_from(d.as_secs()).expect("fits"),
        tv_nsec: d.subsec_nanos().into(),
    }
}

/// Set the times of `path`, or of the link itself with `link`.
#[cfg(unix)]
fn touch(path: &Path, modified: &str, accessed: &str, link: bool) {
    let times = rustix::fs::Timestamps {
        last_access: timestamp(at(accessed)),
        last_modification: timestamp(at(modified)),
    };
    let flags = if link {
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW
    } else {
        rustix::fs::AtFlags::empty()
    };
    rustix::fs::utimensat(rustix::fs::CWD, path, &times, flags).expect("set times");
}

#[cfg(unix)]
#[given(expr = "{string} was modified at {string} and accessed at {string}")]
fn was_touched(world: &mut CliWorld, path: String, modified: String, accessed: String) {
    touch(&world.dir().join(path), &modified, &accessed, false);
}

#[cfg(unix)]
#[given(expr = "the link {string} was modified at {string}")]
fn link_touched(world: &mut CliWorld, path: String, modified: String) {
    touch(&world.dir().join(path), &modified, &modified, true);
}

#[cfg(unix)]
#[given(expr = "{string} was accessed in 1969")]
fn accessed_1969(world: &mut CliWorld, path: String) {
    let p = world.dir().join(path);
    let modified = fs::metadata(&p).expect("there").modified().expect("time");
    let times = rustix::fs::Timestamps {
        last_access: rustix::fs::Timespec {
            tv_sec: -86_400,
            tv_nsec: 0,
        },
        last_modification: timestamp(modified),
    };
    rustix::fs::utimensat(rustix::fs::CWD, &p, &times, rustix::fs::AtFlags::empty())
        .expect("set times");
}

#[cfg(unix)]
#[given(regex = r#"^"([^"]+)" has the mode 0o([0-7]+)$"#)]
#[when(regex = r#"^"([^"]+)" has the mode 0o([0-7]+)$"#)]
fn has_mode_given(world: &mut CliWorld, path: String, mode: String) {
    use std::os::unix::fs::PermissionsExt;
    let mode = u32::from_str_radix(&mode, 8).expect("octal");
    fs::set_permissions(world.dir().join(path), fs::Permissions::from_mode(mode)).expect("chmod");
}

#[cfg(unix)]
#[then(regex = r#"^"([^"]+)" has the mode 0o([0-7]+)$"#)]
fn has_mode(world: &mut CliWorld, path: String, mode: String) {
    use std::os::unix::fs::PermissionsExt;
    let want = u32::from_str_radix(&mode, 8).expect("octal");
    let got = fs::metadata(world.dir().join(&path))
        .expect("there")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(got, want, "{path}: {got:o}, not {want:o}");
}

#[then(expr = "{string} was modified at {string}")]
fn was_modified(world: &mut CliWorld, path: String, iso: String) {
    let meta = fs::metadata(world.dir().join(&path)).expect("there");
    assert_eq!(meta.modified().expect("time"), at(&iso), "{path}");
}

#[then(expr = "{string} was not modified at {string}")]
fn was_not_modified(world: &mut CliWorld, path: String, iso: String) {
    let meta = fs::metadata(world.dir().join(&path)).expect("there");
    assert_ne!(meta.modified().expect("time"), at(&iso), "{path}");
}

#[then(expr = "{string} was accessed at {string}")]
fn was_accessed(world: &mut CliWorld, path: String, iso: String) {
    let meta = fs::metadata(world.dir().join(&path)).expect("there");
    assert_eq!(meta.accessed().expect("time"), at(&iso), "{path}");
}

#[then(expr = "the link {string} was modified at {string}")]
fn link_was_modified(world: &mut CliWorld, path: String, iso: String) {
    let meta = fs::symlink_metadata(world.dir().join(&path)).expect("there");
    assert!(meta.file_type().is_symlink(), "{path} isn't a link");
    assert_eq!(meta.modified().expect("time"), at(&iso), "{path}");
}

/// The uid and gid of the user running the tests: the owner of a file it
/// makes.
#[cfg(unix)]
fn current_user(world: &mut CliWorld) -> (u32, u32) {
    use std::os::unix::fs::MetadataExt;
    let probe = world.dir().join(".owner-probe");
    fs::write(&probe, b"").expect("probe");
    let meta = fs::metadata(&probe).expect("probe");
    fs::remove_file(&probe).expect("probe");
    (meta.uid(), meta.gid())
}

/// The metadata `archive` lists for the file `path`.
fn archive_meta(world: &mut CliWorld, archive: &str, path: &str) -> lysis::format::FileEntry {
    let bytes = fs::read(world.dir().join(archive)).expect("archive");
    let r = ContainerReader::open(Cursor::new(bytes)).expect("open");
    r.manifest()
        .files
        .iter()
        .find(|f| f.path == path)
        .unwrap_or_else(|| panic!("{path} isn't listed"))
        .clone()
}

/// The metadata `archive` lists for the file, folder or link `path`.
fn entry_meta(world: &mut CliWorld, archive: &str, path: &str) -> lysis::format::EntryMetadata {
    let bytes = fs::read(world.dir().join(archive)).expect("archive");
    let r = ContainerReader::open(Cursor::new(bytes)).expect("open");
    let m = r.manifest();
    let file = m.files.iter().find(|f| f.path == path).map(|f| &f.meta);
    let folder = || {
        m.folders
            .iter()
            .flatten()
            .find(|f| f.path == path)
            .map(|f| &f.meta)
    };
    let link = || {
        m.links
            .iter()
            .flatten()
            .find(|l| l.path == path)
            .map(|l| &l.meta)
    };
    file.or_else(folder)
        .or_else(link)
        .unwrap_or_else(|| panic!("{path} isn't listed"))
        .clone()
        .unwrap_or_default()
}

#[then(expr = "the archive {string} lists {string} with the extended attribute {string}")]
fn archive_has_xattr(world: &mut CliWorld, archive: String, path: String, name: String) {
    let m = entry_meta(world, &archive, &path);
    let names: Vec<_> = m.xattrs.iter().flatten().map(|x| x.name.as_str()).collect();
    assert!(names.contains(&name.as_str()), "{names:?}");
}

#[then(expr = "the archive {string} lists {string} with no extended attributes")]
fn archive_no_xattrs(world: &mut CliWorld, archive: String, path: String) {
    let m = entry_meta(world, &archive, &path);
    assert_eq!(m.xattrs, None);
}

#[then(expr = "the archive {string} lists {string} with a security descriptor")]
fn archive_has_security(world: &mut CliWorld, archive: String, path: String) {
    assert!(entry_meta(world, &archive, &path).win_security.is_some());
}

#[then(expr = "the archive {string} lists {string} with no security descriptor")]
fn archive_no_security(world: &mut CliWorld, archive: String, path: String) {
    assert_eq!(entry_meta(world, &archive, &path).win_security, None);
}

#[then(expr = "the archive {string} lists {string} with no times")]
fn archive_no_times(world: &mut CliWorld, archive: String, path: String) {
    let f = archive_meta(world, &archive, &path);
    assert_eq!(f.modified, None);
    let m = f.meta.unwrap_or_default();
    assert_eq!((m.accessed, m.created, m.changed), (None, None, None));
}

#[then(expr = "the archive {string} lists {string} with an owner")]
fn archive_has_owner(world: &mut CliWorld, archive: String, path: String) {
    let m = archive_meta(world, &archive, &path).meta.expect("metadata");
    assert!(m.owner.is_some() && m.group.is_some(), "{m:?}");
}

#[cfg(unix)]
#[then(expr = "the archive {string} lists {string} owned by the current user")]
fn archive_owned_by_me(world: &mut CliWorld, archive: String, path: String) {
    let (uid, gid) = current_user(world);
    let m = archive_meta(world, &archive, &path).meta.expect("metadata");
    assert_eq!(m.owner.and_then(|p| p.id), Some(u64::from(uid)));
    assert_eq!(m.group.and_then(|p| p.id), Some(u64::from(gid)));
}

#[cfg(unix)]
#[given(
    expr = "an archive {string} holding {string} owned by the current user's id with the name {string}"
)]
fn archive_owned_by_name(world: &mut CliWorld, archive: String, path: String, name: String) {
    let (uid, gid) = current_user(world);
    let meta = lysis::archive::FileMeta {
        owner: Some(lysis::format::Principal {
            id: Some(uid.into()),
            name: Some(name),
        }),
        group: Some(lysis::format::Principal {
            id: Some(gid.into()),
            name: None,
        }),
        ..lysis::archive::FileMeta::default()
    };
    let mut w = lysis::archive::ArchiveWriter::create(
        Cursor::new(Vec::new()),
        lysis::archive::Options::default(),
    )
    .expect("create");
    w.add_reader(&path, &mut &b"crafted"[..], meta)
        .expect("add");
    let (cur, _) = w.finish().expect("finish");
    fs::write(world.dir().join(archive), cur.into_inner()).expect("write");
}

#[cfg(unix)]
#[given(
    regex = r#"^an archive "([^"]+)" holding "([^"]+)" with the mode 0o([0-7]+), owned by someone else$"#
)]
fn archive_someone_elses(world: &mut CliWorld, archive: String, path: String, mode: String) {
    let (uid, gid) = current_user(world);
    let other = |id: u32| lysis::format::Principal {
        // An id that isn't the current user's.
        id: Some(u64::from(if id == 4_242_424_u32 {
            4_242_425_u32
        } else {
            4_242_424_u32
        })),
        name: None,
    };
    let meta = lysis::archive::FileMeta {
        mode: Some(u32::from_str_radix(&mode, 8).expect("octal")),
        owner: Some(other(uid)),
        group: Some(other(gid)),
        ..lysis::archive::FileMeta::default()
    };
    let mut w = lysis::archive::ArchiveWriter::create(
        Cursor::new(Vec::new()),
        lysis::archive::Options::default(),
    )
    .expect("create");
    w.add_reader(&path, &mut &b"crafted"[..], meta)
        .expect("add");
    let (cur, _) = w.finish().expect("finish");
    fs::write(world.dir().join(archive), cur.into_inner()).expect("write");
}

#[cfg(unix)]
#[then(expr = "{string} is owned by the current user")]
fn owned_by_me(world: &mut CliWorld, path: String) {
    use std::os::unix::fs::MetadataExt;
    let (uid, gid) = current_user(world);
    let meta = fs::metadata(world.dir().join(&path)).expect("there");
    assert_eq!((meta.uid(), meta.gid()), (uid, gid), "{path}");
}

#[cfg(unix)]
#[given(expr = "{string} has the extended attribute {string} set to {string}")]
fn has_xattr_given(world: &mut CliWorld, path: String, name: String, value: String) {
    let p = world.dir().join(path);
    rustix::fs::setxattr(
        &p,
        name.as_str(),
        value.as_bytes(),
        rustix::fs::XattrFlags::empty(),
    )
    .expect("setxattr");
}

/// The value of the extended attribute `name` of `path`, if it has one.
#[cfg(unix)]
fn xattr_of(path: &Path, name: &str) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 65536];
    let n = rustix::fs::getxattr(path, name, &mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

#[cfg(unix)]
#[then(expr = "{string} has the extended attribute {string} set to {string}")]
fn has_xattr(world: &mut CliWorld, path: String, name: String, value: String) {
    let got = xattr_of(&world.dir().join(&path), &name);
    assert_eq!(got.as_deref(), Some(value.as_bytes()), "{path} {name}");
}

#[cfg(unix)]
#[then(expr = "{string} has no extended attribute {string}")]
fn has_no_xattr(world: &mut CliWorld, path: String, name: String) {
    let p = world.dir().join(&path);
    assert!(p.exists(), "{path} isn't there");
    assert_eq!(xattr_of(&p, &name), None, "{path} {name}");
}

/// Write `archive` holding `path` with the extended attributes `xattrs`
/// and `mode`, owned by the current user or, with `someone_else`, by the
/// next uid.
#[cfg(unix)]
fn crafted_xattrs(
    world: &mut CliWorld,
    archive: &str,
    path: &str,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    mode: u32,
    someone_else: bool,
) {
    let (uid, gid) = current_user(world);
    let uid = if someone_else { uid + 1 } else { uid };
    let id = |id: u32| lysis::format::Principal {
        id: Some(u64::from(id)),
        name: None,
    };
    let meta = lysis::archive::FileMeta {
        mode: Some(mode),
        owner: Some(id(uid)),
        group: Some(id(gid)),
        xattrs,
        ..lysis::archive::FileMeta::default()
    };
    let mut w = lysis::archive::ArchiveWriter::create(
        Cursor::new(Vec::new()),
        lysis::archive::Options::default(),
    )
    .expect("create");
    w.add_reader(path, &mut &b"crafted"[..], meta).expect("add");
    let (cur, _) = w.finish().expect("finish");
    fs::write(world.dir().join(archive), cur.into_inner()).expect("write");
}

#[cfg(unix)]
#[given(expr = "an archive {string} holding {string} with the file capability attribute")]
fn archive_with_capability(world: &mut CliWorld, archive: String, path: String) {
    // A version 2 capability set with nothing in it: well formed, and
    // harmless if it were ever set.
    let mut cap = vec![0u8; 20];
    cap[..4].copy_from_slice(&0x0200_0000u32.to_le_bytes());
    let xattrs = vec![(b"security.capability".to_vec(), cap)];
    crafted_xattrs(world, &archive, &path, xattrs, 0o755, false);
}

#[cfg(unix)]
#[given(
    regex = r#"^an archive "([^"]+)" holding "([^"]+)" with the extended attributes "([^"]+)", owned by (me|someone else)$"#
)]
fn archive_with_xattrs(
    world: &mut CliWorld,
    archive: String,
    path: String,
    list: String,
    who: String,
) {
    let xattrs = list
        .split(',')
        .map(|pair| {
            let (name, value) = pair.split_once('=').expect("name=value");
            (name.as_bytes().to_vec(), value.as_bytes().to_vec())
        })
        .collect();
    crafted_xattrs(world, &archive, &path, xattrs, 0o755, who == "someone else");
}

#[cfg(unix)]
#[given(
    expr = "an archive {string} holding {string} with an access list that lets anyone write, owned by me"
)]
fn archive_with_acl(world: &mut CliWorld, archive: String, path: String) {
    /// `ACL_UNDEFINED_ID`: the entry names no user or group.
    const NO_ID: u32 = u32::MAX;
    // Version 2, then the owner's, the group's and everyone else's entry:
    // tag, permissions, id.
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm) in [(0x01u16, 6u16), (0x04, 4), (0x20, 6)] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perm.to_le_bytes());
        acl.extend(NO_ID.to_le_bytes());
    }
    let xattrs = vec![(b"system.posix_acl_access".to_vec(), acl)];
    // The mode an access list of just these three entries gives, as a
    // writer records it.
    crafted_xattrs(world, &archive, &path, xattrs, 0o646, false);
}

#[cfg(unix)]
#[then(regex = r#"^others (can|can't) write "([^"]+)"$"#)]
fn others_write(world: &mut CliWorld, can: String, path: String) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(world.dir().join(&path))
        .expect("there")
        .permissions()
        .mode();
    assert_eq!(mode & 0o002 != 0, can == "can", "{path}: {mode:o}");
}

#[tokio::main]
async fn main() {
    CliWorld::cucumber()
        .fail_on_skipped()
        .filter_run_and_exit("tests/features", |feature, _, scenario| {
            let has = |tag: &str| feature.tags.iter().chain(&scenario.tags).any(|t| t == tag);
            let dev = cfg!(feature = "dev-roots");
            // Plugins run sandboxed, which Lysis offers on Linux and Windows.
            let sandbox = cfg!(any(target_os = "linux", windows));
            (cfg!(unix) || !has("unix"))
                && (cfg!(windows) || !has("windows"))
                && (cfg!(target_os = "linux") || !has("linux"))
                && (dev || !has("dev-build"))
                && (!dev || !has("release-build"))
                && ((dev && sandbox) || !(has("plugins") || has("preflate")))
        })
        .await;
}

#[given(expr = "{string} is a hard link to {string}")]
fn hard_link(world: &mut CliWorld, link: String, file: String) {
    let dir = world.dir();
    fs::hard_link(dir.join(file), dir.join(link)).expect("link");
}

/// Add a line to `a`, and give what `b` then holds and what `a` does.
fn write_through(world: &mut CliWorld, a: &str, b: &str) -> (Vec<u8>, Vec<u8>) {
    use std::io::Write as _;
    let dir = world.dir();
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(dir.join(a))
        .expect("open");
    f.write_all(b"\nchanged").expect("write");
    drop(f);
    (
        fs::read(dir.join(b)).expect("b"),
        fs::read(dir.join(a)).expect("a"),
    )
}

#[then(expr = "{string} and {string} are one file")]
fn one_file(world: &mut CliWorld, a: String, b: String) {
    let (got, want) = write_through(world, &a, &b);
    assert!(got == want, "a change to {a} doesn't show in {b}");
}

#[then(expr = "{string} and {string} are two files with the same bytes")]
fn two_files(world: &mut CliWorld, a: String, b: String) {
    same_bytes(world, a.clone(), b.clone());
    let (got, want) = write_through(world, &a, &b);
    assert!(got != want, "a change to {a} shows in {b}");
}

#[then(expr = "the output mentions {string} on a line that mentions {string}")]
fn output_mentions_on_line(world: &mut CliWorld, a: String, b: String) {
    let stdout = world.stdout();
    assert!(
        stdout.lines().any(|l| l.contains(&a) && l.contains(&b)),
        "stdout was: {stdout}"
    );
}

/// The path of the stream `stream` of `path`, as Windows names it.
fn stream_path(world: &mut CliWorld, path: &str, stream: &str) -> PathBuf {
    let mut p = world.dir().join(path).into_os_string();
    p.push(":");
    p.push(stream);
    p.into()
}

/// A mark of the web for `zone`, as Windows writes one.
fn mark(zone: u32) -> String {
    format!("[ZoneTransfer]\r\nZoneId={zone}\r\n")
}

#[given(expr = "{string} has the stream {string} holding {string}")]
fn give_stream(world: &mut CliWorld, path: String, stream: String, held: String) {
    fs::write(stream_path(world, &path, &stream), held).expect("a stream");
}

#[then(expr = "{string} has the stream {string} holding {string}")]
fn has_stream(world: &mut CliWorld, path: String, stream: String, want: String) {
    let got = fs::read_to_string(stream_path(world, &path, &stream)).expect("the stream");
    assert_eq!(got, want);
}

#[then(expr = "{string} has no stream {string}")]
fn has_no_stream(world: &mut CliWorld, path: String, stream: String) {
    assert!(
        !stream_path(world, &path, &stream).exists(),
        "{path} has the stream {stream}"
    );
}

#[given(expr = "{string} has the mark of the web of zone {int}")]
#[when(expr = "{string} has the mark of the web of zone {int}")]
fn give_mark(world: &mut CliWorld, path: String, zone: u32) {
    fs::write(stream_path(world, &path, "Zone.Identifier"), mark(zone)).expect("a mark");
}

/// A mark of the web for `zone` that names the file it came from, as
/// Windows writes one for a download.
fn mark_from(zone: u32, url: &str) -> String {
    format!("[ZoneTransfer]\r\nZoneId={zone}\r\nHostUrl={url}\r\n")
}

#[given(expr = "{string} has the mark of the web of zone {int} from {string}")]
#[when(expr = "{string} has the mark of the web of zone {int} from {string}")]
fn give_mark_from(world: &mut CliWorld, path: String, zone: u32, url: String) {
    fs::write(
        stream_path(world, &path, "Zone.Identifier"),
        mark_from(zone, &url),
    )
    .expect("a mark");
}

#[then(expr = "{string} has the mark of the web of zone {int} from {string}")]
fn has_mark_from(world: &mut CliWorld, path: String, zone: u32, url: String) {
    let got = fs::read_to_string(stream_path(world, &path, "Zone.Identifier")).expect("a mark");
    assert_eq!(got, mark_from(zone, &url), "{path}");
}

#[then(expr = "{string} has the plain mark of the web of zone {int}")]
fn has_plain_mark(world: &mut CliWorld, path: String, zone: u32) {
    let got = fs::read_to_string(stream_path(world, &path, "Zone.Identifier")).expect("a mark");
    assert_eq!(got, mark(zone), "{path}");
}

#[then(expr = "{string} has the mark of the web of zone {int}")]
fn has_mark(world: &mut CliWorld, path: String, zone: u32) {
    let got = fs::read(stream_path(world, &path, "Zone.Identifier")).expect("a mark");
    assert_eq!(lysis::files::zone_of(&got), Some(zone), "{path}");
}
