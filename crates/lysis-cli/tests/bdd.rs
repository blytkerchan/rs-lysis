//! BDD acceptance tests. Feature files live in `tests/features/`.
//! Run with `cargo test --test bdd`. Each scenario runs `lysis` in its own
//! temp folder, with `HOME` pointing at a folder inside it and the
//! `LYSIS_*` variables cleared, so a developer's own config never applies.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use cucumber::{World, given, then, when};

#[derive(Debug, Default, World)]
struct CliWorld {
    dir: Option<tempfile::TempDir>,
    output: Option<Output>,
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
        let dir = self.dir();
        let home = self.home();
        fs::create_dir_all(&home).expect("home");
        let output = Command::new(env!("CARGO_BIN_EXE_lysis"))
            .args(args)
            .current_dir(&dir)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env_remove("LYSIS_CONFIG")
            .env_remove("LYSIS_HOME")
            .output()
            .expect("failed to start lysis");
        self.output = Some(output);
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

#[given(expr = "a config file holding {string}")]
fn a_config_file(world: &mut CliWorld, text: String) {
    let path = world.config_file();
    let dir = path.parent().expect("parent").to_owned();
    fs::create_dir_all(&dir).expect("mkdir");
    fs::write(&path, text.replace("\\n", "\n")).expect("write");
    private(&dir, 0o700);
    private(&path, 0o600);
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

#[then(expr = "the output starts with {string}")]
fn output_starts_with(world: &mut CliWorld, prefix: String) {
    let stdout = world.stdout();
    assert!(stdout.starts_with(&prefix), "stdout was: {stdout}");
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
    assert!(!world.dir().join(&name).exists(), "{name} exists");
}

#[tokio::main]
async fn main() {
    CliWorld::cucumber()
        .fail_on_skipped()
        .filter_run_and_exit("tests/features", |feature, _, scenario| {
            let unix_only = feature
                .tags
                .iter()
                .chain(&scenario.tags)
                .any(|t| t == "unix");
            cfg!(unix) || !unix_only
        })
        .await;
}
