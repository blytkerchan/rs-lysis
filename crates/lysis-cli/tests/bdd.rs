//! BDD acceptance tests. Feature files live in `tests/features/`.
//! Run with `cargo test --test bdd`.

use std::process::{Command, Output};

use cucumber::{World, then, when};

#[derive(Debug, Default, World)]
struct CliWorld {
    output: Option<Output>,
}

impl CliWorld {
    fn output(&self) -> &Output {
        self.output
            .as_ref()
            .expect("lysis has not been run in this scenario")
    }
}

#[when(expr = "I run lysis with {string}")]
fn run_lysis(world: &mut CliWorld, args: String) {
    let output = Command::new(env!("CARGO_BIN_EXE_lysis"))
        .args(args.split_whitespace())
        .output()
        .expect("failed to start lysis");
    world.output = Some(output);
}

#[when("I run lysis with no arguments")]
fn run_lysis_bare(world: &mut CliWorld) {
    let output = Command::new(env!("CARGO_BIN_EXE_lysis"))
        .output()
        .expect("failed to start lysis");
    world.output = Some(output);
}

#[then("it succeeds")]
fn it_succeeds(world: &mut CliWorld) {
    assert!(
        world.output().status.success(),
        "status: {:?}",
        world.output().status
    );
}

#[then(expr = "it fails with exit code {int}")]
fn it_fails_with(world: &mut CliWorld, code: i32) {
    assert_eq!(world.output().status.code(), Some(code));
}

#[then(expr = "the output starts with {string}")]
fn output_starts_with(world: &mut CliWorld, prefix: String) {
    let stdout = String::from_utf8_lossy(&world.output().stdout);
    assert!(stdout.starts_with(&prefix), "stdout was: {stdout}");
}

#[then(expr = "the error output mentions {string}")]
fn stderr_mentions(world: &mut CliWorld, needle: String) {
    let stderr = String::from_utf8_lossy(&world.output().stderr);
    assert!(stderr.contains(&needle), "stderr was: {stderr}");
}

#[tokio::main]
async fn main() {
    CliWorld::cucumber()
        .fail_on_skipped()
        .run_and_exit("tests/features")
        .await;
}
