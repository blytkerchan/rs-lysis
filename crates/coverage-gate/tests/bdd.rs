//! BDD acceptance tests for the coverage gate. Feature files live in
//! `tests/features/`. Run with `cargo test -p coverage-gate --test bdd`.

use coverage_gate::{Instantiation, analyse, verdict};
use cucumber::{World, given, then, when};
use serde_json::{Value, json};

const ROOT: &str = "/work";
const SRC: &str = "/work/crates/demo/src/lib.rs";

/// `read_trailer` instantiated with a Cursor (in the unit-test build) and
/// with the BDD test's Counting reader (in the BDD build).
const GENERIC_A: &str = "_RINvNtCs7ViKiZEQe8r_5lysis9container12read_trailerINtNtNtCs0E7BNtVLlJZ_4core2io6cursor6CursorINtNtCsizdR3ky9vjs_5alloc3vec3VechEEEB4_";
const GENERIC_B: &str = "_RINvNtCs4txSYyybyVp_5lysis9container12read_trailerINtCsjSuOCGj8Eme_3bdd8CountingINtNtNtCs0E7BNtVLlJZ_4core2io6cursor6CursorINtNtCsizdR3ky9vjs_5alloc3vec3VechEEEECsjSuOCGj8Eme_3bdd";
/// `check_path` as compiled into two test binaries.
const PLAIN_A: &str = "_RNvNtCs4txSYyybyVp_5lysis9container10check_path";
const PLAIN_B: &str = "_RNvNtCs7ViKiZEQe8r_5lysis9container10check_path";

#[derive(Debug, Default, World)]
struct GateWorld {
    functions: Vec<Value>,
    insts: Vec<Instantiation>,
    passed: Option<bool>,
    report: String,
    export_file: Option<std::path::PathBuf>,
    exit_code: Option<i32>,
}

/// A function record as `llvm-cov export` writes it, starting at line 10,
/// with two branches at lines 11 and 12, given as (true, false) counts.
fn function(name: &str, file: &str, counts: [(u64, u64); 2]) -> Value {
    json!({
        "name": name,
        "filenames": [file],
        "count": 1,
        "regions": [[10, 1, 20, 2, 1, 0, 0, 0]],
        "branches": [
            [11, 5, 11, 9, counts[0].0, counts[0].1, 0, 0, 4],
            [12, 5, 12, 9, counts[1].0, counts[1].1, 0, 0, 4]
        ]
    })
}

#[given("a generic function with two instantiations")]
fn generic(_world: &mut GateWorld) {}

#[given("the first instantiation takes every branch outcome")]
fn first_full(world: &mut GateWorld) {
    world
        .functions
        .push(function(GENERIC_A, SRC, [(1, 1), (1, 1)]));
}

#[given("the second instantiation takes half of its branch outcomes")]
fn second_half(world: &mut GateWorld) {
    world
        .functions
        .push(function(GENERIC_B, SRC, [(1, 0), (1, 0)]));
}

#[given("a non-generic function compiled into two test binaries")]
fn plain(_world: &mut GateWorld) {}

#[given("each copy takes a different half of the branch outcomes")]
fn halves(world: &mut GateWorld) {
    world
        .functions
        .push(function(PLAIN_A, SRC, [(1, 0), (0, 1)]));
    world
        .functions
        .push(function(PLAIN_B, SRC, [(0, 1), (1, 0)]));
}

#[given("a function in a test file that takes none of its branch outcomes")]
fn test_file(world: &mut GateWorld) {
    world.functions.push(function(
        PLAIN_A,
        "/work/crates/demo/tests/bdd.rs",
        [(0, 0), (0, 0)],
    ));
}

#[when(expr = "the gate checks the export at {int} percent")]
fn check(world: &mut GateWorld, threshold: u32) {
    let export = json!({ "data": [{ "functions": world.functions.clone() }] });
    world.insts = analyse(&export, ROOT).expect("analyse");
    let (ok, report) = verdict(&world.insts, f64::from(threshold));
    world.passed = Some(ok);
    world.report = report;
}

#[then("the gate fails")]
fn fails(world: &mut GateWorld) {
    assert_eq!(world.passed, Some(false), "{}", world.report);
}

#[then("the gate passes")]
fn passes(world: &mut GateWorld) {
    assert_eq!(world.passed, Some(true), "{}", world.report);
}

#[then("the report names the second instantiation")]
fn names_second(world: &mut GateWorld) {
    assert!(world.report.contains("Counting"), "{}", world.report);
}

#[then("the function counts once, with every outcome covered")]
fn counts_once(world: &mut GateWorld) {
    assert_eq!(world.insts.len(), 1, "{:?}", world.insts);
    assert_eq!((world.insts[0].covered, world.insts[0].total), (4, 4));
}

#[given(expr = "an export file where every branch outcome is {word}")]
fn export_file(world: &mut GateWorld, state: String) {
    let n = u64::from(state == "covered");
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n_dir = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("coverage-gate-bdd-{}-{n_dir}", std::process::id()));
    std::fs::create_dir_all(dir.join("crates/demo/src")).expect("dirs");
    let root = std::fs::canonicalize(&dir).expect("root");
    let file = root.join("crates/demo/src/lib.rs");
    let export = json!({ "data": [{ "functions": [
        function(PLAIN_A, &file.to_string_lossy(), [(n, n), (n, n)])
    ] }] });
    let path = root.join("coverage.json");
    std::fs::write(&path, export.to_string()).expect("write");
    world.export_file = Some(path);
}

#[when(expr = "the gate runs as a command with {}")]
fn run_command(world: &mut GateWorld, args: String) {
    let path = world.export_file.clone().expect("no export file");
    let root = path.parent().expect("dir").to_path_buf();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_coverage-gate"));
    if args == "the export" {
        cmd.arg("--json").arg(&path).arg("--root").arg(&root);
    }
    let out = cmd.output().expect("run coverage-gate");
    world.exit_code = out.status.code();
    std::fs::remove_dir_all(root).expect("cleanup");
}

#[then(expr = "it exits with code {int}")]
fn exits_with(world: &mut GateWorld, code: i32) {
    assert_eq!(world.exit_code, Some(code));
}

#[tokio::main]
async fn main() {
    GateWorld::cucumber()
        .fail_on_skipped()
        .run_and_exit("tests/features")
        .await;
}
