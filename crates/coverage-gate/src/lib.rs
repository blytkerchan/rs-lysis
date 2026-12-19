//! Branch coverage per generic instantiation, from the JSON that
//! `cargo llvm-cov --branch --json` writes.
//!
//! LLVM's own summary keeps the best single copy of each function, and
//! LCOV merges every copy of a source line. Neither holds each type a generic
//! function is used with to the threshold. This tool does:
//!
//! - Copies of the same function from separate test binaries (the unit-test
//!   build of a crate and the build an integration test links) are merged:
//!   their names differ only in crate hashes, which demangling without
//!   hashes removes, so they count once, with their hit counts added.
//! - Different instantiations of a generic function (different type
//!   arguments, so different demangled names at the same source location)
//!   each count on their own, and each must reach the threshold.
//! - Functions outside `crates/*/src/` (tests) are left out.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// One function after merging the copies from separate test binaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instantiation {
    /// Demangled name without crate hashes.
    pub name: String,
    /// Source file, relative to the workspace root.
    pub file: String,
    /// Line where the function starts.
    pub line: u64,
    /// Branch outcomes taken by some test.
    pub covered: u64,
    /// Branch outcomes in all (two per branch).
    pub total: u64,
    /// Whether another instantiation of the same source function exists.
    pub generic: bool,
    /// Lines of branches with an outcome no test took.
    pub missed_lines: Vec<u64>,
}

impl Instantiation {
    /// Covered outcomes in percent; a function without branches is 100%.
    #[must_use]
    pub fn percent(&self) -> f64 {
        percent(self.covered, self.total)
    }
}

/// Coverage in percent; nothing to cover counts as fully covered.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn percent(covered: u64, total: u64) -> f64 {
    if total == 0 {
        100.0
    } else {
        100.0 * covered as f64 / total as f64
    }
}

/// The name a function has in every test binary: demangled, without hashes.
#[must_use]
pub fn instantiation_key(mangled: &str) -> String {
    format!("{:#}", rustc_demangle::demangle(mangled))
}

/// Read every function with branches under `root`'s `crates/*/src/` from a
/// `cargo llvm-cov --json` export, merge copies and mark generic ones.
///
/// # Errors
/// When the JSON doesn't have the shape `cargo llvm-cov` writes.
pub fn analyse(export: &Value, root: &str) -> Result<Vec<Instantiation>, String> {
    let root = root.replace('\\', "/");
    let root = root.trim_end_matches('/');
    let functions = export
        .pointer("/data/0/functions")
        .and_then(Value::as_array)
        .ok_or("the export has no data[0].functions")?;
    let mut merged: BTreeMap<(String, String), Merged> = BTreeMap::new();
    for f in functions {
        let branches = f.get("branches").and_then(Value::as_array);
        let Some(branches) = branches.filter(|b| !b.is_empty()) else {
            continue;
        };
        let file = f
            .pointer("/filenames/0")
            .and_then(Value::as_str)
            .ok_or("a function has no file name")?;
        let file = file.replace('\\', "/");
        let Some(rel) = file
            .strip_prefix(root)
            .map(|r| r.trim_start_matches('/'))
            .filter(|r| is_crate_source(r))
        else {
            continue;
        };
        let name = f
            .get("name")
            .and_then(Value::as_str)
            .ok_or("a function has no name")?;
        let line = f
            .pointer("/regions/0/0")
            .and_then(Value::as_u64)
            .ok_or("a function has no regions")?;
        let entry = merged
            .entry((rel.to_string(), instantiation_key(name)))
            .or_insert_with(|| (line, BTreeMap::new()));
        for b in branches {
            let n = |i: usize| b.get(i).and_then(Value::as_u64).ok_or("a malformed branch");
            let counts = entry.1.entry([n(0)?, n(1)?, n(2)?, n(3)?]).or_default();
            counts.0 += n(4)?;
            counts.1 += n(5)?;
        }
    }
    let mut per_location: BTreeMap<(String, u64), BTreeSet<String>> = BTreeMap::new();
    for ((file, name), (line, _)) in &merged {
        per_location
            .entry((file.clone(), *line))
            .or_default()
            .insert(name.clone());
    }
    Ok(merged
        .into_iter()
        .map(|((file, name), (line, branches))| {
            let mut covered = 0;
            let mut missed_lines = BTreeSet::new();
            for (loc, (t, f)) in &branches {
                for count in [t, f] {
                    if *count > 0 {
                        covered += 1;
                    } else {
                        missed_lines.insert(loc[0]);
                    }
                }
            }
            let generic = per_location[&(file.clone(), line)].len() > 1;
            Instantiation {
                name,
                file,
                line,
                covered,
                total: 2 * branches.len() as u64,
                generic,
                missed_lines: missed_lines.into_iter().collect(),
            }
        })
        .collect())
}

/// A function's start line and, per branch location, its (true, false)
/// counts summed over every copy.
type Merged = (u64, BTreeMap<[u64; 4], (u64, u64)>);

/// Whether a path relative to the workspace root is a crate's source file.
fn is_crate_source(rel: &str) -> bool {
    let mut parts = rel.split('/');
    parts.next() == Some("crates") && parts.next().is_some() && parts.next() == Some("src")
}

/// Check the instantiations against `threshold` percent: every instantiation
/// of a generic function on its own, and the total over all instantiations.
/// Returns whether the gate passes and a Markdown report.
#[must_use]
pub fn verdict(insts: &[Instantiation], threshold: f64) -> (bool, String) {
    let covered: u64 = insts.iter().map(|i| i.covered).sum();
    let total: u64 = insts.iter().map(|i| i.total).sum();
    let short: Vec<&Instantiation> = insts
        .iter()
        .filter(|i| i.generic && i.percent() < threshold)
        .collect();
    let total_pct = percent(covered, total);
    let ok = total_pct >= threshold && short.is_empty();
    let generic = insts.iter().filter(|i| i.generic).count();
    let mut out = format!(
        "## Branch coverage per instantiation\n\n\
         Branch outcomes covered: {covered} of {total} ({total_pct:.1}%), counting each \
         instantiation of a generic function on its own and each other function once.\n\n\
         Generic instantiations: {generic}, of which {} below {threshold}%.\n\n\
         Result: {}.\n",
        short.len(),
        if ok { "pass" } else { "FAIL" }
    );
    if !short.is_empty() {
        out.push_str("\n### Instantiations below the threshold\n\n");
        for i in short {
            let lines: Vec<String> = i.missed_lines.iter().map(u64::to_string).collect();
            out.push_str(&format!(
                "- `{}` ({}:{}): {} of {} ({:.1}%), untaken outcomes on lines {}\n",
                i.name,
                i.file,
                i.line,
                i.covered,
                i.total,
                i.percent(),
                lines.join(", ")
            ));
        }
    }
    (ok, out)
}

/// Run the gate with command-line arguments (without the program name):
/// `--json FILE` (required), `--root DIR` (default `.`), `--threshold PCT`
/// (default 95) and `--summary FILE` (the report is appended to it). Returns
/// whether the gate passes and the report.
///
/// # Errors
/// On a bad argument, or an export that can't be read or understood.
pub fn run(args: &[String]) -> Result<(bool, String), String> {
    let (mut json, mut root, mut threshold, mut summary) = (None, ".", 95.0, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let value = it.next().ok_or(format!("{a} needs a value"))?;
        match a.as_str() {
            "--json" => json = Some(value),
            "--root" => root = value,
            "--threshold" => {
                threshold = value
                    .parse()
                    .map_err(|_| format!("--threshold needs a number, not {value:?}"))?;
            }
            "--summary" => summary = Some(value),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let json = json.ok_or("--json is required")?;
    let text = std::fs::read_to_string(json).map_err(|e| format!("{json}: {e}"))?;
    let export: Value = serde_json::from_str(&text).map_err(|e| format!("{json}: {e}"))?;
    let root = std::fs::canonicalize(root)
        .map_err(|e| format!("{root}: {e}"))?
        .to_string_lossy()
        .into_owned();
    let insts = analyse(&export, &root)?;
    let (ok, report) = verdict(&insts, threshold);
    if let Some(path) = summary {
        use std::io::Write;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| f.write_all(report.as_bytes()))
            .map_err(|e| format!("{path}: {e}"))?;
    }
    Ok((ok, report))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn copies_from_two_test_binaries_get_one_key() {
        let a = instantiation_key("_RNvNtCs4txSYyybyVp_5lysis9container10check_path");
        let b = instantiation_key("_RNvNtCs7ViKiZEQe8r_5lysis9container10check_path");
        assert_eq!(a, b);
        assert_eq!(a, "lysis::container::check_path");
    }

    #[test]
    fn instantiations_keep_their_type_arguments() {
        let cursor = instantiation_key(
            "_RINvNtCs7ViKiZEQe8r_5lysis9container12read_trailerINtNtNtCs0E7BNtVLlJZ_4core2io6cursor6CursorINtNtCsizdR3ky9vjs_5alloc3vec3VechEEEB4_",
        );
        assert!(
            cursor.contains("read_trailer::<std::io::cursor::Cursor<alloc::vec::Vec<u8>>>")
                || cursor.contains("read_trailer::<core::io::cursor::Cursor<alloc::vec::Vec<u8>>>"),
            "{cursor}"
        );
    }

    fn export(functions: serde_json::Value) -> Value {
        serde_json::json!({ "data": [{ "functions": functions }] })
    }

    fn func(name: &str, file: &str, t: u64, f: u64) -> Value {
        serde_json::json!({
            "name": name, "filenames": [file], "count": 1,
            "regions": [[3, 1, 9, 2, 1, 0, 0, 0]],
            "branches": [[4, 5, 4, 9, t, f, 0, 0, 4]]
        })
    }

    const A: &str = "_RNvNtCs4txSYyybyVp_5lysis9container10check_path";

    #[test]
    fn windows_paths_are_compared_with_forward_slashes() {
        let e = export(serde_json::json!([func(
            A,
            r"C:\r\crates\x\src\a.rs",
            1,
            1
        )]));
        let insts = analyse(&e, r"C:\r").expect("ok");
        assert_eq!(insts[0].file, "crates/x/src/a.rs");
    }

    #[test]
    fn functions_without_branches_and_outside_sources_are_skipped() {
        let e = export(serde_json::json!([
            { "name": A, "filenames": ["/r/crates/x/src/a.rs"], "branches": [] },
            func(A, "/r/crates/x/tests/t.rs", 0, 0),
            func(A, "/r/other/src/a.rs", 0, 0),
            func(A, "/elsewhere/crates/x/src/a.rs", 0, 0),
        ]));
        assert!(analyse(&e, "/r/").expect("ok").is_empty());
    }

    #[test]
    fn malformed_exports_are_errors() {
        assert!(analyse(&serde_json::json!({}), "/r").is_err());
        for bad in [
            serde_json::json!([{ "name": A, "branches": [[1]] }]),
            serde_json::json!([{ "filenames": ["/r/crates/x/src/a.rs"], "branches": [[1]] }]),
            serde_json::json!([{ "name": A, "filenames": ["/r/crates/x/src/a.rs"],
                                 "branches": [[1]] }]),
            serde_json::json!([{ "name": A, "filenames": ["/r/crates/x/src/a.rs"],
                                 "regions": [[1, 1, 1, 1, 1, 0, 0, 0]], "branches": [[1]] }]),
        ] {
            assert!(analyse(&export(bad), "/r").is_err());
        }
    }

    #[test]
    fn a_low_total_fails_even_without_generics() {
        let e = export(serde_json::json!([func(A, "/r/crates/x/src/a.rs", 1, 0)]));
        let insts = analyse(&e, "/r").expect("ok");
        assert!(!insts[0].generic);
        assert_eq!(insts[0].missed_lines, vec![4]);
        let (ok, report) = verdict(&insts, 95.0);
        assert!(!ok);
        assert!(report.contains("1 of 2 (50.0%)"), "{report}");
        assert!(!report.contains("below the threshold\n\n-"), "{report}");
        assert!(verdict(&insts, 50.0).0);
    }

    #[test]
    fn nothing_to_cover_passes() {
        let (ok, report) = verdict(&[], 95.0);
        assert!(ok);
        assert!(report.contains("0 of 0 (100.0%)"), "{report}");
        let empty = Instantiation {
            name: String::new(),
            file: String::new(),
            line: 1,
            covered: 0,
            total: 0,
            generic: true,
            missed_lines: vec![],
        };
        assert!((empty.percent() - 100.0).abs() < f64::EPSILON);
    }

    fn write(dir: &std::path::Path, name: &str, text: &str) -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).expect("write");
        p.to_string_lossy().into_owned()
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn run_reads_the_export_and_appends_the_summary() {
        let dir = std::env::temp_dir().join(format!("coverage-gate-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("crates/x/src")).expect("dirs");
        let root = std::fs::canonicalize(&dir).expect("root");
        let file = root
            .join("crates/x/src/a.rs")
            .to_string_lossy()
            .into_owned();
        let json = write(
            &dir,
            "cov.json",
            &export(serde_json::json!([func(A, &file, 1, 1)])).to_string(),
        );
        let summary = dir.join("summary.md").to_string_lossy().into_owned();
        let root_s = root.to_string_lossy().into_owned();
        let (ok, report) = run(&args(&[
            "--json",
            &json,
            "--root",
            &root_s,
            "--threshold",
            "90",
            "--summary",
            &summary,
        ]))
        .expect("run");
        assert!(ok, "{report}");
        assert_eq!(std::fs::read_to_string(&summary).expect("summary"), report);
        let bad = write(&dir, "bad.json", "not json");
        for (a, want) in [
            (args(&["--json"]), "needs a value"),
            (
                args(&["--threshold", "x", "--json", &json]),
                "needs a number",
            ),
            (args(&["--frobnicate", "1"]), "unknown argument"),
            (args(&[]), "--json is required"),
            (
                args(&["--json", "/nonexistent/cov.json"]),
                "/nonexistent/cov.json",
            ),
            (args(&["--json", &bad]), "bad.json"),
            (
                args(&["--json", &json, "--root", "/nonexistent/root"]),
                "/nonexistent/root",
            ),
            (
                args(&[
                    "--json",
                    &json,
                    "--root",
                    &root_s,
                    "--summary",
                    "/nonexistent/dir/s.md",
                ]),
                "/nonexistent/dir/s.md",
            ),
        ] {
            let err = run(&a).expect_err(want);
            assert!(err.contains(want), "{want}: {err}");
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
