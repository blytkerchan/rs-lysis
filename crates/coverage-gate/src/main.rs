//! `coverage-gate --json cov.json [--root DIR] [--threshold 95] [--summary FILE]`
//!
//! Reads the export of `cargo llvm-cov --branch --json`, prints a Markdown
//! report (and appends it to `--summary`, such as `$GITHUB_STEP_SUMMARY`), and
//! exits with 1 when branch coverage per instantiation is below the threshold,
//! or with 2 on bad arguments or input.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match coverage_gate::run(&args) {
        Ok((ok, report)) => {
            print!("{report}");
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("coverage-gate: {e}");
            ExitCode::from(2)
        }
    }
}
