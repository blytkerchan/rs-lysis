//! The preflate prep plugin: it answers a Lysis host on its standard input
//! and output.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
// It runs in a child process, so its own profile can't be counted; the
// library it calls is tested in-process.
#![cfg_attr(coverage_nightly, coverage(off))]

use std::process::ExitCode;

use lysis_plugin::serve::serve;
use lysis_preflate::Preflate;

fn main() -> ExitCode {
    // A panic inside preflate is caught and becomes a refusal; the default
    // hook would still print where it happened, a path on the machine that
    // built preflate, into what the host reports.
    std::panic::set_hook(Box::new(|_| eprintln!("lysis-preflate: an internal error")));
    let mut i = std::io::stdin().lock();
    let mut o = std::io::stdout().lock();
    match serve(&mut i, &mut o, &mut Preflate) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lysis-preflate: {e}");
            ExitCode::FAILURE
        }
    }
}
