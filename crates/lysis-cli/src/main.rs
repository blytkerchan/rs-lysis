use std::process::ExitCode;

fn main() -> ExitCode {
    let code = lysis_cli::run(
        std::env::args_os().collect(),
        &lysis_cli::settings::ProcessEnv,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    ExitCode::from(code)
}
