use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(totp_cli::cli::cli_main())
}
