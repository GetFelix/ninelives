//! `nl-trust`: signed, single-purpose trust updater binary
//! (`docs/components/trust-updater.md`, #107).
#![deny(unsafe_code)]

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use nl_trust::cli::{EXIT_USAGE, parse_args, run};
    use std::io::{self, Write};

    match parse_args(std::env::args().skip(1)) {
        Ok(cmd) => run(cmd),
        Err(err) => {
            let _ = writeln!(io::stderr().lock(), "nl-trust: {err}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    ExitCode::from(1)
}
