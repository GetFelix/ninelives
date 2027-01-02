//! `nl-update`: A/B root partition updater and S22 update verifier binary
//! (#8, #66).
#![deny(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

use nl_update::cli::{EXIT_USAGE, parse_args, run};

fn main() -> ExitCode {
    match parse_args(std::env::args().skip(1)) {
        Ok(cmd) => run(cmd),
        Err(err) => {
            let _ = writeln!(io::stderr().lock(), "nl-update: {err}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}
