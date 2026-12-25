//! `nl-library check MANIFEST…` says everything wrong with each manifest and
//! exits with 1 if anything is. `nl-library show MANIFEST` prints the entry as
//! clients read it, offered since 1970.

#![deny(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;

use nl_library::view::{State, json};

const USAGE: &str = "usage: nl-library check MANIFEST... | nl-library show MANIFEST";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["check", files @ ..] if !files.is_empty() => {
            let good = files.iter().filter(|file| check(file)).count();
            if good == files.len() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        ["show", file] => match read(file) {
            Some(entry) => {
                let shown = json(&entry, &State::Offered, "1970-01-01T00:00:00Z");
                out(&format!("{shown:#}"));
                ExitCode::SUCCESS
            }
            None => ExitCode::FAILURE,
        },
        _ => {
            err(USAGE);
            ExitCode::from(2)
        }
    }
}

fn check(file: &str) -> bool {
    match read(file) {
        Some(entry) => {
            out(&format!("{file}: {} {} is fine", entry.id, entry.version));
            true
        }
        None => false,
    }
}

/// The entry in `file`, or `None` once what is wrong has been said.
fn read(file: &str) -> Option<nl_library::Entry> {
    let bytes = match std::fs::read(file) {
        Ok(bytes) => bytes,
        Err(e) => {
            err(&format!("{file}: {e}"));
            return None;
        }
    };
    match nl_library::read(&bytes) {
        Ok(entry) => Some(entry),
        Err(problems) => {
            for problem in problems {
                err(&format!("{file}: {problem}"));
            }
            None
        }
    }
}

/// A closed pipe is not worth a word.
fn out(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

fn err(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}
