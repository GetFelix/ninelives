//! `nl-vm-rules`, the firewall rules of a machine's VMs (vm-rules.md):
//!
//! ```text
//! nl-vm-rules load --dir PATH
//! nl-vm-rules serve --dir PATH
//! ```
//!
//! `load` runs once at boot with CAP_BPF and CAP_NET_ADMIN: it loads the
//! program and its maps and gives them names in the bpf file system at PATH.
//! `serve` has neither. It writes each card's rules into the map of ports, from
//! vm-placement's view and ipam's, and says on `plg.vm-rules.held` which output each
//! VM is held to. From its environment: `FELIXD_NODE_ID`, the machine's name as
//! vm-placement places on it, and Felix's settings as `nl_driver_host::felix`
//! reads them, with a token of its own.
//!
//! Exit 2 is a usage error, 1 a failure the init starts it again after.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod run;

/// A line for the init's log. Text from Felix may be in it, so what isn't
/// printable is escaped.
fn say(line: &str) {
    let mut out = String::from("nl-vm-rules: ");
    for c in line.chars() {
        match c {
            '\n' | ' '..='~' => out.push(c),
            c => out.extend(c.escape_default()),
        }
    }
    out.push('\n');
    let _ = std::io::stderr().write_all(out.as_bytes());
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run::main(&args)
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    say("runs on Linux only");
    ExitCode::from(1)
}
