//! `nl-disk-relay`: holds each VM's connection to its disk of two copies
//! across restarts of nl-storage-replicated ([`nl_storage_replicated_driver::front`]).
//!
//! ```text
//! nl-disk-relay --vm-driver UID [--attach SOCKET] [--disks DIR] [--service SOCKET]
//! ```
//!
//! Exit 2 is a usage error, 1 a failure the init restarts it after.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use nl_storage_replicated_driver::{disks, front};

const USAGE: &str =
    "usage: nl-disk-relay --vm-driver UID [--attach SOCKET] [--disks DIR] [--service SOCKET]";

fn say(line: &str) {
    let _ = writeln!(std::io::stderr(), "nl-disk-relay: {line}");
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .init();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (mut vm_driver, mut attach, mut dir, mut service) = (None, None, None, None);
    let mut it = argv.iter();
    while let Some(flag) = it.next() {
        let Some(value) = it.next() else {
            say(USAGE);
            return ExitCode::from(2);
        };
        let slot = match flag.as_str() {
            "--vm-driver" => &mut vm_driver,
            "--attach" => &mut attach,
            "--disks" => &mut dir,
            "--service" => &mut service,
            _ => {
                say(USAGE);
                return ExitCode::from(2);
            }
        };
        if slot.replace(value.clone()).is_some() {
            say(&format!("{flag} given twice"));
            return ExitCode::from(2);
        }
    }
    let Some(vm_driver) = vm_driver.and_then(|u| u.parse::<u32>().ok()) else {
        say(USAGE);
        return ExitCode::from(2);
    };
    let absolute = |v: Option<String>, default: &str| {
        let p = PathBuf::from(v.unwrap_or_else(|| default.to_owned()));
        p.is_absolute().then_some(p)
    };
    let (Some(attach), Some(dir), Some(service)) = (
        absolute(attach, front::ATTACH),
        absolute(dir, front::DISKS),
        absolute(service, disks::ATTACH),
    ) else {
        say("--attach, --disks and --service are absolute paths");
        return ExitCode::from(2);
    };
    // Our own uid, which nl-storage-replicated is told connects.
    let uid = match std::fs::metadata("/proc/self") {
        Ok(m) => m.uid(),
        Err(e) => {
            say(&format!("/proc/self: {e}"));
            return ExitCode::FAILURE;
        }
    };
    let listener = match disks::listen(&attach) {
        Ok(l) => l,
        Err(e) => {
            say(&format!("{}: {e}", attach.display()));
            return ExitCode::FAILURE;
        }
    };
    let front = Arc::new(front::Front::new(service, dir, uid));
    match front::serve(&listener, vm_driver, &front) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            say(&format!("the VM driver's socket: {e}"));
            ExitCode::FAILURE
        }
    }
}
