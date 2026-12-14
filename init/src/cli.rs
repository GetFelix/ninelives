//! What the binary does when it is not PID 1. `init check <file>`, which CI
//! and the image build run on every image's config (init.md, "The
//! config"), and `init firewall`, which prints the packet filter a config
//! makes or, as the firewall service in phase 0, loads it (firewall.md).
//! The test image's init also has `init probe` (`probe.rs`). Anything else
//! is refused, so the binary never mounts or reboots anything outside PID 1.

use std::ffi::OsString;
use std::fs::File;
use std::io::Read;

use crate::config::{self, Config, Role};
use crate::firewall::{self, Scope};

const USAGE: &str = "init: runs only as PID 1; `init check <init.toml>` checks a config; \
`init firewall print|load <init.toml> first-boot|core|storage|worker` prints or loads its packet filter";

/// Exit status: 0 done, 1 the config is invalid or the kernel refused the
/// ruleset, 2 usage or I/O error.
#[allow(clippy::print_stdout, clippy::print_stderr)]
pub(crate) fn run(args: impl IntoIterator<Item = OsString>) -> i32 {
    let args: Vec<OsString> = args.into_iter().collect();
    match args.as_slice() {
        [cmd, path] if cmd == "check" => match read_config("init check", path) {
            Ok(c) => {
                println!(
                    "init check: {}: ok, {} services, {} mounts",
                    path.to_string_lossy(),
                    c.services.len(),
                    c.mounts.len()
                );
                0
            }
            Err(status) => status,
        },
        [cmd, action, path, scope] if cmd == "firewall" => {
            let Some(scope) = parse_scope(scope) else {
                eprintln!("{USAGE}");
                return 2;
            };
            let print = if action == "print" {
                true
            } else if action == "load" {
                false
            } else {
                eprintln!("{USAGE}");
                return 2;
            };
            let config = match read_config("init firewall", path) {
                Ok(c) => c,
                Err(status) => return status,
            };
            let ruleset = firewall::compile(&config, scope);
            if print {
                print!("{}", firewall::render(&ruleset));
                return 0;
            }
            load(&ruleset)
        }
        #[cfg(feature = "test-image")]
        [cmd, rest @ ..] if cmd == "probe" => probe(rest),
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

/// `init probe`, in the test image's init only (`probe.rs`).
#[cfg(feature = "test-image")]
#[allow(clippy::print_stderr)]
fn probe(args: &[OsString]) -> i32 {
    let Some(probe) = crate::probe::parse(args) else {
        eprintln!("{}", crate::probe::USAGE);
        return 2;
    };
    #[cfg(all(target_os = "linux", not(test)))]
    {
        crate::probe::run(probe)
    }
    #[cfg(not(all(target_os = "linux", not(test))))]
    {
        let _ = probe;
        eprintln!("init probe: runs only on Linux");
        2
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::print_stdout, clippy::print_stderr)]
fn load(ruleset: &firewall::Ruleset) -> i32 {
    match firewall::linux::load(ruleset) {
        Ok(()) => {
            println!(
                "init firewall: loaded table inet {}, {} input and {} output rules",
                firewall::TABLE,
                ruleset.input.len(),
                ruleset.output.len()
            );
            0
        }
        Err(errno) => {
            eprintln!(
                "init firewall: not loaded: {}",
                std::io::Error::from_raw_os_error(errno)
            );
            1
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::print_stderr)]
fn load(_: &firewall::Ruleset) -> i32 {
    eprintln!("init firewall: loading needs Linux");
    2
}

/// The scope PID 1 passes the firewall service: `first-boot` until the
/// join has written the role, then the role it read and checked.
fn parse_scope(s: &OsString) -> Option<Scope> {
    Some(match s.to_str()? {
        "first-boot" => Scope::FirstBoot,
        "core" => Scope::Role(Role::Core),
        "storage" => Scope::Role(Role::Storage),
        "worker" => Scope::Role(Role::Worker),
        _ => return None,
    })
}

/// Reads and checks a config, printing every problem. Err is the exit
/// status.
#[allow(clippy::print_stderr)]
fn read_config(who: &str, path: &OsString) -> Result<Config, i32> {
    let bytes = read_capped(path).map_err(|e| {
        eprintln!("{who}: {}: {e}", path.to_string_lossy());
        2
    })?;
    config::load(&bytes).map_err(|problems| {
        for line in &problems.0 {
            eprintln!("{who}: {line}");
        }
        1
    })
}

/// Reads a regular file, at most one byte past the cap, so an oversized
/// file is reported rather than read whole. A FIFO or device is refused
/// before it is opened, so the open cannot block; this runs in CI, not on a
/// machine, so the check and the open need not be atomic.
fn read_capped(path: &OsString) -> std::io::Result<Vec<u8>> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    let limit = u64::try_from(config::MAX_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}
