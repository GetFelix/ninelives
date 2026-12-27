//! What the binary does when it is not PID 1. `init check <file>`, which CI
//! and the image build run on every image's config (init.md, "The
//! config"), and with the image's `/etc/passwd` and `/etc/group` after it
//! compares the config's users with the image's (`accounts`); `init
//! filters`, which the image build runs to compile every filter the image
//! loads (`filters.rs`); and `init firewall`, which prints the packet filter
//! a config makes, for review, or, as the firewall service in phase 0,
//! loads the one the image build compiled (firewall.md). `init host-clock`
//! is the time service where the host vouches for its RTC (`ptp`). The test image's
//! init also has `init probe` (`probe.rs`). Anything else is refused, so
//! the binary never mounts or reboots anything outside PID 1.

use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};

use crate::accounts;
use crate::config::{self, Config, Role};
use crate::filters;
use crate::firewall::{self, Scope};

const USAGE: &str = "init: runs only as PID 1; `init check <init.toml> [<passwd> <group>]` checks a config, \
and its users against the image's; \
`init filters <init.toml> <dir>` compiles the filters the image loads into dir; \
`init firewall print <init.toml> <scope>` prints a config's packet filter for a scope; \
`init host-clock` marks the clock synchronized and keeps it so; \
`init firewall load <dir> <scope>` loads the one `init filters` wrote \
(scope: first-boot|core|storage|worker|issuer)";

/// Exit status: 0 done, 1 the config is invalid, a batch file is not one
/// `init filters` wrote, or the kernel refused the ruleset, 2 usage or I/O
/// error.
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
        [cmd, path, passwd, group] if cmd == "check" => check_accounts(path, passwd, group),
        [cmd, path, dir] if cmd == "filters" => write_filters(path, dir),
        [cmd] if cmd == "host-clock" => host_clock(),
        [cmd, action, path, scope] if cmd == "firewall" => {
            let Some(scope) = parse_scope(scope) else {
                eprintln!("{USAGE}");
                return 2;
            };
            if action == "print" {
                let config = match read_config("init firewall", path) {
                    Ok(c) => c,
                    Err(status) => return status,
                };
                print!("{}", firewall::render(&firewall::compile(&config, scope)));
                0
            } else if action == "load" {
                load_batch(path, scope)
            } else {
                eprintln!("{USAGE}");
                2
            }
        }
        #[cfg(feature = "test-image")]
        [cmd, rest @ ..] if cmd == "probe" => probe(rest),
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

/// `init host-clock` (`ptp`): it ends only when the kernel refuses.
#[allow(clippy::print_stderr)]
fn host_clock() -> i32 {
    #[cfg(all(target_os = "linux", not(test)))]
    let why = crate::ptp::linux::keep_marked();
    #[cfg(not(all(target_os = "linux", not(test))))]
    let why = "runs only on Linux";
    eprintln!("init host-clock: {why}");
    1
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

/// `init filters`: checks the config, compiles every filter the image
/// loads, and writes each into `dir`, which must exist, refusing to
/// replace a file already there.
#[allow(clippy::print_stdout, clippy::print_stderr)]
fn write_filters(path: &OsString, dir: &OsString) -> i32 {
    let config = match read_config("init filters", path) {
        Ok(c) => c,
        Err(status) => return status,
    };
    let Some(files) = filters::compile(&config) else {
        eprintln!("init filters: a filter did not compile");
        return 1;
    };
    let dir = std::path::Path::new(dir);
    for (name, bytes) in &files {
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(name))
            .and_then(|mut f| f.write_all(bytes));
        if let Err(e) = written {
            eprintln!("init filters: {}: {e}", dir.join(name).display());
            return 2;
        }
    }
    println!(
        "init filters: {}: wrote {} files to {}",
        path.to_string_lossy(),
        files.len(),
        dir.display()
    );
    0
}

/// `init firewall load`: the scope's batch from `dir`, checked
/// (`firewall::read_batch`), then sent.
#[allow(clippy::print_stderr)]
fn load_batch(dir: &OsString, scope: Scope) -> i32 {
    let path = std::path::Path::new(dir).join(filters::firewall_file(scope));
    let bytes = match read_capped(&path.clone().into_os_string(), firewall::MAX_BATCH) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("init firewall: {}: {e}", path.display());
            return 2;
        }
    };
    let Some(batch) = firewall::read_batch(&bytes) else {
        eprintln!(
            "init firewall: {}: not a batch `init filters` wrote",
            path.display()
        );
        return 1;
    };
    load(&batch)
}

#[cfg(target_os = "linux")]
#[allow(clippy::print_stdout, clippy::print_stderr)]
fn load(batch: &firewall::Batch) -> i32 {
    match firewall::linux::load(batch) {
        Ok(()) => {
            println!(
                "init firewall: loaded table inet {}, {} messages",
                firewall::TABLE,
                batch.acked.len()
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
fn load(_: &firewall::Batch) -> i32 {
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
        "issuer" => Scope::Role(Role::Issuer),
        _ => return None,
    })
}

/// `init check` with the image's `/etc/passwd` and `/etc/group`: the
/// config's own checks, then its users against the files'. Every problem
/// is printed, the files' as well as the config's.
#[allow(clippy::print_stdout, clippy::print_stderr)]
fn check_accounts(path: &OsString, passwd: &OsString, group: &OsString) -> i32 {
    let config = read_config("init check", path);
    let read = |file: &OsString| {
        read_capped(file, accounts::MAX_BYTES).map_err(|e| {
            eprintln!("init check: {}: {e}", file.to_string_lossy());
            2
        })
    };
    let (passwd, group) = match (read(passwd), read(group)) {
        (Ok(p), Ok(g)) => (p, g),
        (Err(status), _) | (_, Err(status)) => return status,
    };
    let parsed = accounts::parse(&passwd, &group);
    let problems = match (&config, &parsed) {
        (Ok(c), Ok(a)) => accounts::compare(c, a).0,
        (_, Err(p)) => p.0.clone(),
        (Err(_), Ok(_)) => Vec::new(),
    };
    for line in &problems {
        eprintln!("init check: {line}");
    }
    match config {
        Err(status) => status,
        Ok(_) if !problems.is_empty() => 1,
        Ok(c) => {
            let users = parsed.map(|a| a.users.len()).unwrap_or_default();
            println!(
                "init check: {}: ok, {} services, {} mounts, {users} users",
                path.to_string_lossy(),
                c.services.len(),
                c.mounts.len()
            );
            0
        }
    }
}

/// Reads and checks a config, printing every problem. Err is the exit
/// status.
#[allow(clippy::print_stderr)]
fn read_config(who: &str, path: &OsString) -> Result<Config, i32> {
    let bytes = read_capped(path, config::MAX_BYTES).map_err(|e| {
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
fn read_capped(path: &OsString, cap: usize) -> std::io::Result<Vec<u8>> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    file.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}
