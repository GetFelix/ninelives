//! The sysctl writer ([`super::Probe::Sysctl`]). The rules for each file
//! are in the parent module, where they are unit tested; this part walks
//! `/proc/sys` and opens.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, open};
use rustix::io::Errno;

use super::{
    NET_ADMIN, Opened, SYSCTL_CAPABILITY, SYSCTL_NO_NET, SYSCTL_UNREADABLE, effective,
    sysctl_problem,
};

const ROOT: &str = "/proc/sys";
/// Deeper than any sysctl (`net/ipv6/conf/<interface>/<name>` is the
/// deepest), so a walk that goes past it has met something it should not.
const DEPTH: usize = 8;
/// How many offending paths are printed.
const SHOWN: usize = 20;

#[derive(Default)]
struct Tally {
    files: u32,
    read_only: u32,
    denied: u32,
    /// Network sysctls the owner may write that failed with `EROFS`.
    net_read_only: u32,
    code: i32,
    bad: Vec<String>,
}

#[allow(clippy::print_stdout)]
pub(super) fn run() -> i32 {
    let mut t = Tally::default();
    match std::fs::read_to_string("/proc/self/status") {
        Ok(status) => {
            let eff = effective(&status);
            if eff != Some(NET_ADMIN) {
                println!("init probe sysctl: CapEff {eff:x?}, not CAP_NET_ADMIN alone");
                t.code |= SYSCTL_CAPABILITY;
            }
        }
        Err(e) => {
            println!("init probe sysctl: reading /proc/self/status: {e}");
            t.code |= SYSCTL_UNREADABLE;
        }
    }
    walk(Path::new(ROOT), 0, &mut t);
    if t.net_read_only == 0 {
        t.code |= SYSCTL_NO_NET;
    }
    println!(
        "init probe sysctl: {} files, {} EROFS ({} network sysctls the owner may write), \
         {} EACCES, problems {}",
        t.files, t.read_only, t.net_read_only, t.denied, t.code
    );
    for line in &t.bad {
        println!("init probe sysctl: {line}");
    }
    t.code
}

fn walk(dir: &Path, depth: usize, t: &mut Tally) {
    if depth > DEPTH {
        t.code |= SYSCTL_UNREADABLE;
        note(t, format!("{} is deeper than {DEPTH}", dir.display()));
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            t.code |= SYSCTL_UNREADABLE;
            note(t, format!("listing {}: {e}", dir.display()));
            return;
        }
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => paths.push(entry.path()),
            Err(e) => {
                t.code |= SYSCTL_UNREADABLE;
                note(t, format!("listing {}: {e}", dir.display()));
            }
        }
    }
    paths.sort();
    for path in paths {
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) => {
                t.code |= SYSCTL_UNREADABLE;
                note(t, format!("{}: {e}", path.display()));
                continue;
            }
        };
        if meta.is_dir() {
            walk(&path, depth.saturating_add(1), t);
        } else if meta.is_file() {
            try_open(&path, meta.mode(), t);
        }
    }
}

/// Opens `path` for writing and closes it at once if that works: nothing
/// is ever written, so a writable `/proc/sys` changes nothing either.
fn try_open(path: &Path, mode: u32, t: &mut Tally) {
    t.files = t.files.saturating_add(1);
    let flags =
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let opened = match open(path, flags, Mode::empty()) {
        Ok(fd) => {
            drop(fd);
            Opened::Yes
        }
        Err(Errno::ROFS) => Opened::ReadOnly,
        Err(Errno::ACCESS) => Opened::Denied,
        Err(e) => Opened::Other(e.raw_os_error()),
    };
    let net = path.starts_with("/proc/sys/net");
    let owner_write = mode & 0o200 != 0;
    match opened {
        Opened::ReadOnly => {
            t.read_only = t.read_only.saturating_add(1);
            if net && owner_write {
                t.net_read_only = t.net_read_only.saturating_add(1);
            }
        }
        Opened::Denied => t.denied = t.denied.saturating_add(1),
        Opened::Yes | Opened::Other(_) => {}
    }
    let problem = sysctl_problem(net, owner_write, opened);
    if problem != 0 {
        t.code |= problem;
        note(t, format!("{} (mode {mode:o}): {opened:?}", path.display()));
    }
}

fn note(t: &mut Tally, line: String) {
    if t.bad.len() < SHOWN {
        t.bad.push(line);
    }
}
