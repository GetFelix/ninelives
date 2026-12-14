//! `init probe`, built only into the test image's init (the `test-image`
//! feature; image.md, "Variants"). The test image's services run it to
//! give the qemu tests a service that behaves in one known way
//! (init.md, "Test plan"): one that exits at once with a given code, one
//! that never takes `SIGTERM`, one that checks from inside a service that
//! the root is read-only and the data partition runs nothing (S3), and one
//! that checks what a service is left with after its `execve` (#68). A
//! production init has no `probe` and
//! answers it with the usage line, as it does any other unknown command;
//! the image check holds each variant to that.
//!
//! The probe is a service like any other, so it starts with what its
//! launcher left it and asks for nothing.

/// What the probe was asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// Exit at once with this status, 0 to 255.
    Exit(u8),
    /// Block every signal that can be blocked, so `SIGTERM` stays pending
    /// and only `SIGKILL` ends it, then sleep until killed.
    Deaf,
    /// Check S3 from inside a service whose working directory is its state
    /// directory on the data partition: a file cannot be made on the root
    /// (`EROFS`), and a copy of an executable there neither runs (`EACCES`
    /// from `execve`) nor loads through the dynamic loader. Exits 0 when all
    /// three hold, otherwise with one bit set for each that does not:
    /// [`FS_ROOT_WRITABLE`], [`FS_DATA_EXEC`], [`FS_DATA_LOADER`].
    Fs,
    /// Check the no-root rule (#68) from inside a service with no ambient
    /// capabilities, after its `execve`, as the kernel shows it: every uid
    /// and gid the given one, no supplementary groups, every capability set
    /// empty, `no_new_privs` and a seccomp filter, the service securebits
    /// set and locked, PID 1 invisible in `/proc`, and `setuid(0)` refused.
    /// Exits 0 when all hold, otherwise with a bit for each part that does
    /// not ([`CREDS_IDS`] to [`CREDS_UNREADABLE`]).
    Creds { uid: u32, gid: u32 },
}

/// `init probe fs`: a file could be made on the root, or the error was not `EROFS`.
pub(crate) const FS_ROOT_WRITABLE: i32 = 1;
/// `init probe fs`: `execve` of the copy did not fail with `EACCES`.
pub(crate) const FS_DATA_EXEC: i32 = 2;
/// `init probe fs`: the dynamic loader ran the copy.
pub(crate) const FS_DATA_LOADER: i32 = 4;
/// `init probe fs`: the copy could not be made, so nothing was checked on
/// the data partition.
pub(crate) const FS_NO_COPY: i32 = 8;

/// `init probe creds`: an id is not the service's, or it has groups.
pub(crate) const CREDS_IDS: i32 = 1;
/// `init probe creds`: a capability set is not empty.
pub(crate) const CREDS_CAPABILITIES: i32 = 2;
/// `init probe creds`: `no_new_privs` is off or there is no seccomp filter.
pub(crate) const CREDS_NO_NEW_PRIVS: i32 = 4;
/// `init probe creds`: the securebits are not the launcher's.
pub(crate) const CREDS_SECUREBITS: i32 = 8;
/// `init probe creds`: `/proc/1` is visible.
pub(crate) const CREDS_SEES_PID1: i32 = 16;
/// `init probe creds`: `setuid(0)` was not refused with `EPERM`.
pub(crate) const CREDS_SETUID: i32 = 32;
/// `init probe creds`: `/proc/self/status` could not be read.
pub(crate) const CREDS_UNREADABLE: i32 = 64;

pub(crate) const USAGE: &str =
    "init probe exit <0-255> | init probe deaf | init probe fs | init probe creds <uid> <gid>";

/// The probe the arguments after `probe` ask for, or None for anything
/// else, which is a usage error.
pub(crate) fn parse(args: &[std::ffi::OsString]) -> Option<Probe> {
    match args {
        [what, code] if what == "exit" => {
            let code = code.to_str()?;
            // Digits only: no sign, no space, no leading `+`.
            if code.is_empty() || !code.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            code.parse().ok().map(Probe::Exit)
        }
        [what] if what == "deaf" => Some(Probe::Deaf),
        [what] if what == "fs" => Some(Probe::Fs),
        [what, uid, gid] if what == "creds" => Some(Probe::Creds {
            uid: id(uid)?,
            gid: id(gid)?,
        }),
        _ => None,
    }
}

/// A uid or gid for `creds`: digits only, and never 0.
fn id(arg: &std::ffi::OsString) -> Option<u32> {
    let s = arg.to_str()?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|&n| n != 0)
}

/// What `/proc/self/status` says is wrong for a service that should run as
/// `uid` and `gid` with no capabilities, as [`CREDS_IDS`],
/// [`CREDS_CAPABILITIES`] and [`CREDS_NO_NEW_PRIVS`] bits. A field that is
/// missing counts as wrong.
pub(crate) fn status_problems(status: &str, uid: u32, gid: u32) -> i32 {
    let field = |key: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
            .map(str::trim)
    };
    let all_are = |key: &str, want: u32| {
        field(key).is_some_and(|v| {
            let ids: Vec<&str> = v.split_whitespace().collect();
            ids.len() == 4 && ids.iter().all(|i| i.parse() == Ok(want))
        })
    };
    let mut code = 0;
    if !all_are("Uid", uid) || !all_are("Gid", gid) || field("Groups") != Some("") {
        code |= CREDS_IDS;
    }
    let sets = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];
    let empty = |v: &str| !v.is_empty() && v.bytes().all(|b| b == b'0');
    if !sets.iter().all(|k| field(k).is_some_and(empty)) {
        code |= CREDS_CAPABILITIES;
    }
    if field("NoNewPrivs") != Some("1") || field("Seccomp") != Some("2") {
        code |= CREDS_NO_NEW_PRIVS;
    }
    code
}

/// Runs the probe and returns the exit status, or never returns for
/// `deaf` unless blocking the signals fails (status 1).
#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout, clippy::print_stderr)]
pub(crate) fn run(probe: Probe) -> i32 {
    match probe {
        Probe::Exit(code) => {
            println!("init probe: exiting with {code}");
            i32::from(code)
        }
        Probe::Deaf => {
            if let Err(e) = crate::sys::block_all_signals() {
                eprintln!("init probe: cannot block signals: {e}");
                return 1;
            }
            println!("init probe: every signal blocked, waiting for SIGKILL");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        Probe::Fs => fs(),
        Probe::Creds { uid, gid } => creds(uid, gid),
    }
}

#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
fn creds(uid: u32, gid: u32) -> i32 {
    let mut code = match std::fs::read_to_string("/proc/self/status") {
        Ok(status) => status_problems(&status, uid, gid),
        Err(e) => {
            println!("init probe creds: reading /proc/self/status: {e}");
            CREDS_UNREADABLE
        }
    };
    match rustix::thread::capabilities_secure_bits() {
        Ok(bits) if bits.bits() == crate::launcher::SECUREBITS => {}
        other => {
            println!("init probe creds: securebits {other:?}");
            code |= CREDS_SECUREBITS;
        }
    }
    // hidepid=invisible: another user's process has no entry at all.
    if std::fs::metadata("/proc/1").is_ok() {
        println!("init probe creds: /proc/1 is visible");
        code |= CREDS_SEES_PID1;
    }
    // SAFETY of the outcome: if this ever succeeded the probe would be
    // root, so it reports and exits at once.
    match rustix::thread::set_thread_uid(rustix::process::Uid::ROOT) {
        Err(rustix::io::Errno::PERM) => {}
        other => {
            println!("init probe creds: setuid(0): {other:?}");
            code |= CREDS_SETUID;
        }
    }
    println!("init probe creds: problems {code}");
    code
}

/// A file the probe tries to make on the root. Its directory is in the
/// service's Landlock write list, so only the read-only mount refuses it.
#[cfg(all(target_os = "linux", not(test)))]
const ROOT_FILE: &str = "/usr/lib/ninelives/probe-fs";
/// The shared C library, which is also a program: run, it prints its
/// version and exits 0, directly or through the loader.
#[cfg(all(target_os = "linux", not(test), target_arch = "x86_64"))]
const LIBC: &str = "/usr/lib/x86_64-linux-gnu/libc.so.6";
#[cfg(all(target_os = "linux", not(test), target_arch = "x86_64"))]
const LOADER: &str = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
#[cfg(all(target_os = "linux", not(test), target_arch = "aarch64"))]
const LIBC: &str = "/usr/lib/aarch64-linux-gnu/libc.so.6";
#[cfg(all(target_os = "linux", not(test), target_arch = "aarch64"))]
const LOADER: &str = "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1";
/// The copy, in the working directory: the state directory.
#[cfg(all(target_os = "linux", not(test)))]
const COPY: &str = "./probe-libc.so.6";

#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
fn fs() -> i32 {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    let mut code = 0;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(ROOT_FILE)
    {
        Err(e) if e.raw_os_error() == Some(libc::EROFS) => {
            println!("init probe fs: making {ROOT_FILE} fails with EROFS");
        }
        other => {
            println!("init probe fs: making {ROOT_FILE}: {other:?}, not EROFS");
            code |= FS_ROOT_WRITABLE;
        }
    }
    let copied = std::fs::copy(LIBC, COPY)
        .and_then(|_| std::fs::set_permissions(COPY, std::fs::Permissions::from_mode(0o755)));
    if let Err(e) = copied {
        println!("init probe fs: copying {LIBC} to the state directory: {e}");
        return code | FS_NO_COPY;
    }
    // Both children inherit the service's fds and open nothing before their
    // execve: the service's Landlock rules leave out `/dev/null`, so
    // `Stdio::null()` would fail with an EACCES of its own, one that the
    // check below would take for the data partition's.
    match Command::new(COPY).status() {
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            println!("init probe fs: running the copy fails with EACCES");
        }
        other => {
            println!("init probe fs: running the copy: {other:?}, not EACCES");
            code |= FS_DATA_EXEC;
        }
    }
    match Command::new(LOADER).arg(COPY).status() {
        Ok(s) if !s.success() => println!("init probe fs: the loader cannot run the copy: {s}"),
        other => {
            println!("init probe fs: the loader on the copy: {other:?}");
            code |= FS_DATA_LOADER;
        }
    }
    if let Err(e) = std::fs::remove_file(COPY) {
        println!("init probe fs: removing the copy: {e}");
    }
    code
}

#[cfg(test)]
mod tests;
