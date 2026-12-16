//! `init probe env`: I11 from inside a service. Its environment holds
//! exactly the names and values its config gives, and it inherits no fd
//! but 0, 1 and 2: `/dev/null` on fd 0 and its output pipe on fds 1 and 2.

use std::ffi::OsString;

/// `init probe env`: a variable its config does not give, or one given twice.
pub(crate) const ENV_EXTRA: i32 = 1;
/// `init probe env`: a variable its config gives is missing or has another value.
pub(crate) const ENV_WRONG: i32 = 2;
/// `init probe env`: an fd above 2 is open.
pub(crate) const ENV_FD_EXTRA: i32 = 4;
/// `init probe env`: fd 0 is not `/dev/null`.
pub(crate) const ENV_FD_STDIN: i32 = 8;
/// `init probe env`: fds 1 and 2 are not one pipe.
pub(crate) const ENV_FD_STDIO: i32 = 16;
/// `init probe env`: `/proc/self/fd` could not be read.
pub(crate) const ENV_UNREADABLE: i32 = 32;

/// `S_IFMT`, `S_IFCHR` and `S_IFIFO` from `st_mode`.
const S_IFMT: u32 = 0o170_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFIFO: u32 = 0o010_000;
/// `/dev/null`'s device number, 1:3, as `st_rdev` holds it.
const DEV_NULL: u64 = (1 << 8) | 3;

/// One open fd and what `stat` says of it, all zero but `num` where
/// `stat` failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fd {
    pub(crate) num: u32,
    pub(crate) mode: u32,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) rdev: u64,
}

/// The `NAME=VALUE` arguments after `env`: each name non-empty, without
/// `=` and given once. None for anything else, a usage error.
pub(crate) fn parse(args: &[OsString]) -> Option<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(args.len());
    for arg in args {
        let (name, value) = arg.to_str()?.split_once('=')?;
        if name.is_empty() || out.iter().any(|(n, _)| n == name) {
            return None;
        }
        out.push((name.to_owned(), value.to_owned()));
    }
    Some(out)
}

/// The [`ENV_EXTRA`] and [`ENV_WRONG`] bits for an environment against the
/// pairs its config gives.
pub(crate) fn env_problems(actual: &[(OsString, OsString)], expected: &[(String, String)]) -> i32 {
    let mut code = 0;
    for (i, (name, _)) in actual.iter().enumerate() {
        let known = expected.iter().any(|(n, _)| name.as_os_str() == n.as_str());
        let twice = actual.iter().take(i).any(|(n, _)| n == name);
        if !known || twice {
            code |= ENV_EXTRA;
        }
    }
    for (name, value) in expected {
        let found = actual
            .iter()
            .find(|(n, _)| n.as_os_str() == name.as_str())
            .map(|(_, v)| v);
        if found.is_none_or(|v| v.as_os_str() != value.as_str()) {
            code |= ENV_WRONG;
        }
    }
    code
}

/// The [`ENV_FD_EXTRA`], [`ENV_FD_STDIN`] and [`ENV_FD_STDIO`] bits for the
/// open fds.
pub(crate) fn fd_problems(fds: &[Fd]) -> i32 {
    let fd = |n: u32| fds.iter().find(|f| f.num == n);
    let mut code = 0;
    if fds.iter().any(|f| f.num > 2) {
        code |= ENV_FD_EXTRA;
    }
    if !fd(0).is_some_and(|f| f.mode & S_IFMT == S_IFCHR && f.rdev == DEV_NULL) {
        code |= ENV_FD_STDIN;
    }
    let fifo = |f: &&Fd| f.mode & S_IFMT == S_IFIFO;
    match (fd(1).filter(fifo), fd(2).filter(fifo)) {
        (Some(a), Some(b)) if (a.dev, a.ino) == (b.dev, b.ino) => {}
        _ => code |= ENV_FD_STDIO,
    }
    code
}

/// Reads its own environment and fds and returns the exit status.
#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
pub(crate) fn run(expected: &[(String, String)]) -> i32 {
    let actual: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    for (name, _) in &actual {
        println!("init probe env: {}", name.to_string_lossy());
    }
    let mut code = env_problems(&actual, expected);
    match open_fds() {
        Ok(fds) => {
            for f in &fds {
                println!(
                    "init probe env: fd {} mode {:o} rdev {:x}",
                    f.num, f.mode, f.rdev
                );
            }
            code |= fd_problems(&fds);
        }
        Err(e) => {
            println!("init probe env: reading /proc/self/fd: {e}");
            code |= ENV_UNREADABLE;
        }
    }
    println!("init probe env: problems {code}");
    code
}

/// Its open fds from `/proc/self/fd`. Listing the directory takes an fd of
/// its own, closed again before each entry is looked at, so that one is
/// the entry whose link is gone. A `stat` that fails otherwise still counts
/// the fd as open.
#[cfg(all(target_os = "linux", not(test)))]
fn open_fds() -> std::io::Result<Vec<Fd>> {
    use std::os::unix::fs::MetadataExt;
    let mut nums = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fd")? {
        if let Some(n) = entry?.file_name().to_str().and_then(|s| s.parse().ok()) {
            nums.push(n);
        }
    }
    let mut fds = Vec::with_capacity(nums.len());
    for num in nums {
        match std::fs::metadata(format!("/proc/self/fd/{num}")) {
            Ok(m) => fds.push(Fd {
                num,
                mode: m.mode(),
                dev: m.dev(),
                ino: m.ino(),
                rdev: m.rdev(),
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => fds.push(Fd {
                num,
                ..Fd::default()
            }),
        }
    }
    Ok(fds)
}

#[cfg(test)]
mod tests;
