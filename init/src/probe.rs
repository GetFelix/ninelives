//! `init probe`, built only into the test image's init (the `test-image`
//! feature; image.md, "Variants"). The test image's services run it to
//! give the qemu tests a service that behaves in one known way
//! (init.md, "Test plan"): one that exits at once with a given code, one
//! that never takes `SIGTERM`, and one that checks from inside a service
//! that the root is read-only and the data partition runs nothing (S3). A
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

pub(crate) const USAGE: &str = "init probe exit <0-255> | init probe deaf | init probe fs";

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
        _ => None,
    }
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
    }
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
    use std::process::{Command, Stdio};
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
    match Command::new(COPY).stdout(Stdio::null()).status() {
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            println!("init probe fs: running the copy fails with EACCES");
        }
        other => {
            println!("init probe fs: running the copy: {other:?}, not EACCES");
            code |= FS_DATA_EXEC;
        }
    }
    match Command::new(LOADER)
        .arg(COPY)
        .stdout(Stdio::null())
        .status()
    {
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
