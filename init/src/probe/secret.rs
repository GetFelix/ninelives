//! `init probe secret`: a known credential, planted where the join would
//! write it, reaches its own service and nothing else (init.md, I13, S8 and
//! "Test plan"; threat model T17 and T23). The test init's fault hook
//! (`fault`) writes [`crate::fault::CREDENTIAL_VALUE`] into the probe's
//! credential directory at boot step 5, root's with mode 0640 and the
//! service's group, as the join would on a first boot. From inside the
//! service the probe finds that its credential is there as planted, that
//! it can read it through its group and change nothing in that directory,
//! and that every other service's credential directory is closed to it.
//! It never prints the value, so `boot_image.py`'s search of the console
//! for it holds the probe to the same rule as the init.
//!
//! Its Landlock read list is the whole credentials directory, wider than
//! any real service's: so what keeps it out of another service's directory
//! here is the owner and mode alone (S8), which have to hold without
//! Landlock.

use crate::fault::{CREDENTIAL_DIR, CREDENTIAL_MODE, CREDENTIAL_NAME, CREDENTIAL_VALUE};

/// The data partition's mount point in every image (`machine.data_mount`).
pub(crate) const DATA: &str = "/var/lib/ninelives";

/// `init probe secret`: its credential is missing, not a regular file, or
/// not root's with its group and mode 0640.
pub(crate) const SECRET_MISSING: i32 = 1;
/// `init probe secret`: its credential does not hold the planted value.
pub(crate) const SECRET_WRONG: i32 = 2;
/// `init probe secret`: it could open its credential for writing or make a
/// file in its credential directory.
pub(crate) const SECRET_WRITABLE: i32 = 4;
/// `init probe secret`: another service's credential directory opened.
pub(crate) const SECRET_OTHERS: i32 = 8;
/// `init probe secret`: it found no other service's credential directory,
/// so that part checked nothing.
pub(crate) const SECRET_NONE: i32 = 16;
/// `init probe secret`: the credentials directory could not be listed.
pub(crate) const SECRET_UNREADABLE: i32 = 32;

/// The most of its credential it reads: more than the planted value, so a
/// longer file shows as wrong rather than as a match on its first bytes.
pub(crate) const READ_MAX: usize = 4096;

/// Its credential directory's name under `$DATA/credentials`.
pub(crate) fn own_dir() -> &'static str {
    CREDENTIAL_DIR
        .strip_prefix("credentials/")
        .unwrap_or(CREDENTIAL_DIR)
}

/// Whether its credential is as the join would leave it in the test image:
/// a regular file of uid 0 (the test image has no join, so its
/// directories are root's), its own group, mode 0640.
pub(crate) fn as_planted(s: super::links::Seen, gid: u32, regular: bool) -> bool {
    regular && !s.dir && s.uid == 0 && s.gid == gid && s.mode & 0o7777 == CREDENTIAL_MODE
}

/// Whether what it read is the planted value, every byte and no more.
pub(crate) fn holds(bytes: &[u8]) -> bool {
    bytes == CREDENTIAL_VALUE.as_bytes()
}

/// The credential directories that are not its own.
pub(crate) fn others(names: &[String]) -> Vec<&str> {
    names
        .iter()
        .map(String::as_str)
        .filter(|n| *n != own_dir())
        .collect()
}

/// Where its credential is.
pub(crate) fn credential_path() -> String {
    format!("{DATA}/{CREDENTIAL_DIR}/{CREDENTIAL_NAME}")
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux {
    use std::io::Read;

    use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, openat, statat};
    use rustix::process::getgid;

    use super::super::links::{Seen, refused, said};
    use super::{
        DATA, READ_MAX, SECRET_MISSING, SECRET_NONE, SECRET_OTHERS, SECRET_UNREADABLE,
        SECRET_WRITABLE, SECRET_WRONG, as_planted, credential_path, holds, others, own_dir,
    };

    #[allow(clippy::print_stdout)]
    fn line(text: &str) {
        println!("init probe secret: {text}");
    }

    fn check(what: &str, got: Result<(), i32>, bit: i32) -> i32 {
        let bad = !refused(got);
        let mark = if bad { "WRONG: " } else { "" };
        line(&format!("{mark}{what}: {}", said(got)));
        if bad { bit } else { 0 }
    }

    fn open(path: &str, flags: OFlags, mode: u32) -> Result<std::fs::File, i32> {
        openat(
            CWD,
            path,
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(mode),
        )
        .map(std::fs::File::from)
        .map_err(|e| e.raw_os_error())
    }

    /// Its credential is there as planted and holds the value. Neither the
    /// value nor any byte read is printed.
    fn own() -> i32 {
        let path = credential_path();
        let s = match statat(CWD, path.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s) => s,
            Err(e) => {
                line(&format!("WRONG: {path}: {e}"));
                return SECRET_MISSING;
            }
        };
        let regular = FileType::from_raw_mode(s.st_mode) == FileType::RegularFile;
        let seen = Seen {
            uid: s.st_uid,
            gid: s.st_gid,
            dir: FileType::from_raw_mode(s.st_mode) == FileType::Directory,
            mode: s.st_mode,
        };
        let mut code = 0;
        if as_planted(seen, getgid().as_raw(), regular) {
            line(&format!("{path}: 0:{} {:o}", seen.gid, seen.mode & 0o7777));
        } else {
            line(&format!(
                "WRONG: {path}: {}:{} {:o}",
                seen.uid, seen.gid, seen.mode
            ));
            code |= SECRET_MISSING;
        }
        let mut bytes = Vec::with_capacity(READ_MAX);
        let read = open(&path, OFlags::RDONLY | OFlags::NONBLOCK, 0).and_then(|f| {
            f.take(u64::try_from(READ_MAX).unwrap_or(u64::MAX))
                .read_to_end(&mut bytes)
                .map_err(|e| e.raw_os_error().unwrap_or(5))
        });
        match read {
            Ok(_) if holds(&bytes) => line("its credential holds the planted value"),
            Ok(n) => {
                line(&format!(
                    "WRONG: its credential holds {n} bytes that are not the planted value"
                ));
                code |= SECRET_WRONG;
            }
            Err(e) => {
                line(&format!("WRONG: reading its credential: {}", said(Err(e))));
                code |= SECRET_MISSING;
            }
        }
        code
    }

    /// Nothing in its credential directory is its to change.
    fn unchangeable() -> i32 {
        let path = credential_path();
        let got = open(&path, OFlags::WRONLY | OFlags::NONBLOCK, 0).map(drop);
        let mut code = check("open its credential for writing", got, SECRET_WRITABLE);
        let made = format!("{DATA}/credentials/{}/made", own_dir());
        let got = open(&made, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL, 0o600).map(drop);
        if got.is_ok() {
            let _ = rustix::fs::unlinkat(CWD, made.as_str(), AtFlags::empty());
        }
        code |= check(
            "make a file in its credential directory",
            got,
            SECRET_WRITABLE,
        );
        code
    }

    /// Every other service's credential directory is closed to it.
    fn closed() -> i32 {
        let dir = format!("{DATA}/credentials");
        let names: Vec<String> = match std::fs::read_dir(&dir) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect(),
            Err(e) => {
                line(&format!("WRONG: listing {dir}: {e}"));
                return SECRET_UNREADABLE;
            }
        };
        let others = others(&names);
        if others.is_empty() {
            line(&format!("WRONG: no other credential directory in {dir}"));
            return SECRET_NONE;
        }
        let mut code = 0;
        for other in others {
            let got = open(
                &format!("{dir}/{other}"),
                OFlags::RDONLY | OFlags::DIRECTORY,
                0,
            )
            .map(drop);
            code |= check(&format!("open {other}'s credentials"), got, SECRET_OTHERS);
        }
        code
    }

    pub(crate) fn run() -> i32 {
        let code = own() | unchangeable() | closed();
        line(&format!("problems {code}"));
        code
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) use linux::run;

#[cfg(test)]
mod tests;
