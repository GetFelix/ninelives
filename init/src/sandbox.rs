//! A service's sandbox as its launcher builds it once, at fork (init.md,
//! "Launchers", step 8): the Landlock rules made from the config's
//! `landlock` lists, and the checks on its compiled seccomp program before
//! it is kept in memory. Pure; `linux` makes the system calls.
//!
//! Each list grants a fixed set of rights, and every right the kernel's
//! Landlock ABI 6 knows is handled, so anything not granted by a rule is
//! denied. A directory rule covers everything below it; a rule on a file
//! may only carry the rights that apply to files.

#![cfg_attr(not(test), allow(dead_code))]

use crate::config::Landlock;

/// The Landlock ABI the launcher needs: 6 (Linux 6.12) adds the signal and
/// abstract unix socket scopes, without which a service could signal its
/// launcher or connect to another domain's abstract socket. An older
/// kernel is refused, never sandboxed with less.
pub(crate) const MIN_ABI: u32 = 6;

// `LANDLOCK_ACCESS_FS_*` from <linux/landlock.h>.
pub(crate) const EXECUTE: u64 = 1 << 0;
pub(crate) const WRITE_FILE: u64 = 1 << 1;
pub(crate) const READ_FILE: u64 = 1 << 2;
pub(crate) const READ_DIR: u64 = 1 << 3;
pub(crate) const REMOVE_DIR: u64 = 1 << 4;
pub(crate) const REMOVE_FILE: u64 = 1 << 5;
pub(crate) const MAKE_CHAR: u64 = 1 << 6;
pub(crate) const MAKE_DIR: u64 = 1 << 7;
pub(crate) const MAKE_REG: u64 = 1 << 8;
pub(crate) const MAKE_SOCK: u64 = 1 << 9;
pub(crate) const MAKE_FIFO: u64 = 1 << 10;
pub(crate) const MAKE_BLOCK: u64 = 1 << 11;
pub(crate) const MAKE_SYM: u64 = 1 << 12;
pub(crate) const REFER: u64 = 1 << 13;
pub(crate) const TRUNCATE: u64 = 1 << 14;
pub(crate) const IOCTL_DEV: u64 = 1 << 15;

/// Every filesystem right of ABI 6, all handled, so each is denied unless
/// a rule grants it.
pub(crate) const HANDLED_FS: u64 = (IOCTL_DEV << 1) - 1;

/// The rights a rule on a file, not a directory, may carry.
pub(crate) const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;

// `LANDLOCK_SCOPE_*`: neither a signal nor an abstract unix socket
// connection leaves the domain.
pub(crate) const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub(crate) const SCOPE_SIGNAL: u64 = 1 << 1;
pub(crate) const SCOPED: u64 = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL;

/// `read`: read files and list directories.
const READ: u64 = READ_FILE | READ_DIR;
/// `execute`: run and read, so the loader can open what it maps.
const RUN: u64 = READ | EXECUTE;
/// `write`: read, and make, change, rename and remove regular files,
/// directories, sockets and FIFOs. Never devices or symlinks: a service has
/// no `CAP_MKNOD`, and a symlink it planted in its own directory could only
/// mislead whoever reads there next.
const WRITE: u64 = READ
    | WRITE_FILE
    | TRUNCATE
    | REMOVE_DIR
    | REMOVE_FILE
    | MAKE_DIR
    | MAKE_REG
    | MAKE_SOCK
    | MAKE_FIFO
    | REFER;
/// `devices`: read, write and ioctl the listed device files, nothing else.
const DEVICE: u64 = READ_FILE | WRITE_FILE | IOCTL_DEV;

/// One rule: a path and the rights it grants beneath it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule<'a> {
    pub(crate) path: &'a str,
    pub(crate) access: u64,
    /// `devices` paths must be files: a directory there would grant every
    /// device below it.
    pub(crate) file_only: bool,
}

impl Rule<'_> {
    /// The rights to add for the opened path: on a file only those that
    /// apply to files, which the kernel requires.
    pub(crate) fn access_for(&self, is_dir: bool) -> u64 {
        if is_dir {
            self.access
        } else {
            self.access & FILE_RIGHTS
        }
    }
}

/// The service's rules, one per path in the order first listed, a path in
/// several lists getting the union of their rights.
pub(crate) fn rules(landlock: &Landlock) -> Vec<Rule<'_>> {
    let lists = [
        (&landlock.read, READ),
        (&landlock.execute, RUN),
        (&landlock.write, WRITE),
        (&landlock.devices, DEVICE),
    ];
    let mut out: Vec<Rule<'_>> = Vec::new();
    for (paths, access) in lists {
        let file_only = access == DEVICE;
        for path in paths {
            match out.iter_mut().find(|r| r.path == path.as_str()) {
                Some(rule) => {
                    rule.access |= access;
                    rule.file_only |= file_only;
                }
                None => out.push(Rule {
                    path: path.as_str(),
                    access,
                    file_only,
                }),
            }
        }
    }
    out
}

/// The path to open for a rule, relative to `/`, or `None` if it is not a
/// plain absolute path. `init check` refuses those already; the launcher
/// checks again, as it does its ids. `/` itself is `"."`.
pub(crate) fn relative(path: &str) -> Option<&str> {
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return Some(".");
    }
    if rest
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return None;
    }
    Some(rest)
}

/// Bytes per classic BPF instruction (`struct sock_filter`).
pub(crate) const INSN_BYTES: usize = 8;
/// `BPF_MAXINSNS`: the kernel refuses a longer filter.
pub(crate) const MAX_INSNS: usize = 4096;

/// The number of instructions in a compiled seccomp program of `len`
/// bytes, or `None` if it cannot be one: empty, longer than the kernel
/// takes, or not whole instructions. Checked before the file is read, so a
/// wrong file costs no memory.
pub(crate) fn program_insns(len: u64) -> Option<usize> {
    let len = usize::try_from(len).ok()?;
    let insns = len.checked_div(INSN_BYTES)?;
    (len.checked_rem(INSN_BYTES) == Some(0) && (1..=MAX_INSNS).contains(&insns)).then_some(insns)
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
