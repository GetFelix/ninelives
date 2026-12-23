//! The system calls behind a sandbox: building the Landlock ruleset, each
//! rule's path opened without following a link, and the seccomp program
//! read from the read-only image into memory; then applying them.

use std::os::fd::OwnedFd;

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, open, openat2};
use rustix::io::{Errno, read};

use super::{
    HANDLED_FS, HANDLED_NET, INSN_BYTES, Insn, MIN_ABI, SCOPED, instructions, launcher_program,
    ports, program_insns, relative, rules,
};
use crate::config::Service;
use crate::service_filter;
use crate::sys;

/// What a launcher keeps for its starts: the service's ruleset, to apply
/// to itself and again in each child, its seccomp program behind the rules
/// every service's filter keeps (`service_filter`), to load last in each
/// child, and its own filter, made from the program alone.
pub(crate) struct Built {
    pub(crate) ruleset: OwnedFd,
    pub(crate) program: Vec<Insn>,
    pub(crate) launcher: Vec<Insn>,
}

/// Builds the service's sandbox, opening every path it needs now, so no
/// start opens one. Any path that is missing, is reached through a symlink,
/// or has the wrong type fails it, and so does a kernel without
/// [`MIN_ABI`] or a program too long to leave room for the launcher's own
/// calls (`E2BIG`).
pub(crate) fn build(service: &Service) -> Result<Built, Errno> {
    let io = |e: std::io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
    let abi = sys::landlock_abi().map_err(io)?;
    if abi < MIN_ABI {
        return Err(Errno::OPNOTSUPP);
    }
    let ruleset = sys::landlock_ruleset(HANDLED_FS, HANDLED_NET, SCOPED).map_err(io)?;
    for (port, access) in ports(service) {
        sys::landlock_add_port(&ruleset, access, port).map_err(io)?;
    }
    let root = open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    for rule in rules(&service.landlock) {
        let path = beneath_root(&root, rule.path, OFlags::PATH)?;
        let is_dir = FileType::from_raw_mode(fstat(&path)?.st_mode) == FileType::Directory;
        if rule.file_only && is_dir {
            return Err(Errno::ISDIR);
        }
        sys::landlock_add_path(&ruleset, rule.access_for(is_dir), &path).map_err(io)?;
    }
    let program = read_program(&root, &service.seccomp)?;
    let program = instructions(&program).ok_or(Errno::INVAL)?;
    let launcher = launcher_program(&program).ok_or(Errno::TOOBIG)?;
    let program = service_filter::service_program(&program).ok_or(Errno::TOOBIG)?;
    Ok(Built {
        ruleset,
        program,
        launcher,
    })
}

/// Puts the launcher in its own sandbox: the service's Landlock domain,
/// then its filter. Its child applies the service's own on top of both.
pub(crate) fn apply_own(built: &Built) -> Result<(), Errno> {
    let io = |e: std::io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
    sys::landlock_restrict_self(&built.ruleset).map_err(io)?;
    sys::seccomp_filter(&built.launcher).map_err(io)
}

/// Opens `path` from `/` refusing any symlink on the way, so a link planted
/// in writable state cannot point a rule, or the program, elsewhere.
fn beneath_root(root: &OwnedFd, path: &str, flags: OFlags) -> Result<OwnedFd, Errno> {
    let rest = relative(path).ok_or(Errno::INVAL)?;
    openat2(
        root,
        rest,
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH,
    )
}

/// The compiled program, a regular file of whole instructions within the
/// kernel's limit, read whole. Non-blocking, so a FIFO in its place cannot
/// block the open.
fn read_program(root: &OwnedFd, path: &str) -> Result<Vec<u8>, Errno> {
    let fd = beneath_root(root, path, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let stat = fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(Errno::INVAL);
    }
    let size = u64::try_from(stat.st_size).map_err(|_| Errno::INVAL)?;
    let insns = program_insns(size).ok_or(Errno::INVAL)?;
    let len = insns.checked_mul(INSN_BYTES).ok_or(Errno::INVAL)?;
    let mut program = vec![0u8; len];
    let mut done = 0usize;
    while let Some(rest) = program.get_mut(done..).filter(|r| !r.is_empty()) {
        match read(&fd, rest) {
            Ok(0) => return Err(Errno::INVAL),
            Ok(n) => done = done.saturating_add(n),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e),
        }
    }
    // Grown since the fstat: not the file that was checked.
    let mut extra = [0u8; 1];
    if read(&fd, &mut extra)? != 0 {
        return Err(Errno::INVAL);
    }
    Ok(program)
}
