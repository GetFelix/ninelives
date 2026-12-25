//! The system calls behind a sandbox: building the Landlock ruleset, each
//! rule's path opened without following a link, and the seccomp program
//! read from the read-only image into memory, behind the prefixes the
//! image build compiled; then applying them. PID 1's own filter is read
//! from the image the same way (`own_filter::linux`).

use std::os::fd::OwnedFd;

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, open, openat2};
use rustix::io::{Errno, read};

use super::{
    HANDLED_FS, HANDLED_NET, INSN_BYTES, Insn, MIN_ABI, Rule, SCOPED, WRITE_DIR, instructions,
    ports, program_insns, relative, rules, stack,
};
use crate::config::pool::Pool;
use crate::config::{Landlock, Service};
use crate::filters::{self, Program};
use crate::sys;

/// What a launcher keeps for its starts: the service's ruleset, to apply
/// to itself and again in each child, its seccomp program behind the rules
/// every service's filter keeps (`filters::SERVICE`), to load last in each
/// child, and its own filter, the program behind the launcher's prefix
/// (`filters::LAUNCHER`).
pub(crate) struct Built {
    pub(crate) ruleset: OwnedFd,
    pub(crate) program: Vec<Insn>,
    pub(crate) launcher: Vec<Insn>,
}

/// Builds the service's sandbox, opening every path it needs now, so no
/// start opens one. Any path that is missing ([`Rule::may_be_absent`]'s
/// aside), is reached through a symlink, or has the wrong type fails it, and
/// so does a kernel without
/// [`MIN_ABI`], a prefix that fails `filters::check` (`EINVAL`), or a
/// program too long to leave room for the longer prefix (`E2BIG`).
pub(crate) fn build(service: &Service) -> Result<Built, Errno> {
    let launcher = if service.children.is_some() {
        (filters::POOL_LAUNCHER, Program::PoolLauncher)
    } else {
        (filters::LAUNCHER, Program::Launcher)
    };
    build_from(
        &service.landlock,
        &[],
        &ports(service),
        &service.seccomp,
        launcher,
    )
}

/// A slot's sandbox (0017): the pool's Landlock rules, and read and write
/// on the slot's own directory when it has one, and the pool's program,
/// behind the slot launcher's prefix for itself and the service prefix for
/// each child.
pub(crate) fn build_slot(pool: &Pool, state: Option<&str>) -> Result<Built, Errno> {
    let extra: Vec<Rule<'_>> = state
        .map(|path| Rule {
            path,
            access: WRITE_DIR,
            file_only: false,
        })
        .into_iter()
        .collect();
    build_from(
        &pool.landlock,
        &extra,
        // A pool lists no port, so its children bind and connect nowhere.
        &[],
        &pool.seccomp,
        (filters::SLOT_LAUNCHER, Program::SlotLauncher),
    )
}

/// The sandbox for these Landlock lists, `extra` rules and TCP `ports`, the
/// program at `seccomp`, and the launcher prefix `launcher` in front of it: its file, and
/// which program that file must be.
fn build_from(
    landlock: &Landlock,
    extra: &[Rule<'_>],
    ports: &[(u16, u64)],
    seccomp: &str,
    launcher: (&str, Program),
) -> Result<Built, Errno> {
    let io = |e: std::io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
    let abi = sys::landlock_abi().map_err(io)?;
    if abi < MIN_ABI {
        return Err(Errno::OPNOTSUPP);
    }
    let ruleset = sys::landlock_ruleset(HANDLED_FS, HANDLED_NET, SCOPED).map_err(io)?;
    for &(port, access) in ports {
        sys::landlock_add_port(&ruleset, access, port).map_err(io)?;
    }
    let root = open_root()?;
    for rule in rules(landlock).iter().chain(extra) {
        let path = match beneath_root(&root, rule.path, OFlags::PATH) {
            Err(Errno::NOENT) if rule.may_be_absent() => continue,
            path => path?,
        };
        let is_dir = FileType::from_raw_mode(fstat(&path)?.st_mode) == FileType::Directory;
        if rule.file_only && is_dir {
            return Err(Errno::ISDIR);
        }
        sys::landlock_add_path(&ruleset, rule.access_for(is_dir), &path).map_err(io)?;
    }
    let program = read_program(&root, seccomp)?;
    let program = instructions(&program).ok_or(Errno::INVAL)?;
    let (file, which) = launcher;
    let launcher = read_filter(&root, file, which)?;
    let launcher = stack(&launcher, &program).ok_or(Errno::TOOBIG)?;
    let prefix = read_filter(&root, filters::SERVICE, Program::Service)?;
    let program = stack(&prefix, &program).ok_or(Errno::TOOBIG)?;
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

/// PID 1's own filter, as the image build compiled it, read and checked
/// as [`read_filter`] does.
pub(crate) fn read_own() -> Result<Vec<Insn>, Errno> {
    read_filter(&open_root()?, filters::OWN, Program::Own)
}

/// `/`, to open every path beneath it.
fn open_root() -> Result<OwnedFd, Errno> {
    open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// One of the image build's compiled filters (`filters::DIR`), read as a
/// service's program is, then checked: `EINVAL` unless it is `which`, as
/// the init's compiler for it could have written it.
fn read_filter(root: &OwnedFd, name: &str, which: Program) -> Result<Vec<Insn>, Errno> {
    let path = format!("{}/{name}", filters::DIR);
    let program = instructions(&read_program(root, &path)?).ok_or(Errno::INVAL)?;
    if !filters::check_as(&program, which) {
        return Err(Errno::INVAL);
    }
    Ok(program)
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
