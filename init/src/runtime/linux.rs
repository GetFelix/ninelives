//! The system calls behind step 5 on `/run`: each node made if missing,
//! then opened beneath `/run` without following a link, leaving `/run` or
//! crossing a mount, checked to be what it should be, and changed only
//! through that fd.

use std::os::fd::OwnedFd;

use rustix::fs::{
    FileType, Mode, OFlags, ResolveFlags, fchmod, fchown, fstat, mkdirat, mknodat, open, openat2,
    renameat,
};
use rustix::io::{Errno, write};
use rustix::process::{Gid, Uid};

use super::{Kind, Node};

/// Makes or fixes one node beneath `/run`.
pub(crate) fn make(node: &Node) -> Result<(), Errno> {
    let run = open(
        "/run",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let (parent, name) = match node.path.rsplit_once('/') {
        Some((parent, name)) => (beneath(&run, parent, Kind::Dir)?, name),
        None => (run, node.path),
    };
    let made = match node.kind {
        Kind::Dir => mkdirat(&parent, name, Mode::from_raw_mode(0o700)),
        Kind::Fifo => mknodat(&parent, name, FileType::Fifo, Mode::from_raw_mode(0o600), 0),
    };
    match made {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(e),
    }
    let fd = beneath(&parent, name, node.kind)?;
    // Owner first: `fchown` clears the setuid and setgid bits.
    fchown(
        &fd,
        Some(Uid::from_raw(node.uid)),
        Some(Gid::from_raw(node.gid)),
    )?;
    fchmod(&fd, Mode::from_raw_mode(node.mode))
}

/// Opens the request FIFO for the loop, after step 5 made it, the same way
/// `make` checks it. Read and write, so the FIFO always has a writer: the
/// loop never sees a hangup when a requester closes its end, and a
/// requester's open never blocks or fails for want of a reader. PID 1
/// writes nothing to it.
pub(crate) fn open_request() -> Result<OwnedFd, Errno> {
    open_fifo(super::REQUEST)
}

/// Opens a restart FIFO (`runtime::restart_fifos`, its path beneath
/// `/run`) exactly as the request FIFO: read and write, so the loop never
/// sees a hangup and a renewal helper's non-blocking open always finds a
/// reader.
pub(crate) fn open_restart(path: &str) -> Result<OwnedFd, Errno> {
    open_fifo(path)
}

fn open_fifo(path: &str) -> Result<OwnedFd, Errno> {
    let run = open(
        "/run",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let fd = openat2(
        &run,
        path,
        OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )?;
    if FileType::from_raw_mode(fstat(&fd)?.st_mode) == FileType::Fifo {
        Ok(fd)
    } else {
        Err(Errno::EXIST)
    }
}

/// Opens the init's directory, where step 5 made it, for the state
/// snapshot. `NOENT` means this boot has none, as in an emergency before
/// step 5.
pub(crate) fn open_init_dir() -> Result<OwnedFd, Errno> {
    let run = open(
        "/run",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    beneath(&run, super::INIT_DIR, Kind::Dir)
}

/// Replaces the state snapshot in the init's directory: written whole
/// under another name, then renamed over it, so a reader sees the old
/// snapshot or the new one, never part of one. `/run` is a tmpfs, so
/// neither call waits for a disk (I14).
pub(crate) fn write_state(dir: &OwnedFd, bytes: &[u8]) -> Result<(), Errno> {
    let fd = openat2(
        dir,
        super::STATE_NEW,
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o644),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )?;
    if FileType::from_raw_mode(fstat(&fd)?.st_mode) != FileType::RegularFile {
        return Err(Errno::EXIST);
    }
    // A tmpfs writes all of a small buffer or fails; anything short is
    // still refused, so a cut snapshot is never renamed into place.
    if write(&fd, bytes)? != bytes.len() {
        return Err(Errno::NOSPC);
    }
    drop(fd);
    renameat(dir, super::STATE_NEW, dir, super::STATE)
}

/// Opens a node beneath `at`, refusing links, `..` and mount crossings,
/// and checks its type. A FIFO is opened without blocking and never read.
fn beneath(at: &OwnedFd, path: &str, kind: Kind) -> Result<OwnedFd, Errno> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let flags = match kind {
        Kind::Dir => flags | OFlags::DIRECTORY,
        Kind::Fifo => flags | OFlags::NONBLOCK,
    };
    let fd = openat2(
        at,
        path,
        flags,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )?;
    let want = match kind {
        Kind::Dir => FileType::Directory,
        Kind::Fifo => FileType::Fifo,
    };
    if FileType::from_raw_mode(fstat(&fd)?.st_mode) == want {
        Ok(fd)
    } else {
        Err(Errno::EXIST)
    }
}
