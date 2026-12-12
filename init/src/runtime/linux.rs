//! The system calls behind step 5 on `/run`: each node made if missing,
//! then opened beneath `/run` without following a link, leaving `/run` or
//! crossing a mount, checked to be what it should be, and changed only
//! through that fd.

use std::os::fd::OwnedFd;

use rustix::fs::{
    FileType, Mode, OFlags, ResolveFlags, fchmod, fchown, fstat, mkdirat, mknodat, open, openat2,
};
use rustix::io::Errno;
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
    let run = open(
        "/run",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let fd = openat2(
        &run,
        super::REQUEST,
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
