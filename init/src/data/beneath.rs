//! Files that services write beneath `$DATA`, which PID 1 reads or looks
//! for: the join's role, env and fingerprint, the provisioning block, and
//! the file that keeps the config partition shut. Each is opened beneath
//! the `$DATA` fd with `openat2`, without following a link or leaving the
//! mount, and non-blocking, so a service cannot point PID 1 elsewhere or
//! hang it on a FIFO.

use std::os::fd::OwnedFd;

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, openat2};
use rustix::io::{Errno, read as read_fd};

use crate::provisioning;

/// Why a file a service wrote could not be read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Read {
    NotRegular,
    Unreadable,
}

/// `path` beneath `$DATA` for reading, without following a link or leaving
/// the mount, non-blocking.
fn open(data: &OwnedFd, path: &str) -> Result<OwnedFd, Errno> {
    openat2(
        data,
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )
}

/// A file a service wrote, `None` if there is none, read only from a
/// regular file, up to one byte past `max` so a larger file is seen as one.
pub(crate) fn read(data: &OwnedFd, path: &str, max: usize) -> Result<Option<Vec<u8>>, Read> {
    let fd = match open(data, path) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(Read::Unreadable),
    };
    match rustix::fs::fstat(&fd) {
        Ok(s) if FileType::from_raw_mode(s.st_mode) == FileType::RegularFile => {}
        Ok(_) => return Err(Read::NotRegular),
        Err(_) => return Err(Read::Unreadable),
    }
    let mut bytes = vec![0u8; max.saturating_add(1)];
    let mut filled = 0usize;
    while let Some(rest) = bytes.get_mut(filled..)
        && !rest.is_empty()
    {
        match read_fd(&fd, rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(Errno::INTR) => {}
            Err(_) => return Err(Read::Unreadable),
        }
    }
    bytes.truncate(filled);
    Ok(Some(bytes))
}

/// Whether `$DATA/<file>` does not exist, looked up as `read` opens. Only
/// "no such file" is absent; a link, a path that leaves `$DATA` or one
/// that cannot be opened is not, so the config partition stays shut
/// (init.md, step 4).
pub(crate) fn absent(data: &OwnedFd, file: &str) -> bool {
    matches!(open(data, file), Err(Errno::NOENT))
}

/// Whether `$DATA/<file>` is a regular file, looked up as `read` opens:
/// a service's `env_unless` file. A link, a path that leaves `$DATA`, a
/// FIFO or one that cannot be opened is not.
pub(crate) fn regular(data: &OwnedFd, file: &str) -> bool {
    open(data, file).is_ok_and(|fd| {
        rustix::fs::fstat(&fd)
            .is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::RegularFile)
    })
}

/// `$DATA/<dir>/block`, which a `config_partition` service, whose
/// `state_dir` is `dir`, writes while it waits for the ceremony: `None` if
/// there is none, and never shown unless it is in the exact form the
/// program for that service's partition writes, under its header.
pub(crate) fn read_block(
    data: &OwnedFd,
    block: provisioning::Provisions,
) -> Result<Option<provisioning::Block>, &'static str> {
    let path = format!("{}/{}", block.dir, provisioning::FILE);
    match read(data, &path, provisioning::FILE_MAX) {
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => provisioning::parse(&bytes, block.header).map(Some),
        Err(Read::NotRegular) => Err("block not a regular file"),
        Err(Read::Unreadable) => Err("block unreadable"),
    }
}

#[cfg(test)]
mod tests;
