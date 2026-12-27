//! The renewal helper's restart request (renew.md, "The service's
//! restart"): one byte on its service's restart FIFO,
//! `/run/ninelives/init/restart-<service>`, which the init reads and takes
//! as a request to restart the service, so it loads what was renewed. The
//! FIFO is the init's, with the service's group, mode 0620; the helper runs
//! at the service's uid and gid, so it may write it.
//!
//! It never blocks: the open and the write are non-blocking, and anything
//! but a written byte is said and left. The init restarts the service at
//! most once a minute however often it is asked, and a request it cannot
//! act on now it either carries out later or leaves to the service's next
//! start, which reads the new files anyway.

use std::io;
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::io::{Errno, write};

/// What became of one request.
#[derive(Debug)]
pub enum Asked {
    /// The byte is in the FIFO.
    Asked,
    /// The FIFO is full: requests already wait there, so this one adds
    /// nothing.
    Waiting,
    /// No reader: the init has not opened the FIFO, or lost it. The
    /// service loads the new files at its next start.
    NoReader,
    /// The path is not a FIFO, or the open or the write failed.
    Failed(io::Error),
}

/// Writes one byte to the FIFO at `path`, without blocking and without
/// following a link at the last component.
#[must_use]
pub fn ask(path: &Path) -> Asked {
    let fd = match open(
        path,
        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        // A FIFO with no reader refuses a non-blocking writer.
        Err(Errno::NXIO) => return Asked::NoReader,
        Err(e) => return Asked::Failed(e.into()),
    };
    match fstat(&fd) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Fifo => {}
        Ok(_) => {
            return Asked::Failed(io::Error::new(io::ErrorKind::InvalidInput, "not a FIFO"));
        }
        Err(e) => return Asked::Failed(e.into()),
    }
    match write(&fd, b"r") {
        Ok(1) => Asked::Asked,
        Ok(_) => Asked::Failed(io::ErrorKind::WriteZero.into()),
        Err(Errno::AGAIN) => Asked::Waiting,
        Err(Errno::PIPE) => Asked::NoReader,
        Err(e) => Asked::Failed(e.into()),
    }
}

#[cfg(test)]
mod tests;
