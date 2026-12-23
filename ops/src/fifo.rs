//! The init's request FIFO, `/run/ninelives/init/request` (init.md, "Signals
//! and stop requests"): one byte per request, `r` or `p` (O5).

use std::io;
use std::path::Path;

use rustix::fs::{Mode, OFlags, open};
use rustix::io::write;

use crate::request::Kind;

/// Where the init reads stop requests.
pub const PATH: &str = "/run/ninelives/init/request";

/// Writes `kind`'s byte to the FIFO at `path`: opened write-only,
/// non-blocking and close-on-exec, one byte, closed. With no reader the open
/// fails with `ENXIO` and nothing is written; a full pipe fails with
/// `EAGAIN`. Neither is retried.
pub fn send(path: &Path, kind: Kind) -> io::Result<()> {
    let fd = open(
        path,
        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let n = write(&fd, &[kind.byte()])?;
    if n == 1 {
        Ok(())
    } else {
        Err(io::Error::from(io::ErrorKind::WriteZero))
    }
}
