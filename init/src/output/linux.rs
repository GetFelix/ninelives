//! The pipe itself: made before a launcher's fork, read by PID 1.

use std::os::fd::OwnedFd;

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{Errno, read};
use rustix::pipe::{PipeFlags, pipe_with};

use super::{
    Held, KERNEL_MAX_READS, KERNEL_OVERWRITTEN, KERNEL_RECORD_BYTES, MAX_READS, READ_BYTES,
};

/// A service's output pipe: PID 1's read end, non-blocking, and the write
/// end for its launcher. Both close-on-exec: the launcher moves its end
/// onto fds 1 and 2 without the flag, and nothing else may inherit either.
pub(crate) fn pipe() -> Result<(OwnedFd, OwnedFd), Errno> {
    let (ours, theirs) = pipe_with(PipeFlags::CLOEXEC)?;
    let flags = fcntl_getfl(&ours)?;
    fcntl_setfl(&ours, flags | OFlags::NONBLOCK)?;
    Ok((ours, theirs))
}

/// What one wakeup's reads found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Drained {
    /// Output was dropped for the first time.
    pub(crate) first_loss: bool,
    /// The write end has closed: the launcher and every instance are gone,
    /// so the pipe will give nothing more.
    pub(crate) closed: bool,
}

/// Reads the pipe until it is empty or [`MAX_READS`], keeping what fits in
/// `held`.
pub(crate) fn drain(pipe: &OwnedFd, held: &mut Held) -> Drained {
    let mut buf = [0u8; READ_BYTES];
    let mut drained = Drained::default();
    for _ in 0..MAX_READS {
        match read(pipe, &mut buf) {
            Ok(0) => {
                drained.closed = true;
                break;
            }
            Ok(n) => {
                let got = buf.get(..n).unwrap_or_default();
                drained.first_loss |= held.keep(got);
            }
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) => break,
            // Any other error on PID 1's own pipe will repeat: stop
            // polling it rather than spin.
            Err(_) => {
                drained.closed = true;
                break;
            }
        }
    }
    drained
}

/// Opens the kernel log, `/dev/kmsg`, read-only, non-blocking and
/// close-on-exec. Reading it needs `CAP_SYSLOG` at the open under
/// `dmesg_restrict`, so it is opened as root in step 8 and only read after
/// the drop.
pub(crate) fn open_kernel_log() -> Result<OwnedFd, Errno> {
    rustix::fs::open(
        "/dev/kmsg",
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NOCTTY,
        rustix::fs::Mode::empty(),
    )
}

/// Reads the kernel log until it has nothing new or [`KERNEL_MAX_READS`],
/// one record per read, keeping what fits in `held`. Records the kernel
/// overwrote before they were read leave [`KERNEL_OVERWRITTEN`] in their
/// place.
pub(crate) fn drain_kernel(kmsg: &OwnedFd, held: &mut Held) -> Drained {
    let mut buf = [0u8; KERNEL_RECORD_BYTES];
    let mut drained = Drained::default();
    for _ in 0..KERNEL_MAX_READS {
        match read(kmsg, &mut buf) {
            Ok(0) | Err(Errno::AGAIN) => break,
            Ok(n) => {
                let got = buf.get(..n).unwrap_or_default();
                drained.first_loss |= held.keep(got);
            }
            // The reader skipped ahead past the lost records.
            Err(Errno::PIPE) => drained.first_loss |= held.keep(KERNEL_OVERWRITTEN),
            Err(Errno::INTR) => {}
            // A record that does not fit, or anything else, would repeat:
            // stop reading the kernel log rather than spin.
            Err(_) => {
                drained.closed = true;
                break;
            }
        }
    }
    drained
}
