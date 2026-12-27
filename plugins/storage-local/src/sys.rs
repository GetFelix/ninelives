//! The one place that needs `unsafe` (decision 0005): asking the file system
//! how many pieces a file is in, and the kernel whether anybody else has it open
//! to write, for which rustix has no functions.

use std::io;
use std::os::fd::{AsFd, AsRawFd};

use rustix::ioctl::{self, Getter, Opcode, opcode};

/// `struct fsxattr` of linux/fs.h.
#[repr(C)]
struct Fsxattr {
    xflags: u32,
    extsize: u32,
    nextents: u32,
    projid: u32,
    cowextsize: u32,
    pad: [u8; 8],
}

/// `FS_IOC_FSGETXATTR`.
const FSGETXATTR: Opcode = opcode::read::<Fsxattr>(b'X', 31);

/// The pieces that `file` is in on its disk. Only XFS says it, and any other
/// file system 0.
pub(crate) fn pieces(file: impl AsFd) -> io::Result<u64> {
    // SAFETY: FS_IOC_FSGETXATTR writes one `struct fsxattr`, which `Fsxattr`
    // is, field by field, and any bytes are one.
    let get = unsafe { Getter::<FSGETXATTR, Fsxattr>::new() };
    // SAFETY: the opcode takes a pointer to that struct and keeps none, and
    // `Getter` has one for the call.
    let found = unsafe { ioctl::ioctl(file, get) }?;
    Ok(u64::from(found.nextents))
}

/// Whether another open of `file` may write it, in any process: the kernel
/// gives a write lease only on a file that nobody else has open so. The lease
/// is given back at once. `file` has to be this process's user's.
pub(crate) fn others_write(file: impl AsFd) -> io::Result<bool> {
    let fd = file.as_fd().as_raw_fd();
    let lease = |kind: libc::c_int| {
        // SAFETY: F_SETLEASE takes a number and no pointer, and the descriptor
        // is open for the call.
        match unsafe { libc::fcntl(fd, libc::F_SETLEASE, kind) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    };
    match lease(libc::F_WRLCK) {
        Ok(()) => lease(libc::F_UNLCK).map(|()| false),
        Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => Ok(true),
        Err(e) => Err(e),
    }
}
