//! The one place that needs `unsafe` (decision 0005): asking the file system
//! how many pieces a file is in, for which rustix has no function.

use std::io;
use std::os::fd::AsFd;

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
