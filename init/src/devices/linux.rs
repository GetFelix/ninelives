//! The system calls behind the device step, as for the TPM's
//! (`tpm::linux`): each device is opened `O_PATH` without following a
//! link, checked to be the character device with the number [`KNOWN`]
//! gives it, and changed only through that fd.
//!
//! [`KNOWN`]: super::KNOWN

use std::os::fd::AsRawFd;

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, chmodat, chownat, fstat, major, minor, open,
};
use rustix::io::Errno;
use rustix::process::{Gid, Uid};

use super::{Give, Given, MODE};

/// Gives one device to its group, 0660, root still its owner.
pub(crate) fn give(g: Give) -> Result<Given, Errno> {
    let fd = match open(
        g.path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Given::Absent),
        Err(e) => return Err(e),
    };
    let st = fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
        return Err(Errno::NOTTY);
    }
    if (major(st.st_rdev), minor(st.st_rdev)) != (g.major, g.minor) {
        return Err(Errno::NODEV);
    }
    // Group first, with the mode still the kernel's 0600, as for the TPM.
    chownat(
        &fd,
        "",
        Some(Uid::from_raw(0)),
        Some(Gid::from_raw(g.gid)),
        AtFlags::EMPTY_PATH,
    )?;
    chmodat(
        CWD,
        format!("/proc/self/fd/{}", fd.as_raw_fd()),
        Mode::from_raw_mode(MODE),
        AtFlags::empty(),
    )?;
    Ok(Given::Given)
}
