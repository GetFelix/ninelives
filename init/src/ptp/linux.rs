//! The system calls behind the PTP step, as for the TPM's device
//! (`tpm::linux`): the device is opened `O_PATH` without following a link,
//! checked against the number sysfs gives it and changed only through
//! that fd.

use std::os::fd::AsRawFd;

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, chmodat, chownat, fstat, major, minor, open,
};
use rustix::io::Errno;
use rustix::process::{Gid, Uid};

use super::{CLOCK_NAME, DEVICE, DEVICE_MODE, DEVICE_NUMBER, Device, KVM_CLOCK_NAME, SYSFS_MAX};
use crate::tpm::linux::read_small;
use crate::tpm::parse_device_number;

/// Gives `/dev/ptp0` to `gid`, 0440, when it is the KVM clock.
pub(crate) fn give_device(gid: u32) -> Result<Device, Errno> {
    let fd = match open(
        DEVICE,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Device::Absent),
        Err(e) => return Err(e),
    };
    let st = fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
        return Err(Errno::NOTTY);
    }
    if read_small(CLOCK_NAME, SYSFS_MAX)? != KVM_CLOCK_NAME {
        return Ok(Device::NotKvm);
    }
    let text = read_small(DEVICE_NUMBER, SYSFS_MAX)?;
    let want = parse_device_number(&text).ok_or(Errno::INVAL)?;
    if (major(st.st_rdev), minor(st.st_rdev)) != want {
        return Err(Errno::NODEV);
    }
    // Group first, with the mode still 0600, as for the TPM.
    chownat(
        &fd,
        "",
        Some(Uid::from_raw(0)),
        Some(Gid::from_raw(gid)),
        AtFlags::EMPTY_PATH,
    )?;
    chmodat(
        CWD,
        format!("/proc/self/fd/{}", fd.as_raw_fd()),
        Mode::from_raw_mode(DEVICE_MODE),
        AtFlags::empty(),
    )?;
    Ok(Device::Given)
}
