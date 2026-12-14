//! Finds the root's disk in sysfs and writes its `io.cost.qos` line, as
//! root, in step 6. sysfs is the kernel's own, mounted by PID 1 in step 1.

use rustix::fs::{Mode, OFlags, open};
use rustix::io::{Errno, read, write};

use super::{DEV_MAX, Enabled, QOS, qos_line};
use crate::{cgroups, data, watchdog};

/// Enables iocost on the one disk the root is on. A root on two disks or
/// none, a `dev` file that is not a device number, or a refused write is
/// an error, which the boot records as `degraded`.
pub(crate) fn enable() -> Result<Enabled, Errno> {
    if !watchdog::linux::machine_init() {
        return Ok(Enabled::Namespace);
    }
    let disks = data::linux::root_disks()?;
    let disk = data::one_disk(&disks).ok_or(Errno::NODEV)?;
    let dev = open(
        format!("/sys/class/block/{disk}/dev"),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let mut buf = [0u8; DEV_MAX];
    let n = read(&dev, &mut buf)?;
    let line = qos_line(buf.get(..n).unwrap_or_default()).ok_or(Errno::INVAL)?;
    let qos = open(
        format!("{}/{QOS}", cgroups::MOUNT),
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let written = write(&qos, line.as_bytes())?;
    if written == line.len() {
        Ok(Enabled::On)
    } else {
        Err(Errno::IO)
    }
}
