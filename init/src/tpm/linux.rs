//! The system calls behind the TPM steps. The device is opened `O_PATH`
//! without following a link, never for reading or writing, so no TPM
//! session is opened; it is checked against the number sysfs gives it and
//! changed only through that fd. securityfs is mounted read-only for the
//! one read and unmounted before anything is written.

use std::os::fd::{AsRawFd, OwnedFd};

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, ResolveFlags, chmodat, chownat, fchmod, fchown, fstat,
    fsync, major, minor, open, openat2, renameat, unlinkat,
};
use rustix::io::{Errno, read, write};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
use rustix::process::{Gid, Uid};

use super::{
    Access, BIOS_LOG, DEVICE, DEVICE_MODE, DEVICE_NUMBER, DEVICE_NUMBER_MAX, Device, EVENT_LOG,
    EVENT_LOG_MODE, EVENT_LOG_NEW, Holder, Log, MAX_EVENT_LOG, SECURITYFS, fits,
    parse_device_number,
};

/// Gives `/dev/tpmrm0` to the holder's group, 0660, when there is one.
pub(crate) fn give_device(access: Access) -> Result<Device, Errno> {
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
    let text = read_small(DEVICE_NUMBER, DEVICE_NUMBER_MAX)?;
    let want = parse_device_number(&text).ok_or(Errno::INVAL)?;
    if (major(st.st_rdev), minor(st.st_rdev)) != want {
        return Err(Errno::NODEV);
    }
    // Group first, with the mode still 0600, so the device is never open to
    // a group it was not meant for. `fchown` and `fchmod` refuse an
    // `O_PATH` fd: the owner is set through the fd itself, and the mode
    // through its `/proc/self/fd` link, which names this inode and no path.
    chownat(
        &fd,
        "",
        Some(Uid::from_raw(access.uid)),
        Some(Gid::from_raw(access.gid)),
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

/// Copies the firmware's event log to `$DATA/join/eventlog`, or removes a
/// copy an earlier, unfinished first boot left when there is none to make.
pub(crate) fn copy_event_log(data: &OwnedFd, holder: Holder) -> Result<Log, Errno> {
    let log = read_log()?;
    let join = openat2(
        data,
        "join",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )?;
    let name = |path: &'static str| path.strip_prefix("join/").unwrap_or(path);
    let Some(bytes) = log.bytes() else {
        remove(&join, name(EVENT_LOG))?;
        return Ok(log.outcome());
    };
    // The directory is the join's, and an earlier, unfinished first boot ran
    // it: whatever it left under this name is removed, never opened. A FIFO
    // would hold PID 1 in the open, and a hard link would give the join
    // another file on `$DATA`.
    remove(&join, name(EVENT_LOG_NEW))?;
    let fd = openat2(
        &join,
        name(EVENT_LOG_NEW),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o400),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )?;
    // Owner first: `fchown` clears the setuid and setgid bits.
    fchown(
        &fd,
        Some(Uid::from_raw(holder.uid)),
        Some(Gid::from_raw(holder.dir_gid)),
    )?;
    fchmod(&fd, Mode::from_raw_mode(EVENT_LOG_MODE))?;
    let mut done = 0;
    while let Some(rest) = bytes.get(done..)
        && !rest.is_empty()
    {
        match write(&fd, rest) {
            Ok(0) => return Err(Errno::NOSPC),
            Ok(n) => done = done.saturating_add(n),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e),
        }
    }
    fsync(&fd)?;
    drop(fd);
    renameat(&join, name(EVENT_LOG_NEW), &join, name(EVENT_LOG))?;
    fsync(&join)?;
    Ok(Log::Copied)
}

/// Removes `name` beneath `dir`, when it is there.
fn remove(dir: &OwnedFd, name: &str) -> Result<(), Errno> {
    match unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

/// What the read of the firmware's log found.
enum Read {
    Log(Vec<u8>),
    Absent,
    TooLong,
}

impl Read {
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Read::Log(b) => Some(b),
            Read::Absent | Read::TooLong => None,
        }
    }

    fn outcome(&self) -> Log {
        match self {
            Read::Log(_) => Log::Copied,
            Read::Absent => Log::Absent,
            Read::TooLong => Log::TooLong,
        }
    }
}

/// Mounts securityfs read-only, reads the log and unmounts it again,
/// whatever the read did. A failed unmount is the step's failure, since
/// securityfs is never left mounted after boot.
fn read_log() -> Result<Read, Errno> {
    mount(
        "securityfs",
        SECURITYFS,
        "securityfs",
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        None,
    )?;
    let read = read_bios_log();
    unmount(SECURITYFS, UnmountFlags::empty())?;
    read
}

fn read_bios_log() -> Result<Read, Errno> {
    let path = format!("{SECURITYFS}/{BIOS_LOG}");
    // One byte over the bound shows a log that is too long.
    match read_small(&path, MAX_EVENT_LOG.saturating_add(1)) {
        Ok(b) if fits(b.len()) => Ok(Read::Log(b)),
        Ok(_) => Ok(Read::TooLong),
        Err(Errno::NOENT) => Ok(Read::Absent),
        Err(e) => Err(e),
    }
}

/// Reads at most `max` bytes of a kernel file.
pub(crate) fn read_small(path: &str, max: usize) -> Result<Vec<u8>, Errno> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let mut buf = vec![0u8; max];
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..)
        && !rest.is_empty()
    {
        match read(&fd, rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}
