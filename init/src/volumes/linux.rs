//! The system calls behind `volumes::run`: the partition on the root's disk,
//! `$DATA`'s `made`, the templates in the root, the mount and the grow.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{
    FileType, Mode, OFlags, ResolveFlags, fchmod, fchown, fstat, fsync, mkdirat, open, openat,
    openat2,
};
use rustix::io::{Errno, pread, pwrite, write as write_fd};
use rustix::mount::{MountFlags, mount};
use rustix::process::{Gid, Uid};

use super::{
    BLOCK, Dir, MADE, MOUNT_DIR, Made, PARTITION, Partition, TEMPLATES, VolumesOps, table,
};
use crate::data::beneath::{self, Read};
use crate::data::linux::{io_errno, partitions, root_disks};
use crate::data::{matching, one_disk};
use crate::sys;

/// The partition, open on its block device.
pub(crate) struct Device(OwnedFd);

impl AsFd for Device {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Partition for Device {
    fn write_at(&mut self, at: u64, bytes: &[u8]) -> Result<(), i32> {
        let mut done = 0usize;
        while let Some(rest) = bytes.get(done..)
            && !rest.is_empty()
        {
            let offset = at
                .checked_add(u64::try_from(done).map_err(|_| Errno::INVAL.raw_os_error())?)
                .ok_or(Errno::INVAL.raw_os_error())?;
            match pwrite(&self.0, rest, offset) {
                Ok(0) => return Err(Errno::IO.raw_os_error()),
                Ok(n) => done = done.saturating_add(n),
                Err(Errno::INTR) => {}
                Err(e) => return Err(e.raw_os_error()),
            }
        }
        Ok(())
    }

    fn sync(&mut self) -> Result<(), i32> {
        fsync(&self.0).map_err(Errno::raw_os_error)
    }
}

/// Fills `to` from the device's first bytes.
fn read_from_start(from: &Device, to: &mut [u8]) -> Result<(), i32> {
    let mut filled = 0usize;
    while let Some(rest) = to.get_mut(filled..)
        && !rest.is_empty()
    {
        let at = u64::try_from(filled).map_err(|_| Errno::INVAL.raw_os_error())?;
        match pread(&from.0, rest, at) {
            Ok(0) => return Err(Errno::IO.raw_os_error()),
            Ok(n) => filled = filled.saturating_add(n),
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.raw_os_error()),
        }
    }
    Ok(())
}

/// The root's disk, open for reading and writing, and its size in sectors.
pub(crate) fn whole_disk() -> Result<(Device, u64), i32> {
    let disks = root_disks().map_err(Errno::raw_os_error)?;
    let disk = one_disk(&disks).ok_or(Errno::NODEV.raw_os_error())?;
    // Not O_EXCL: the root and `$DATA` are mounted from its partitions.
    let fd = open(
        format!("/dev/{disk}"),
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(Errno::raw_os_error)?;
    let st = fstat(&fd).map_err(Errno::raw_os_error)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::BlockDevice {
        return Err(Errno::NOTBLK.raw_os_error());
    }
    let length = sys::block_size(&fd).map_err(|e| io_errno(&e).raw_os_error())?;
    Ok((Device(fd), length.checked_div(512).unwrap_or(0)))
}

/// The disk's first [`table::HEAD`] bytes.
pub(crate) fn disk_head(disk: &Device) -> Result<Vec<u8>, i32> {
    let mut head = vec![0u8; table::HEAD];
    read_from_start(disk, &mut head)?;
    Ok(head)
}

/// The ops, over `$DATA` once it is open.
pub(crate) struct Linux<'a> {
    pub(crate) data: Option<&'a OwnedFd>,
}

/// `made`'s directory and name beneath `$DATA`.
fn made_parts() -> (&'static str, &'static str) {
    MADE.rsplit_once('/').unwrap_or(("", MADE))
}

impl VolumesOps for Linux<'_> {
    type Part = Device;

    fn open(&mut self) -> Result<Option<(Device, u64)>, i32> {
        let disks = root_disks().map_err(Errno::raw_os_error)?;
        let disk = one_disk(&disks).ok_or(Errno::NODEV.raw_os_error())?;
        let found = partitions().map_err(|e| io_errno(&e).raw_os_error())?;
        let name = match matching(&found, &disk, PARTITION).as_slice() {
            [] => return Ok(None),
            [one] => (*one).to_owned(),
            // As with the data partition: two that claim the name are both
            // left alone.
            _ => return Err(Errno::EXIST.raw_os_error()),
        };
        // O_EXCL on a block device: nothing else may have it open, and
        // nothing may mount it while PID 1 does.
        let fd = open(
            format!("/dev/{name}"),
            OFlags::RDWR | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(Errno::raw_os_error)?;
        let st = fstat(&fd).map_err(Errno::raw_os_error)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::BlockDevice {
            return Err(Errno::NOTBLK.raw_os_error());
        }
        let length = sys::block_size(&fd).map_err(|e| io_errno(&e).raw_os_error())?;
        Ok(Some((Device(fd), length)))
    }

    fn disk(&mut self) -> Result<(Device, u64), i32> {
        whole_disk()
    }

    fn head(&mut self, disk: &mut Device) -> Result<Vec<u8>, i32> {
        disk_head(disk)
    }

    fn resized(&mut self, disk: &mut Device, plan: &table::Plan) -> Result<(), i32> {
        // The one behind goes first, or the larger one would lie over it.
        // Nothing has it open. The kernel gives a partition added this way
        // no name, so it stays away until the next boot reads the table.
        sys::partition_gone(&disk.0, plan.sums.number)
            .and_then(|()| {
                let v = plan.volumes;
                sys::partition_resized(&disk.0, v.number, v.start, v.length)
            })
            .map_err(|e| io_errno(&e).raw_os_error())
    }

    fn first_block(&mut self, part: &mut Device) -> Result<[u8; BLOCK], i32> {
        let mut block = [0u8; BLOCK];
        read_from_start(part, &mut block)?;
        Ok(block)
    }

    fn made(&mut self) -> Made {
        let Some(data) = self.data else {
            return Made::Unknown;
        };
        match beneath::read(data, MADE, 64) {
            Ok(None) => Made::No,
            Ok(Some(_)) => Made::Yes,
            Err(Read::NotRegular | Read::Unreadable) => Made::Unknown,
        }
    }

    fn template(&mut self, power: u32) -> Result<Vec<u8>, i32> {
        let path = format!("{TEMPLATES}/{power}.tpl");
        let bytes = std::fs::read(path).map_err(|e| io_errno(&e).raw_os_error())?;
        if bytes.len() > super::MAX_TEMPLATE {
            return Err(Errno::FBIG.raw_os_error());
        }
        Ok(bytes)
    }

    fn record_made(&mut self) -> Result<(), i32> {
        let data = self.data.ok_or(Errno::NOENT.raw_os_error())?;
        let (dir, name) = made_parts();
        let dir = openat2(
            data,
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
        )
        .map_err(Errno::raw_os_error)?;
        match openat(
            &dir,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o400),
        ) {
            Ok(fd) => {
                let line = b"made\n";
                let n = write_fd(&fd, line).map_err(Errno::raw_os_error)?;
                if n != line.len() {
                    return Err(Errno::IO.raw_os_error());
                }
                fsync(&fd).map_err(Errno::raw_os_error)?;
            }
            // There from a boot cut short after it: what it says holds.
            Err(Errno::EXIST) => {}
            Err(e) => return Err(e.raw_os_error()),
        }
        fsync(&dir).map_err(Errno::raw_os_error)
    }

    fn mount(&mut self) -> Result<(), i32> {
        let disks = root_disks().map_err(Errno::raw_os_error)?;
        let disk = one_disk(&disks).ok_or(Errno::NODEV.raw_os_error())?;
        let found = partitions().map_err(|e| io_errno(&e).raw_os_error())?;
        let names = matching(&found, &disk, PARTITION);
        let [name] = names.as_slice() else {
            return Err(Errno::NODEV.raw_os_error());
        };
        mount(
            format!("/dev/{name}"),
            MOUNT_DIR,
            "xfs",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            None,
        )
        .map_err(Errno::raw_os_error)
    }

    fn grow(&mut self, blocks: u64) -> Result<bool, i32> {
        let fd = open(
            MOUNT_DIR,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(Errno::raw_os_error)?;
        let (now, imaxpct) = sys::xfs_size(&fd).map_err(|e| io_errno(&e).raw_os_error())?;
        if now >= blocks {
            return Ok(false);
        }
        sys::xfs_grow(&fd, blocks, imaxpct).map_err(|e| io_errno(&e).raw_os_error())?;
        Ok(true)
    }

    fn dir(&mut self, dir: &Dir) -> Result<(), i32> {
        let errno = Errno::raw_os_error;
        // A name, not a path: the config's checks hold names to a-z, 0-9
        // and -, and this holds anyway.
        if dir.name.is_empty() || dir.name.contains('/') || dir.name.starts_with('.') {
            return Err(Errno::INVAL.raw_os_error());
        }
        let root = open(
            MOUNT_DIR,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(errno)?;
        match mkdirat(&root, dir.name.as_str(), Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(e.raw_os_error()),
        }
        let fd = openat2(
            &root,
            dir.name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
        )
        .map_err(errno)?;
        // Owner first: `fchown` clears the setuid and setgid bits.
        fchown(
            &fd,
            Some(Uid::from_raw(dir.uid)),
            Some(Gid::from_raw(dir.gid)),
        )
        .map_err(errno)?;
        fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(errno)
    }
}
