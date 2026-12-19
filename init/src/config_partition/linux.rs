//! The system calls behind `config_partition::open`: sysfs, and the open
//! of the device as root before the drop. sysfs is the kernel's own, so
//! what it says is trusted; names from it are still checked before they
//! are put after `/dev/` or under `/sys/class/block/`.

use std::os::fd::OwnedFd;

use rustix::fs::{Mode, OFlags, major, minor, open};
use rustix::io::{Errno, read};

use super::{ConfigOps, Extent, Opened};
use crate::data::linux::{io_errno, partitions, root_disks};
use crate::data::{Partition, plain_name};
use crate::sys;

const CLASS_BLOCK: &str = "/sys/class/block";
/// The most a sysfs number file is read: one decimal `u64` and a newline.
const NUMBER_MAX: usize = 32;

/// The config partition's ops; `fd` is the partition once it is open.
#[derive(Default)]
pub(crate) struct Sysfs {
    pub(crate) fd: Option<OwnedFd>,
}

impl ConfigOps for Sysfs {
    fn root_disks(&mut self) -> Result<Vec<String>, i32> {
        root_disks().map_err(Errno::raw_os_error)
    }

    fn partitions(&mut self) -> Result<Vec<Partition>, i32> {
        partitions().map_err(|e| io_errno(&e).raw_os_error())
    }

    fn extents(&mut self, disk: &str) -> Result<Vec<(String, Extent)>, i32> {
        extents(disk).map_err(Errno::raw_os_error)
    }

    fn disk_sectors(&mut self, disk: &str) -> Result<u64, i32> {
        number(&format!("{}/size", class(disk)?)).map_err(Errno::raw_os_error)
    }

    fn dev(&mut self, name: &str) -> Result<(u32, u32), i32> {
        let text = small(&format!("{}/dev", class(name)?)).map_err(Errno::raw_os_error)?;
        super::parse_dev(&text).ok_or(Errno::INVAL.raw_os_error())
    }

    fn open(&mut self, name: &str) -> Result<Opened, i32> {
        if !plain_name(name.as_bytes()) {
            return Err(Errno::INVAL.raw_os_error());
        }
        // Read-write: the join zeroes the partition once it has joined.
        // Close-on-exec, though PID 1 only forks: no `execve` may ever
        // carry it.
        let fd = open(
            format!("/dev/{name}"),
            OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NOCTTY,
            Mode::empty(),
        )
        .map_err(Errno::raw_os_error)?;
        let stat = rustix::fs::fstat(&fd).map_err(Errno::raw_os_error)?;
        if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::BlockDevice {
            return Err(Errno::NOTBLK.raw_os_error());
        }
        let bytes = sys::block_size(&fd).map_err(|e| io_errno(&e).raw_os_error())?;
        self.fd = Some(fd);
        Ok(Opened {
            rdev: (major(stat.st_rdev), minor(stat.st_rdev)),
            bytes,
        })
    }

    fn close(&mut self) {
        self.fd = None;
    }
}

/// `/sys/class/block/<name>`, for a name that is safe to put there.
fn class(name: &str) -> Result<String, i32> {
    if plain_name(name.as_bytes()) {
        Ok(format!("{CLASS_BLOCK}/{name}"))
    } else {
        Err(Errno::INVAL.raw_os_error())
    }
}

/// Every partition of `disk`: the entries of its sysfs directory that have
/// a `start`, each with its `start` and `size`.
fn extents(disk: &str) -> Result<Vec<(String, Extent)>, Errno> {
    let dir = class(disk).map_err(Errno::from_raw_os_error)?;
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&dir).map_err(|e| io_errno(&e))? {
        let name = entry
            .map_err(|e| io_errno(&e))?
            .file_name()
            .to_string_lossy()
            .into_owned();
        if !plain_name(name.as_bytes()) {
            continue;
        }
        let start = match number(&format!("{dir}/{name}/start")) {
            Ok(start) => start,
            // Not a partition: `queue`, `holders` and the like.
            Err(Errno::NOENT | Errno::NOTDIR) => continue,
            Err(e) => return Err(e),
        };
        let sectors = number(&format!("{dir}/{name}/size"))?;
        found.push((name, Extent { start, sectors }));
    }
    Ok(found)
}

/// A sysfs file holding one decimal number.
fn number(path: &str) -> Result<u64, Errno> {
    let text = small(path)?;
    text.trim_end_matches('\n')
        .parse::<u64>()
        .map_err(|_| Errno::INVAL)
}

/// A small sysfs file, as text.
fn small(path: &str) -> Result<String, Errno> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let mut buf = [0u8; NUMBER_MAX];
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
    let bytes = buf.get(..filled).ok_or(Errno::INVAL)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| Errno::INVAL)
}
