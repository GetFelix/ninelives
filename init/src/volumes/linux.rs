//! The system calls behind `volumes::run`: the partition on the root's disk,
//! `$DATA`'s `made`, the templates in the root, the mount and the grow.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, ResolveFlags, fchmod, fchown, fstat, fsync, major, minor,
    mkdirat, open, openat, openat2, renameat, unlinkat,
};
use rustix::io::{Errno, pread, pwrite, write as write_fd};
use rustix::mount::{MountFlags, mount};
use rustix::process::{Gid, Uid};

use super::{
    BLOCK, Dir, MADE, MOUNT_DIR, Made, Mapper, PARTITION, Partition, SECTOR, SumsPart, TEMPLATES,
    VolumesOps, table,
};
use crate::data::beneath::{self, Read};
use crate::data::linux::{dev_name, io_errno, numbered, partitions, root_disks};
use crate::data::{matching, one_disk};
use crate::sealed;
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
pub(crate) fn read_from_start(from: &Device, to: &mut [u8]) -> Result<(), i32> {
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

/// The directory of `path` beneath `$DATA`, without following a link, and
/// the name in it.
fn directory<'p>(data: &OwnedFd, path: &'p str) -> Result<(OwnedFd, &'p str), i32> {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let dir = openat2(
        data,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )
    .map_err(Errno::raw_os_error)?;
    Ok((dir, name))
}

/// Writes `bytes` to `name` in `dir` as a new file, 0400, and syncs it.
fn new_file(dir: &OwnedFd, name: &str, bytes: &[u8]) -> Result<(), Errno> {
    let fd = openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o400),
    )?;
    if write_fd(&fd, bytes)? != bytes.len() {
        return Err(Errno::IO);
    }
    fsync(&fd)
}

/// Opens `/dev/<name>`, a block device.
pub(crate) fn block_device(name: &str, flags: OFlags) -> Result<OwnedFd, i32> {
    let fd = open(
        format!("/dev/{name}"),
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(Errno::raw_os_error)?;
    let st = fstat(&fd).map_err(Errno::raw_os_error)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::BlockDevice {
        return Err(Errno::NOTBLK.raw_os_error());
    }
    Ok(fd)
}

/// A block device's `major:minor`.
pub(crate) fn number_of(fd: &OwnedFd) -> Result<(u32, u32), i32> {
    let st = fstat(fd).map_err(Errno::raw_os_error)?;
    Ok((major(st.st_rdev), minor(st.st_rdev)))
}

/// The device mapper's control device, and the devices it maps.
pub(crate) struct DeviceMapper;

impl Mapper for DeviceMapper {
    type Part = Device;

    fn dm(&mut self, nr: u8, mut message: Vec<u8>) -> Result<Vec<u8>, i32> {
        let control = open(
            "/dev/mapper/control",
            OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(Errno::raw_os_error)?;
        sys::dm_call(&control, sealed::dm::request(nr), &mut message)
            .map_err(|e| io_errno(&e).raw_os_error())?;
        Ok(message)
    }

    fn mapped(&mut self, dev: (u32, u32)) -> Result<(Device, u64), i32> {
        let name = dev_name(dev.0, dev.1).map_err(Errno::raw_os_error)?;
        let fd = block_device(&name, OFlags::RDWR | OFlags::EXCL)?;
        if number_of(&fd)? != dev {
            return Err(Errno::NODEV.raw_os_error());
        }
        let length = sys::block_size(&fd).map_err(|e| io_errno(&e).raw_os_error())?;
        Ok((Device(fd), length))
    }
}

impl Mapper for Linux<'_> {
    type Part = Device;

    fn dm(&mut self, nr: u8, message: Vec<u8>) -> Result<Vec<u8>, i32> {
        DeviceMapper.dm(nr, message)
    }

    fn mapped(&mut self, dev: (u32, u32)) -> Result<(Device, u64), i32> {
        DeviceMapper.mapped(dev)
    }
}

impl VolumesOps for Linux<'_> {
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
        // no name, so only sealing, which finds it by its number, sees it
        // before the next boot reads the table.
        // It comes back at its new place for sealing (0037), with no name.
        let (v, b) = (plan.volumes, plan.sums);
        sys::partition_gone(&disk.0, b.number)
            .and_then(|()| sys::partition_resized(&disk.0, v.number, v.start, v.length))
            .and_then(|()| sys::partition_added(&disk.0, b.number, b.start, b.length))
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
        let (dir, name) = directory(data, MADE)?;
        match new_file(&dir, name, b"made\n") {
            // There from a boot cut short after it: what it says holds.
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(e.raw_os_error()),
        }
        fsync(&dir).map_err(Errno::raw_os_error)
    }

    fn mount(&mut self, mapped: Option<(u32, u32)>) -> Result<(), i32> {
        let name = if let Some((major, minor)) = mapped {
            dev_name(major, minor).map_err(Errno::raw_os_error)?
        } else {
            let disks = root_disks().map_err(Errno::raw_os_error)?;
            let disk = one_disk(&disks).ok_or(Errno::NODEV.raw_os_error())?;
            let found = partitions().map_err(|e| io_errno(&e).raw_os_error())?;
            let names = matching(&found, &disk, PARTITION);
            let [name] = names.as_slice() else {
                return Err(Errno::NODEV.raw_os_error());
            };
            (*name).to_owned()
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

    fn switch(&mut self) -> bool {
        rustix::fs::stat(sealed::SWITCH)
            .is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::RegularFile)
    }

    fn sums(&mut self, added: Option<table::Span>) -> Result<Option<SumsPart>, i32> {
        let disks = root_disks().map_err(Errno::raw_os_error)?;
        let disk = one_disk(&disks).ok_or(Errno::NODEV.raw_os_error())?;
        let name = if let Some(span) = added {
            numbered(&disk, span.number).map_err(Errno::raw_os_error)?
        } else {
            let found = partitions().map_err(|e| io_errno(&e).raw_os_error())?;
            match matching(&found, &disk, table::SUMS).as_slice() {
                [] => None,
                [one] => Some((*one).to_owned()),
                _ => return Err(Errno::EXIST.raw_os_error()),
            }
        };
        let Some(name) = name else {
            return Ok(None);
        };
        // Only read, and closed before the device mapper claims it.
        let (first, dev) = sums_head(&name)?;
        Ok(Some(SumsPart { first, dev }))
    }

    fn number(&mut self, part: &Device) -> Result<(u32, u32), i32> {
        number_of(&part.0)
    }

    fn keys(&mut self) -> Result<Option<Vec<u8>>, i32> {
        let data = self.data.ok_or(Errno::NOENT.raw_os_error())?;
        beneath::read(data, sealed::KEY_FILE, sealed::KEY_FILE_LEN)
            .map_err(|_| Errno::IO.raw_os_error())
    }

    fn record_keys(&mut self, bytes: &[u8]) -> Result<(), i32> {
        let data = self.data.ok_or(Errno::NOENT.raw_os_error())?;
        let (dir, name) = directory(data, sealed::KEY_FILE)?;
        let new = format!("{name}.new");
        // One a power cut left half written is nobody's key yet.
        match unlinkat(&dir, &new, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(e.raw_os_error()),
        }
        new_file(&dir, &new, bytes)
            .and_then(|()| renameat(&dir, &new, &dir, name))
            .and_then(|()| fsync(&dir))
            .map_err(Errno::raw_os_error)
    }

    fn clear_sums(&mut self, dev: (u32, u32)) -> Result<(), i32> {
        let name = dev_name(dev.0, dev.1).map_err(Errno::raw_os_error)?;
        let fd = block_device(&name, OFlags::RDWR | OFlags::EXCL)?;
        if number_of(&fd)? != dev {
            return Err(Errno::NODEV.raw_os_error());
        }
        let mut device = Device(fd);
        device.write_at(0, &[0; sealed::SUPERBLOCK])?;
        device.sync()
    }

    fn random(&mut self) -> Result<[u8; sealed::PART_KEY], i32> {
        let mut bytes = [0u8; sealed::PART_KEY];
        let mut filled = 0usize;
        while let Some(rest) = bytes.get_mut(filled..)
            && !rest.is_empty()
        {
            match rustix::rand::getrandom(rest, rustix::rand::GetRandomFlags::empty()) {
                Ok(n) => filled = filled.saturating_add(n),
                Err(Errno::INTR) => {}
                Err(e) => return Err(e.raw_os_error()),
            }
        }
        Ok(bytes)
    }
}

/// `init probe seal`: the device-mapper part of sealing (0037) on two block
/// devices a root test names, with the key file at `key_file`, made there
/// the first time: the first call formats and opens, a later one opens. The
/// encrypted device's name in `/dev` and its length in bytes.
#[cfg(feature = "test-image")]
pub(crate) fn seal_on(
    volumes: &str,
    sums: &str,
    key_file: &str,
) -> Result<(String, u64), super::Failure> {
    use super::{KEYS, MAP, SUMS};
    let fail = |step| move |errno| super::Failure { step, errno };
    let vol =
        number_of(&block_device(volumes, OFlags::RDONLY).map_err(fail(MAP))?).map_err(fail(MAP))?;
    let (first, sums_dev) = sums_head(sums).map_err(fail(SUMS))?;
    let keys = match std::fs::read(key_file) {
        Ok(bytes) => {
            sealed::Keys::decode(&bytes).map_err(|_| fail(KEYS)(Errno::INVAL.raw_os_error()))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut random = [0u8; sealed::PART_KEY];
            rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
                .map_err(|e| fail(KEYS)(e.raw_os_error()))?;
            let keys = sealed::Keys::from_random(&random);
            std::fs::write(key_file, keys.encode())
                .map_err(|e| fail(KEYS)(io_errno(&e).raw_os_error()))?;
            keys
        }
        Err(e) => return Err(fail(KEYS)(io_errno(&e).raw_os_error())),
    };
    let provided = match sealed::sums(&first) {
        sealed::Sums::Sealed => {
            Some(sealed::provided(&first).ok_or(fail(SUMS)(Errno::INVAL.raw_os_error()))?)
        }
        // The test's new file: zeros.
        sealed::Sums::Other => None,
    };
    let (part, length, dev) =
        super::open_sealed(&mut DeviceMapper, vol, sums_dev, &keys, provided).map_err(fail(MAP))?;
    drop(part);
    Ok((
        dev_name(dev.0, dev.1).map_err(|e| fail(MAP)(e.raw_os_error()))?,
        length,
    ))
}

/// `init probe unseal`: the two mappings removed, the encryption first.
#[cfg(feature = "test-image")]
pub(crate) fn unseal() -> Result<(), i32> {
    for name in [sealed::CRYPT_NAME, sealed::INTEGRITY_NAME] {
        let message = sealed::dm::message(name, 0, &[]).map_err(|_| Errno::INVAL.raw_os_error())?;
        // The host's udev may still be looking at it.
        for tries in 0..50 {
            match DeviceMapper.dm(sealed::dm::DEV_REMOVE, message.clone()) {
                Err(e) if e == Errno::BUSY.raw_os_error() && tries < 49 => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                done => {
                    done?;
                    break;
                }
            }
        }
    }
    Ok(())
}

/// The sums partition's first sector, read past the page cache's copy
/// (which a read before the device mapper formatted it may have left), and
/// its `major:minor`.
fn sums_head(name: &str) -> Result<([u8; SECTOR], (u32, u32)), i32> {
    let fd = block_device(name, OFlags::RDONLY)?;
    rustix::fs::fadvise(&fd, 0, None, rustix::fs::Advice::DontNeed).map_err(Errno::raw_os_error)?;
    let mut first = [0u8; SECTOR];
    let dev = number_of(&fd)?;
    read_from_start(&Device(fd), &mut first)?;
    Ok((first, dev))
}
