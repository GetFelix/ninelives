//! The system calls behind `data::mount`: sysfs, `/dev` and the mount.
//! sysfs and devtmpfs are the kernel's own, mounted by PID 1 in step 1, so
//! what they say is trusted; names from them are still checked before they
//! are put after `/dev/`.

use std::ffi::CString;
use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, ResolveFlags, fchmod, fchown, major, minor, mkdirat,
    open, openat2, stat, statat,
};
use rustix::io::{Errno, read};
use rustix::mount::{MountFlags, mount};
use rustix::process::{Gid, Uid};
use rustix::time::{ClockId, clock_gettime};

use super::beneath::{self, Read};
use super::{Block, DataOps, Dir, Partition, Stage, UEVENT_MAX, inodes, parse_uevent};
use crate::approval::{self, Fingerprint};
use crate::config::{self, Config, Machine, Role};
use crate::select::{self, ENV_FILE_MAX, JoinEnv, ROLE_FILE_MAX, RoleFile};
use crate::sys;

/// The data partition's ops; `data` is `$DATA` once it is open.
#[derive(Default)]
pub(crate) struct Sysfs {
    pub(crate) data: Option<OwnedFd>,
}

impl DataOps for Sysfs {
    fn root_disks(&mut self) -> Result<Vec<String>, i32> {
        root_disks().map_err(Errno::raw_os_error)
    }

    fn partitions(&mut self) -> Result<Vec<Partition>, i32> {
        partitions().map_err(|e| e.raw_os_error().unwrap_or(Errno::IO.raw_os_error()))
    }

    fn node_ready(&mut self, name: &str) -> bool {
        statat(CWD, dev(name), AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::BlockDevice)
    }

    fn unlock(&mut self, name: &str, machine: &Machine) -> Result<String, crate::machine::Failure> {
        let policy = machine
            .encryption_policy()
            .map_err(super::crypt::CryptError::to_failure)?;
        if policy == super::crypt::EncryptionPolicy::Off {
            return Ok(name.to_owned());
        }
        let mut backend = super::crypt_linux::LinuxCryptBackend;
        let mut tpm =
            super::tpm_seal::Tpm2Sealer::new(super::crypt_linux::LinuxTpmTransport::default());
        let outcome = super::crypt::provision_or_unlock(
            &mut backend,
            &mut tpm,
            name,
            &machine.data_partition,
            &policy,
        )
        .map_err(super::crypt::CryptError::to_failure)?;
        Ok(outcome.mount_device().to_owned())
    }

    fn mount(&mut self, name: &str, machine: &Machine) -> Result<(), i32> {
        let data =
            CString::new(super::options(machine)).map_err(|_| Errno::INVAL.raw_os_error())?;
        mount(
            dev(name),
            machine.data_mount.as_str(),
            machine.data_fstype.as_str(),
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            Some(data.as_c_str()),
        )
        .map_err(Errno::raw_os_error)
    }

    fn open(&mut self, machine: &Machine) -> Result<(), i32> {
        let fd = open(
            machine.data_mount.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(Errno::raw_os_error)?;
        self.data = Some(fd);
        Ok(())
    }

    fn now(&mut self) -> Duration {
        let t = clock_gettime(ClockId::Monotonic);
        let secs = u64::try_from(t.tv_sec).unwrap_or(0);
        let nanos = u32::try_from(t.tv_nsec).unwrap_or(0);
        Duration::new(secs, nanos)
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// Step 5 for one directory, beneath `data`: made if missing, then opened
/// without following any link or leaving the partition, and changed only
/// through that fd: owner and mode, then its project id, which what is made
/// in it inherits (except in `$DATA` itself, project 0), then the project's
/// quota. What is inside it is never touched. A link, a file or another
/// mount in its place fails, and the machine is `degraded`.
pub(crate) fn make_dir(data: &OwnedFd, dir: &Dir) -> Result<(), (Stage, Errno)> {
    let fd = open_dir(data, dir).map_err(|e| (Stage::Dir, e))?;
    set(&fd, dir).map_err(|e| (Stage::Dir, e))?;
    sys::set_project(&fd, dir.project, !dir.path.is_empty())
        .map_err(|e| (Stage::Project, io_errno(&e)))?;
    sys::set_project_quota(&fd, dir.project, dir.quota, inodes(dir.quota))
        .map_err(|e| (Stage::Quota, io_errno(&e)))
}

/// The test image's planted link (`fault`): `fault::PLANT_DIR` beneath
/// `data`, made root's with mode 0755 if it is not there, and in it
/// `fault::PLANT_NAME`, a link to `fault::PLANT_TARGET`. Either already
/// there is fine; the directory is opened without following a link.
#[cfg(feature = "test-image")]
pub(crate) fn plant_link(data: &OwnedFd) -> Result<(), Errno> {
    use crate::fault::{PLANT_DIR, PLANT_NAME, PLANT_TARGET};
    match mkdirat(data, PLANT_DIR, Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(e),
    }
    let dir = beneath(data, PLANT_DIR)?;
    match rustix::fs::symlinkat(PLANT_TARGET, &dir, PLANT_NAME) {
        Ok(()) | Err(Errno::EXIST) => Ok(()),
        Err(e) => Err(e),
    }
}

/// The test image's planted credential (`fault`): `fault::CREDENTIAL_NAME`
/// in `fault::CREDENTIAL_DIR`, which step 5 has just made, holding
/// `fault::CREDENTIAL_VALUE` with mode `fault::CREDENTIAL_MODE`. It takes
/// its group from the setgid directory, as the join's files do. The
/// directory is opened without following a link and the file made with
/// `O_EXCL`; one already there from an earlier boot is left as it is.
#[cfg(feature = "test-image")]
pub(crate) fn plant_credential(data: &OwnedFd) -> Result<(), Errno> {
    use std::io::Write;

    use crate::fault::{CREDENTIAL_DIR, CREDENTIAL_MODE, CREDENTIAL_NAME, CREDENTIAL_VALUE};
    let dir = beneath(data, CREDENTIAL_DIR)?;
    let fd = match rustix::fs::openat(
        &dir,
        CREDENTIAL_NAME,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(CREDENTIAL_MODE),
    ) {
        Ok(fd) => fd,
        Err(Errno::EXIST) => return Ok(()),
        Err(e) => return Err(e),
    };
    // The umask may have taken bits off; the mode is set, not hoped for.
    fchmod(&fd, Mode::from_raw_mode(CREDENTIAL_MODE))?;
    std::fs::File::from(fd)
        .write_all(CREDENTIAL_VALUE.as_bytes())
        .map_err(|e| io_errno(&e))
}

/// The test image's writer block (`fault`): what `probe-writer` left in
/// `fault::WRITER_DIR`, read before this boot makes that directory. No
/// directory or no file is `None`; the file is opened without following a
/// link or blocking, and must be a regular file; at most one byte more
/// than the block is read, so a longer file reads as wrong.
#[cfg(feature = "test-image")]
pub(crate) fn writer_block(data: &OwnedFd) -> Result<Option<Vec<u8>>, Errno> {
    use std::io::Read;

    use crate::fault::WRITER_DIR;
    use crate::probe::writer::{BLOCK, BLOCK_NAME};
    let dir = match beneath(data, WRITER_DIR) {
        Ok(dir) => dir,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e),
    };
    let fd = match rustix::fs::openat(
        &dir,
        BLOCK_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e),
    };
    if FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) != FileType::RegularFile {
        return Err(Errno::INVAL);
    }
    let mut out = Vec::with_capacity(BLOCK + 1);
    std::fs::File::from(fd)
        .take(u64::try_from(BLOCK + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut out)
        .map_err(|e| io_errno(&e))?;
    Ok(Some(out))
}

/// Each regular file's name and size in one directory.
#[cfg(feature = "test-image")]
pub(crate) type Sizes = Vec<(String, u64)>;

/// The test image's usage read (`fault`): every regular file's name and
/// size in `$DATA/init`, then in `$DATA/init/output`, as earlier boots left
/// them. A directory that is not there yet holds nothing; each is opened
/// without following a link, and a file is never followed or opened.
#[cfg(feature = "test-image")]
pub(crate) fn init_usage(data: &OwnedFd) -> Result<(Sizes, Sizes), Errno> {
    Ok((sizes(data, "init")?, sizes(data, "init/output")?))
}

#[cfg(feature = "test-image")]
fn sizes(data: &OwnedFd, path: &str) -> Result<Sizes, Errno> {
    let dir = match beneath(data, path) {
        Ok(dir) => dir,
        Err(Errno::NOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for entry in rustix::fs::Dir::read_from(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let st = statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            continue;
        }
        let Ok(name) = name.to_str() else {
            continue;
        };
        out.push((name.to_owned(), u64::try_from(st.st_size).unwrap_or(0)));
    }
    Ok(out)
}

fn open_dir(data: &OwnedFd, dir: &Dir) -> Result<OwnedFd, Errno> {
    let (parent, name) = match dir.path.rsplit_once('/') {
        Some((parent, name)) => (beneath(data, parent)?, name),
        None if dir.path.is_empty() => return beneath(data, "."),
        None => (beneath(data, ".")?, dir.path.as_str()),
    };
    match mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(e),
    }
    beneath(&parent, name)
}

/// `$DATA/join/role`, which the join writes (I24). No file is a first
/// boot; anything else that goes wrong is a role that cannot be trusted,
/// with the reason.
pub(crate) fn read_role(data: &OwnedFd) -> RoleFile {
    match beneath::read(data, config::ROLE_FILE, ROLE_FILE_MAX) {
        Ok(None) => RoleFile::Absent,
        Ok(Some(bytes)) => RoleFile::Read(select::parse_role(&bytes)),
        Err(Read::NotRegular) => RoleFile::Read(Err("role file not a regular file")),
        Err(Read::Unreadable) => RoleFile::Read(Err("role file unreadable")),
    }
}

/// `$DATA/join/env`, which the join writes before the role (J8), checked
/// against the config for `role`, the role this boot runs, if any.
pub(crate) fn read_env(
    data: &OwnedFd,
    config: &Config,
    role: Option<Role>,
) -> Result<JoinEnv, &'static str> {
    match beneath::read(data, "join/env", ENV_FILE_MAX) {
        Ok(bytes) => select::parse_env(config, role, bytes.as_deref()),
        Err(Read::NotRegular) => Err("join env not a regular file"),
        Err(Read::Unreadable) => Err("join env unreadable"),
    }
}

/// `$DATA/join/fingerprint`, which a core join writes while it waits for
/// an operator: `None` if there is none, and never shown unless it is in
/// the exact form the join writes.
pub(crate) fn read_fingerprint(data: &OwnedFd) -> Result<Option<Fingerprint>, &'static str> {
    match beneath::read(data, approval::FILE, approval::FILE_MAX) {
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => approval::parse(&bytes).map(Some),
        Err(Read::NotRegular) => Err("fingerprint not a regular file"),
        Err(Read::Unreadable) => Err("fingerprint unreadable"),
    }
}

/// Opens a directory beneath `at`, refusing links, `..` and mount crossings.
fn beneath(at: &OwnedFd, path: &str) -> Result<OwnedFd, Errno> {
    openat2(
        at,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
    )
}

/// Owner first: `fchown` clears the setgid bit, which `fchmod` then sets.
fn set(fd: &OwnedFd, dir: &Dir) -> Result<(), Errno> {
    fchown(
        fd,
        Some(Uid::from_raw(dir.uid)),
        Some(Gid::from_raw(dir.gid)),
    )?;
    fchmod(fd, Mode::from_raw_mode(dir.mode))
}

fn dev(name: &str) -> String {
    format!("/dev/{name}")
}

const CLASS_BLOCK: &str = "/sys/class/block";

/// The root filesystem's device is `/sys/dev/block/<major>:<minor>`. A root
/// that is not on a block device (a tmpfs or an overlay) has none there,
/// and fails with `ENOENT` at once rather than after the wait.
pub(crate) fn root_disks() -> Result<Vec<String>, Errno> {
    let st = stat("/")?;
    let device = format!("/sys/dev/block/{}:{}", major(st.st_dev), minor(st.st_dev));
    let mut under: Vec<String> = match std::fs::read_dir(format!("{device}/slaves")) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(io_errno(&e)),
    };
    if under.is_empty() {
        under.push(block(&device)?.name);
    }
    under.sort();
    under.iter().map(|name| disk_of(name)).collect()
}

/// The disk a block device is on: its parent in sysfs when it is a
/// partition, itself when it is a whole disk.
fn disk_of(name: &str) -> Result<String, Errno> {
    let own = block(&format!("{CLASS_BLOCK}/{name}"))?;
    if own.name != name {
        return Err(Errno::INVAL);
    }
    if !own.partition {
        return Ok(own.name);
    }
    let parent = block(&format!("{CLASS_BLOCK}/{name}/.."))?;
    if parent.partition {
        return Err(Errno::INVAL);
    }
    Ok(parent.name)
}

/// Every labelled partition in sysfs now, with its disk. A device that goes
/// away while it is read is skipped: it is not the one to mount.
pub(crate) fn partitions() -> std::io::Result<Vec<Partition>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(CLASS_BLOCK)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        let Ok(own) = block(&format!("{CLASS_BLOCK}/{name}")) else {
            continue;
        };
        if !own.partition || own.label.is_none() || own.name != name {
            continue;
        }
        let Ok(disk) = disk_of(&name) else {
            continue;
        };
        found.push(Partition {
            name: own.name,
            label: own.label,
            disk,
        });
    }
    Ok(found)
}

/// Reads `<dir>/uevent`.
fn block(dir: &str) -> Result<Block, Errno> {
    let fd = open(
        format!("{dir}/uevent"),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let mut buf = vec![0u8; UEVENT_MAX];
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
    parse_uevent(buf.get(..filled).unwrap_or_default()).ok_or(Errno::INVAL)
}

/// The name in `/dev` of the block device `major:minor`.
pub(crate) fn dev_name(major: u32, minor: u32) -> Result<String, Errno> {
    Ok(block(&format!("/sys/dev/block/{major}:{minor}"))?.name)
}

/// The partition `number` of `disk`, named or not: one the kernel was told
/// of this boot has no `PARTNAME` yet.
pub(crate) fn numbered(disk: &str, number: u32) -> Result<Option<String>, Errno> {
    let entries = std::fs::read_dir(CLASS_BLOCK).map_err(|e| io_errno(&e))?;
    for entry in entries {
        let name = entry
            .map_err(|e| io_errno(&e))?
            .file_name()
            .to_string_lossy()
            .into_owned();
        let Ok(own) = block(&format!("{CLASS_BLOCK}/{name}")) else {
            continue;
        };
        if !own.partition || own.name != name || disk_of(&name).ok().as_deref() != Some(disk) {
            continue;
        }
        let Ok(n) = std::fs::read_to_string(format!("{CLASS_BLOCK}/{name}/partition")) else {
            continue;
        };
        if n.trim().parse::<u32>() == Ok(number) {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

pub(crate) fn io_errno(e: &std::io::Error) -> Errno {
    Errno::from_raw_os_error(e.raw_os_error().unwrap_or(Errno::IO.raw_os_error()))
}
