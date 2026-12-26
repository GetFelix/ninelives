//! The config partition for the join (join.md, "Reading it without root";
//! init.md, "Boot, as root", step 4): on a first boot, PID 1 opens the
//! partition whose GPT name is [`LABEL`] on the root's disk before its
//! drop, checks the open fd and the partition's place on the disk, and
//! keeps the fd only until it forks the join's launcher, which passes it to
//! the join as fd 3. PID 1 never reads from it.
//!
//! An issuer's provisioning services each hold one such partition by its
//! own name, one of [`LABELS`], under the same checks (init.md, "The config
//! partition for provisioning"): one partition, one holder.
//!
//! GPT entries are written by whoever wrote the disk (X7), so an entry with
//! this name is believed only if it is exactly 1 MiB and lies wholly inside
//! the disk's usable sectors without overlapping any other partition: the
//! join zeroes the partition after it succeeds, and these checks keep that
//! zeroing off the data partition and the partition tables. Any check that
//! fails closes the fd and passes none, and the join fails closed.
//!
//! Pure: `linux` reads sysfs and opens the device.

use crate::data::{self, Partition};
use crate::machine::Failure;

/// The partition's GPT name, as the image writes it (image.md).
pub(crate) const LABEL: &str = "ninelives-config";
/// The issuer image's second provisioning partition, `nl-people`'s
/// (issuer.md, "`nl-people` beside the issuer").
pub(crate) const PEOPLE_LABEL: &str = "ninelives-people";
/// Every GPT name a service may hold. None is a partition the image or the
/// init uses for anything else, so no config can hand a service the data
/// partition, a root slot, the ESP, or the compute image's volumes partition
/// (which PID 1 itself writes and mounts, [`crate::volumes::PARTITION`]) and
/// the empty one after it (volumes-partition.md).
pub(crate) const LABELS: [&str; 2] = [LABEL, PEOPLE_LABEL];
/// Its size: 1 MiB, in 512-byte sectors as sysfs counts them.
pub(crate) const SECTORS: u64 = 2048;
/// Its size in bytes, as `BLKGETSIZE64` gives it.
pub(crate) const BYTES: u64 = SECTORS * 512;
/// The sectors GPT keeps at each end of a 512-byte-sector disk: the
/// protective MBR and the header at LBA 0 and 1, then 32 sectors of entries
/// at the front; the entries and the backup header at the back. No
/// partition may start before the first or reach into the last
/// `GPT_TAIL`.
pub(crate) const GPT_HEAD: u64 = 34;
pub(crate) const GPT_TAIL: u64 = 33;

/// The step names a failure is recorded with.
pub(crate) const ROOT_DISK: &str = "config partition: root disk";
pub(crate) const SCAN: &str = "config partition: scan";
pub(crate) const NOT_FOUND: &str = "config partition: not found";
pub(crate) const TWO_MATCHES: &str = "config partition: two matches";
pub(crate) const OPEN: &str = "config partition: open";
pub(crate) const DEVICE: &str = "config partition: not that device";
pub(crate) const SIZE: &str = "config partition: size";
pub(crate) const PLACE: &str = "config partition: place";
pub(crate) const OVERLAP: &str = "config partition: overlap";

const ENODEV: i32 = 19;
const ENOENT: i32 = 2;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;

/// A run of sectors on a disk, as sysfs gives a partition's `start` and
/// `size`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Extent {
    pub(crate) start: u64,
    pub(crate) sectors: u64,
}

impl Extent {
    /// The sector after its last; `None` past `u64::MAX`.
    fn end(self) -> Option<u64> {
        self.start.checked_add(self.sectors)
    }

    fn overlaps(self, other: Extent) -> bool {
        match (self.end(), other.end()) {
            (Some(a), Some(b)) => self.start < b && other.start < a,
            // A run that does not fit in 64 bits is no partition.
            _ => true,
        }
    }
}

/// What the open fd says about the device it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Opened {
    /// `fstat`'s `st_rdev`, as major and minor.
    pub(crate) rdev: (u32, u32),
    /// `BLKGETSIZE64`.
    pub(crate) bytes: u64,
}

pub(crate) trait ConfigOps {
    /// As `data::DataOps::root_disks`.
    fn root_disks(&mut self) -> Result<Vec<String>, i32>;
    /// Every labelled partition sysfs lists now.
    fn partitions(&mut self) -> Result<Vec<Partition>, i32>;
    /// Every partition on `disk`, labelled or not, by name.
    fn extents(&mut self, disk: &str) -> Result<Vec<(String, Extent)>, i32>;
    /// The disk's size in sectors.
    fn disk_sectors(&mut self, disk: &str) -> Result<u64, i32>;
    /// The partition's sysfs `dev`, as major and minor.
    fn dev(&mut self, name: &str) -> Result<(u32, u32), i32>;
    /// Opens `/dev/<name>` read-write and keeps the fd, and says what it
    /// names.
    fn open(&mut self, name: &str) -> Result<Opened, i32>;
    /// Closes the fd `open` kept.
    fn close(&mut self);
}

/// Finds and opens the partition named `label`, checked: on `Ok` the ops
/// hold its fd, and on any failure they hold none. A label outside
/// [`LABELS`] is never looked for.
pub(crate) fn open(ops: &mut impl ConfigOps, label: &str) -> Result<(), Failure> {
    let found = find(ops, label);
    if found.is_err() {
        ops.close();
    }
    found
}

fn find(ops: &mut impl ConfigOps, label: &str) -> Result<(), Failure> {
    let fail = |step, errno| Failure { step, errno };
    if !LABELS.contains(&label) {
        return Err(fail(NOT_FOUND, EINVAL));
    }
    let disks = ops.root_disks().map_err(|e| fail(ROOT_DISK, e))?;
    let disk = data::one_disk(&disks).ok_or(fail(ROOT_DISK, ENODEV))?;
    let partitions = ops.partitions().map_err(|e| fail(SCAN, e))?;
    let name = match data::matching(&partitions, &disk, label).as_slice() {
        [] => return Err(fail(NOT_FOUND, ENOENT)),
        [one] => (*one).to_owned(),
        // Either could be an attacker's, and zeroing the wrong one loses
        // data: neither is opened.
        _ => return Err(fail(TWO_MATCHES, EEXIST)),
    };
    let opened = ops.open(&name).map_err(|e| fail(OPEN, e))?;
    // The fd, not the name: what was opened must be the partition sysfs
    // describes.
    let dev = ops.dev(&name).map_err(|e| fail(DEVICE, e))?;
    if opened.rdev != dev {
        return Err(fail(DEVICE, ENODEV));
    }
    if opened.bytes != BYTES {
        return Err(fail(SIZE, EINVAL));
    }
    let extents = ops.extents(&disk).map_err(|e| fail(SCAN, e))?;
    let disk_sectors = ops.disk_sectors(&disk).map_err(|e| fail(SCAN, e))?;
    let own = extents
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, e)| *e)
        .ok_or(fail(SCAN, ENOENT))?;
    check(own, &extents, &name, disk_sectors)
}

/// The partition's place on its disk: 1 MiB, inside the usable sectors,
/// and over no other partition.
pub(crate) fn check(
    own: Extent,
    all: &[(String, Extent)],
    name: &str,
    disk_sectors: u64,
) -> Result<(), Failure> {
    let fail = |step, errno| Failure { step, errno };
    if own.sectors != SECTORS {
        return Err(fail(SIZE, EINVAL));
    }
    let usable_end = disk_sectors.checked_sub(GPT_TAIL);
    let inside = own.start >= GPT_HEAD && own.end().zip(usable_end).is_some_and(|(e, u)| e <= u);
    if !inside {
        return Err(fail(PLACE, EINVAL));
    }
    if all
        .iter()
        .any(|(other, extent)| other != name && own.overlaps(*extent))
    {
        return Err(fail(OVERLAP, EEXIST));
    }
    Ok(())
}

/// Keeps `fd` as the one open partition named `label`, until its
/// holder's launcher takes it. `init check` allows one holder a label, so
/// no label is opened twice; were it, the earlier fd is dropped, never
/// handed on twice.
pub(crate) fn keep<T>(held: &mut Vec<(&'static str, T)>, label: &'static str, fd: T) {
    held.retain(|(l, _)| *l != label);
    held.push((label, fd));
}

/// The partition a launcher gets: the one kept for the label its service
/// holds (`Service::config_label`), taken out so it is handed on once, and
/// none for a service that holds no label or one boot did not open.
pub(crate) fn take<T>(held: &mut Vec<(&'static str, T)>, label: Option<&str>) -> Option<T> {
    let label = label?;
    let at = held.iter().position(|(l, _)| *l == label)?;
    Some(held.swap_remove(at).1)
}

/// sysfs's `dev`: `<major>:<minor>` and a newline.
pub(crate) fn parse_dev(text: &str) -> Option<(u32, u32)> {
    let (major, minor) = text.strip_suffix('\n').unwrap_or(text).split_once(':')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(major) || !digits(minor) {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
