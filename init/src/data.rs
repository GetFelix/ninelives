//! The data partition (init.md, "Boot, as root", step 4): the partition
//! whose GPT name is `data_partition`, found only on the disk the root sits
//! on, waited for up to `data_wait_s` and mounted at `data_mount`. `boot`
//! reads sysfs and makes the system calls; which partition qualifies, the
//! wait and what a failure is live here so they are tested.

use std::time::Duration;

use crate::config::Machine;
use crate::machine::Failure;

/// One block device, from its sysfs `uevent`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    /// `DEVNAME`, the node's name under `/dev`.
    pub(crate) name: String,
    /// `DEVTYPE=partition`; anything else is a whole disk.
    pub(crate) partition: bool,
    /// `PARTNAME`, the GPT partition name, when it is UTF-8.
    pub(crate) label: Option<String>,
}

/// A partition and the disk it is on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Partition {
    pub(crate) name: String,
    pub(crate) label: Option<String>,
    pub(crate) disk: String,
}

pub(crate) trait DataOps {
    /// The disk under each block device the root filesystem is on: under
    /// each of the root device's slaves (the dm-verity device's data and
    /// hash partitions), or under the root device itself when it has none.
    fn root_disks(&mut self) -> Result<Vec<String>, i32>;
    /// Every partition sysfs lists now.
    fn partitions(&mut self) -> Result<Vec<Partition>, i32>;
    /// Whether `/dev/<name>` is there yet: sysfs can list a partition a
    /// moment before devtmpfs has its node.
    fn node_ready(&mut self, name: &str) -> bool;
    /// Mounts `/dev/<name>` with `options(machine)`.
    fn mount(&mut self, name: &str, machine: &Machine) -> Result<(), i32>;
    /// Opens the mounted `data_mount` and keeps the fd (`$DATA`).
    fn open(&mut self, machine: &Machine) -> Result<(), i32>;
    /// `CLOCK_MONOTONIC`.
    fn now(&mut self) -> Duration;
    fn sleep(&mut self, d: Duration);
}

/// How often sysfs is read while the partition has not appeared.
pub(crate) const POLL: Duration = Duration::from_millis(100);

/// The step names a failure is recorded with.
pub(crate) const ROOT_DISK: &str = "data partition: root disk";
pub(crate) const SCAN: &str = "data partition: scan";
pub(crate) const NOT_FOUND: &str = "data partition: not found";
pub(crate) const TWO_MATCHES: &str = "data partition: two matches";
pub(crate) const MOUNT: &str = "data partition: mount";
pub(crate) const OPEN: &str = "data partition: open";

const ENODEV: i32 = 19;
const EEXIST: i32 = 17;
const ETIMEDOUT: i32 = 110;

/// The mount's data: project quota, as the data partition design needs,
/// and the reserved blocks for the init's own uid, so it can still write
/// its records once services fill the disk. The flags are `nosuid`,
/// `nodev` and `noexec`: nothing on the data partition is executed.
pub(crate) fn options(machine: &Machine) -> String {
    format!("prjquota,resuid={}", machine.init_uid)
}

/// Finds and mounts the data partition. Any failure leaves it unmounted
/// and makes the machine `degraded`; nothing is ever formatted, and there
/// is no retry in this boot.
pub(crate) fn mount(ops: &mut impl DataOps, machine: &Machine) -> Result<(), Failure> {
    let fail = |step, errno| Failure { step, errno };
    let disks = ops.root_disks().map_err(|e| fail(ROOT_DISK, e))?;
    // A root spread over two disks, or on none, names no disk to look on.
    let disk = one_disk(&disks).ok_or(fail(ROOT_DISK, ENODEV))?;
    let wait = Duration::from_secs(u64::from(machine.data_wait_s));
    let deadline = ops.now().saturating_add(wait);
    loop {
        let partitions = ops.partitions().map_err(|e| fail(SCAN, e))?;
        match matching(&partitions, &disk, &machine.data_partition).as_slice() {
            [] => {}
            [one] => {
                if ops.node_ready(one) {
                    ops.mount(one, machine).map_err(|e| fail(MOUNT, e))?;
                    return ops.open(machine).map_err(|e| fail(OPEN, e));
                }
            }
            // Either could be an attacker's; mounting neither is the only
            // choice that does not guess.
            _ => return Err(fail(TWO_MATCHES, EEXIST)),
        }
        if ops.now() >= deadline {
            return Err(fail(NOT_FOUND, ETIMEDOUT));
        }
        ops.sleep(POLL);
    }
}

/// The one disk every entry names, if there is exactly one.
fn one_disk(disks: &[String]) -> Option<String> {
    let first = disks.first()?;
    disks.iter().all(|d| d == first).then(|| first.clone())
}

/// The partitions on `disk` whose GPT name is exactly `label`. A partition
/// on any other disk, including one attached later, never counts.
pub(crate) fn matching<'a>(partitions: &'a [Partition], disk: &str, label: &str) -> Vec<&'a str> {
    partitions
        .iter()
        .filter(|p| p.disk == disk && p.label.as_deref() == Some(label))
        .map(|p| p.name.as_str())
        .collect()
}

/// The largest `uevent` file read. sysfs gives one page at most.
pub(crate) const UEVENT_MAX: usize = 4096;

/// Reads a block device's `uevent`. `None` unless it names the device
/// with a plain name, one that is safe to put after `/dev/`.
pub(crate) fn parse_uevent(bytes: &[u8]) -> Option<Block> {
    let mut name = None;
    let mut partition = false;
    let mut label = None;
    for line in bytes.split(|&b| b == b'\n') {
        let Some(eq) = line.iter().position(|&b| b == b'=') else {
            continue;
        };
        let (key, value) = (line.get(..eq)?, line.get(eq.saturating_add(1)..)?);
        match key {
            b"DEVNAME" => name = Some(value),
            b"DEVTYPE" => partition = value == b"partition",
            b"PARTNAME" => label = std::str::from_utf8(value).ok().map(str::to_owned),
            _ => {}
        }
    }
    let name = name.filter(|n| plain_name(n))?;
    Some(Block {
        name: String::from_utf8(name.to_vec()).ok()?,
        partition,
        label,
    })
}

/// ASCII letters, digits, `-` and `_`, at most 32 bytes: every name the
/// kernel gives a disk or partition, and nothing that could leave `/dev`.
fn plain_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
