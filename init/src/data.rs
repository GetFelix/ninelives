//! The data partition (init.md, "Boot, as root", step 4): the partition
//! whose GPT name is `data_partition`, found only on the disk the root sits
//! on, waited for up to `data_wait_s` and mounted at `data_mount`. `boot`
//! reads sysfs and makes the system calls; which partition qualifies, the
//! wait and what a failure is live here so they are tested.

use std::time::Duration;

use crate::config::{Config, Machine};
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
    /// When S16 encryption is enabled on `machine`, provisions (first boot on a
    /// blank partition) or unlocks the LUKS2 volume and returns the decrypted
    /// block device name under `/dev` (e.g. `"mapper/nl-data"`). When
    /// encryption is off, returns `Ok(name.to_owned())`.
    fn unlock(&mut self, name: &str, machine: &Machine) -> Result<String, Failure> {
        if machine.data_encryption == crate::config::DataEncryption::Off {
            Ok(name.to_owned())
        } else {
            Err(Failure {
                step: crypt::STEP_OPEN,
                errno: ENODEV,
            })
        }
    }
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

/// Finds and mounts the data partition (provisioning or unlocking LUKS2 first
/// when S16 encryption is configured). Any failure leaves it unmounted and
/// makes the machine `degraded`; a non-blank unknown or corrupted partition is
/// never formatted, and there is no retry in this boot.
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
                    let target = ops.unlock(one, machine)?;
                    ops.mount(&target, machine).map_err(|e| fail(MOUNT, e))?;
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
pub(crate) fn one_disk(disks: &[String]) -> Option<String> {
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
pub(crate) fn plain_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

/// One directory on the data partition (init.md, "Boot, as root", step 5),
/// relative to `$DATA`; the empty path is `$DATA` itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Dir {
    pub(crate) path: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
    /// Its ext4 project id: 0 for `$DATA` itself, which holds everything
    /// outside the others, and [`project_id`] of the path for the rest.
    pub(crate) project: u32,
    /// The project's hard limit in bytes; its inodes are in proportion
    /// ([`inodes`]).
    pub(crate) quota: u64,
}

/// What a failed directory step was doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Making, opening or setting the owner and mode.
    Dir,
    /// Setting the project id and its inheritance.
    Project,
    /// Setting the project's quota.
    Quota,
}

/// Project 0's quota: everything on `$DATA` outside the directories below,
/// such as a file a service moved out of its own project before its filter
/// refused that (init.md, step 5). Nothing the init makes lives there.
pub(crate) const PROJECT_0_QUOTA: u64 = 64 << 20;
/// I15: the init's records in `init`, and in `init/output` this much
/// output per service and for the kernel log, a project of its own so that
/// output cannot crowd out the records.
const INIT_RECORDS: u64 = 8 << 20;
const OUTPUT_PER_SERVICE: u64 = 32 << 20;
/// The join's own files: `env`, `role` and what the join keeps beside them.
const JOIN_QUOTA: u64 = 16 << 20;
/// `$DATA/credentials` holds only the per-service directories.
const CREDENTIALS_QUOTA: u64 = 1 << 20;
/// The cluster's trust anchors.
const TRUST_QUOTA: u64 = 16 << 20;
/// One service's key, certificate and chain, and the renewal helper's
/// replacement while it swaps them.
const SERVICE_CREDENTIALS_QUOTA: u64 = 4 << 20;

/// The smallest `quota` a service may have. A project quota of 0 is no
/// limit at all, so 0 must never reach the kernel.
pub(crate) const MIN_QUOTA: u64 = 1 << 20;
/// Where every pool's slot directories are, beneath `$DATA` (0017).
pub(crate) const CHILDREN: &str = "children";

/// The data partition has one inode per 16 KiB (data.md), so a project may
/// use that share of the inodes and no more: a service making empty files
/// cannot run the partition out of inodes while its bytes stay under quota.
const INODE_BYTES: u64 = 16 << 10;
const MIN_INODES: u64 = 64;

/// The inode limit that goes with a quota of `bytes`.
pub(crate) fn inodes(bytes: u64) -> u64 {
    (bytes / INODE_BYTES).max(MIN_INODES)
}

/// A directory's project id: FNV-1a of its path under `$DATA`, so the id
/// stays the same from boot to boot and image to image whatever else the
/// config changes. Files keep the project they were made in, so an id that
/// moved would leave a service's old files counted against another quota.
/// `init check` refuses a config where two ids meet or one is 0.
pub(crate) fn project_id(path: &str) -> u32 {
    if path.is_empty() {
        return 0;
    }
    path.bytes().fold(0x811c_9dc5, |h: u32, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

/// `$DATA/tpm`: the cluster key's wrapped blob, which the join writes once
/// and `nl-tpm` reads (attested-join.md, "Who opens the TPM").
pub(crate) const TPM_DIR: &str = "tpm";

/// The group `$DATA/tpm` gives the blob: `nl-tpm`'s, or root's while there
/// is no `nl-tpm` or no join to write there.
fn tpm_gid(config: &Config, join_uid: u32) -> u32 {
    if join_uid == 0 {
        return 0;
    }
    config
        .services
        .iter()
        .find(|s| s.name == crate::tpm::SIGNER)
        .map_or(0, |s| s.gid)
}

/// Every directory step 5 makes or fixes, each parent before its children.
/// The join is the config's `first_boot` service, `nl-join`; a config with
/// none still gets the join's directories, owned by root and with no group
/// write bit, so the layout never depends on the config and nothing but root
/// could write there.
pub(crate) fn dirs(config: &Config) -> Vec<Dir> {
    let init = (config.machine.init_uid, config.machine.init_gid);
    let first_boot = config.services.iter().find(|s| s.first_boot);
    let join = first_boot.map_or((0, 0), |s| (s.uid, s.gid));
    let dir = |path: &str, (uid, gid): (u32, u32), mode, quota| Dir {
        path: path.to_owned(),
        uid,
        gid,
        mode,
        project: project_id(path),
        quota,
    };
    // Each service's output, and the kernel's.
    let outputs = u64::try_from(config.services.len())
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut dirs = vec![
        dir("", (0, 0), 0o755, PROJECT_0_QUOTA),
        dir("init", init, 0o700, INIT_RECORDS),
        dir(
            "init/output",
            init,
            0o700,
            OUTPUT_PER_SERVICE.saturating_mul(outputs),
        ),
        // setgid: the join's files take group init, so PID 1 can read
        // `join/env` and `join/role`.
        dir("join", (join.0, init.1), 0o2750, JOIN_QUOTA),
        dir("credentials", (0, 0), 0o755, CREDENTIALS_QUOTA),
        dir("trust", join, 0o755, TRUST_QUOTA),
        // setgid: the cluster key's blob the join leaves here takes the
        // group of `nl-tpm`, which signs renewals with it (attested-join.md,
        // "Who opens the TPM"); root's while the config has no `nl-tpm`.
        dir(
            TPM_DIR,
            (join.0, tpm_gid(config, join.0)),
            if join.0 == 0 { 0o755 } else { 0o2750 },
            MIN_QUOTA,
        ),
    ];
    for s in &config.services {
        if let Some(state) = &s.state_dir {
            // `init check` holds every `state_dir` to a `quota` of at least
            // `MIN_QUOTA`; were one missing, the smallest limit, never none.
            let quota = s.quota.unwrap_or(MIN_QUOTA).max(MIN_QUOTA);
            if s.config_partition.is_some() {
                // setgid with group init, as `join` is: PID 1, after the
                // drop, reads the provisioning block the service writes
                // here 0640, and nothing the service keeps 0600 (init.md,
                // "The provisioning block on the console").
                dirs.push(dir(state, (s.uid, init.1), 0o2750, quota));
            } else {
                dirs.push(dir(state, (s.uid, s.gid), 0o700, quota));
            }
        }
    }
    // A pool's slot directories (0017): each its slot's own, as its own
    // project, under root-owned `children/<service>/`. The service empties
    // one through its launcher before the slot changes hands.
    let pools: Vec<_> = config
        .services
        .iter()
        .filter_map(|s| Some((s, s.children.as_ref()?, s.children.as_ref()?.state_quota?)))
        .collect();
    if !pools.is_empty() {
        dirs.push(dir(CHILDREN, (0, 0), 0o755, MIN_QUOTA));
    }
    for (s, pool, quota) in pools {
        let base = format!("{CHILDREN}/{}", s.name);
        dirs.push(dir(&base, (0, 0), 0o755, MIN_QUOTA));
        for (i, uid) in (0..pool.count).zip(pool.uids()) {
            let uid = u32::try_from(uid).unwrap_or(u32::MAX);
            dirs.push(dir(&format!("{base}/{i}"), (uid, pool.gid), 0o700, quota));
        }
    }
    // setgid again, so each service can read the credentials the join and
    // its renewal helper write for it; the helper runs at the service's
    // uid, hence the group write bit. Without a join nothing writes there,
    // and a root-owned directory its group could write would break I19. A
    // role variant has none of its own: it uses its service's, which the
    // join writes under the service's name.
    let credentials_mode = if first_boot.is_some() { 0o2770 } else { 0o2750 };
    for s in config
        .services
        .iter()
        .filter(|s| s.role_variant_of.is_none())
    {
        dirs.push(dir(
            &format!("credentials/{}", s.name),
            (join.0, s.gid),
            credentials_mode,
            SERVICE_CREDENTIALS_QUOTA,
        ));
    }
    dirs
}

/// What a failed directory step is recorded as. Leaked: it happens at most
/// once a boot, and the failure lives as long as PID 1.
pub(crate) fn dir_step(dir: &Dir, stage: Stage) -> &'static str {
    let what = match stage {
        Stage::Dir => "dir",
        Stage::Project => "project",
        Stage::Quota => "quota",
    };
    String::leak(format!("data {what} /{}", dir.path))
}

#[cfg(target_os = "linux")]
pub(crate) mod beneath;
pub(crate) mod crypt;
#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod crypt_linux;
pub(crate) mod grow;
#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;
pub(crate) mod tpm_seal;

#[cfg(test)]
mod tests;
