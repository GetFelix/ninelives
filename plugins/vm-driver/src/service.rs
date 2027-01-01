//! What `nl-vm-driver` is started with (vm-driver's README, "The service"):
//! its flags, which the image's `init.toml` gives, and the machine's name
//! and incarnation from the environment the join writes.
//!
//! ```text
//! nl-vm-driver --state DIR --slots N --children DIR
//!              [--run DIR] [--storage SOCKET] [--taps SOCKET] [--vars-template PATH]
//!              [--console-proxy UID] [--app-peer UID]
//!              [--keep-vcpus N] [--keep-memory-mib N]
//!              [--io-device MAJOR:MINOR|auto|none|PATH] [--io-max-bps N] [--io-max-iops N]
//!              [--label L]... [--namespace NS] [--metrics ADDR]
//! ```
//!
//! The pool socket is stdin (0017). From the environment: `FELIXD_NODE_ID`,
//! the machine's name; `NINELIVES_INCARNATION`, its 32 hex digits from the
//! join; and Felix's settings as `nl_driver_host::felix` reads them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::machine::Keep;
use crate::qemu::{DEFAULT_IO_MAX_BPS, DEFAULT_IO_MAX_IOPS, IoLimit};

pub const USAGE: &str = "usage: nl-vm-driver --state DIR --slots N --children DIR [--run DIR] [--storage SOCKET] [--taps SOCKET] [--vars-template PATH] [--console-proxy UID] [--app-peer UID] [--keep-vcpus N] [--keep-memory-mib N] [--io-device MAJOR:MINOR|auto|none|PATH] [--io-max-bps N] [--io-max-iops N] [--label L]... [--namespace NS] [--metrics ADDR] [--migrate-listen ADDR]
The pool socket is stdin. From the environment: FELIXD_NODE_ID, NINELIVES_INCARNATION, and FELIX_BROKERS, FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE and FELIX_CA_FILE (FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE together, if given).";

/// The run directory: one directory per VM, and the console and app sockets.
pub const RUN: &str = "/run/ninelives/vm-driver";
/// Where the volumes partition is mounted on a compute machine (volumes-partition.md).
pub const VOLUMES_MOUNT: &str = "/var/lib/ninelives-volumes";
/// Where the machine's felixd agent is a node: the driver's claims, action
/// log and observed entries (0019's tenant namespace).
pub const NAMESPACE: &str = "default";

/// Which block device per-VM cgroup `io.max` ceilings apply to (T91, #345).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IoDevice {
    /// Auto-detect the whole-disk block device backing the given mount path
    /// (default: [`VOLUMES_MOUNT`]) from `/proc/self/mountinfo` and
    /// `/proc/partitions`.
    Auto(PathBuf),
    /// Explicit `<major>:<minor>` block device.
    Explicit(u32, u32),
    /// Explicitly disable per-VM `io.max` enforcement.
    None,
}

/// Per-VM cgroup `io.max` configuration from `--io-device`, `--io-max-bps`,
/// and `--io-max-iops`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoPolicy {
    pub device: IoDevice,
    pub bps: u64,
    pub iops: u64,
}

impl Default for IoPolicy {
    fn default() -> Self {
        Self {
            device: IoDevice::Auto(PathBuf::from(VOLUMES_MOUNT)),
            bps: DEFAULT_IO_MAX_BPS,
            iops: DEFAULT_IO_MAX_IOPS,
        }
    }
}

/// The runtime outcome of resolving an [`IoPolicy`] against `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedIo {
    /// `io.max` will be written on every VM slot with this ceiling.
    Enabled(IoLimit),
    /// Disabled by `--io-device none`.
    Disabled,
    /// Auto-detection could not find a backing block device; caller logs and
    /// continues without `io.max`.
    Unavailable(String),
}

impl IoPolicy {
    /// Resolves this policy to a concrete [`IoLimit`] by inspecting
    /// `/proc/self/mountinfo` and `/proc/partitions` when [`IoDevice::Auto`].
    #[must_use]
    pub fn resolve(&self) -> ResolvedIo {
        match &self.device {
            IoDevice::None => ResolvedIo::Disabled,
            IoDevice::Explicit(major, minor) => ResolvedIo::Enabled(IoLimit {
                major: *major,
                minor: *minor,
                rbps: self.bps,
                wbps: self.bps,
                riops: self.iops,
                wiops: self.iops,
            }),
            IoDevice::Auto(mount) => {
                let mountinfo = match std::fs::read_to_string("/proc/self/mountinfo") {
                    Ok(s) => s,
                    Err(e) => return ResolvedIo::Unavailable(format!("/proc/self/mountinfo: {e}")),
                };
                let partitions = std::fs::read_to_string("/proc/partitions").unwrap_or_default();
                match detect_block_device(mount, &mountinfo, &partitions) {
                    Some((major, minor)) => ResolvedIo::Enabled(IoLimit {
                        major,
                        minor,
                        rbps: self.bps,
                        wbps: self.bps,
                        riops: self.iops,
                        wiops: self.iops,
                    }),
                    None => ResolvedIo::Unavailable(format!(
                        "no block device mounted at {}",
                        mount.display()
                    )),
                }
            }
        }
    }
}

/// The flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub state: PathBuf,
    pub run: PathBuf,
    pub slots: u16,
    pub children: PathBuf,
    pub storage: PathBuf,
    pub taps: PathBuf,
    pub vars_template: PathBuf,
    pub console_proxy: Option<u32>,
    pub app_peer: Option<u32>,
    pub keep: Keep,
    /// Per-VM cgroup `io.max` policy on the volumes block device (T91, #345).
    pub io: IoPolicy,
    pub labels: BTreeSet<String>,
    pub namespace: String,
    /// The metrics port's address on loopback (figures.md); none without it.
    pub metrics: Option<std::net::SocketAddr>,
    /// Inter-node mTLS live migration listener bind address (`#337`), e.g. `0.0.0.0:7440`.
    pub migrate_listen: Option<std::net::SocketAddr>,
}

impl Args {
    pub fn parse(argv: &[String]) -> Result<Self, String> {
        let mut seen: Vec<(&str, &str)> = Vec::new();
        let mut labels = BTreeSet::new();
        let mut it = argv.iter();
        while let Some(flag) = it.next() {
            let value = it.next().ok_or(format!("{flag} needs a value"))?;
            const ONCE: [&str; 18] = [
                "--state",
                "--run",
                "--slots",
                "--children",
                "--storage",
                "--taps",
                "--vars-template",
                "--console-proxy",
                "--app-peer",
                "--keep-vcpus",
                "--keep-memory-mib",
                "--io-device",
                "--io-max-bps",
                "--io-max-iops",
                "--namespace",
                "--label",
                "--metrics",
                "--migrate-listen",
            ];
            let Some(name) = ONCE.iter().find(|f| **f == flag.as_str()) else {
                return Err(format!("{flag}: not a flag"));
            };
            if *name == "--label" {
                if !labels.insert(value.clone()) {
                    return Err(format!("--label {value} given twice"));
                }
                continue;
            }
            if seen.iter().any(|(n, _)| n == name) {
                return Err(format!("{flag} given twice"));
            }
            seen.push((name, value.as_str()));
        }
        let get = |name: &str| seen.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        let path = |name: &str, default: Option<&str>| -> Result<PathBuf, String> {
            let v = get(name).or(default).ok_or(format!("{name} is needed"))?;
            let p = PathBuf::from(v);
            if p.is_absolute() {
                Ok(p)
            } else {
                Err(format!("{name} {v}: an absolute path"))
            }
        };
        let number = |name: &str, default: u64, max: u64| -> Result<u64, String> {
            get(name).map_or(Ok(default), |v| {
                v.parse::<u64>()
                    .ok()
                    .filter(|n| *n <= max)
                    .ok_or(format!("{name} {v}: 0 to {max}"))
            })
        };
        let uid = |name: &str| -> Result<Option<u32>, String> {
            get(name)
                .map(|v| {
                    v.parse::<u32>()
                        .ok()
                        .filter(|u| *u != 0)
                        .ok_or(format!("{name} {v}: a uid other than 0"))
                })
                .transpose()
        };
        let slots = get("--slots").ok_or("--slots is needed")?;
        let slots = slots
            .parse::<u16>()
            .ok()
            .filter(|n| *n != 0)
            .ok_or(format!("--slots {slots}: 1 to 65535"))?;
        let namespace = get("--namespace").unwrap_or(NAMESPACE).to_owned();
        let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.';
        if namespace.is_empty() || namespace.len() > 128 || !namespace.bytes().all(ok) {
            return Err(format!("--namespace {namespace}: not a namespace"));
        }
        let io_bps = get("--io-max-bps")
            .map(|v| {
                v.parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or(format!("--io-max-bps {v}: a positive byte/s limit"))
            })
            .transpose()?;
        let io_iops = get("--io-max-iops")
            .map(|v| {
                v.parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or(format!("--io-max-iops {v}: a positive IOPS limit"))
            })
            .transpose()?;
        let io_device = match get("--io-device") {
            None | Some("auto") => IoDevice::Auto(PathBuf::from(VOLUMES_MOUNT)),
            Some("none" | "off") => {
                if io_bps.is_some() || io_iops.is_some() {
                    return Err(
                        "--io-max-bps and --io-max-iops cannot be used with --io-device none"
                            .to_owned(),
                    );
                }
                IoDevice::None
            }
            Some(dev) if dev.starts_with('/') => IoDevice::Auto(PathBuf::from(dev)),
            Some(dev) => {
                let (major, minor) = dev
                    .split_once(':')
                    .and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)))
                    .filter(|(major, _)| *major > 0)
                    .ok_or(format!(
                        "--io-device {dev}: MAJOR:MINOR, auto, none, or an absolute mount path"
                    ))?;
                IoDevice::Explicit(major, minor)
            }
        };
        let io = IoPolicy {
            device: io_device,
            bps: io_bps.unwrap_or(DEFAULT_IO_MAX_BPS),
            iops: io_iops.unwrap_or(DEFAULT_IO_MAX_IOPS),
        };
        // Only nl-figures reads it, and from this machine (S18).
        let metrics = get("--metrics")
            .map(|v| {
                v.parse::<std::net::SocketAddr>()
                    .ok()
                    .filter(|a| a.ip().is_loopback())
                    .ok_or(format!(
                        "--metrics {v}: an address on loopback, with its port"
                    ))
            })
            .transpose()?;
        let migrate_listen = get("--migrate-listen")
            .map(|v| {
                v.parse::<std::net::SocketAddr>()
                    .ok()
                    .filter(|a| a.port() != 0)
                    .ok_or(format!(
                        "--migrate-listen {v}: an IP:PORT address with a non-zero port"
                    ))
            })
            .transpose()?;
        Ok(Self {
            state: path("--state", None)?,
            run: path("--run", Some(RUN))?,
            slots,
            children: path("--children", None)?,
            storage: path("--storage", Some(crate::volumes::SOCKET))?,
            taps: path("--taps", Some(crate::taps::SOCKET))?,
            vars_template: path(
                "--vars-template",
                Some(nl_vm_qemu::Board::HERE.firmware_vars()),
            )?,
            console_proxy: uid("--console-proxy")?,
            app_peer: uid("--app-peer")?,
            keep: Keep {
                vcpus: u32::try_from(number("--keep-vcpus", 0, 1024)?).unwrap_or(0),
                memory_mib: number("--keep-memory-mib", 0, 1 << 30)?,
            },
            io,
            labels,
            namespace,
            metrics,
            migrate_listen,
        })
    }
}

/// Resolves the whole-disk `(major, minor)` backing `mount` from the contents
/// of `/proc/self/mountinfo` and `/proc/partitions`, suitable for cgroup v2
/// `io.max` (which accepts whole block devices, not partitions).
///
/// Returns `None` if `mount` is not mounted or is backed by a non-block
/// filesystem (`major == 0`, such as `tmpfs` or `overlay`).
#[must_use]
pub fn detect_block_device(mount: &Path, mountinfo: &str, partitions: &str) -> Option<(u32, u32)> {
    let target = normalize_mount(mount.to_str()?);
    let mut matched: Option<(u32, u32)> = None;
    for line in mountinfo.lines() {
        let mut fields = line.split_ascii_whitespace();
        let _mount_id = fields.next()?;
        let _parent_id = fields.next()?;
        let dev = fields.next()?;
        let _root = fields.next()?;
        let mount_point = fields.next()?;
        if normalize_mount(&unescape_mountinfo(mount_point)) != target {
            continue;
        }
        let (maj, min) = dev.split_once(':')?;
        let major = maj.parse::<u32>().ok()?;
        let minor = min.parse::<u32>().ok()?;
        matched = Some((major, minor));
    }
    let (major, minor) = matched?;
    if major == 0 {
        return None;
    }
    Some(whole_disk_dev((major, minor), partitions))
}

fn normalize_mount(path: &str) -> &str {
    if path == "/" {
        "/"
    } else {
        path.trim_end_matches('/')
    }
}

/// Unescapes `/proc/self/mountinfo` octal escapes (`\040`, `\011`, `\012`, `\134`).
fn unescape_mountinfo(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\'
            && let (Some(&d1), Some(&d2), Some(&d3)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
                bytes.get(i.saturating_add(3)),
            )
            && (b'0'..=b'3').contains(&d1)
            && (b'0'..=b'7').contains(&d2)
            && (b'0'..=b'7').contains(&d3)
        {
            let v = ((d1.saturating_sub(b'0')) << 6)
                | ((d2.saturating_sub(b'0')) << 3)
                | (d3.saturating_sub(b'0'));
            out.push(v);
            i = i.saturating_add(4);
            continue;
        }
        out.push(b);
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Maps a partition `(major, minor)` to its parent whole-disk `(major, minor)`
/// using `/proc/partitions`, leaving whole disks (e.g. `vda`, `nvme0n1`, `dm-0`)
/// unchanged.
fn whole_disk_dev(dev: (u32, u32), partitions: &str) -> (u32, u32) {
    let mut by_dev: BTreeMap<(u32, u32), &str> = BTreeMap::new();
    let mut by_name: BTreeMap<&str, (u32, u32)> = BTreeMap::new();
    for line in partitions.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (Some(maj), Some(min), Some(_blocks), Some(name)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (Ok(major), Ok(minor)) = (maj.parse::<u32>(), min.parse::<u32>()) else {
            continue;
        };
        by_dev.insert((major, minor), name);
        by_name.insert(name, (major, minor));
    }
    let Some(&name) = by_dev.get(&dev) else {
        return dev;
    };
    whole_disk_name(name)
        .and_then(|parent| by_name.get(parent).copied())
        .unwrap_or(dev)
}

/// Candidate parent whole-disk name for a Linux partition name (`vda8` -> `vda`,
/// `sda12` -> `sda`, `nvme0n1p8` -> `nvme0n1`, `mmcblk0p8` -> `mmcblk0`,
/// `loop0p8` -> `loop0`). Whole-disk names like `dm-0` produce `dm-` which is
/// not present in `/proc/partitions`, so callers keep the original device.
fn whole_disk_name(name: &str) -> Option<&str> {
    let trimmed = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.len() == name.len() || trimmed.is_empty() {
        return None;
    }
    if let Some(base) = trimmed.strip_suffix('p')
        && base.as_bytes().last().is_some_and(u8::is_ascii_digit)
    {
        return Some(base);
    }
    Some(trimmed)
}

/// The ceiling a cgroup's `memory.max` sets, in bytes: None for `max`.
pub fn memory_max(text: &str) -> Result<Option<u64>, String> {
    match text.trim() {
        "max" => Ok(None),
        n => n
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("memory.max holds {n:?}")),
    }
}

/// The processors that are online, from `/sys/devices/system/cpu/online`'s
/// ranges (`0-3,6,8-9`).
pub fn online(text: &str) -> Result<u32, String> {
    let mut n: u32 = 0;
    for part in text.trim().split(',') {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (a, b),
            None => (part, part),
        };
        let (a, b) = (a.parse::<u32>(), b.parse::<u32>());
        let (Ok(a), Ok(b)) = (a, b) else {
            return Err(format!("the online processors {text:?}"));
        };
        let count = b
            .checked_sub(a)
            .and_then(|d| d.checked_add(1))
            .ok_or(format!("the online processors {text:?}"))?;
        n = n.checked_add(count).ok_or("too many processors")?;
    }
    Ok(n)
}

#[cfg(test)]
mod tests;
