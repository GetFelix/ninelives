//! What `nl-vm-driver` is started with (vm-driver's README, "The service"):
//! its flags, which the image's `init.toml` gives, and the machine's name
//! and incarnation from the environment the join writes.
//!
//! ```text
//! nl-vm-driver --state DIR --slots N --children DIR
//!              [--run DIR] [--storage SOCKET] [--taps SOCKET] [--vars-template PATH]
//!              [--console-proxy UID] [--app-peer UID]
//!              [--keep-vcpus N] [--keep-memory-mib N] [--label L]... [--namespace NS]
//! ```
//!
//! The pool socket is stdin (0017). From the environment: `FELIXD_NODE_ID`,
//! the machine's name; `NINELIVES_INCARNATION`, its 32 hex digits from the
//! join; and Felix's settings as `nl_driver_host::felix` reads them.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::machine::Keep;

pub const USAGE: &str = "usage: nl-vm-driver --state DIR --slots N --children DIR [--run DIR] [--storage SOCKET] [--taps SOCKET] [--vars-template PATH] [--console-proxy UID] [--app-peer UID] [--keep-vcpus N] [--keep-memory-mib N] [--io-device MAJOR:MINOR] [--io-max-bps N] [--io-max-iops N] [--label L]... [--namespace NS] [--metrics ADDR]
The pool socket is stdin. From the environment: FELIXD_NODE_ID, NINELIVES_INCARNATION, and FELIX_BROKERS, FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE and FELIX_CA_FILE (FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE together, if given).";

/// The run directory: one directory per VM, and the console and app sockets.
pub const RUN: &str = "/run/ninelives/vm-driver";
/// Where the machine's felixd agent is a node: the driver's claims, action
/// log and observed entries (0019's tenant namespace).
pub const NAMESPACE: &str = "default";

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
    /// Optional per-VM cgroup `io.max` ceiling on a backing block device (T91).
    pub io_limit: Option<crate::qemu::IoLimit>,
    pub labels: BTreeSet<String>,
    pub namespace: String,
    /// The metrics port's address on loopback (figures.md); none without it.
    pub metrics: Option<std::net::SocketAddr>,
}

impl Args {
    pub fn parse(argv: &[String]) -> Result<Self, String> {
        let mut seen: Vec<(&str, &str)> = Vec::new();
        let mut labels = BTreeSet::new();
        let mut it = argv.iter();
        while let Some(flag) = it.next() {
            let value = it.next().ok_or(format!("{flag} needs a value"))?;
            const ONCE: [&str; 17] = [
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
        let io_limit = match get("--io-device") {
            Some(dev) => {
                let (major, minor) = dev
                    .split_once(':')
                    .and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)))
                    .ok_or(format!("--io-device {dev}: MAJOR:MINOR"))?;
                let bps = io_bps.unwrap_or(crate::qemu::DEFAULT_IO_MAX_BPS);
                let iops = io_iops.unwrap_or(crate::qemu::DEFAULT_IO_MAX_IOPS);
                Some(crate::qemu::IoLimit {
                    major,
                    minor,
                    rbps: bps,
                    wbps: bps,
                    riops: iops,
                    wiops: iops,
                })
            }
            None if io_bps.is_some() || io_iops.is_some() => {
                return Err(
                    "--io-max-bps and --io-max-iops need --io-device MAJOR:MINOR".to_owned(),
                );
            }
            None => None,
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
            io_limit,
            labels,
            namespace,
            metrics,
        })
    }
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
