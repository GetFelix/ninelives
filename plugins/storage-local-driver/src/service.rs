//! What `nl-storage-local` is started with: its flags, which the image's
//! `init.toml` gives, and the machine's name and incarnation from the
//! environment the join writes, as the VM driver has them.
//!
//! ```text
//! nl-storage-local --state DIR --vm-driver UID
//!                  [--root DIR] [--attach SOCKET] [--capacity-bytes N]
//!                  [--image-limit-bytes N] [--namespace NS] [--backup SOCKET]
//!                  [--promised FILE --beside FILE]
//! ```

use std::path::PathBuf;

pub const USAGE: &str = "usage: nl-storage-local --state DIR --vm-driver UID [--root DIR] [--attach SOCKET] [--capacity-bytes N] [--image-limit-bytes N] [--namespace NS] [--backup SOCKET] [--promised FILE --beside FILE]
From the environment: FELIXD_NODE_ID, NINELIVES_INCARNATION, and FELIX_BROKERS, FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE and FELIX_CA_FILE (FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE together, if given).";

/// The store's directory on the volumes partition, which the init mounts at
/// `/var/lib/ninelives-volumes` (volumes-partition.md).
pub const ROOT: &str = "/var/lib/ninelives-volumes/storage-local";
/// The attach socket, where the VM driver looks for it.
pub const ATTACH: &str = "/run/ninelives/storage-local/attach";
/// Where the machine's felixd agent is a node (0019's tenant namespace).
pub const NAMESPACE: &str = "default";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub state: PathBuf,
    pub vm_driver: u32,
    pub root: PathBuf,
    pub attach: PathBuf,
    pub capacity: Option<u64>,
    pub image_limit: Option<u64>,
    pub namespace: String,
    /// `nl-backup serve`'s socket. Without it no image is fetched here.
    pub backup: Option<PathBuf>,
    /// Where this service says what it has promised of the partition, and
    /// where storage-replicated does, on a machine that runs both
    /// (`nl_driver_host::room`).
    pub shared: Option<(PathBuf, PathBuf)>,
}

impl Args {
    pub fn parse(argv: &[String]) -> Result<Self, String> {
        const FLAGS: [&str; 10] = [
            "--state",
            "--vm-driver",
            "--root",
            "--attach",
            "--capacity-bytes",
            "--image-limit-bytes",
            "--namespace",
            "--backup",
            "--promised",
            "--beside",
        ];
        let mut seen: Vec<(&str, &str)> = Vec::new();
        let mut it = argv.iter();
        while let Some(flag) = it.next() {
            let value = it.next().ok_or(format!("{flag} needs a value"))?;
            let name = FLAGS
                .iter()
                .find(|f| **f == flag.as_str())
                .ok_or(format!("{flag}: not a flag"))?;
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
        let bytes = |name: &str| -> Result<Option<u64>, String> {
            get(name)
                .map(|v| {
                    v.parse::<u64>()
                        .map_err(|_| format!("{name} {v}: a number of bytes"))
                })
                .transpose()
        };
        let uid = get("--vm-driver").ok_or("--vm-driver is needed")?;
        let vm_driver = uid
            .parse::<u32>()
            .ok()
            .filter(|u| *u != 0)
            .ok_or(format!("--vm-driver {uid}: a uid other than 0"))?;
        let namespace = get("--namespace").unwrap_or(NAMESPACE).to_owned();
        let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.';
        if namespace.is_empty() || namespace.len() > 128 || !namespace.bytes().all(ok) {
            return Err(format!("--namespace {namespace}: not a namespace"));
        }
        let shared = match (get("--promised"), get("--beside")) {
            (None, None) => None,
            (Some(_), Some(_)) => Some((path("--promised", None)?, path("--beside", None)?)),
            _ => return Err("--promised and --beside go together".to_owned()),
        };
        Ok(Self {
            shared,
            state: path("--state", None)?,
            vm_driver,
            root: path("--root", Some(ROOT))?,
            attach: path("--attach", Some(ATTACH))?,
            capacity: bytes("--capacity-bytes")?,
            image_limit: bytes("--image-limit-bytes")?,
            namespace,
            backup: get("--backup")
                .map(|_| path("--backup", None))
                .transpose()?,
        })
    }
}

/// The image cache's limit and what the store may promise to volumes, from
/// the size of the filesystem the store is on, `total` bytes, where the
/// flags don't say. The cache takes at most a quarter of it, and no more
/// than storage-local's own limit; 1% is left for the records; volumes get
/// the rest. A capacity given is taken as it is: the machine's operator
/// may promise more than there is, as on any thin pool.
pub fn sizes(
    total: u64,
    capacity: Option<u64>,
    image_limit: Option<u64>,
    default_limit: u64,
) -> (u64, u64) {
    let limit = image_limit.unwrap_or_else(|| default_limit.min(total / 4));
    let capacity = capacity.unwrap_or_else(|| {
        total
            .saturating_sub(limit)
            .saturating_sub(total.div_ceil(100))
    });
    (capacity, limit)
}

#[cfg(test)]
mod tests;
