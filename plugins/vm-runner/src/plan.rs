//! What process 1 does with a description, decided before it touches
//! anything (app-runner.md, "In the guest"): which disk is mounted where,
//! which volume may be given a file system, and how each container is
//! started. The plan is a value, so the rules are tested here and the
//! guest's side only carries them out.
//!
//! Places in the guest, all under `/run/nl`, a tmpfs of the runner's own:
//!
//! - `images/<container>`: the container's flattened image, EROFS,
//!   read-only.
//! - `volumes/<volume>`: a program's volume. A container gets its `data`
//!   directory, never its root; values the runner generates are kept in
//!   `generated` beside it, where no container's mount reaches.
//! - `roots/<container>`: the container's root, an overlay of its image and
//!   a directory in memory.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use crate::description::{Container, Description};

/// Where the runner keeps what it mounts.
pub const RUN: &str = "/run/nl";

/// Where a disk is, by its serial.
pub fn device(serial: &str) -> String {
    format!("/dev/disk/by-id/virtio-{serial}")
}

/// The capabilities a container's processes keep: Docker's default set,
/// less `MKNOD`, `NET_RAW` and `AUDIT_WRITE`.
pub const CAPABILITIES: [&str; 11] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "NET_BIND_SERVICE",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
];

/// Paths a container sees as empty, as Docker masks them: what root in a
/// container could read of the guest's kernel or its hardware.
pub const MASKED: [&str; 11] = [
    "/proc/acpi",
    "/proc/asound",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/sys/devices/virtual/powercap",
    "/sys/firmware",
];

/// Paths a container may read and not write. Root in a container is the
/// guest's root, and a write to `core_pattern` or a driver's `unbind`
/// would leave the container or take the channel from the runner.
pub const READ_ONLY: [&str; 6] = [
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
    "/sys",
];

/// The devices in a container's `/dev`: none is a serial port or a block
/// device, so nothing in it reaches the channel or a disk (R8).
pub const DEVICES: [&str; 6] = ["full", "null", "random", "tty", "urandom", "zero"];

/// One mount the runner makes before any container starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mount {
    /// A container's image: EROFS, read-only.
    Image { device: String, at: String },
    /// A program's volume: given ext4 only if its first and last MiB are
    /// all zeros (R3), then mounted. Anything else that does not mount is
    /// the program's failure.
    Volume { device: String, at: String },
}

/// A bind into a container's root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub from: String,
    /// Inside the container's root.
    pub to: String,
    pub read_only: bool,
}

/// How one container starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub name: String,
    /// The overlay's lower layer.
    pub image: String,
    /// The overlay's mount point, which becomes the container's root.
    pub root: String,
    /// Volumes and generated values, in the order they are bound.
    pub binds: Vec<Bind>,
    pub args: Vec<String>,
    /// `KEY=value`, sorted by key.
    pub env: Vec<String>,
    /// As the description has it, read against the image's own
    /// `/etc/passwd` and `/etc/group` at start.
    pub user: String,
    pub dir: String,
    /// `no_new_privs` for a user other than root.
    pub no_new_privs: bool,
}

/// A value the runner makes on the first start and keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub name: String,
    pub bytes: u32,
    /// Where it is kept: beside the first volume's `data`.
    pub kept: String,
}

/// Everything process 1 does before the network and the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub mounts: Vec<Mount>,
    pub values: Vec<Value>,
    pub launches: Vec<Launch>,
}

fn volume_at(name: &str) -> String {
    format!("{RUN}/volumes/{name}")
}

/// Root, or a user that is root by number.
fn is_root(user: &str) -> bool {
    let name = user.split(':').next().unwrap_or("");
    name.is_empty() || name == "0" || name == "root"
}

/// The plan for a description that checked ([`Description::check`]).
pub fn plan(d: &Description) -> Plan {
    let mut mounts: Vec<Mount> = d
        .containers
        .iter()
        .map(|c| Mount::Image {
            device: device(&c.disk),
            at: format!("{RUN}/images/{}", c.name),
        })
        .collect();
    mounts.extend(d.volumes.iter().map(|v| Mount::Volume {
        device: device(&format!("v-{v}")),
        at: volume_at(v),
    }));
    let first = d.volumes.first();
    let values: Vec<Value> = d
        .generate
        .iter()
        .filter_map(|g| {
            Some(Value {
                name: g.name.clone(),
                bytes: g.bytes,
                kept: format!("{}/generated/{}", volume_at(first?), g.name),
            })
        })
        .collect();
    let launches = d.containers.iter().map(|c| launch(c, d, &values)).collect();
    Plan {
        mounts,
        values,
        launches,
    }
}

fn launch(c: &Container, d: &Description, values: &[Value]) -> Launch {
    let mut binds: Vec<Bind> = c
        .volumes
        .iter()
        .map(|(v, to)| Bind {
            from: format!("{}/data", volume_at(v)),
            to: to.clone(),
            read_only: false,
        })
        .collect();
    // A generated value only for the containers it is for, read-only.
    let kept: BTreeMap<&str, &Value> = values.iter().map(|v| (v.name.as_str(), v)).collect();
    for g in &d.generate {
        if g.for_.contains(&c.name)
            && let Some(v) = kept.get(g.name.as_str())
        {
            binds.push(Bind {
                from: v.kept.clone(),
                to: g.file.clone(),
                read_only: true,
            });
        }
    }
    Launch {
        name: c.name.clone(),
        image: format!("{RUN}/images/{}", c.name),
        root: format!("{RUN}/roots/{}", c.name),
        binds,
        args: c.args.clone(),
        env: c.env.iter().map(|(k, v)| format!("{k}={v}")).collect(),
        user: c.user.clone(),
        dir: c.dir.clone(),
        no_new_privs: !is_root(&c.user),
    }
}
