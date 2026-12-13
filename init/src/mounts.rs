//! The fixed early mounts (init.md, "Boot, as root", step 1), the config's
//! `[[mount]]` entries (step 3) and the `/proc/sys` lockdown (step 7). The
//! table is data so it can be checked without a kernel; `boot` performs it.

use crate::config::MountEntry;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Flags {
    pub(crate) nosuid: bool,
    pub(crate) nodev: bool,
    pub(crate) noexec: bool,
}

const ALL: Flags = Flags {
    nosuid: true,
    nodev: true,
    noexec: true,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    /// Used in records, so a failure names the mount.
    pub(crate) step: &'static str,
    pub(crate) target: &'static str,
    pub(crate) fstype: &'static str,
    pub(crate) flags: Flags,
    pub(crate) data: &'static str,
}

/// In order. `/dev` comes first, ahead of init.md's table order, because the
/// root has no device nodes and nothing can reach the console until it is
/// mounted; a failure in any later mount is then reported. The cgroup
/// hierarchy needs `/sys`.
pub(crate) const EARLY: [Mount; 5] = [
    Mount {
        step: "mount /dev",
        target: "/dev",
        fstype: "devtmpfs",
        // Device nodes are the point of /dev, so no nodev.
        flags: Flags {
            nosuid: true,
            nodev: false,
            noexec: true,
        },
        data: "",
    },
    Mount {
        step: "mount /proc",
        target: "/proc",
        fstype: "proc",
        // A process sees only its own uid's processes, but for the members
        // of `nl-inspect` (`privilege::INSPECT_GID`, checked in the tests),
        // which has none in production.
        flags: ALL,
        data: "hidepid=invisible,gid=902",
    },
    Mount {
        step: "mount /sys",
        target: "/sys",
        fstype: "sysfs",
        flags: ALL,
        data: "",
    },
    Mount {
        step: "mount /sys/fs/cgroup",
        target: "/sys/fs/cgroup",
        fstype: "cgroup2",
        flags: ALL,
        data: "nsdelegate,memory_recursiveprot",
    },
    Mount {
        step: "mount /run",
        target: "/run",
        fstype: "tmpfs",
        flags: ALL,
        data: "mode=0755,size=16m",
    },
];

/// The mount for one of the config's `[[mount]]` entries. `init check`
/// has refused every mount flag but these three, so the rest of the options
/// go to the filesystem as they are.
pub(crate) fn configured(entry: &'static MountEntry) -> Mount {
    let mut flags = Flags {
        nosuid: false,
        nodev: false,
        noexec: false,
    };
    let mut data = Vec::new();
    for o in entry.options.split(',').filter(|o| !o.is_empty()) {
        match o {
            "nosuid" => flags.nosuid = true,
            "nodev" => flags.nodev = true,
            "noexec" => flags.noexec = true,
            _ => data.push(o),
        }
    }
    Mount {
        // Built once per entry at boot, so leaking them costs a few bytes
        // for the life of PID 1.
        step: format!("mount {}", entry.target).leak(),
        target: entry.target.as_str(),
        fstype: entry.fstype.as_str(),
        flags,
        data: data.join(",").leak(),
    }
}

/// Bind-remounted read-only so no later process can change a sysctl,
/// whatever capabilities it holds (I19, S24).
pub(crate) const PROC_SYS: &str = "/proc/sys";

/// The flags the read-only `/proc/sys` keeps: those of `/proc` plus `ro`.
/// A bind remount replaces every per-mount flag, so dropping these would
/// loosen the mount.
pub(crate) const PROC_SYS_FLAGS: Flags = ALL;

#[cfg(test)]
mod tests;
