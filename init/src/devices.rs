//! Devices the kernel makes `root:root 0600` that a service or its child
//! pool opens, given to that service's or pool's group (init.md, "The
//! config", `group_devices`): `/dev/kvm` to the VM driver's pool, so each
//! QEMU opens it in its slot and the driver never holds it (0017), and
//! `/dev/net/tun` to net-bridge, which makes the taps. In boot step 5, as
//! root, before any service runs, PID 1 sets each listed device's group and
//! mode 0660; root stays the owner, since a device's owner may open it to
//! everyone.
//!
//! Only the devices in [`KNOWN`] can be given, each checked against the
//! number the kernel gives it, and each to one group (`init check`). The
//! step never stops boot or makes it `degraded`: a machine with no KVM has
//! no `/dev/kvm`, recorded `absent`, and its pool's children fail to start,
//! since their sandbox names the device.

use crate::config::Config;

/// The record of the step, one for each device given.
pub(crate) const STEP: &str = "device";
/// A given device's mode: read and write for its group.
pub(crate) const MODE: u32 = 0o660;

/// The devices that may be given, each with the number the kernel gives
/// it: the misc devices KVM, tun and vhost register (`miscdevice.h`), none
/// of which sets a mode of its own.
pub(crate) const KNOWN: [(&str, u32, u32); 4] = [
    ("/dev/kvm", 10, 232),
    ("/dev/net/tun", 10, 200),
    ("/dev/vhost-net", 10, 238),
    ("/dev/vhost-vsock", 10, 241),
];

/// The known device at `path`, with its number.
pub(crate) fn known(path: &str) -> Option<(&'static str, u32, u32)> {
    KNOWN.iter().copied().find(|(p, _, _)| *p == path)
}

/// One device to give.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Give {
    /// The device, one of [`KNOWN`].
    pub(crate) path: &'static str,
    pub(crate) major: u32,
    pub(crate) minor: u32,
    /// The group it goes to: its service's gid, or its pool's.
    pub(crate) gid: u32,
}

/// Every device the config gives, services' and then pools', in the
/// config's order. A path that is not known is left out: `init check`
/// refuses such a config.
pub(crate) fn gives(config: &Config) -> Vec<Give> {
    let mut out = Vec::new();
    let mut add = |paths: &[String], gid: u32| {
        for p in paths {
            if let Some((path, major, minor)) = known(p) {
                out.push(Give {
                    path,
                    major,
                    minor,
                    gid,
                });
            }
        }
    };
    for s in &config.services {
        add(&s.group_devices, s.gid);
    }
    for s in &config.services {
        if let Some(pool) = &s.children {
            add(&pool.group_devices, pool.gid);
        }
    }
    out
}

/// What the step did for one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Given {
    /// The device is now its group's, 0660.
    Given,
    /// The machine has no such device.
    Absent,
}

impl Given {
    pub(crate) fn result(self) -> &'static str {
        match self {
            Given::Given => "given",
            Given::Absent => "absent",
        }
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
