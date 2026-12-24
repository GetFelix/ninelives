//! The TPM's two root-only files, handed to the join on a first boot
//! (attested-join.md, "How the join reaches the TPM"): `/dev/tpmrm0` to
//! the join's group, and the firmware's event log copied to
//! `$DATA/join/eventlog`. Both are done in boot step 5, as root, before
//! any service runs; neither stops boot, since a join without them sends
//! version 1.

use crate::config::Config;

/// The record of the device step.
pub(crate) const DEVICE_STEP: &str = "tpm device";
/// The record of the event log step.
pub(crate) const EVENT_LOG_STEP: &str = "event log";

/// The TPM through the kernel's resource manager. `/dev/tpm0`, the raw
/// device, is left `root:root 0600`: nothing uses it.
pub(crate) const DEVICE: &str = "/dev/tpmrm0";
/// The device number sysfs gives `/dev/tpmrm0`, as `major:minor`.
pub(crate) const DEVICE_NUMBER: &str = "/sys/class/tpmrm/tpmrm0/dev";
/// The longest `DEVICE_NUMBER` read: two 32-bit numbers, a colon and a
/// newline fit with room to spare.
pub(crate) const DEVICE_NUMBER_MAX: usize = 32;
/// The device's mode once it is the join's group's.
pub(crate) const DEVICE_MODE: u32 = 0o660;

/// Where securityfs is mounted for the copy, and unmounted again.
pub(crate) const SECURITYFS: &str = "/sys/kernel/security";
/// The firmware's event log beneath `SECURITYFS`.
pub(crate) const BIOS_LOG: &str = "tpm0/binary_bios_measurements";
/// The copy beneath `$DATA`, and the name it is written under first.
pub(crate) const EVENT_LOG: &str = "join/eventlog";
pub(crate) const EVENT_LOG_NEW: &str = "join/eventlog.new";
/// The copy's mode: read-only, the join's and its directory's group's.
pub(crate) const EVENT_LOG_MODE: u32 = 0o440;
/// The longest log copied, the join's own bound (`MAX_LOG` in
/// join/src/tpm/eventlog.rs). A longer one is not copied at all.
pub(crate) const MAX_EVENT_LOG: usize = 256 * 1024;

/// The service that signs renewals with the cluster key, the one service
/// that opens the TPM after the join (attested-join.md, "Who opens the
/// TPM").
pub(crate) const SIGNER: &str = "nl-tpm";

/// Who may open `/dev/tpmrm0` this boot: its owner and its group, set
/// together, with mode [`DEVICE_MODE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Access {
    /// The device's owner.
    pub(crate) uid: u32,
    /// The device's group.
    pub(crate) gid: u32,
}

/// Who gets the device this boot, if anyone. On a join's first boot
/// (`first_boot` here also means `$DATA/join` was made), its group is the
/// join's and its owner `nl-tpm`'s: `nl-tpm` is role-gated and starts once
/// the join exits 0, in the same boot, after PID 1 has dropped the
/// privilege to change the device; each gid is one service's and the init
/// sets no supplementary groups, so the owner is the second slot. On any
/// other boot it is `nl-tpm`'s group and root stays the owner, since a
/// device's owner may open it to everyone. With neither, the device stays
/// `root:root 0600`.
pub(crate) fn access(config: &Config, first_boot: bool) -> Option<Access> {
    let signer = config.services.iter().find(|s| s.name == SIGNER);
    match (holder(config).filter(|_| first_boot), signer) {
        (Some(join), signer) => Some(Access {
            uid: signer.map_or(0, |s| s.uid),
            gid: join.gid,
        }),
        (None, Some(s)) => Some(Access { uid: 0, gid: s.gid }),
        (None, None) => None,
    }
}

/// Who the event log is for on this boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Holder {
    /// The join's uid, which owns the copy.
    pub(crate) uid: u32,
    /// The join's gid, the device's group.
    pub(crate) gid: u32,
    /// The group of `$DATA/join` (setgid, the init's: data.rs), which the
    /// copy keeps.
    pub(crate) dir_gid: u32,
}

/// The join, the config's `first_boot` service, when there is one. The
/// device goes to its own group rather than a group shared with other
/// services: the init sets no supplementary groups (accounts.rs), gids are
/// one service's each (`init check`), and the join runs only on a first
/// boot (T71), so on any other boot nothing needs the device yet and it
/// stays `root:root 0600`.
pub(crate) fn holder(config: &Config) -> Option<Holder> {
    config
        .services
        .iter()
        .find(|s| s.first_boot)
        .map(|s| Holder {
            uid: s.uid,
            gid: s.gid,
            dir_gid: config.machine.init_gid,
        })
}

/// What the device step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Device {
    /// `/dev/tpmrm0` is now [`Access`]'s, 0660.
    Given,
    /// The machine has no `/dev/tpmrm0`: no TPM, or none the kernel drives.
    Absent,
}

impl Device {
    pub(crate) fn result(self) -> &'static str {
        match self {
            Device::Given => "given",
            Device::Absent => "absent",
        }
    }
}

/// What the event log step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Log {
    /// The log is at `$DATA/join/eventlog`, synced.
    Copied,
    /// The firmware left no log.
    Absent,
    /// The log is over `MAX_EVENT_LOG`, so nothing was copied.
    TooLong,
}

impl Log {
    pub(crate) fn result(self) -> &'static str {
        match self {
            Log::Copied => "copied",
            Log::Absent => "absent",
            Log::TooLong => "too long",
        }
    }
}

/// `major:minor` and a newline, as sysfs writes a device number; `None`
/// for anything else.
pub(crate) fn parse_device_number(text: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(text).ok()?;
    let text = text.strip_suffix('\n')?;
    let (major, minor) = text.split_once(':')?;
    let number = |s: &str| {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            None
        } else {
            s.parse::<u32>().ok()
        }
    };
    Some((number(major)?, number(minor)?))
}

/// How much of a log of this many bytes is copied: all of it or nothing.
pub(crate) fn fits(len: usize) -> bool {
    len <= MAX_EVENT_LOG
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
