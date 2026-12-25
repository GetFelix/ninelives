//! The hypervisor's clock, handed to the time service (S15, #59). On qemu
//! and clouds with a KVM clock the kernel's `PTP_1588_CLOCK_KVM` makes
//! `/dev/ptp0`, and chronyd reads it as a reference clock that needs no
//! network and no certificate ([join design](../../docs/components/join.md#time)).
//! The device is `root:root 0600` as the kernel makes it, and the time
//! service runs non-root, so in boot step 5, as root, before any service
//! runs, the init gives it to the time service's group, read-only. Only
//! the KVM clock is given: a NIC's hardware clock is not the hypervisor's,
//! and the time service has no use for it.
//!
//! The step never stops boot or makes it `degraded`. Where the clock was
//! not given, as under TCG or on a physical machine, a service that names
//! the device is not started: its sandbox could not be built, and chronyd
//! has no other source. The clock is never marked synchronized, and
//! whatever waits for it (the join) waits, fail closed.

use crate::config::{Config, Service};

/// The record of the step.
pub(crate) const STEP: &str = "ptp device";
/// The first PTP clock, which the KVM driver makes on a machine with no
/// other PTP hardware.
pub(crate) const DEVICE: &str = "/dev/ptp0";
/// The device number sysfs gives `/dev/ptp0`, as `major:minor`.
pub(crate) const DEVICE_NUMBER: &str = "/sys/class/ptp/ptp0/dev";
/// The clock's name as its driver gives it.
pub(crate) const CLOCK_NAME: &str = "/sys/class/ptp/ptp0/clock_name";
/// The KVM driver's name for its clock (`drivers/ptp/ptp_kvm_common.c`),
/// with sysfs's newline.
pub(crate) const KVM_CLOCK_NAME: &[u8] = b"KVM virtual PTP\n";
/// The longest sysfs value read here.
pub(crate) const SYSFS_MAX: usize = 64;
/// The device's mode once it is the time service's group's: chronyd opens
/// a PHC read-only.
pub(crate) const DEVICE_MODE: u32 = 0o440;
/// The service the device is for, the config check's `time` service.
pub(crate) const SERVICE: &str = "time";

/// The group the device goes to: the time service's, when the config has
/// one. Root stays the owner.
pub(crate) fn group(config: &Config) -> Option<u32> {
    config
        .services
        .iter()
        .find(|s| s.name == SERVICE)
        .map(|s| s.gid)
}

/// Whether `service` runs only where the clock was given: its sandbox
/// names the device.
pub(crate) fn needs(service: &Service) -> bool {
    service.landlock.devices.iter().any(|d| d == DEVICE)
}

/// What a service without its clock is recorded as, in its launcher's place.
pub(crate) const NOT_STARTED: &str = "not forked: no hypervisor clock";

/// What the step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Device {
    /// `/dev/ptp0` is the hypervisor's clock and now the time service's
    /// group's, 0440.
    Given,
    /// The machine has no `/dev/ptp0`: no KVM clock, as under TCG.
    Absent,
    /// `/dev/ptp0` is some other clock; it stays `root:root 0600`.
    NotKvm,
}

impl Device {
    pub(crate) fn result(self) -> &'static str {
        match self {
            Device::Given => "given",
            Device::Absent => "absent",
            Device::NotKvm => "not the KVM clock",
        }
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
