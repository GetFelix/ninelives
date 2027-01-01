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
//!
//! Not every hypervisor has a KVM clock: macOS's has none, nor does qemu
//! without KVM. There the hypervisor's clock is the RTC it emulates, which
//! the kernel sets the clock from at boot. An RTC alone doesn't say whether
//! it is a hypervisor's or a board's own, so the host has to vouch for it: it
//! attaches a disk whose serial is [`VOUCHER_SERIAL`]. Only where the KVM
//! clock is absent and that disk is there does [`HOST_SERVICE`] run in the
//! time service's place, and marks the clock synchronized (`init
//! host-clock`). The disk is known by its serial and never read.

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

/// The record of the look for the host's voucher.
pub(crate) const HOST_STEP: &str = "host clock";
/// The record of the bare-metal NTS configuration check (#59, S15).
pub(crate) const NTS_STEP: &str = "nts clock";
/// The serial of the disk a host attaches to vouch for the RTC it gives.
pub(crate) const VOUCHER_SERIAL: &str = "ninelives-host-clock";
/// The service that runs where the host vouched, in [`SERVICE`]'s place.
pub(crate) const HOST_SERVICE: &str = "time-host";
/// What it is recorded as where the host did not, in its launcher's place.
pub(crate) const NOT_VOUCHED: &str = "not forked: no host clock to keep";
/// How often the clock is marked again. The kernel lets its error bound grow
/// by 500 us a second and calls the clock unsynchronized at 16 s, so once in
/// nearly nine hours is enough.
pub(crate) const MARK_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

/// The clock this boot's time service keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Clock {
    /// None: neither service runs.
    #[default]
    None,
    /// The KVM clock, read by [`SERVICE`].
    Kvm,
    /// The hypervisor's RTC, on the host's word, kept by [`HOST_SERVICE`].
    Host,
    /// Bare-metal NTS (RFC 8915, #59): no hypervisor clock, `time` runs with
    /// `nts = true` against `machine.nts_servers`.
    Nts,
}

impl Clock {
    /// Why `service` does not run with this clock, or `None` when it does.
    pub(crate) fn keeps_out(self, service: &Service) -> Option<&'static str> {
        if needs(service) && self != Clock::Kvm {
            Some(NOT_STARTED)
        } else if service.name == HOST_SERVICE && self != Clock::Host {
            Some(NOT_VOUCHED)
        } else if service.name == SERVICE && service.nts && self == Clock::Host {
            Some(NOT_STARTED)
        } else {
            None
        }
    }
}

/// Whether a block device's `serial` is the voucher's. sysfs ends it with a
/// newline.
pub(crate) fn is_voucher(serial: &[u8]) -> bool {
    serial.trim_ascii() == VOUCHER_SERIAL.as_bytes()
}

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
