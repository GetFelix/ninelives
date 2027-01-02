//! A VM's spec as the driver gets it from desired state, checked before any
//! of it reaches a command line.

use std::fmt;

use crate::firewall::{FirewallError, FirewallRule, check_nic_firewall};
use crate::seed::{CloudInit, SeedError};

/// Most disks a VM may have.
pub const MAX_DISKS: usize = 8;
/// Most NICs a VM may have.
pub const MAX_NICS: usize = 4;
/// The child pool passes at most 16 fds (0017); a VM takes three of its
/// own (control socket, console, firmware variables) and a fourth for the
/// app's channel, so disks (the seed or the description among them) and
/// NICs share the other 12 and their caps keep within it.
const _: () = assert!(4 + MAX_DISKS + MAX_NICS <= 16);
/// The longest app description: the runner reads one 64 KiB disk.
pub const MAX_DESCRIPTION: usize = 64 * 1024;

/// The ports of the SATA controller that a `q35` machine has.
pub const MAX_SATA: usize = 6;

const MAX_VCPUS: u16 = 64;
const MIN_MEMORY_MIB: u32 = 128;
const MAX_MEMORY_MIB: u32 = 1 << 20;

/// Why a spec was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecError {
    Id,
    Vcpus,
    Memory,
    Disks,
    Boot,
    /// More SATA disks than there are ports, or a read-only one: a hard disk
    /// on SATA can always be written.
    Sata,
    Serial,
    Nics,
    Mac,
    /// A volume id that is not a valid one, or two that are the same.
    Volume,
    /// No volume at all: with BIOS, and images only. The fence that keeps a
    /// VM on one machine is on its volumes.
    NoVolume,
    /// A NIC's network number that is 4095.
    Vlan,
    /// The cloud-init seed, and what is wrong with it.
    Seed(SeedError),
    /// An app description that is empty, over 64 KiB, or holds a NUL; or a
    /// spec with both an app and cloud-init.
    App,
    /// An image disk that is not read-only, an image id that is not 64
    /// lower-case hex digits, or a CD drive with a volume in it.
    Image,
    /// BIOS or a SATA disk, on an Arm machine.
    NeedsPc,
    /// A NIC's firewall rules or security groups are invalid (#340).
    Firewall(FirewallError),
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Id => "id is not 1 to 64 of a-z, 0-9 and '-', starting with a letter or digit",
            Self::Vcpus => "vcpus is not 1 to 64",
            Self::Memory => "memory is not 128 MiB to 1 TiB in whole MiB, a multiple of 2",
            Self::Disks => "not 1 to 8 disks",
            Self::Boot => "not exactly one boot disk",
            Self::Sata => "more than 6 SATA disks and CD drives, or a read-only SATA disk",
            Self::Serial => {
                "a disk serial is not 1 to 20 of A-Z, a-z, 0-9 and '-', or two are the same, or one is the seed's"
            }
            Self::Nics => "more than 4 NICs, or two with one MAC",
            Self::Vlan => "a NIC's network has the number 4095, which none has",
            Self::Mac => "a MAC is multicast or all zeros",
            Self::Volume => {
                "a volume id is not 1 to 64 of a-z, 0-9 and '-', starting with a letter or digit, or two are the same"
            }
            Self::NoVolume => "a VM needs a volume of its own, and this one has only images",
            Self::Seed(e) => return write!(f, "cloud-init: {e}"),
            Self::App => {
                "the app description is not 1 byte to 64 KiB without a NUL, or the spec has both app and cloud_init"
            }
            Self::Image => "an image disk is not read-only, its id is not 64 lower-case hex digits, or its namespace is not an id; or a CD drive holds a volume",
            Self::NeedsPc => "an Arm machine starts VMs with UEFI alone and has no SATA disks",
            Self::Firewall(e) => return write!(f, "firewall: {e}"),
        })
    }
}

impl std::error::Error for SpecError {}

/// A VM's id: the same rule as a volume's, since both name records and
/// appear in command lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmId(String);

impl VmId {
    pub fn new(s: &str) -> Result<Self, SpecError> {
        let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if s.is_empty() || s.len() > 64 || s.starts_with('-') || !s.bytes().all(ok) {
            return Err(SpecError::Id);
        }
        Ok(Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A NIC's MAC. Any unicast address but zero: an imported VM keeps the
/// one it had, whoever's prefix it carries, because a guest often treats a
/// new MAC as a new NIC (guest-network.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mac([u8; 6]);

impl Mac {
    pub fn new(bytes: [u8; 6]) -> Result<Self, SpecError> {
        if bytes == [0; 6] || bytes[0] & 1 != 0 {
            return Err(SpecError::Mac);
        }
        Ok(Self(bytes))
    }

    /// The six bytes.
    pub fn bytes(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// What holds a disk's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A storage-local volume, which the VM owns (storage-local.md): the id
    /// its file is opened by.
    Volume(String),
    /// An image of kind `disk` from the image library, by its SHA-256 in
    /// hex, attached read-only from storage-local's cache without a copy
    /// and shared by every VM on the machine that names it (vm-images.md,
    /// app-runner.md). `namespace` is the one it is opened from, the VM's
    /// own or `system`, which the controller checked when it wrote the
    /// entry; storage-local opens it only if it was fetched for that one.
    Image { id: String, namespace: String },
    /// A volume that another service of the machine opens, for this start of
    /// the VM alone. QEMU reads and writes it over NBD, on a connection the
    /// driver hands it.
    Served {
        by: Provider,
        volume: String,
        start: u64,
    },
}

/// The service that opens a [`Source::Served`] volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Provider {
    /// `nl-storage-replicated`: a volume of two copies, each write in both
    /// before it is answered (storage-replicated.md).
    Replicated,
    /// `nl-storage-box`: a volume on a storage box, over NFS or iSCSI
    /// (storage-box.md).
    Box,
}

impl Provider {
    pub const ALL: [Self; 2] = [Self::Replicated, Self::Box];

    /// Its plugin's name, as entries have it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Replicated => "storage-replicated",
            Self::Box => "storage-box",
        }
    }

    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }
}

/// The controller a disk is on. A new VM's disks are virtio-blk. The others
/// are for a system that was installed elsewhere and may have no driver for
/// that when it starts (vm-import.md, "Disks and firmware").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Bus {
    #[default]
    Virtio,
    /// One `virtio-scsi` controller for all of them.
    Scsi,
    /// The SATA controller that every `q35` machine has.
    Sata,
    /// A CD drive on that controller, which takes one of its ports, or on an
    /// Arm machine on the `virtio-scsi` one: an ISO image, read-only, that an
    /// installer boots from (vm-images.md).
    Cd,
}

/// One disk: a volume or an image the provider opens and the driver passes
/// as an fd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub source: Source,
    pub bus: Bus,
    /// What the guest sees as the disk's serial number, so it can find the
    /// disk by name whatever order it enumerates them in.
    pub serial: String,
    pub read_only: bool,
    pub boot: bool,
}

/// One NIC, and the tap that the net-bridge helper made for it, passed as an fd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nic {
    pub mac: Mac,
    /// The number of the guest network the NIC is on: 0 for the machines' own,
    /// its VLAN, 1 to 4094, or a tunnel's, from 4096 up. net-bridge's helper
    /// makes its tap a port of that network's bridge (net-bridge.md). None is a
    /// card with its cable out: the guest has it and nothing is behind it, not
    /// even a tap. An app's copy has such a card where the app has one on a
    /// network of others (copies-and-undo.md, "Cut off").
    pub vlan: Option<u16>,
    /// Named security groups attached to this NIC (#340).
    pub security_groups: Vec<String>,
    /// Explicit per-NIC firewall rules evaluated in order (#340).
    pub firewall: Vec<FirewallRule>,
}

/// The largest IPv4 packet that fits a tunnel, which the guest hears from its
/// network card. net-bridge's `TUNNEL_MTU`.
const TUNNEL_MTU: u16 = 1370;

impl Nic {
    /// What the card tells the guest, where it isn't Ethernet's 1500.
    pub fn mtu(&self) -> Option<u16> {
        self.vlan.filter(|n| *n >= 4096).map(|_| TUNNEL_MTU)
    }
}

/// What starts the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Firmware {
    /// OVMF, or AAVMF on an Arm machine. The compute kernel has no `KVM_SMM`, which its Secure Boot
    /// build needs, so Secure Boot waits for that option to be weighed (#347).
    Uefi {
        /// The storage-local volume that holds the variable store, which the
        /// VM owns like its disks. Named in the entry, as each disk's is, so
        /// no rule on id lengths ties a VM's id to its volumes'.
        vars: String,
    },
    /// SeaBIOS, for a system installed without UEFI (vm-import.md). It keeps
    /// nothing, so it has no volume.
    Bios,
}

impl Firmware {
    /// The variable store's volume, if there is one.
    pub fn vars(&self) -> Option<&str> {
        match self {
            Self::Uefi { vars } => Some(vars),
            Self::Bios => None,
        }
    }
}

/// A VM, as the driver runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSpec {
    pub id: VmId,
    pub vcpus: u16,
    pub memory_mib: u32,
    pub disks: Vec<Disk>,
    pub nics: Vec<Nic>,
    pub firmware: Firmware,
    /// What a cloud image's cloud-init is told. Its seed is one more
    /// read-only disk, so it counts against [`MAX_DISKS`].
    pub cloud_init: Option<CloudInit>,
    /// The app runner's description (app-runner.md), in place of
    /// cloud-init: one more read-only disk, serial `app`, and a virtio
    /// serial port for the channel.
    pub app: Option<App>,
}

/// A VM that runs the app runner: its description, as the VM's entry holds
/// it. Admission checks its form; here only what reaches the guest's disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    pub description: Vec<u8>,
}

impl App {
    fn check(&self) -> Result<(), SpecError> {
        if self.description.is_empty()
            || self.description.len() > MAX_DESCRIPTION
            || self.description.contains(&0)
        {
            return Err(SpecError::App);
        }
        Ok(())
    }

    /// The description disk's bytes: the description, then zeros to a
    /// whole number of 512-byte sectors. The runner reads up to the first
    /// NUL.
    pub fn image(&self) -> Vec<u8> {
        let mut out = self.description.clone();
        let sectors = out.len().div_ceil(512).max(1);
        out.resize(sectors.saturating_mul(512), 0);
        out
    }
}

/// An image id: the image's SHA-256 as 64 lower-case hex digits.
fn image_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl VmSpec {
    /// Whether it asks for what only a PC has: BIOS, or a disk on SATA.
    #[must_use]
    pub fn needs_pc(&self) -> bool {
        self.firmware == Firmware::Bios || self.disks.iter().any(|d| d.bus == Bus::Sata)
    }

    /// Checks everything a command line will carry.
    pub fn check(&self) -> Result<(), SpecError> {
        if self.vcpus == 0 || self.vcpus > MAX_VCPUS {
            return Err(SpecError::Vcpus);
        }
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.memory_mib)
            || !self.memory_mib.is_multiple_of(2)
        {
            return Err(SpecError::Memory);
        }
        if self.cloud_init.is_some() && self.app.is_some() {
            return Err(SpecError::App);
        }
        if let Some(a) = &self.app {
            a.check()?;
        }
        let seed = usize::from(self.cloud_init.is_some() || self.app.is_some());
        if self.disks.is_empty() || self.disks.len().saturating_add(seed) > MAX_DISKS {
            return Err(SpecError::Disks);
        }
        if self.disks.iter().filter(|d| d.boot).count() != 1 {
            return Err(SpecError::Boot);
        }
        let sata = || self.disks.iter().filter(|d| d.bus == Bus::Sata);
        let ports = self
            .disks
            .iter()
            .filter(|d| matches!(d.bus, Bus::Sata | Bus::Cd))
            .count();
        if ports > MAX_SATA || sata().any(|d| d.read_only) {
            return Err(SpecError::Sata);
        }
        // A CD is an image's, and never written.
        if self.disks.iter().any(|d| {
            d.bus == Bus::Cd && (!d.read_only || !matches!(d.source, Source::Image { .. }))
        }) {
            return Err(SpecError::Image);
        }
        let serial_ok = |s: &str| {
            !s.is_empty()
                && s.len() <= 20
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        for (i, d) in self.disks.iter().enumerate() {
            let repeated = self
                .disks
                .iter()
                .skip(i.saturating_add(1))
                .any(|e| e.serial == d.serial);
            // The seed's and the description's own serials, which a guest
            // finds them by.
            let seeds = (self.cloud_init.is_some() && d.serial == "cidata")
                || (self.app.is_some() && d.serial == "app");
            if !serial_ok(&d.serial) || repeated || seeds {
                return Err(SpecError::Serial);
            }
        }
        // An image is shared and never written.
        for d in &self.disks {
            if let Source::Image { id, namespace } = &d.source
                && (!d.read_only || !image_id(id) || VmId::new(namespace).is_err())
            {
                return Err(SpecError::Image);
            }
        }
        // The vars store and every volume disk each have a volume of their
        // own: two QEMU block nodes on one file would corrupt it.
        let vars = self.firmware.vars().into_iter();
        let volumes: Vec<&str> = vars
            .chain(self.disks.iter().filter_map(|d| match &d.source {
                Source::Volume(v) | Source::Served { volume: v, .. } => Some(v.as_str()),
                Source::Image { .. } => None,
            }))
            .collect();
        for (i, v) in volumes.iter().enumerate() {
            if VmId::new(v).is_err() || volumes.iter().skip(i.saturating_add(1)).any(|w| w == v) {
                return Err(SpecError::Volume);
            }
        }
        if volumes.is_empty() {
            return Err(SpecError::NoVolume);
        }
        if self.nics.len() > MAX_NICS {
            return Err(SpecError::Nics);
        }
        if self.nics.iter().any(|n| n.vlan == Some(4095)) {
            return Err(SpecError::Vlan);
        }
        for (i, n) in self.nics.iter().enumerate() {
            if self
                .nics
                .iter()
                .skip(i.saturating_add(1))
                .any(|m| m.mac == n.mac)
            {
                return Err(SpecError::Nics);
            }
            check_nic_firewall(&n.security_groups, &n.firewall).map_err(SpecError::Firewall)?;
        }
        if let Some(c) = &self.cloud_init {
            c.check(&self.nics).map_err(SpecError::Seed)?;
        }
        Ok(())
    }
}

/// The disks a running VM started from `running` can be given to have
/// `wanted`, by their places in `wanted`: volumes on virtio added after its
/// disks, none of them the boot disk, with everything else the same. `None`
/// when that isn't how they differ, or when nothing was added: the rest waits
/// for its next start (volumes-and-networks.md, "Attaching while a VM runs").
#[must_use]
pub fn added_disks(running: &VmSpec, wanted: &VmSpec) -> Option<Vec<usize>> {
    let kept = running.disks.len();
    let same = VmSpec {
        disks: wanted.disks.get(..kept)?.to_vec(),
        ..wanted.clone()
    };
    if &same != running || wanted.disks.len() == kept {
        return None;
    }
    let added = wanted.disks.get(kept..)?;
    let fits = added
        .iter()
        .all(|d| d.bus == Bus::Virtio && !d.boot && matches!(d.source, Source::Volume(_)));
    fits.then(|| (kept..wanted.disks.len()).collect())
}

#[cfg(test)]
mod tests;
