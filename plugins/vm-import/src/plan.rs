//! What a VM from elsewhere becomes here, and what of it doesn't come over.
//!
//! [`Plan::of`] decides everything before anything is sent (N2): what a person
//! reads and what would be asked of the cluster come from one place, so they
//! can't differ. What stands in the way is in [`Plan::blocked`], each with its
//! reason and, where there is one, the option that goes on without it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

use crate::conf::{Conf, Controller, Firmware, Medium, Nic, Slot, Source};
use crate::printable;

/// vm-qemu's bounds (`plugins/vm-qemu/src/spec.rs`).
const MAX_DISKS: usize = 8;
const MAX_NICS: usize = 4;
const MAX_VCPUS: u32 = 64;
const MEMORY_MIB: std::ops::RangeInclusive<u32> = 128..=1 << 20;
/// The ports of the SATA controller that a `q35` machine has.
const SATA_PORTS: usize = 6;
/// The image library's largest image: 2 TiB.
const MAX_DISK: u64 = 2 << 40;
/// The length of the 4 MB kind of variable store.
pub const VARS_4MB: u64 = 528 << 10;
const GIB: u64 = 1 << 30;

/// What the person said on the command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// The VM's id on Proxmox, from the backup's file name.
    pub id: Option<String>,
    /// Its name here, if not the old one.
    pub name: Option<String>,
    /// `vmbr0=office` and `vmbr0.20=guests`: the network for a bridge, and for
    /// a VLAN on it. `net1=office` names one card's.
    pub networks: BTreeMap<String, String>,
    /// `net0=192.0.2.14`.
    pub addresses: BTreeMap<String, Ipv4Addr>,
    /// Disks, cards and `tpmstate0`, left behind on purpose.
    pub without: BTreeSet<String>,
    /// Send the notes and tags too.
    pub notes: bool,
}

/// The disks that are there to read: a device's name and its length.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub devices: BTreeMap<String, u64>,
    /// When the backup was made, in seconds since the Unix epoch.
    pub taken: Option<i64>,
    /// The bytes of each device that aren't zeros, once the file has been read.
    pub data: Option<BTreeMap<String, u64>>,
    /// It is an export with no manifest, so nothing shows that its files are
    /// the ones that were written.
    pub unchecked: bool,
}

/// The controller a disk is on here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bus {
    Virtio,
    Scsi,
    Sata,
}

impl Bus {
    pub fn name(self) -> &'static str {
        match self {
            Bus::Virtio => "virtio",
            Bus::Scsi => "scsi",
            Bus::Sata => "sata",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub was: Slot,
    /// The device that holds it in the backup.
    pub device: String,
    pub size: u64,
    /// Its size here, in whole GiB.
    pub size_gib: u64,
    pub bus: Bus,
    pub boot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// `net0`.
    pub was: String,
    pub network: String,
    pub mac: Option<[u8; 6]>,
    pub address: Option<Ipv4Addr>,
}

/// A thing that stands in the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub reason: String,
    /// The option that goes on without it.
    pub option: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub source: Source,
    pub id: Option<String>,
    /// Its old name, as it was.
    pub was: Option<String>,
    pub taken: Option<i64>,
    /// [`Found::unchecked`].
    pub unchecked: bool,
    pub name: String,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub firmware: Firmware,
    /// The device whose first [`VARS_4MB`] bytes are the variable store, if it
    /// comes over.
    pub vars: Option<String>,
    pub disks: Vec<Disk>,
    pub cards: Vec<Card>,
    /// Only with [`Options::notes`].
    pub notes: Option<crate::conf::Notes>,
    pub comes: Vec<String>,
    pub differs: Vec<String>,
    pub stays: Vec<String>,
    pub blocked: Vec<Block>,
}

impl Plan {
    /// Decides what `conf` becomes, with the disks in `found`.
    pub fn of(conf: &Conf, found: &Found, options: &Options) -> Plan {
        let name = options.name.clone().or_else(|| conf.name.clone());
        let mut plan = Plan {
            source: conf.source,
            id: options.id.clone(),
            was: conf.name.clone(),
            taken: found.taken,
            unchecked: found.unchecked,
            name: name.unwrap_or_default().to_ascii_lowercase(),
            vcpus: conf.vcpus,
            memory_mib: conf.memory_mib,
            firmware: conf.firmware,
            vars: None,
            disks: Vec::new(),
            cards: Vec::new(),
            notes: options.notes.then(|| conf.notes.clone()),
            comes: Vec::new(),
            differs: Vec::new(),
            stays: Vec::new(),
            blocked: Vec::new(),
        };
        plan.machine(conf);
        let used = plan.take_disks(conf, found, options);
        plan.firmware_and_tpm(conf, found, options);
        plan.take_cards(conf, options);
        plan.leave(conf, found, &used);
        plan.unknown_options(conf, options);
        plan.sum(found);
        plan
    }

    /// Whether nothing stands in the way.
    pub fn possible(&self) -> bool {
        self.blocked.is_empty()
    }

    fn block(&mut self, reason: impl Into<String>, option: Option<String>) {
        self.blocked.push(Block {
            reason: reason.into(),
            option,
        });
    }

    fn machine(&mut self, conf: &Conf) {
        if !is_name(&self.name) {
            let reason = if self.name.is_empty() {
                "It has no name".to_owned()
            } else {
                format!(
                    "\"{}\" can't be a name here: 1 to 64 of a-z, 0-9 and -",
                    printable(&self.name, 64)
                )
            };
            self.block(reason, Some("--name <name>".to_owned()));
        } else if conf
            .name
            .as_deref()
            .is_some_and(|was| was.eq_ignore_ascii_case(&self.name) && was != self.name)
        {
            self.differs.push("Its name is in lower case".to_owned());
        }
        if !(1..=MAX_VCPUS).contains(&conf.vcpus) {
            let reason = format!(
                "It has {} vCPUs, and a VM here has 1 to {MAX_VCPUS}",
                conf.vcpus
            );
            self.block(reason, None);
        }
        if !MEMORY_MIB.contains(&conf.memory_mib) {
            let reason = format!(
                "It has {} of memory, and a VM here has 128 MiB to 1 TiB",
                mib(conf.memory_mib)
            );
            self.block(reason, None);
        } else if !conf.memory_mib.is_multiple_of(2) {
            self.memory_mib = conf.memory_mib.saturating_add(1);
            self.differs.push(format!(
                "It gets {} MiB of memory, an even number",
                self.memory_mib
            ));
        }
        if let Some(arch) = &conf.arch {
            let reason = format!(
                "It is a VM for {}, and VMs here are x86-64",
                printable(arch, 20)
            );
            self.block(reason, None);
        }
        if let Some(cpu) = &conf.cpu {
            self.differs.push(format!(
                "The processor is the machine's own, was {}",
                printable(cpu, 40)
            ));
        }
    }

    /// The disks, and the devices that are accounted for.
    fn take_disks(&mut self, conf: &Conf, found: &Found, options: &Options) -> BTreeSet<String> {
        let mut used = BTreeSet::new();
        let disks: Vec<_> = conf
            .drives
            .iter()
            .filter(|d| d.medium == Medium::Disk)
            .collect();
        let boot = boot_disk(conf, options);
        for drive in &disks {
            let slot = drive.slot;
            let device = conf.device(&slot.to_string());
            used.insert(device.clone());
            if options.without.contains(&slot.to_string()) {
                self.stays.push(format!("The disk {slot}, as asked"));
                continue;
            }
            let Some(size) = found.devices.get(&device).copied() else {
                let why = if drive.left_out && self.source == Source::Proxmox {
                    "it was set to be left out of backups"
                } else {
                    self.source.lacks()
                };
                if boot == Some(slot) {
                    let reason = format!("The disk it starts from, {slot}, can't come: {why}");
                    self.block(reason, None);
                } else {
                    // Easily overlooked, so it stands first.
                    self.stays.insert(0, format!("The disk {slot}: {why}"));
                }
                continue;
            };
            if size > MAX_DISK {
                let reason = format!(
                    "The disk {slot} has {}, and one here has up to 2 TiB",
                    bytes(size)
                );
                self.block(reason, Some(format!("--without {slot}")));
            }
            let size_gib = size.div_ceil(GIB);
            if !size.is_multiple_of(GIB) {
                self.differs.push(format!(
                    "The disk {slot} grows from {} to {size_gib} GiB",
                    bytes(size)
                ));
            }
            let bus = bus(slot, conf.virtio_scsi);
            if bus == Bus::Sata && matches!(slot.controller, Controller::Scsi | Controller::Nvme) {
                self.differs.push(format!(
                    "The disk {slot} is on a SATA controller, since its own kind isn't here"
                ));
            }
            if drive.limited {
                self.stays.push(format!("The speed limits of {slot}"));
            }
            self.disks.push(Disk {
                was: slot,
                device,
                size,
                size_gib,
                bus,
                boot: boot == Some(slot),
            });
        }
        if boot.is_none() {
            self.block("It has no disk to start from", None);
        } else if let (Some(slot), Some(order)) = (boot, &conf.boot)
            && !order.contains(&slot.to_string())
        {
            self.differs.push(format!(
                "It starts from {slot}. It started from no disk before"
            ));
        }
        if self.disks.len() > MAX_DISKS {
            let reason = format!(
                "It has {} disks, and a VM here has up to {MAX_DISKS}",
                self.disks.len()
            );
            self.block(reason, Some("--without <disk>".to_owned()));
        }
        let sata = self.disks.iter().filter(|d| d.bus == Bus::Sata).count();
        if sata > SATA_PORTS && self.disks.len() <= MAX_DISKS {
            let reason =
                format!("{sata} of its disks need a SATA port, and a VM here has {SATA_PORTS}");
            self.block(reason, Some("--without <disk>".to_owned()));
        }
        used
    }

    fn firmware_and_tpm(&mut self, conf: &Conf, found: &Found, options: &Options) {
        if conf.firmware == Firmware::Uefi {
            let device = conf.device("efidisk0");
            let there = found
                .devices
                .get(&device)
                .is_some_and(|size| *size >= VARS_4MB);
            match conf.vars {
                Some(vars) if vars.four_mb && there => self.vars = Some(device),
                Some(vars) => {
                    let what = match (vars.four_mb, self.source) {
                        (false, _) => "are in an older form that can't be used here",
                        (true, Source::Proxmox) => "aren't in the backup",
                        (true, Source::Files) => "aren't among the disks given",
                        (true, Source::Ovf) => "aren't in the export",
                    };
                    self.differs.push(format!(
                        "The firmware's boot entries {what}. A system that is also at the standard path starts, and others need their entry added by hand"
                    ));
                }
                None => {}
            }
            if conf.vars.is_some_and(|vars| vars.secure_boot) {
                self.differs
                    .push("Secure Boot is off. The system starts without it".to_owned());
            }
        }
        if conf.tpm {
            if options.without.contains("tpmstate0") {
                self.stays.push(
                    "Its TPM. A Windows with BitLocker asks for its recovery key, so have it at hand"
                        .to_owned(),
                );
            } else {
                self.block(
                    "It has a TPM, which VMs here don't. A Windows with BitLocker then asks for its recovery key",
                    Some("--without tpmstate0".to_owned()),
                );
            }
        }
    }

    fn take_cards(&mut self, conf: &Conf, options: &Options) {
        for nic in &conf.nics {
            let was = format!("net{}", nic.number);
            if options.without.contains(&was) {
                self.stays.push(format!("The network card {was}, as asked"));
                continue;
            }
            self.card(nic, was, options);
        }
        if self.cards.len() > MAX_NICS {
            let reason = format!(
                "It has {} network cards, and a VM here has up to {MAX_NICS}",
                self.cards.len()
            );
            self.block(reason, Some("--without <card>".to_owned()));
        }
        let mut seen = BTreeSet::new();
        for card in self.cards.clone() {
            if card.mac.is_some_and(|mac| !seen.insert(mac)) {
                let reason = format!(
                    "Two of its network cards have one MAC address, {} is the second",
                    card.was
                );
                self.block(reason, Some(format!("--without {}", card.was)));
            }
        }
        if !self.cards.is_empty() {
            self.differs.push(
                "Network cards may get other names in Linux (such as ens18 before). A guest that sets its address by that name starts without a network. Its console works"
                    .to_owned(),
            );
        }
    }

    fn card(&mut self, nic: &Nic, was: String, options: &Options) {
        let bridge = nic.bridge.as_ref().map(|b| match nic.tag {
            Some(tag) => format!("{b}.{tag}"),
            None => b.clone(),
        });
        let network = options
            .networks
            .get(&was)
            .or_else(|| options.networks.get(bridge.as_ref()?))
            .cloned();
        if network.is_none() {
            let shown = bridge.as_deref().map(|b| printable(b, 40));
            let reason = match &shown {
                Some(b) => format!("No network was named for {b}, where {was} is"),
                None => format!("No network was named for {was}, which was on no bridge"),
            };
            let from = shown.filter(|b| is_plain(b)).unwrap_or_else(|| was.clone());
            self.block(reason, Some(format!("--network {from}=<network>")));
        }
        if nic.mac.is_some_and(|[first, ..]| first & 1 != 0) || nic.mac == Some([0; 6]) {
            let reason = format!("The MAC address of {was} isn't one that a card can have");
            self.block(reason, Some(format!("--without {was}")));
        }
        if nic.mac.is_none() {
            self.differs
                .push(format!("{was} gets a new MAC address, since it says none"));
        }
        if nic.model != "virtio" {
            self.differs.push(format!(
                "{was} is a virtio card, was {}. Linux has its driver, and Windows needs it installed first",
                printable(&nic.model, 20)
            ));
        }
        if nic.down {
            self.differs
                .push(format!("{was} is connected. Its cable was pulled before"));
        }
        for (what, is) in [
            ("The firewall rules of", nic.firewall),
            ("The speed limit of", nic.limited),
            ("The VLANs passed through to", nic.trunk),
            ("The IPv6 address of", nic.address6),
        ] {
            if is {
                self.stays.push(format!("{what} {was}"));
            }
        }
        let address = options.addresses.get(&was).copied().or(nic.address);
        self.cards.push(Card {
            was,
            network: network.unwrap_or_default(),
            mac: nic.mac,
            address,
        });
    }

    /// Everything else that the configuration has and the VM here won't.
    fn leave(&mut self, conf: &Conf, found: &Found, used: &BTreeSet<String>) {
        if conf.windows {
            self.differs.push(
                "Importing Windows hasn't been tested. It may ask for its licence again".to_owned(),
            );
        }
        if conf.local_time {
            self.differs.push(
                "The clock is in UTC and was in local time, so Windows is hours off until it is told"
                    .to_owned(),
            );
        }
        let count = |n: u32, one: &str, many: &str| match n {
            0 => None,
            1 => Some(format!("1 {one}")),
            n => Some(format!("{n} {many}")),
        };
        self.stays
            .extend(count(conf.snapshots, "snapshot", "snapshots"));
        self.stays.extend(count(
            conf.unused,
            "disk that wasn't attached",
            "disks that weren't attached",
        ));
        if conf.drives.iter().any(|d| d.medium == Medium::Cd) {
            self.stays.push("The CD drive".to_owned());
        }
        let others = &conf.others;
        let is_cloud =
            |k: &str| k.starts_with("ci") || matches!(k, "sshkeys" | "nameserver" | "searchdomain");
        if conf.drives.iter().any(|d| d.medium == Medium::CloudInit)
            || others.iter().any(|k| is_cloud(k))
        {
            self.stays
                .push("The cloud-init settings. What they set is in the VM already".to_owned());
        }
        let has = |keys: &[&str]| keys.iter().any(|k| others.contains(*k));
        if has(&["onboot", "startup"]) {
            self.stays
                .push("Starting with its machine, and in what order".to_owned());
        }
        if has(&["cpulimit", "cpuunits", "affinity"]) {
            self.stays.push("Its share of the processors".to_owned());
        }
        if has(&["balloon", "shares"]) {
            self.stays
                .push("Giving memory back when the machine is short of it".to_owned());
        }
        let devices: Vec<&str> = others
            .iter()
            .map(String::as_str)
            .filter(|k| !is_cloud(k) && !is_known(k))
            .collect();
        if !devices.is_empty() {
            self.stays.push(format!(
                "These settings and devices: {}",
                devices.join(", ")
            ));
        }
        if !conf.notes.text().is_empty() && self.notes.is_none() {
            self.stays
                .push("Its notes and tags. --notes sends them too".to_owned());
        }
        if conf.unread != 0 {
            self.stays.extend(count(
                conf.unread,
                "line that couldn't be read",
                "lines that couldn't be read",
            ));
        }
        let known = [conf.device("efidisk0"), conf.device("tpmstate0")];
        for device in found.devices.keys() {
            if !used.contains(device)
                && !known.contains(device)
                && !device.starts_with("drive-tpmstate")
            {
                self.stays.push(format!(
                    "{}, which no setting mentions",
                    printable(device, 64)
                ));
            }
        }
    }

    /// An option that names nothing is a slip, and the disk it meant would go.
    fn unknown_options(&mut self, conf: &Conf, options: &Options) {
        let is_card = |name: &String| {
            conf.nics
                .iter()
                .any(|n| format!("net{}", n.number) == **name)
        };
        for name in &options.without {
            let is_disk = conf.drives.iter().any(|d| d.slot.to_string() == *name);
            if !is_disk && !is_card(name) && !(name == "tpmstate0" && conf.tpm) {
                self.block(
                    format!("--without {}: it has no such thing", printable(name, 40)),
                    None,
                );
            }
        }
        for name in options.addresses.keys().filter(|n| !is_card(n)) {
            self.block(
                format!("--address {}: it has no such card", printable(name, 40)),
                None,
            );
        }
    }

    fn sum(&mut self, found: &Found) {
        self.comes.push(format!(
            "{} vCPU{}, {} memory",
            self.vcpus,
            if self.vcpus == 1 { "" } else { "s" },
            mib(self.memory_mib)
        ));
        let sizes: Vec<String> = self.disks.iter().map(|d| bytes(d.size)).collect();
        if !sizes.is_empty() {
            let data = found.data.as_ref().map_or_else(String::new, |data| {
                let of = |d: &Disk| data.get(&d.device).copied().unwrap_or(0);
                let sum = self.disks.iter().map(of).fold(0, u64::saturating_add);
                format!(" ({} of data)", bytes(sum))
            });
            self.comes.push(format!(
                "{} disk{}: {}{data}",
                sizes.len(),
                s(sizes.len()),
                sizes.join(", ")
            ));
        }
        let kept = self.cards.iter().filter(|c| c.mac.is_some()).count();
        if kept != 0 {
            self.comes.push(format!(
                "{kept} network card{} with {} MAC address{}",
                s(kept),
                if kept == 1 { "its" } else { "their" },
                if kept == 1 { "" } else { "es" }
            ));
        }
        for card in &self.cards {
            if let Some(address) = card.address
                && !card.network.is_empty()
            {
                self.comes.push(format!(
                    "{address} on {}, as a reserved address",
                    printable(&card.network, 64)
                ));
            }
        }
        if self.vars.is_some() {
            self.comes
                .push("UEFI firmware with its boot entries".to_owned());
        } else {
            self.comes.push(match self.firmware {
                Firmware::Bios => "BIOS firmware".to_owned(),
                Firmware::Uefi => "UEFI firmware".to_owned(),
            });
        }
    }

    /// The report, as a person reads it, for a terminal `width` wide.
    pub fn text(&self, width: usize) -> String {
        let mut out = printable(&self.name, 64);
        out.push_str(match self.source {
            Source::Proxmox | Source::Files => ", from Proxmox VM",
            Source::Ovf => ", from an OVF export of",
        });
        if let Some(id) = &self.id {
            let _ = write!(out, " {}", printable(id, 20));
        }
        if let Some(was) = &self.was {
            let _ = write!(out, " \"{}\"", printable(was, 64));
        } else if self.source == Source::Ovf {
            out.push_str(" a VM with no name");
        }
        if self.unchecked {
            out.push_str(", with no manifest to check it against");
        }
        if let Some(taken) = self.taken.and_then(minute) {
            let _ = write!(out, ", backed up {taken}");
        }
        out.push_str("\n\n");
        let blocked: Vec<String> = self
            .blocked
            .iter()
            .map(|b| match &b.option {
                Some(option) => format!("{}. Try {option}", b.reason),
                None => b.reason.clone(),
            })
            .collect();
        for (title, lines) in [
            ("Comes over", &self.comes),
            ("Will differ", &self.differs),
            ("Stays behind", &self.stays),
            ("Not possible", &blocked),
        ] {
            let nothing = ["nothing".to_owned()];
            let lines = if lines.is_empty() {
                &nothing[..]
            } else {
                lines
            };
            let mut title = title;
            for line in lines {
                for (i, part) in wrap(line, width.saturating_sub(17).max(30))
                    .iter()
                    .enumerate()
                {
                    let _ = writeln!(out, "{title:<15}{}{part}", if i == 0 { "" } else { "  " });
                    title = "";
                }
            }
        }
        out
    }
}

impl Source {
    fn lacks(self) -> &'static str {
        match self {
            Source::Proxmox => "it isn't in the backup",
            Source::Ovf => "it isn't in the export",
            Source::Files => "no --disk was given for it",
        }
    }
}

/// The disk to start from: the first of the order that comes over, or the
/// first there is, as Proxmox does.
fn boot_disk(conf: &Conf, options: &Options) -> Option<Slot> {
    let is_disk = |slot: &Slot| {
        !options.without.contains(&slot.to_string())
            && conf
                .drives
                .iter()
                .any(|d| d.slot == *slot && d.medium == Medium::Disk)
    };
    // By name among the drives there are: from an OVF, their numbers go higher
    // than on Proxmox.
    let named = |name: &String| {
        let mut slots = conf.drives.iter().map(|d| d.slot);
        slots.find(|slot| slot.to_string() == *name)
    };
    conf.boot
        .iter()
        .flatten()
        .filter_map(named)
        .find(is_disk)
        .or_else(|| conf.drives.iter().map(|d| d.slot).find(is_disk))
}

/// The controller that a system which had `slot` can start from.
fn bus(slot: Slot, virtio_scsi: bool) -> Bus {
    match slot.controller {
        Controller::Virtio => Bus::Virtio,
        Controller::Scsi if virtio_scsi => Bus::Scsi,
        Controller::Scsi | Controller::Ide | Controller::Sata | Controller::Nvme => Bus::Sata,
    }
}

/// vm-qemu's rule for a VM's id.
fn is_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Nothing in it that a shell would take for something else.
fn is_plain(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Settings that make no difference to a person, or that have a line of their
/// own.
fn is_known(key: &str) -> bool {
    matches!(
        key,
        "acpi"
            | "affinity"
            | "agent"
            | "balloon"
            | "cpulimit"
            | "cpuunits"
            | "digest"
            | "freeze"
            | "hotplug"
            | "keyboard"
            | "kvm"
            | "lock"
            | "machine"
            | "meta"
            | "numa"
            | "onboot"
            | "parent"
            | "protection"
            | "rng0"
            | "runningcpu"
            | "runningmachine"
            | "shares"
            | "smbios1"
            | "snaptime"
            | "startup"
            | "tablet"
            | "template"
            | "tdf"
            | "vga"
            | "vmgenid"
            | "vmstate"
            | "vmstatestorage"
    )
}

fn s(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn mib(mib: u32) -> String {
    bytes(u64::from(mib) << 20)
}

/// `32 GiB`, `4.5 GiB`, `528 KiB`.
fn bytes(n: u64) -> String {
    let (unit, shift) = match n {
        n if n >= 1 << 40 => ("TiB", 40),
        n if n >= 1 << 30 => ("GiB", 30),
        n if n >= 1 << 20 => ("MiB", 20),
        _ => ("KiB", 10),
    };
    let whole = n >> shift;
    // Tenths, rounded down: a size is never said to be more than it is.
    let tenths = n.saturating_sub(whole << shift).saturating_mul(10) >> shift;
    match tenths {
        0 => format!("{whole} {unit}"),
        t => format!("{whole}.{t} {unit}"),
    }
}

/// `2026-12-24 21:04 UTC`, for years that a backup can be from.
fn minute(seconds: i64) -> Option<String> {
    let seconds = u64::try_from(seconds)
        .ok()
        .filter(|s| *s < 253_402_300_800)?;
    let (mut days, rest) = (seconds.checked_div(86400)?, seconds.checked_rem(86400)?);
    let leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    let mut year = 1970_u64;
    loop {
        let len = if leap(year) { 366 } else { 365 };
        if days < len {
            break;
        }
        days = days.saturating_sub(len);
        year = year.saturating_add(1);
    }
    let february = if leap(year) { 29 } else { 28 };
    let mut month = 1_u64;
    for len in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30] {
        if days < len {
            break;
        }
        days = days.saturating_sub(len);
        month = month.saturating_add(1);
    }
    let minutes = rest.checked_div(60)?;
    Some(format!(
        "{year}-{month:02}-{:02} {:02}:{:02} UTC",
        days.saturating_add(1),
        minutes.checked_div(60)?,
        minutes.checked_rem(60)?
    ))
}

fn wrap(line: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in line.split(' ') {
        let Some(last) = lines.last_mut() else { break };
        let len = last.chars().count();
        if len != 0 && len.saturating_add(word.chars().count()) >= width {
            lines.push(word.to_owned());
        } else {
            if len != 0 {
                last.push(' ');
            }
            last.push_str(word);
        }
    }
    lines
}
