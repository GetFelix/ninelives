//! A VM's configuration on Proxmox: `/etc/pve/qemu-server/<id>.conf`, and
//! `qemu-server.conf` in a backup.
//!
//! Lines of `key: value`, then a section for each snapshot. The person's notes
//! are the comment lines, percent-encoded. In a backup, more comment lines say
//! which device in the file is which disk.
//!
//! Passwords, keys and whole command lines can stand in it. So [`Conf`] keeps
//! what an import uses and nothing else: of every other setting it keeps the
//! name, and an error names a line and never quotes it (N4).

use std::collections::BTreeSet;
use std::fmt;
use std::net::Ipv4Addr;

/// The longest configuration read.
const MAX: usize = 1 << 20;

/// Why a configuration wasn't read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Longer than 1 MiB.
    Long,
    /// It is a container's, not a VM's.
    Container,
    /// No line in it is a setting.
    Empty,
    /// The setting of this name has a value that makes no sense.
    Value(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Long => f.write_str("the configuration is longer than 1 MiB"),
            Error::Container => f.write_str(
                "this is a Proxmox container, which has no kernel to start: run what is in it from its own image",
            ),
            Error::Empty => f.write_str("this isn't a Proxmox VM's configuration"),
            Error::Value(key) => write!(f, "the setting {key} can't be read"),
        }
    }
}

impl std::error::Error for Error {}

/// The controller a drive was on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Controller {
    Ide,
    Scsi,
    Virtio,
    Sata,
    /// Only VMware and VirtualBox have it.
    Nvme,
}

impl Controller {
    const ALL: [(&'static str, Controller, u8); 5] = [
        ("ide", Controller::Ide, 3),
        ("scsi", Controller::Scsi, 30),
        ("virtio", Controller::Virtio, 15),
        ("sata", Controller::Sata, 5),
        ("nvme", Controller::Nvme, 15),
    ];
}

/// A drive's name, such as `scsi0`. In the order Proxmox looks for a disk to
/// start from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    pub controller: Controller,
    pub number: u8,
}

impl Slot {
    /// Reads `scsi0`, `virtio3` and the like.
    pub fn parse(name: &str) -> Option<Slot> {
        Controller::ALL
            .iter()
            .find_map(|(prefix, controller, last)| {
                let number = index(name.strip_prefix(prefix)?)?;
                (number <= *last).then_some(Slot {
                    controller: *controller,
                    number,
                })
            })
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = Controller::ALL
            .iter()
            .find(|(_, c, _)| *c == self.controller)
            .map_or("", |(p, _, _)| *p);
        write!(f, "{prefix}{}", self.number)
    }
}

/// What is in a drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Medium {
    Disk,
    /// An ISO, the machine's own drive, or nothing.
    Cd,
    /// The drive that cloud-init reads its settings from.
    CloudInit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    pub slot: Slot,
    pub medium: Medium,
    /// `backup=0`: left out of every backup.
    pub left_out: bool,
    /// It has limits on its speed.
    pub limited: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Firmware {
    Bios,
    Uefi,
}

/// The variable store of a VM with UEFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vars {
    /// The 4 MB kind, whose store has the size of ours.
    pub four_mb: bool,
    /// Secure Boot was set up in it.
    pub secure_boot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nic {
    /// 0 for `net0`.
    pub number: u8,
    /// Such as `virtio` or `e1000`.
    pub model: String,
    pub mac: Option<[u8; 6]>,
    pub bridge: Option<String>,
    pub tag: Option<u16>,
    pub trunk: bool,
    pub firewall: bool,
    pub limited: bool,
    /// Its cable was pulled.
    pub down: bool,
    /// The address that cloud-init was told to give it.
    pub address: Option<Ipv4Addr>,
    /// It was told an IPv6 address too.
    pub address6: bool,
}

/// What the VM was written down by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A Proxmox backup.
    Proxmox,
    /// A Proxmox configuration, with its disks given one by one.
    Files,
    /// An OVF, from ESXi, vCenter, Workstation or VirtualBox.
    Ovf,
}

/// The configuration, without what an import has no use for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conf {
    pub source: Source,
    pub name: Option<String>,
    /// What the VM starts with: `vcpus`, or `cores` times `sockets`.
    pub vcpus: u32,
    pub memory_mib: u32,
    /// Its kind of processor, if it isn't the machine's own.
    pub cpu: Option<String>,
    /// Another architecture than x86-64.
    pub arch: Option<String>,
    pub firmware: Firmware,
    pub vars: Option<Vars>,
    pub tpm: bool,
    /// Its SCSI controller is `virtio-scsi`.
    pub virtio_scsi: bool,
    pub windows: bool,
    /// Its clock runs in local time.
    pub local_time: bool,
    pub drives: Vec<Drive>,
    /// The drives it starts from, first to last. None if it says nothing of
    /// it, and Proxmox then takes its first disk.
    pub boot: Option<Vec<String>>,
    pub nics: Vec<Nic>,
    pub snapshots: u32,
    /// Disks that were no longer attached.
    pub unused: u32,
    /// The person's notes and tags, which are never in the output of
    /// `Debug` of anything but this.
    pub notes: Notes,
    /// The names of the settings that nothing above holds.
    pub others: BTreeSet<String>,
    /// Lines that are no setting at all.
    pub unread: u32,
    /// Which device in a backup is which drive.
    devices: Vec<(String, String)>,
}

/// Notes, which may hold a password: they show as nothing in a log.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Notes(String);

impl Notes {
    pub(crate) fn new(text: &str) -> Notes {
        Notes(text.to_owned())
    }

    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Notes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() { "none" } else { "some" })
    }
}

impl Conf {
    /// Reads a configuration.
    pub fn parse(raw: &[u8]) -> Result<Conf, Error> {
        if raw.len() > MAX {
            return Err(Error::Long);
        }
        let text = String::from_utf8_lossy(raw);
        let mut conf = Conf::nothing();
        let mut set = Settings::default();
        let mut notes = String::new();
        let mut any = false;
        let mut in_section = false;
        for line in text.lines() {
            let line = line.trim_end();
            if let Some(section) = line.strip_prefix('[') {
                in_section = true;
                // Changes that wait for a restart and cloud-init's own state
                // have sections too.
                let named = section.trim_end_matches(']');
                if named != "PENDING" && !named.starts_with("special:") {
                    conf.snapshots = conf.snapshots.saturating_add(1);
                }
                continue;
            }
            if in_section || line.is_empty() {
                continue;
            }
            if let Some(comment) = line.strip_prefix('#') {
                if let Some(map) = comment.strip_prefix("qmdump#map:") {
                    let mut parts = map.split(':');
                    if let (Some(drive), Some(device)) = (parts.next(), parts.next()) {
                        conf.devices.push((drive.to_owned(), device.to_owned()));
                    }
                } else if !comment.starts_with("vzdump#") && !comment.starts_with("qmdump#") {
                    notes.push_str(&unescape(comment));
                    notes.push('\n');
                }
                continue;
            }
            match line.split_once(':') {
                Some((key, value)) if is_key(key) => {
                    any = true;
                    conf.setting(&mut set, key, value.trim())?;
                }
                _ => conf.unread = conf.unread.saturating_add(1),
            }
        }
        if !any {
            return Err(Error::Empty);
        }
        conf.finish(set, notes);
        Ok(conf)
    }

    /// Whether it has a drive of this name whose disk can be given: one that
    /// isn't a CD, or the variable store.
    pub fn takes_disk(&self, drive: &str) -> bool {
        let is = |d: &Drive| d.medium == Medium::Disk && d.slot.to_string() == drive;
        self.drives.iter().any(is) || (drive == "efidisk0" && self.vars.is_some())
    }

    /// The name of the device that holds this drive in a backup.
    pub fn device(&self, drive: &str) -> String {
        self.devices
            .iter()
            .find(|(d, _)| d == drive)
            .map_or_else(|| format!("drive-{drive}"), |(_, device)| device.clone())
    }

    /// Says that `device` holds this drive.
    pub(crate) fn map_device(&mut self, drive: &str, device: &str) {
        self.devices.push((drive.to_owned(), device.to_owned()));
    }

    /// A VM that says nothing of itself, as Proxmox takes it.
    pub(crate) fn nothing() -> Conf {
        Conf {
            source: Source::Proxmox,
            name: None,
            vcpus: 1,
            memory_mib: 512,
            cpu: Some("kvm64".to_owned()),
            arch: None,
            firmware: Firmware::Bios,
            vars: None,
            tpm: false,
            virtio_scsi: false,
            windows: false,
            local_time: false,
            drives: Vec::new(),
            boot: None,
            nics: Vec::new(),
            snapshots: 0,
            unused: 0,
            notes: Notes::default(),
            others: BTreeSet::new(),
            unread: 0,
            devices: Vec::new(),
        }
    }

    fn setting(&mut self, set: &mut Settings, key: &str, value: &str) -> Result<(), Error> {
        let bad = || Error::Value(key.to_owned());
        let number = || value.parse::<u32>().map_err(|_| bad());
        match key {
            // A container has these and a VM never does.
            "rootfs" | "hostname" | "unprivileged" => return Err(Error::Container),
            "name" => self.name = Some(value.to_owned()),
            "cores" => set.cores = number()?,
            "sockets" => set.sockets = number()?,
            "vcpus" => set.vcpus = Some(number()?),
            "memory" => {
                self.memory_mib = props(value, "current")
                    .get("current")
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(bad)?;
            }
            "cpu" => {
                let kind = props(value, "cputype")
                    .get("cputype")
                    .unwrap_or("kvm64")
                    .to_owned();
                self.cpu = (kind != "host").then_some(kind);
            }
            "arch" => self.arch = (value != "x86_64").then(|| value.to_owned()),
            "bios" => {
                self.firmware = match value {
                    "seabios" => Firmware::Bios,
                    "ovmf" => Firmware::Uefi,
                    _ => return Err(bad()),
                }
            }
            "efidisk0" => {
                let p = props(value, "file");
                self.vars = Some(Vars {
                    four_mb: p.get("efitype") == Some("4m"),
                    secure_boot: p.on("pre-enrolled-keys"),
                });
            }
            "tpmstate0" => self.tpm = true,
            "scsihw" => self.virtio_scsi = value.starts_with("virtio"),
            "ostype" => self.windows = value.starts_with('w'),
            "localtime" => set.local_time = Some(value == "1"),
            "boot" => set.boot = Some(value.to_owned()),
            "bootdisk" => set.boot_disk = Some(value.to_owned()),
            "tags" => set.tags = value.to_owned(),
            _ => {
                if let Some(slot) = Slot::parse(key) {
                    self.drives.retain(|d| d.slot != slot);
                    self.drives.push(drive(slot, value));
                } else if let Some(n) = key.strip_prefix("net").and_then(index) {
                    self.nics.retain(|c| c.number != n);
                    self.nics.push(nic(n, value).ok_or_else(bad)?);
                } else if let Some(n) = key.strip_prefix("ipconfig").and_then(index) {
                    let p = props(value, "");
                    let ip = p
                        .get("ip")
                        .and_then(|ip| ip.split('/').next()?.parse().ok());
                    let ip6 = p.get("ip6").is_some_and(|v| !matches!(v, "auto" | "dhcp"));
                    set.addresses.push((n, ip, ip6));
                } else if key.strip_prefix("unused").and_then(index).is_some() {
                    self.unused = self.unused.saturating_add(1);
                } else {
                    self.others.insert(key.to_owned());
                }
            }
        }
        Ok(())
    }

    fn finish(&mut self, set: Settings, mut notes: String) {
        self.vcpus = set
            .vcpus
            .unwrap_or_else(|| set.cores.saturating_mul(set.sockets));
        self.local_time = set.local_time.unwrap_or(self.windows);
        self.drives.sort_by_key(|d| d.slot);
        self.nics.sort_by_key(|n| n.number);
        for (number, address, address6) in set.addresses {
            if let Some(nic) = self.nics.iter_mut().find(|n| n.number == number) {
                nic.address = address;
                nic.address6 = address6;
            }
        }
        // `order=a;b`, or the older `cdn` with the disk in `bootdisk`.
        self.boot = match set.boot {
            Some(order) if order.is_empty() || order.contains("order=") => Some(
                props(&order, "")
                    .get("order")
                    .unwrap_or_default()
                    .split(';')
                    .filter(|d| !d.is_empty())
                    .map(str::to_owned)
                    .collect(),
            ),
            _ => set.boot_disk.map(|d| vec![d]),
        };
        if !set.tags.is_empty() {
            notes.push_str("tags: ");
            notes.push_str(&set.tags);
        }
        self.notes = Notes(notes.trim_end().to_owned());
    }
}

/// Settings that only mean something together.
struct Settings {
    cores: u32,
    sockets: u32,
    vcpus: Option<u32>,
    local_time: Option<bool>,
    boot: Option<String>,
    boot_disk: Option<String>,
    tags: String,
    addresses: Vec<(u8, Option<Ipv4Addr>, bool)>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            cores: 1,
            sockets: 1,
            vcpus: None,
            local_time: None,
            boot: None,
            boot_disk: None,
            tags: String::new(),
            addresses: Vec::new(),
        }
    }
}

fn drive(slot: Slot, value: &str) -> Drive {
    let p = props(value, "file");
    let file = p.get("file").unwrap_or("none");
    let medium =
        if file.ends_with("-cloudinit") || file.contains("-cloudinit.") || file == "cloudinit" {
            Medium::CloudInit
        } else if p.get("media") == Some("cdrom") || matches!(file, "none" | "cdrom") {
            Medium::Cd
        } else {
            Medium::Disk
        };
    Drive {
        slot,
        medium,
        left_out: p.off("backup"),
        limited: p.any_of(&["iops", "mbps", "bps"]),
    }
}

fn nic(number: u8, value: &str) -> Option<Nic> {
    let p = props(value, "model");
    // `virtio=BC:24:…`: the model is the key of the MAC, unless both are named.
    let (model, mac) = match p.get("model") {
        Some(model) => (model, p.get("macaddr")),
        None => p.first().map(|(model, mac)| (model, Some(mac)))?,
    };
    let mac = match mac {
        Some(text) => Some(parse_mac(text)?),
        None => None,
    };
    let tag = match p.get("tag") {
        Some(tag) => Some(tag.parse().ok().filter(|t| (1..=4094).contains(t))?),
        None => None,
    };
    Some(Nic {
        number,
        model: model.to_owned(),
        mac,
        bridge: p.get("bridge").map(str::to_owned),
        tag,
        trunk: p.get("trunks").is_some(),
        firewall: p.on("firewall"),
        limited: p.get("rate").is_some(),
        down: p.on("link_down"),
        address: None,
        address6: false,
    })
}

/// `BC:24:11:0A:33:01`, any case.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0; 6];
    let mut parts = text.split(':');
    for byte in &mut mac {
        let part = parts.next()?;
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// A value of `a=b,c=d`, whose first part may leave its name out.
struct Props<'a>(Vec<(&'a str, &'a str)>);

fn props<'a>(value: &'a str, unnamed: &'a str) -> Props<'a> {
    Props(
        value
            .split(',')
            .enumerate()
            .filter_map(|(i, part)| match part.split_once('=') {
                Some(pair) => Some(pair),
                None if i == 0 && !part.is_empty() => Some((unnamed, part)),
                None => None,
            })
            .collect(),
    )
}

impl<'a> Props<'a> {
    fn get(&self, key: &str) -> Option<&'a str> {
        self.0.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }

    fn first(&self) -> Option<(&'a str, &'a str)> {
        self.0.first().copied()
    }

    fn on(&self, key: &str) -> bool {
        matches!(self.get(key), Some("1" | "on" | "yes" | "true"))
    }

    fn off(&self, key: &str) -> bool {
        matches!(self.get(key), Some("0" | "off" | "no" | "false"))
    }

    fn any_of(&self, prefixes: &[&str]) -> bool {
        self.0
            .iter()
            .any(|(k, _)| prefixes.iter().any(|p| k.starts_with(p)))
    }
}

/// `0` to `99`, as Proxmox writes the number at the end of a name.
fn index(text: &str) -> Option<u8> {
    let ok = matches!(text.len(), 1 | 2)
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'));
    ok.then(|| text.parse().ok())?
}

fn is_key(key: &str) -> bool {
    key.len() <= 40
        && key.starts_with(|c: char| c.is_ascii_lowercase())
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// `%0A` and the like, as Proxmox writes notes.
fn unescape(text: &str) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((first, after)) = rest.split_first() {
        let hex = after
            .get(..2)
            .filter(|h| *first == b'%' && h.iter().all(u8::is_ascii_hexdigit))
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match hex {
            Some(byte) => {
                out.push(byte);
                rest = after.get(2..).unwrap_or_default();
            }
            None => {
                out.push(*first);
                rest = after;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
