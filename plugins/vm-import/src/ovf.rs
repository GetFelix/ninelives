//! A VM's description in an OVF, as ESXi, vCenter, Workstation and VirtualBox
//! write it.
//!
//! It becomes a [`Conf`], the same that a Proxmox configuration does, so that
//! [`Plan`](crate::plan::Plan) decides on both alike. Properties for the guest
//! can hold passwords: only that there are some is kept (N4).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::conf::{
    Conf, Controller, Drive, Firmware, Medium, Nic, Notes, Slot, Source, Vars, parse_mac,
};
use crate::printable;
use crate::xml::{self, Node};

/// The most files and disks that an export may name.
const MAX_FILES: usize = 256;

/// Why a description wasn't read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Xml(xml::Error),
    /// It is some other document.
    NotOvf,
    /// It describes several VMs, or none.
    Machines(usize),
    /// A part of it doesn't add up, and what.
    Part(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Xml(e) => write!(f, "the ovf can't be read: {e}"),
            Error::NotOvf => f.write_str("this isn't an ovf"),
            Error::Machines(0) => f.write_str("the ovf describes no VM"),
            Error::Machines(n) => write!(
                f,
                "the ovf describes {n} VMs. Export each by itself and import them one by one"
            ),
            Error::Part(what) => write!(f, "the ovf doesn't add up: {what}"),
        }
    }
}

impl std::error::Error for Error {}

fn part(what: impl Into<String>) -> Error {
    Error::Part(what.into())
}

/// A file that belongs to the export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// Its name, which is a file's name and never a path.
    pub name: String,
    /// Its length, if the description says it.
    pub size: Option<u64>,
}

/// A disk of the VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    /// Its name in the description, and the device's in what is found.
    pub id: String,
    /// Its length in bytes, as the description has it.
    pub size: u64,
    /// The file that holds it. A disk without one is empty.
    pub file: Option<String>,
}

/// What an OVF says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ovf {
    pub conf: Conf,
    pub files: Vec<File>,
    /// The disks that the VM has. Others aren't read.
    pub disks: Vec<Disk>,
}

impl Ovf {
    pub fn parse(raw: &[u8]) -> Result<Ovf, Error> {
        let root = xml::parse(raw).map_err(Error::Xml)?;
        if root.name != "Envelope" {
            return Err(Error::NotOvf);
        }
        let files = files(&root)?;
        let known = disks(&root, &files)?;
        let machines: Vec<&Node> = root.walk().filter(|n| n.name == "VirtualSystem").collect();
        let [machine] = machines.as_slice() else {
            return Err(Error::Machines(machines.len()));
        };
        let mut disks = Vec::new();
        let conf = conf(&root, machine, &known, &mut disks)?;
        Ok(Ovf {
            conf,
            files: files.into_values().collect(),
            disks,
        })
    }
}

/// The files, by their id.
fn files(root: &Node) -> Result<BTreeMap<String, File>, Error> {
    let mut files = BTreeMap::new();
    let mut names = BTreeSet::new();
    let list = root.child("References").into_iter();
    for file in list.flat_map(|refs| refs.all("File")) {
        if files.len() >= MAX_FILES {
            return Err(part("it has more than 256 files"));
        }
        let id = file.get("id").ok_or_else(|| part("a file has no id"))?;
        let name = file.get("href").unwrap_or_default().to_owned();
        let shown = printable(&name, 64);
        if !is_file_name(&name) {
            return Err(part(format!(
                "\"{shown}\" isn't the name of a file beside it"
            )));
        }
        if file.get("compression").is_some_and(|c| c != "identity") {
            return Err(part(format!(
                "{shown} is compressed as a whole, which isn't read. Export it again without"
            )));
        }
        if file.get("chunkSize").is_some() {
            return Err(part(format!(
                "{shown} is split into pieces, which isn't read. Export it again as one"
            )));
        }
        let size = match file.get("size") {
            Some(size) => Some(size.parse().map_err(|_| part("a file's size"))?),
            None => None,
        };
        // Two names that are one file on some computers are too.
        if !names.insert(name.to_lowercase())
            || files.insert(id.to_owned(), File { name, size }).is_some()
        {
            return Err(part(format!("{shown} is in it twice")));
        }
    }
    Ok(files)
}

/// Whether it names a file in the same place and can't mean one elsewhere.
pub(crate) fn is_file_name(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && !name.starts_with('.')
        && !name.contains(['/', '\\', ':', '\0'])
        && !name.chars().any(char::is_control)
}

/// Every disk that is described, by its id.
fn disks(root: &Node, files: &BTreeMap<String, File>) -> Result<BTreeMap<String, Disk>, Error> {
    let mut disks = BTreeMap::new();
    let list = root.child("DiskSection").into_iter();
    for disk in list.flat_map(|section| section.all("Disk")) {
        if disks.len() >= MAX_FILES {
            return Err(part("it has more than 256 disks"));
        }
        let id = disk.get("diskId").ok_or_else(|| part("a disk has no id"))?;
        let shown = printable(id, 40);
        if disk.get("parentRef").is_some() {
            return Err(part(format!(
                "the disk {shown} holds only what changed since another one. Export the VM without its snapshots"
            )));
        }
        let units = match disk.get("capacityAllocationUnits") {
            Some(units) => bytes_of(units),
            None => Some(1),
        };
        let size = disk.get("capacity").and_then(|c| c.parse::<u64>().ok());
        let size = size.zip(units).and_then(|(n, unit)| n.checked_mul(unit));
        let size = size
            .filter(|size| *size > 0)
            .ok_or_else(|| part(format!("the size of the disk {shown}")))?;
        let file = match disk.get("fileRef") {
            Some(file) => {
                let file = files.get(file);
                Some(
                    file.ok_or_else(|| {
                        part(format!("the disk {shown} has a file that isn't in it"))
                    })?
                    .name
                    .clone(),
                )
            }
            None => None,
        };
        // The address of a format is VMware's, with or without its variant.
        let format = disk.get("format").unwrap_or_default();
        if file.is_some() && !format.to_ascii_lowercase().contains("vmdk") {
            return Err(part(format!(
                "the disk {shown} isn't a vmdk but \"{}\"",
                printable(format, 80)
            )));
        }
        let new = Disk {
            id: id.to_owned(),
            size,
            file,
        };
        if disks.insert(id.to_owned(), new).is_some() {
            return Err(part(format!("the disk {shown} is in it twice")));
        }
    }
    Ok(disks)
}

/// `byte * 2^20` and the older `MegaBytes`, in bytes.
fn bytes_of(units: &str) -> Option<u64> {
    let units = units.trim().to_ascii_lowercase();
    if let Some(power) = units.strip_prefix("byte").map(str::trim) {
        if power.is_empty() || power == "s" {
            return Some(1);
        }
        let power = power.strip_prefix('*')?.trim();
        let (base, exponent) = match power.split_once('^') {
            Some((base, exponent)) => (base.trim(), exponent.trim().parse().ok()?),
            None => (power, 1),
        };
        return base.parse::<u64>().ok()?.checked_pow(exponent);
    }
    match units.as_str() {
        "kilobytes" | "kb" => Some(1 << 10),
        "megabytes" | "mb" => Some(1 << 20),
        "gigabytes" | "gb" => Some(1 << 30),
        _ => None,
    }
}

/// CIM's numbers for what an item is.
mod kind {
    pub(super) const OTHER: &str = "1";
    pub(super) const PROCESSOR: &str = "3";
    pub(super) const MEMORY: &str = "4";
    pub(super) const IDE: &str = "5";
    pub(super) const SCSI: &str = "6";
    pub(super) const NETWORK: &str = "10";
    pub(super) const FLOPPY: &str = "14";
    pub(super) const CD: &str = "15";
    pub(super) const DVD: &str = "16";
    pub(super) const DISK: &str = "17";
    pub(super) const STORAGE: &str = "20";
    pub(super) const SOUND: &str = "35";
}

fn conf(
    root: &Node,
    machine: &Node,
    known: &BTreeMap<String, Disk>,
    disks: &mut Vec<Disk>,
) -> Result<Conf, Error> {
    let hardware = machine
        .child("VirtualHardwareSection")
        .ok_or_else(|| part("it says nothing of the VM's hardware"))?;
    let items = items(root, hardware);
    let mut conf = Conf::nothing();
    conf.source = Source::Ovf;
    // The processor there is the machine's own, but for what vCenter hides.
    conf.cpu = None;
    let name = machine.text_of("Name").or_else(|| machine.get("id"));
    conf.name = name.map(str::to_owned);
    system(machine, hardware, &mut conf);

    let mut controllers = Controllers::default();
    let mut nics: u8 = 0;
    for item in &items {
        let subtype = item.text_of("ResourceSubType").unwrap_or_default();
        let quantity = || {
            let n = item.text_of("VirtualQuantity")?.parse::<u64>().ok()?;
            Some(n).filter(|n| *n > 0)
        };
        match item.text_of("ResourceType").unwrap_or_default() {
            kind::PROCESSOR => {
                let n = quantity().and_then(|n| u32::try_from(n).ok());
                conf.vcpus = n.ok_or_else(|| part("how many processors it has"))?;
            }
            kind::MEMORY => {
                let units = item.text_of("AllocationUnits").unwrap_or("MegaBytes");
                let bytes = quantity()
                    .zip(bytes_of(units))
                    .and_then(|(n, unit)| n.checked_mul(unit));
                let mib = bytes.and_then(|bytes| u32::try_from(bytes >> 20).ok());
                conf.memory_mib = mib.ok_or_else(|| part("how much memory it has"))?;
            }
            kind::IDE => controllers.add(item, Controller::Ide),
            kind::SCSI => {
                controllers.add(item, Controller::Scsi);
                conf.virtio_scsi = subtype.eq_ignore_ascii_case("VirtioSCSI");
            }
            kind::STORAGE if subtype.to_ascii_lowercase().contains("nvme") => {
                controllers.add(item, Controller::Nvme);
            }
            kind::STORAGE => controllers.add(item, Controller::Sata),
            kind::NETWORK => {
                conf.nics.push(card(item, nics, subtype));
                nics = nics.saturating_add(1);
            }
            kind::FLOPPY => drop(conf.others.insert("a floppy drive".to_owned())),
            kind::SOUND => drop(conf.others.insert("a sound card".to_owned())),
            kind::OTHER if subtype.contains("vtpm") => conf.tpm = true,
            kind::OTHER if subtype.contains("passthrough") => {
                conf.others.insert("a device of the old machine".to_owned());
            }
            _ => {}
        }
    }
    for item in &items {
        let medium = match item.text_of("ResourceType").unwrap_or_default() {
            kind::DISK => Medium::Disk,
            kind::CD | kind::DVD => Medium::Cd,
            _ => continue,
        };
        let slot = controllers.slot(item);
        if medium == Medium::Disk {
            let disk = disk_of(item, known)?;
            if disks.iter().any(|d| d.id == disk.id) {
                let shown = printable(&disk.id, 40);
                return Err(part(format!("the disk {shown} is attached twice")));
            }
            conf.map_device(&slot.to_string(), &disk.id);
            disks.push(disk);
        }
        conf.drives.push(Drive {
            slot,
            medium,
            left_out: false,
            limited: false,
        });
    }
    let unused = known.len().saturating_sub(disks.len());
    conf.unused = u32::try_from(unused).unwrap_or(u32::MAX);
    // An OVF doesn't say which. Every exporter writes the first one first.
    let first = conf.drives.iter().find(|d| d.medium == Medium::Disk);
    conf.boot = first.map(|d| vec![d.slot.to_string()]);
    conf.drives.sort_by_key(|d| d.slot);
    Ok(conf)
}

/// The hardware's items that count: of an export with several sizes to choose
/// from, those of the size that is its default.
fn items<'a>(root: &'a Node, hardware: &'a Node) -> Vec<&'a Node> {
    let options = root.child("DeploymentOptionSection");
    let options: Vec<&Node> = options
        .iter()
        .flat_map(|o| o.all("Configuration"))
        .collect();
    let is_default = |o: &&&Node| matches!(o.get("default"), Some("true" | "1"));
    let chosen = options.iter().find(is_default).or(options.first());
    let chosen = chosen.and_then(|o| o.get("id"));
    let counts = |item: &&Node| match item.get("configuration") {
        None => true,
        Some(of) => chosen.is_some_and(|chosen| of.split_whitespace().any(|o| o == chosen)),
    };
    let is_item =
        |n: &&Node| matches!(n.name.as_str(), "Item" | "StorageItem" | "EthernetPortItem");
    let all = hardware.children.iter();
    all.filter(is_item).filter(counts).collect()
}

/// The guest's system, the firmware and the notes.
fn system(machine: &Node, hardware: &Node, conf: &mut Conf) {
    let system = machine.child("OperatingSystemSection");
    let kind = system.map(|s| {
        let kind = s.get("osType").or_else(|| s.text_of("OSType"));
        kind.or_else(|| s.text_of("Description"))
            .unwrap_or_default()
            .to_ascii_lowercase()
    });
    let kind = kind.unwrap_or_default();
    conf.windows = kind.contains("windows") || kind.starts_with("win");
    conf.local_time = conf.windows;
    if kind.starts_with("arm") || kind.contains("arm64") || kind.contains("aarch64") {
        conf.arch = Some("ARM".to_owned());
    }
    let is_on = |key: &str| {
        let mut settings = hardware
            .children
            .iter()
            .filter(|n| n.get("key") == Some(key));
        settings.any(|n| matches!(n.get("value"), Some("true" | "efi")))
    };
    let vbox =
        |n: &Node| n.name == "Firmware" && n.get("type").is_some_and(|t| t.starts_with("EFI"));
    if is_on("firmware") || machine.walk().any(vbox) {
        conf.firmware = Firmware::Uefi;
        // An OVF has no variable store, and there was one.
        conf.vars = Some(Vars {
            four_mb: true,
            secure_boot: is_on("bootOptions.efiSecureBootEnabled")
                || is_on("uefi.secureBoot.enabled"),
        });
    }
    let notes = machine.child("AnnotationSection");
    if let Some(notes) = notes.and_then(|n| n.text_of("Annotation")) {
        conf.notes = Notes::new(notes);
    }
    let mut products = machine.all("ProductSection");
    if products.any(|p| p.walk().any(|n| n.name == "Property")) {
        conf.others
            .insert("the properties that it was given".to_owned());
    }
}

fn card(item: &Node, number: u8, subtype: &str) -> Nic {
    let mac = item
        .text_of("Address")
        .or_else(|| item.text_of("MACAddress"));
    let mac = mac.and_then(|text| match text.len() {
        // VirtualBox writes it without colons.
        12 if text.is_ascii() => {
            let pairs = text.as_bytes().chunks(2).map(String::from_utf8_lossy);
            parse_mac(&pairs.collect::<Vec<_>>().join(":"))
        }
        _ => parse_mac(&text.replace('-', ":")),
    });
    Nic {
        number,
        // Several may be listed, best first.
        model: subtype
            .split_whitespace()
            .next()
            .unwrap_or("e1000")
            .to_ascii_lowercase(),
        mac,
        bridge: item.text_of("Connection").map(str::to_owned),
        tag: None,
        trunk: false,
        firewall: false,
        limited: false,
        down: item.text_of("AutomaticAllocation") == Some("false"),
        address: None,
        address6: false,
    }
}

/// The disk that an item stands for: `ovf:/disk/vmdisk1`, or `/disk/…`.
fn disk_of(item: &Node, known: &BTreeMap<String, Disk>) -> Result<Disk, Error> {
    let at = item.text_of("HostResource").unwrap_or_default();
    let at = at.strip_prefix("ovf:").unwrap_or(at);
    let id = at.trim_start_matches('/').strip_prefix("disk/");
    let found = id.and_then(|id| known.get(id)).cloned();
    found.ok_or_else(|| {
        let name = item.text_of("ElementName").unwrap_or("a disk");
        part(format!("{} isn't described", printable(name, 40)))
    })
}

/// The controllers, and how many drives each kind has so far.
#[derive(Default)]
struct Controllers {
    /// Each one's id with its kind, in the file's order.
    all: Vec<(String, Controller)>,
    used: BTreeMap<Controller, BTreeSet<u8>>,
}

impl Controllers {
    fn add(&mut self, item: &Node, kind: Controller) {
        let id = item.text_of("InstanceID").unwrap_or_default();
        self.all.push((id.to_owned(), kind));
    }

    /// A name such as `scsi0` for a drive. Those on a second controller of one
    /// kind come after the first one's.
    fn slot(&mut self, item: &Node) -> Slot {
        let parent = item.text_of("Parent").unwrap_or_default();
        let at = self.all.iter().position(|(id, _)| id == parent);
        // One on no controller is on the kind that always works.
        let controller = at.and_then(|at| self.all.get(at)).map(|(_, kind)| *kind);
        let controller = controller.unwrap_or(Controller::Sata);
        let before = self.all.iter().take(at.unwrap_or(0));
        let before = before.filter(|(_, kind)| *kind == controller).count();
        let size = match controller {
            Controller::Ide => 2,
            _ => 16,
        };
        let place = item.text_of("AddressOnParent");
        let place: usize = place.and_then(|p| p.parse().ok()).unwrap_or(0);
        let first = before.saturating_mul(size).saturating_add(place);
        let used = self.used.entry(controller).or_default();
        let free = |n: &u8| usize::from(*n) >= first && !used.contains(n);
        let number = (0..=u8::MAX).find(free).unwrap_or(u8::MAX);
        used.insert(number);
        Slot { controller, number }
    }
}
