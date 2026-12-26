//! `fx vm import --dry-run`: what of a Proxmox backup, or of an export from
//! ESXi or VirtualBox, comes over to NineLives, before anything is sent
//! (docs/components/vm-import.md).
//!
//! It opens the file, reads it to its end and prints the report. It asks
//! no cluster, writes no file, and sends nothing. Sending comes later, so
//! without `--dry-run` it refuses.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

use nl_vm_import::conf::{Conf, Firmware, Source};
use nl_vm_import::disk::{self, Format};
use nl_vm_import::export::{Export, Files};
use nl_vm_import::plan::{Found, Options, Plan};
use nl_vm_import::vma::{Device, Reader, Sink};
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use serde_json::{Value, json};

/// The file that `vzdump` puts the configuration under.
const CONF: &str = "qemu-server.conf";
/// The library reads up to 1 MiB of a configuration.
const MAX_CONF: u64 = (1 << 20) + 1;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ask {
    /// The backup or export, or `-` for a backup on standard input.
    pub(crate) file: String,
    /// With `--conf`, `file` is a VM's configuration, and these are the files
    /// of its disks: `scsi0` and its path.
    pub(crate) disks: Option<BTreeMap<String, String>>,
    pub(crate) options: Options,
    pub(crate) json: bool,
}

/// `fx vm import`'s words and flags, after the word `vm`. The other words
/// are [`crate::vm`]'s.
pub(crate) fn parse(args: &[String]) -> Result<Ask, String> {
    let mut args = args.iter();
    if args.next().map(String::as_str) != Some("import") {
        return Err("give fx vm import <file> --dry-run".to_owned());
    }
    let mut ask = Ask::default();
    let mut dry = false;
    let mut file = None;
    let mut conf = None;
    let mut disks = BTreeMap::new();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--dry-run" => dry = true,
            "--json" => ask.json = true,
            "--notes" => ask.options.notes = true,
            "--name" => {
                if ask.options.name.replace(value()?.clone()).is_some() {
                    return Err("--name given twice".to_owned());
                }
            }
            "--network" => {
                let (bridge, network) = pair(value()?).ok_or(
                    "--network is <bridge>=<network>, such as vmbr0=office or vmbr0.20=guests",
                )?;
                if ask
                    .options
                    .networks
                    .insert(bridge.clone(), network)
                    .is_some()
                {
                    return Err(format!("--network {bridge} given twice"));
                }
            }
            "--address" => {
                let (card, address) = pair(value()?)
                    .and_then(|(card, address)| Some((card, address.parse().ok()?)))
                    .ok_or("--address is <card>=<IPv4 address>, such as net0=192.0.2.14")?;
                if ask
                    .options
                    .addresses
                    .insert(card.clone(), address)
                    .is_some()
                {
                    return Err(format!("--address {card} given twice"));
                }
            }
            "--conf" => {
                if conf.replace(value()?.clone()).is_some() {
                    return Err("--conf given twice".to_owned());
                }
            }
            "--disk" => {
                let (drive, path) =
                    pair(value()?).ok_or("--disk is <drive>=<file>, such as scsi0=disk.qcow2")?;
                if disks.insert(drive.clone(), path).is_some() {
                    return Err(format!("--disk {drive} given twice"));
                }
            }
            "--without" => {
                ask.options.without.insert(value()?.clone());
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("unknown flag {other:?}"));
            }
            path => {
                if file.replace(path.to_owned()).is_some() {
                    return Err("give one backup".to_owned());
                }
            }
        }
    }
    ask.file = match (file, conf) {
        (Some(_), Some(_)) => return Err("give a backup or --conf, not both".to_owned()),
        (Some(_), None) if !disks.is_empty() => {
            return Err("--disk goes with --conf: a backup has its disks in it".to_owned());
        }
        (Some(file), None) => file,
        (None, Some(conf)) => {
            ask.disks = Some(disks);
            conf
        }
        (None, None) => return Err(
            "give the backup or export, such as vzdump-qemu-104-2026_12_24.vma.zst or shop.ova, or --conf 104.conf"
                .to_owned(),
        ),
    };
    if !dry {
        return Err(
            "sending a VM isn't built yet: add --dry-run to see what of it would come over"
                .to_owned(),
        );
    }
    ask.options.id = match ask.disks {
        Some(_) => conf_id(&ask.file),
        None => vm_id(&ask.file),
    };
    Ok(ask)
}

fn pair(text: &str) -> Option<(String, String)> {
    let (left, right) = text.split_once('=')?;
    (!left.is_empty() && !right.is_empty()).then(|| (left.to_owned(), right.to_owned()))
}

/// The number in `vzdump-qemu-104-….vma.zst`.
fn vm_id(file: &str) -> Option<String> {
    let name = Path::new(file).file_name()?.to_str()?;
    is_id(name.strip_prefix("vzdump-qemu-")?.split('-').next()?)
}

/// The number in `/etc/pve/qemu-server/104.conf`.
fn conf_id(file: &str) -> Option<String> {
    let name = Path::new(file).file_name()?.to_str()?;
    is_id(name.strip_suffix(".conf")?)
}

fn is_id(id: &str) -> Option<String> {
    (!id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit()))
        .then(|| id.to_owned())
}

/// Reads the backup and decides. The text is the report, or JSON.
pub(crate) fn run(ask: &Ask) -> Result<(Plan, String), String> {
    let plan = if let Some(disks) = &ask.disks {
        plan_files(&ask.file, disks, &ask.options)
    } else if ask.file == "-" {
        plan(io::stdin().lock(), &ask.options)
    } else if has_end(&ask.file, "ova") {
        File::open(&ask.file)
            .map_err(|e| e.to_string())
            .and_then(|file| Export::open_ova(BufReader::new(file)).map_err(|e| e.to_string()))
            .and_then(|export| plan_export(export, &ask.options))
    } else if has_end(&ask.file, "ovf") {
        let path = Path::new(&ask.file);
        let folder = Folder(path.parent().unwrap_or(Path::new("")).to_owned());
        let name = path.file_name().and_then(|n| n.to_str());
        name.ok_or("its name isn't in UTF-8".to_owned())
            .and_then(|name| Export::open(folder, name).map_err(|e| e.to_string()))
            .and_then(|export| plan_export(export, &ask.options))
    } else {
        let is_container = Path::new(&ask.file)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("vzdump-lxc-"));
        if is_container {
            return Err(nl_vm_import::conf::Error::Container.to_string());
        }
        let file = File::open(&ask.file).map_err(|e| format!("{}: {e}", ask.file))?;
        plan(file, &ask.options)
    }
    .map_err(|e| {
        format!(
            "{}: {e}",
            if ask.file == "-" {
                "standard input"
            } else {
                &ask.file
            }
        )
    })?;
    let text = if ask.json {
        let mut text = json_of(&plan).to_string();
        text.push('\n');
        text
    } else {
        plan.text(80)
    };
    Ok((plan, text))
}

fn plan(from: impl Read, options: &Options) -> Result<Plan, String> {
    let reader = Reader::open(unpacked(from)?).map_err(|e| e.to_string())?;
    let header = reader.header().clone();
    let raw = header
        .config(CONF)
        .ok_or("the backup holds no configuration of a VM")?;
    let conf = Conf::parse(raw).map_err(|e| e.to_string())?;
    // To its end, though nothing is kept: only that shows whether the file
    // is whole, and how much there is to send.
    let mut data = Count::default();
    reader.unpack(&mut data).map_err(|e| e.to_string())?;
    let found = Found {
        devices: header
            .devices
            .iter()
            .filter(|d| !d.is_memory())
            .map(|d| (d.name.clone(), d.size))
            .collect(),
        taken: Some(header.taken),
        data: Some(data.0),
        unchecked: false,
    };
    Ok(Plan::of(&conf, &found, options))
}

/// A copied configuration, and its disks where they are: files, or the volumes
/// of a Proxmox machine that `fx` runs on.
fn plan_files(
    conf: &str,
    disks: &BTreeMap<String, String>,
    options: &Options,
) -> Result<Plan, String> {
    let file = File::open(conf).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    // One more than is read, which tells a longer one.
    file.take(MAX_CONF)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    let mut conf = Conf::parse(&raw).map_err(|e| e.to_string())?;
    conf.source = Source::Files;
    // A slip in a name is found before hours of reading.
    if let Some(drive) = disks.keys().find(|d| !conf.takes_disk(d)) {
        return Err(format!("--disk {drive}: it has no such disk"));
    }
    let mut data = Count::default();
    let mut found = Found::default();
    for (drive, path) in disks {
        let device = conf.device(drive);
        let failed = |e: String| format!("the disk {drive}, {path}: {e}");
        let file = File::open(path).map_err(|e| failed(e.to_string()))?;
        let size = disk::unpack(Format::of(path), file, |_, bytes| {
            data.add(&device, bytes);
            Ok(())
        })
        .map_err(|e| failed(e.to_string()))?;
        found.devices.insert(device, size);
    }
    found.data = Some(data.0);
    Ok(Plan::of(&conf, &found, options))
}

fn plan_export(mut export: Export<impl Files>, options: &Options) -> Result<Plan, String> {
    let mut data = Count::default();
    let found = export.unpack(|disk, _, bytes| {
        data.add(disk, bytes);
        Ok(())
    });
    let mut found = found.map_err(|e| e.to_string())?;
    found.data = Some(data.0);
    Ok(Plan::of(&export.ovf.conf, &found, options))
}

fn has_end(file: &str, end: &str) -> bool {
    Path::new(file)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(end))
}

/// The folder that an `.ovf` is in. The library asks for file names only.
struct Folder(PathBuf);

impl Files for Folder {
    fn open(&mut self, name: &str) -> io::Result<Option<(Box<dyn Read + '_>, u64)>> {
        let path = self.0.join(name);
        let kind = match std::fs::symlink_metadata(&path) {
            Ok(kind) => kind,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        // An unpacked archive can hold a link to any file of this person's.
        if !kind.is_file() {
            return Err(io::Error::other("it is a link or a folder, not a file"));
        }
        let file = File::open(&path)?;
        let len = file.metadata()?.len();
        Ok(Some((Box::new(file), len)))
    }
}

/// Counts each device's bytes and keeps none.
#[derive(Default)]
struct Count(BTreeMap<String, u64>);

impl Count {
    fn add(&mut self, device: &str, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        match self.0.get_mut(device) {
            Some(sum) => *sum = sum.saturating_add(len),
            None => drop(self.0.insert(device.to_owned(), len)),
        }
    }
}

impl Sink for Count {
    fn write(&mut self, device: &Device, _: u64, bytes: &[u8]) -> io::Result<()> {
        self.add(&device.name, bytes);
        Ok(())
    }
}

/// The backup without its compression, told by its first bytes and not its
/// name, which a pipe doesn't have.
fn unpacked<'a>(from: impl Read + 'a) -> Result<Box<dyn Read + 'a>, String> {
    let mut from = BufReader::with_capacity(1 << 20, from);
    let mut magic = Vec::new();
    from.by_ref()
        .take(4)
        .read_to_end(&mut magic)
        .map_err(|e| e.to_string())?;
    let whole = io::Cursor::new(magic.clone()).chain(from);
    match magic.as_slice() {
        [0x28, 0xb5, 0x2f, 0xfd] => Ok(Box::new(BufReader::with_capacity(
            1 << 20,
            Zstd::new(whole).map_err(|e| e.to_string())?,
        ))),
        [0x1f, 0x8b, ..] => Ok(Box::new(BufReader::with_capacity(
            1 << 20,
            Gzip(flate2::read::MultiGzDecoder::new(whole)),
        ))),
        [0x89, b'L', b'Z', b'O'] => Err(
            "this is compressed with LZO, which fx can't read: run lzop -d on it first".to_owned(),
        ),
        _ => Ok(Box::new(whole)),
    }
}

/// One zstd frame, which is what `zstd` writes, and its checksum at the end.
struct Zstd<R: Read> {
    decoder: StreamingDecoder<R, FrameDecoder>,
    ended: bool,
}

impl<R: Read> Zstd<R> {
    fn new(from: R) -> io::Result<Self> {
        Ok(Zstd {
            decoder: StreamingDecoder::new(from).map_err(damaged)?,
            ended: false,
        })
    }
}

impl<R: Read> Read for Zstd<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        if self.ended || to.is_empty() {
            return Ok(0);
        }
        let n = self.decoder.read(to).map_err(damaged)?;
        if n == 0 {
            self.ended = true;
            let frame = &self.decoder.decoder;
            if frame
                .get_checksum_from_data()
                .is_some_and(|sum| frame.get_calculated_checksum() != Some(sum))
            {
                return Err(damaged("checksum"));
            }
            // What follows would be left out without a word.
            if self.decoder.get_mut().read(&mut [0])? != 0 {
                return Err(io::Error::other(
                    "it is several compressed files in one: run zstd -d on it first",
                ));
            }
        }
        Ok(n)
    }
}

struct Gzip<R: Read>(flate2::read::MultiGzDecoder<R>);

impl<R: Read> Read for Gzip<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.0.read(to).map_err(damaged)
    }
}

/// A decompressor's own words mean nothing to the person with the file.
fn damaged<E>(_: E) -> io::Error {
    io::Error::other("its compressed data is damaged or cut off")
}

/// The report as data, with what the request would ask for.
fn json_of(plan: &Plan) -> Value {
    let firmware = match plan.firmware {
        Firmware::Bios => "bios",
        Firmware::Uefi => "uefi",
    };
    let disks: Vec<Value> = plan
        .disks
        .iter()
        .map(|d| {
            json!({"was": d.was.to_string(), "bytes": d.size, "size_gib": d.size_gib,
                   "bus": d.bus.name(), "boot": d.boot})
        })
        .collect();
    let nics: Vec<Value> = plan
        .cards
        .iter()
        .map(|c| {
            let mut nic = BTreeMap::from([("was", json!(c.was)), ("network", json!(c.network))]);
            if let Some(mac) = c.mac {
                let mac: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
                nic.insert("mac", json!(mac.join(":")));
            }
            if let Some(address) = c.address {
                nic.insert("address", json!(address.to_string()));
            }
            json!(nic)
        })
        .collect();
    let blocked: Vec<Value> = plan
        .blocked
        .iter()
        .map(|b| json!({"reason": b.reason, "option": b.option}))
        .collect();
    let kind = match plan.source {
        Source::Proxmox | Source::Files => "proxmox",
        Source::Ovf => "ovf",
    };
    let mut out = json!({
        "format": 1,
        "from": {"kind": kind, "id": plan.id, "name": plan.was, "taken": plan.taken},
        "possible": plan.possible(),
        "vm": {"name": plan.name, "vcpus": plan.vcpus, "memory_mib": plan.memory_mib,
               "firmware": firmware, "boot_entries": plan.vars.is_some(),
               "disks": disks, "nics": nics},
        "comes_over": plan.comes,
        "will_differ": plan.differs,
        "stays_behind": plan.stays,
        "not_possible": blocked,
    });
    if let (Source::Ovf, Some(from)) = (
        plan.source,
        out.pointer_mut("/from").and_then(Value::as_object_mut),
    ) {
        from.insert("manifest".to_owned(), json!(!plan.unchecked));
    }
    if let (Some(notes), Some(out)) = (&plan.notes, out.as_object_mut()) {
        out.insert("notes".to_owned(), json!(notes.text()));
    }
    out
}

#[cfg(test)]
mod tests;
