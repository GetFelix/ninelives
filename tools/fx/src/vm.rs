//! `fx vm create|start|stop|delete|reconfigure|describe`: VMs by typed
//! request (vm-placement.md, volumes-and-networks.md). `fx vm import` is
//! [`crate::import`]'s.
//!
//! Each request is sent and waited for as `fx volume`'s are
//! ([`crate::typed`]): `vm-placement` answers it. A VM's description is the
//! body of `ninelives:vm/create@1`, given by flags or whole in a JSON file,
//! and checked here against what `vm-placement` takes before anything is
//! sent, so a mistake is said before it reaches the cluster.
//!
//! `reconfigure` sends the description whole as `ninelives:vm/reconfigure@1`
//! with `if` on the latest granted request about the VM: another size, read
//! from the description admission last granted, or a description given whole
//! in a file. `describe` prints that description with every disk named by
//! its volume, which is how a reconfigure names them, so it can be edited and
//! sent back.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::net::Ipv4Addr;
use std::time::Duration;

use nl_vm_placement::body::OnStorage;
use serde_json::{Map, Value, json};

use ninelives_reader::path::valid_id;
use ninelives_reader::settings::Setting as Connection;

use crate::config::{Command, WAIT_SECS, conn};
use crate::render::escape;
use crate::typed::{AfterDelete, Ask, Change, Given};

/// Most vCPUs, as vm-qemu takes them.
const MAX_VCPUS: u64 = 64;
/// Least and most memory, in MiB, as vm-qemu takes it.
const MIN_MIB: u64 = 128;
const MAX_MIB: u64 = 1 << 20;
/// The largest disk, in GiB.
const MAX_GIB: u64 = 65_536;
/// Most disks, counting cloud-init's seed as one, and most cards.
const MAX_DISKS: usize = 8;
const MAX_NICS: usize = 4;
/// Most labels a VM may ask its machine for.
const MAX_LABELS: usize = 16;
/// Longest volume name, as `vm-placement` takes it: a path's segment.
const MAX_VOLUME_NAME: usize = 64;
/// Largest file `-f` or `--ssh-key` reads: a description is a request's body,
/// and a request is a record.
const MAX_FILE: u64 = 64 << 10;

/// The fields of a description, and of one of its disks.
const FIELDS: [&str; 15] = [
    "vcpus",
    "memory_mib",
    "disks",
    "nics",
    "cloud_init",
    "on",
    "machine",
    "spread",
    "priority",
    "grace_s",
    "firmware",
    "start",
    "from",
    "undo",
    "app",
];
/// Longest `spread`, as `vm-placement` takes it.
const MAX_SPREAD: usize = 32;
const DISK_FIELDS: [&str; 9] = [
    "size_gib",
    "volume",
    "name",
    "image",
    "storage",
    "serial",
    "boot",
    "read_only",
    "bus",
];
const CLOUD_INIT_FIELDS: [&str; 3] = ["user", "ssh_keys", "host_name"];

/// `fx vm describe`: a VM's description, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Describe {
    pub(crate) name: String,
    pub(crate) json: bool,
    pub(crate) conn: Box<ninelives_reader::conn::Conn>,
}

/// The flags `fx vm` was given, before they are a request.
#[derive(Default)]
struct Flags {
    file: Option<String>,
    vcpus: Option<String>,
    memory: Option<String>,
    image: Option<String>,
    user: Option<String>,
    host_name: Option<String>,
    volumes: Option<String>,
    seen: Option<String>,
    wait: Option<String>,
    within: Option<String>,
    force: bool,
    machine: Option<String>,
    spread: Option<String>,
    priority: Option<String>,
    grace: Option<String>,
    to: Option<String>,
    disks: Vec<String>,
    networks: Vec<String>,
    labels: Vec<String>,
    ssh_keys: Vec<String>,
}

impl Flags {
    /// The flags given, by name, for saying which a word does not take.
    fn given(&self) -> Vec<&'static str> {
        let one = [
            ("-f", self.file.is_some()),
            ("--vcpus", self.vcpus.is_some()),
            ("--memory", self.memory.is_some()),
            ("--image", self.image.is_some()),
            ("--user", self.user.is_some()),
            ("--host-name", self.host_name.is_some()),
            ("--volumes", self.volumes.is_some()),
            ("--if", self.seen.is_some()),
            ("--within", self.within.is_some()),
            ("--force", self.force),
            ("--machine", self.machine.is_some()),
            ("--spread", self.spread.is_some()),
            ("--priority", self.priority.is_some()),
            ("--grace", self.grace.is_some()),
            ("--to", self.to.is_some()),
            ("--disk", !self.disks.is_empty()),
            ("--network", !self.networks.is_empty()),
            ("--label", !self.labels.is_empty()),
            ("--ssh-key", !self.ssh_keys.is_empty()),
        ];
        one.into_iter()
            .filter(|(_, g)| *g)
            .map(|(f, _)| f)
            .collect()
    }
}

/// `fx vm`'s words and flags, after the word `vm`, for every word but
/// `import`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    if args.first().map(String::as_str) == Some("ha") {
        return crate::ha::parse(args.get(1..).unwrap_or_default(), env);
    }
    if args.first().map(String::as_str) == Some("firewall") {
        return firewall::parse(args.get(1..).unwrap_or_default(), env);
    }
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut flags = Flags::default();
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        let once = |slot: &mut Option<String>, value: String| match slot.replace(value) {
            Some(_) => Err(format!("{arg} given twice")),
            None => Ok(()),
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "-f" | "--file" => once(&mut flags.file, value()?)?,
            "--vcpus" => once(&mut flags.vcpus, value()?)?,
            "--memory" => once(&mut flags.memory, value()?)?,
            "--image" => once(&mut flags.image, value()?)?,
            "--user" => once(&mut flags.user, value()?)?,
            "--host-name" => once(&mut flags.host_name, value()?)?,
            "--volumes" => once(&mut flags.volumes, value()?)?,
            "--if" => once(&mut flags.seen, value()?)?,
            "--wait-secs" => once(&mut flags.wait, value()?)?,
            "--within" => once(&mut flags.within, value()?)?,
            "--force" if flags.force => return Err("--force given twice".to_owned()),
            "--force" => flags.force = true,
            "--machine" => once(&mut flags.machine, value()?)?,
            "--spread" => once(&mut flags.spread, value()?)?,
            "--priority" => once(&mut flags.priority, value()?)?,
            "--grace" => once(&mut flags.grace, value()?)?,
            "--to" => once(&mut flags.to, value()?)?,
            "--disk" => flags.disks.push(value()?),
            "--network" => flags.networks.push(value()?),
            "--label" => flags.labels.push(value()?),
            "--ssh-key" => flags.ssh_keys.push(value()?),
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx vm",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }
    let usage = "give fx vm create|start|stop|restart|migrate|snapshot|delete|reconfigure|describe \
                 <name>, or fx vm import <file> [--dry-run]";
    let (word, name, snap) = match words.as_slice() {
        ["snapshot", name, snap] => ("snapshot", vm_name(name)?, Some(snapshot_name(snap)?)),
        [word, name] if *word != "snapshot" => (*word, vm_name(name)?, None),
        ["snapshot", ..] => {
            return Err("give fx vm snapshot <vm> <snapshot>".to_owned());
        }
        _ => return Err(usage.to_owned()),
    };
    // What each word takes beside --json and the settings.
    let takes: &[&str] = match word {
        "create" => &[
            "-f",
            "--vcpus",
            "--memory",
            "--image",
            "--user",
            "--host-name",
            "--disk",
            "--network",
            "--label",
            "--ssh-key",
            "--machine",
            "--spread",
            "--priority",
            "--grace",
        ],
        "reconfigure" => &[
            "-f",
            "--vcpus",
            "--memory",
            "--if",
            "--machine",
            "--spread",
            "--priority",
            "--grace",
        ],
        "migrate" => &["--to"],
        "delete" => &["--volumes"],
        "stop" | "restart" => &["--force", "--within"],
        "start" | "describe" | "snapshot" => &[],
        _ => return Err(usage.to_owned()),
    };
    if let Some(flag) = flags.given().into_iter().find(|f| !takes.contains(f)) {
        return Err(format!("{flag} is not for fx vm {word}"));
    }
    if word == "describe" {
        if flags.wait.is_some() {
            return Err("--wait-secs is not for fx vm describe, which sends nothing".to_owned());
        }
        return Ok(Command::VmDescribe(Box::new(Describe {
            name,
            json,
            conn: conn(&given, env)?,
        })));
    }
    let wait = match flags.wait.as_deref() {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("--wait-secs is 1 to 3600")?,
    };
    let ask = match word {
        "create" => Ask::VmCreate {
            body: create(&name, &flags)?,
            name,
        },
        "reconfigure" => reconfigure(name, &flags)?,
        "start" => Ask::VmStart { name },
        "stop" | "restart" => stop(word, name, &flags)?,
        "migrate" => {
            let to = flags.to.as_deref().map(vm_name).transpose()?;
            Ask::VmMigrate { name, to }
        }
        "snapshot" => Ask::VmSnapshot {
            vm: name,
            name: snap.unwrap_or_default(),
        },
        _ => Ask::VmDelete {
            volumes: match flags.volumes.as_deref() {
                Some("keep") => AfterDelete::Keep,
                Some("delete") => AfterDelete::Delete,
                Some(_) => return Err("--volumes is keep or delete".to_owned()),
                None => {
                    return Err(format!(
                        "say what happens to {name}'s volumes: --volumes keep, or --volumes \
                         delete, which deletes every volume it has"
                    ));
                }
            },
            name,
        },
    };
    Ok(Command::Typed(Box::new(Given {
        ask,
        wait: Duration::from_secs(wait),
        json,
        conn: conn(&given, env)?,
    })))
}

/// The body of a create, from the file or the flags.
fn create(name: &str, flags: &Flags) -> Result<Value, String> {
    let body = match &flags.file {
        Some(path) => {
            let others = flags.given();
            if let Some(flag) = others.iter().find(|f| **f != "-f") {
                return Err(format!(
                    "give the VM in the file or by flags, not both: {flag} is beside -f"
                ));
            }
            from_file(path)?
        }
        None => from_flags(name, flags)?,
    };
    check(&body)?;
    Ok(body)
}

/// A stop, or a restart's stop: clean unless `--force`, within the driver's own time unless
/// `--within` gives one, at most an hour as vm-qemu reads it.
fn stop(word: &str, name: String, flags: &Flags) -> Result<Ask, String> {
    let within_s = flags
        .within
        .as_deref()
        .map(|w| {
            w.parse::<u32>()
                .ok()
                .filter(|s| (1..=nl_vm_placement::body::MAX_STOP_S).contains(s))
                .ok_or("--within is the seconds the guest has to power down, 1 to 3600")
        })
        .transpose()?;
    if flags.force && within_s.is_some() {
        return Err(
            "--force ends the VM at once, and --within is how long a clean stop waits: give one"
                .to_owned(),
        );
    }
    let forced = flags.force;
    Ok(if word == "restart" {
        Ask::VmRestart {
            name,
            forced,
            within_s,
        }
    } else {
        Ask::VmStop {
            name,
            forced,
            within_s,
        }
    })
}

fn reconfigure(name: String, flags: &Flags) -> Result<Ask, String> {
    let seen = flags
        .seen
        .as_deref()
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| "--if is a request's offset on sys.intake, as fx vm describe says")
        })
        .transpose()?;
    let place = flags.machine.is_some() || flags.spread.is_some();
    let ha = flags.priority.is_some() || flags.grace.is_some();
    if let Some(path) = &flags.file {
        if flags.vcpus.is_some() || flags.memory.is_some() || place || ha {
            return Err(
                "give the description whole with -f, or what changes with --vcpus, --memory, \
                 --machine, --spread, --priority or --grace, not both"
                    .to_owned(),
            );
        }
        let body = from_file(path)?;
        check(&body)?;
        return Ok(Ask::VmWhole {
            vm: name,
            body,
            seen,
        });
    }
    if seen.is_some() {
        return Err("--if goes with -f".to_owned());
    }
    if ha {
        if flags.vcpus.is_some() || flags.memory.is_some() || place {
            return Err(
                "change its size, placement, or HA settings one at a time: --vcpus/--memory, \
                 --machine/--spread, or --priority/--grace"
                    .to_owned(),
            );
        }
        return Ok(Ask::Vm {
            vm: name,
            change: Change::Ha {
                priority: flags.priority.as_deref().map(priority).transpose()?,
                grace_s: flags.grace.as_deref().map(grace).transpose()?,
            },
        });
    }
    if place {
        if flags.vcpus.is_some() || flags.memory.is_some() {
            return Err(
                "change its size or where it runs, one at a time: --vcpus and --memory, or \
                 --machine and --spread"
                    .to_owned(),
            );
        }
        return Ok(Ask::Vm {
            vm: name,
            change: Change::Place {
                machine: flags.machine.as_deref().map(machine).transpose()?,
                spread: flags.spread.as_deref().map(spread).transpose()?,
            },
        });
    }
    // Both are within their limits, so they fit.
    let vcpus = flags
        .vcpus
        .as_deref()
        .map(vcpus)
        .transpose()?
        .and_then(|v| u16::try_from(v).ok());
    let memory_mib = flags
        .memory
        .as_deref()
        .map(memory)
        .transpose()?
        .and_then(|m| u32::try_from(m).ok());
    if vcpus.is_none() && memory_mib.is_none() {
        return Err(
            "say what changes: --vcpus, --memory, --machine, --spread, --priority, --grace, or \
             the description whole with -f, as fx vm describe prints it"
                .to_owned(),
        );
    }
    Ok(Ask::Vm {
        vm: name,
        change: Change::Size { vcpus, memory_mib },
    })
}

/// A file's bytes, at most [`MAX_FILE`].
fn read_file(path: &str, flag: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(MAX_FILE.saturating_add(1))
                .read_to_end(&mut bytes)
        })
        .map_err(|e| format!("{flag} {}: {e}", escape(path.as_bytes())))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE {
        return Err(format!(
            "{flag} {}: over {} KiB",
            escape(path.as_bytes()),
            MAX_FILE >> 10
        ));
    }
    Ok(bytes)
}

/// A description, whole, from a JSON file.
fn from_file(path: &str) -> Result<Value, String> {
    let bytes = read_file(path, "-f")?;
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("-f {}: not JSON: {e}", escape(path.as_bytes())))
}

/// A description from flags: the disks in the order given, the boot disk
/// the one that says `boot`, or else the first, and `--image` on it.
fn from_flags(name: &str, flags: &Flags) -> Result<Value, String> {
    let vcpus = vcpus(
        flags
            .vcpus
            .as_deref()
            .ok_or("give its vCPUs with --vcpus <n>, or the VM whole with -f <file>")?,
    )?;
    let memory = memory(
        flags
            .memory
            .as_deref()
            .ok_or("give its memory with --memory, such as 2GiB or 2048MiB")?,
    )?;
    if flags.disks.is_empty() {
        return Err(
            "give its disks with --disk: new:<size>[,image=<namespace>/<id>] for a new one, or \
             <volume> for one that exists"
                .to_owned(),
        );
    }
    let mut disks = flags
        .disks
        .iter()
        .map(|d| disk(d))
        .collect::<Result<Vec<_>, _>>()?;
    let booting = disks
        .iter()
        .filter(|d| d.get("boot") == Some(&Value::Bool(true)))
        .count();
    if booting > 1 {
        return Err("more than one --disk says boot; a VM has exactly one boot disk".to_owned());
    }
    let boot = match disks
        .iter()
        .position(|d| d.get("boot") == Some(&Value::Bool(true)))
    {
        Some(at) => at,
        None => {
            if let Some(Value::Object(first)) = disks.first_mut() {
                first.insert("boot".to_owned(), true.into());
            }
            0
        }
    };
    if let Some(image) = &flags.image {
        if !image_ok(image) {
            return Err("--image is <namespace>/<id>, such as lib/debian-13".to_owned());
        }
        match disks.get_mut(boot) {
            Some(Value::Object(d)) if d.contains_key("size_gib") && !d.contains_key("image") => {
                d.insert("image".to_owned(), image.as_str().into());
            }
            _ => {
                return Err(
                    "--image fills the boot disk, which then has to be a new one with no \
                     image=, such as --disk new:20GiB"
                        .to_owned(),
                );
            }
        }
    }
    let mut body = Map::new();
    body.insert("vcpus".to_owned(), vcpus.into());
    body.insert("memory_mib".to_owned(), memory.into());
    body.insert("disks".to_owned(), Value::Array(disks));
    if !flags.networks.is_empty() {
        let nics = flags
            .networks
            .iter()
            .map(|n| nic(n))
            .collect::<Result<Vec<_>, _>>()?;
        body.insert("nics".to_owned(), Value::Array(nics));
    }
    if !flags.labels.is_empty() {
        body.insert("on".to_owned(), json!(flags.labels));
    }
    if let Some(m) = &flags.machine {
        body.insert("machine".to_owned(), machine(m)?.into());
    }
    if let Some(s) = &flags.spread {
        body.insert("spread".to_owned(), spread(s)?.into());
    }
    if let Some(p) = &flags.priority {
        body.insert("priority".to_owned(), priority(p)?.into());
    }
    if let Some(g) = &flags.grace {
        body.insert("grace_s".to_owned(), grace(g)?.into());
    }
    match &flags.user {
        Some(user) => {
            let mut keys = Vec::new();
            for path in &flags.ssh_keys {
                keys.extend(ssh_keys(path)?);
            }
            let mut cloud_init = Map::new();
            cloud_init.insert("user".to_owned(), user.as_str().into());
            if !keys.is_empty() {
                cloud_init.insert("ssh_keys".to_owned(), json!(keys));
            }
            if let Some(host_name) = &flags.host_name {
                cloud_init.insert("host_name".to_owned(), host_name.as_str().into());
            }
            body.insert("cloud_init".to_owned(), Value::Object(cloud_init));
        }
        None if !flags.ssh_keys.is_empty() || flags.host_name.is_some() => {
            return Err(format!(
                "--ssh-key and --host-name are told to cloud-init, with the user --user names; \
                 give --user for {name}"
            ));
        }
        None => {}
    }
    Ok(Value::Object(body))
}

/// The public keys in a file such as `~/.ssh/id_ed25519.pub`: each line that
/// is not empty or a comment.
fn ssh_keys(path: &str) -> Result<Vec<String>, String> {
    let bytes = read_file(path, "--ssh-key")?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("--ssh-key {}: not UTF-8", escape(path.as_bytes())))?;
    let keys: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    if keys.is_empty() {
        return Err(format!(
            "--ssh-key {}: no key in it",
            escape(path.as_bytes())
        ));
    }
    Ok(keys)
}

/// One `--network`: `<network>`, or `<network>=<address>` for a card that
/// asks for that address on it (volumes-and-networks.md, "Networks").
fn nic(text: &str) -> Result<Value, String> {
    let (network, address) = match text.split_once('=') {
        Some((network, address)) => (network, Some(address)),
        None => (text, None),
    };
    if !valid_id(network) {
        return Err(format!(
            "--network {}: {} is not a network's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(text.as_bytes()),
            escape(network.as_bytes())
        ));
    }
    let mut card = Map::new();
    card.insert("network".to_owned(), network.into());
    if let Some(address) = address {
        let address = address.parse::<Ipv4Addr>().map_err(|_| {
            format!(
                "--network {}: the address is an IPv4 address, such as office=10.20.0.40",
                escape(text.as_bytes())
            )
        })?;
        card.insert("address".to_owned(), address.to_string().into());
    }
    Ok(Value::Object(card))
}

/// One `--disk`: `new:<size>` or a volume's name, then `,`-separated
/// `image=`, `name=`, `storage=`, `lun=` (new ones only), `serial=`, `boot` and
/// `ro`.
fn disk(text: &str) -> Result<Value, String> {
    let mut parts = text.split(',');
    let first = parts.next().unwrap_or("");
    let mut disk = Map::new();
    let new = match first.strip_prefix("new:") {
        Some(size) => {
            disk.insert("size_gib".to_owned(), gib(size)?.into());
            true
        }
        None => {
            disk.insert("volume".to_owned(), volume_name(first)?.into());
            false
        }
    };
    let (mut storage, mut lun) = (None, None);
    for part in parts {
        let (key, value) = match part.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            None => (part, None),
        };
        let twice = || format!("--disk {}: {key} given twice", escape(text.as_bytes()));
        let field = match (key, value) {
            ("storage" | "lun", Some(value)) if new => {
                let of = if key == "lun" { &mut lun } else { &mut storage };
                if of.replace(value).is_some() {
                    return Err(twice());
                }
                continue;
            }
            ("image", Some(_)) if new => "image",
            ("name", Some(_)) if new => "name",
            ("serial", Some(_)) => "serial",
            ("boot", None) => "boot",
            ("ro", None) => "read_only",
            _ => {
                return Err(format!(
                    "--disk {}: {} is not one of image=, name=, storage=, lun= (for a new disk), \
                     serial=, boot or ro",
                    escape(text.as_bytes()),
                    escape(part.as_bytes())
                ));
            }
        };
        let value = match value {
            Some(value) => Value::from(value),
            None => Value::Bool(true),
        };
        if disk.insert(field.to_owned(), value).is_some() {
            return Err(twice());
        }
    }
    match (storage, lun) {
        (Some(name), lun) => {
            let mut on = Map::from_iter([("name".to_owned(), Value::from(name))]);
            if let Some(lun) = lun {
                let lun = lun
                    .parse::<u16>()
                    .map_err(|_| format!("--disk {}: lun= is a number", escape(text.as_bytes())))?;
                on.insert("lun".to_owned(), lun.into());
            }
            disk.insert("storage".to_owned(), on.into());
        }
        (None, Some(_)) => {
            return Err(format!(
                "--disk {}: lun= is a disk of the box that storage= names",
                escape(text.as_bytes())
            ));
        }
        (None, None) => {}
    }
    Ok(Value::Object(disk))
}

fn vcpus(text: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .ok()
        .filter(|n| (1..=MAX_VCPUS).contains(n) && n.to_string() == text)
        .ok_or_else(|| format!("--vcpus is 1 to {MAX_VCPUS}"))
}

/// `2048`, `2048M`, `2048MiB`, `2G` or `2GiB`, in MiB: 128 to 1048576, a
/// multiple of 2.
fn memory(text: &str) -> Result<u64, String> {
    let (number, mib) = if let Some(n) = text.strip_suffix("GiB").or_else(|| text.strip_suffix('G'))
    {
        (n, 1024)
    } else {
        let n = text
            .strip_suffix("MiB")
            .or_else(|| text.strip_suffix('M'))
            .unwrap_or(text);
        (n, 1)
    };
    number
        .parse::<u64>()
        .ok()
        .filter(|n| n.to_string() == number)
        .and_then(|n| n.checked_mul(mib))
        .filter(|m| (MIN_MIB..=MAX_MIB).contains(m) && m.is_multiple_of(2))
        .ok_or_else(|| {
            format!(
                "--memory {} is not 128MiB to 1024GiB, a whole number of MiB that is even, such \
                 as 2GiB",
                escape(text.as_bytes())
            )
        })
}

/// `20`, `20G` or `20GiB`: 1 to 65536.
fn gib(text: &str) -> Result<u64, String> {
    let number = text
        .strip_suffix("GiB")
        .or_else(|| text.strip_suffix('G'))
        .unwrap_or(text);
    number
        .parse::<u64>()
        .ok()
        .filter(|n| (1..=MAX_GIB).contains(n) && n.to_string() == number)
        .ok_or_else(|| {
            format!(
                "--disk new:{} is not 1 to {MAX_GIB} GiB, such as new:20GiB",
                escape(text.as_bytes())
            )
        })
}

/// `--machine`: a machine's name, as `vm-placement` takes one.
fn machine(name: &str) -> Result<String, String> {
    match valid_id(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "--machine {} is not a machine's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

/// `--spread`: a group's name, shorter than a machine's.
fn spread(name: &str) -> Result<String, String> {
    match spread_ok(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "--spread {} is not 1 to {MAX_SPREAD} of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

fn spread_ok(name: &str) -> bool {
    name.len() <= MAX_SPREAD && valid_id(name)
}

/// `--priority`: failover restart priority (`critical`, `high`, `normal`, `low`).
fn priority(value: &str) -> Result<String, String> {
    match value {
        "critical" | "high" | "normal" | "low" => Ok(value.to_owned()),
        _ => Err(format!(
            "--priority {} is not critical, high, normal or low",
            escape(value.as_bytes())
        )),
    }
}

/// `--grace`: failover grace period in seconds, 0 to 86400.
fn grace(value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .ok()
        .filter(|s| *s <= nl_vm_placement::body::MAX_GRACE_S)
        .ok_or_else(|| {
            format!(
                "--grace {} is not a whole number of seconds from 0 to {}",
                escape(value.as_bytes()),
                nl_vm_placement::body::MAX_GRACE_S
            )
        })
}

fn vm_name(name: &str) -> Result<String, String> {
    match valid_id(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a VM's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

fn snapshot_name(name: &str) -> Result<String, String> {
    match nl_vm_placement::body::volume_name_ok(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "{} is not a snapshot's name: 1 to {MAX_VOLUME_NAME} of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )),
    }
}

fn volume_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_VOLUME_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn volume_name(name: &str) -> Result<String, String> {
    match volume_name_ok(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "--disk {}: not new:<size> or a volume's name, 1 to {MAX_VOLUME_NAME} of a-z, 0-9 \
             and '-'",
            escape(name.as_bytes())
        )),
    }
}

fn image_ok(image: &str) -> bool {
    image
        .split_once('/')
        .is_some_and(|(namespace, id)| valid_id(namespace) && valid_id(id))
}

fn serial_ok(serial: &str) -> bool {
    !serial.is_empty()
        && serial.len() <= 20
        && serial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether `body` is a description `vm-placement` takes (its `body::vm`):
/// read strictly, a field it doesn't know is refused, and within vm-qemu's
/// limits. What needs the cluster, such as whether a volume or a network is
/// there, is the controller's to say.
pub(crate) fn check(body: &Value) -> Result<(), String> {
    let fields = object(body, "the description", &FIELDS)?;
    let whole = |field: &str| fields.get(field).and_then(Value::as_u64);
    let vcpus = whole("vcpus").ok_or("vcpus is not a whole number")?;
    if !(1..=MAX_VCPUS).contains(&vcpus) {
        return Err(format!("vcpus is not 1 to {MAX_VCPUS}"));
    }
    let mib = whole("memory_mib").ok_or("memory_mib is not a whole number")?;
    if !(MIN_MIB..=MAX_MIB).contains(&mib) || !mib.is_multiple_of(2) {
        return Err("memory_mib is not 128 to 1048576, a multiple of 2".to_owned());
    }
    let disks = fields
        .get("disks")
        .and_then(Value::as_array)
        .ok_or("disks is not a list")?;
    let cloud_init = match fields.get("cloud_init") {
        None => None,
        Some(c) => Some(object(c, "cloud_init", &CLOUD_INIT_FIELDS)?),
    };
    let seed = usize::from(cloud_init.is_some());
    if disks.is_empty() || disks.len().saturating_add(seed) > MAX_DISKS {
        return Err("not 1 to 8 disks, counting the cloud-init seed as one".to_owned());
    }
    let mut boots = 0_usize;
    let mut named = BTreeSet::new();
    for (i, disk) in disks.iter().enumerate() {
        let d = object(disk, &format!("disk {i}"), &DISK_FIELDS)?;
        let text = |field: &str| match d.get(field) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.as_str())),
            Some(_) => Err(format!("disk {i}'s {field} is not a string")),
        };
        let flag = |field: &str| match d.get(field) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(format!("disk {i}'s {field} is not true or false")),
        };
        if flag("boot")? {
            boots = boots.saturating_add(1);
        }
        flag("read_only")?;
        let (volume, name, image) = (text("volume")?, text("name")?, text("image")?);
        match (d.get("size_gib"), volume) {
            (Some(size), None) => {
                let ok = size.as_u64().is_some_and(|g| (1..=MAX_GIB).contains(&g));
                if !ok {
                    return Err(format!("disk {i}'s size_gib is not 1 to {MAX_GIB}"));
                }
            }
            (None, Some(_)) => {
                if image.is_some() || name.is_some() || d.contains_key("storage") {
                    return Err(format!(
                        "disk {i} names a volume, so it has no image, name or storage of its own"
                    ));
                }
            }
            _ => return Err(format!("disk {i} is not one of size_gib or volume")),
        }
        if let Some(n) = volume.or(name) {
            if !volume_name_ok(n) {
                return Err(format!(
                    "disk {i}'s volume or name is not a volume's name: 1 to {MAX_VOLUME_NAME} \
                     of a-z, 0-9 and '-'"
                ));
            }
            if !named.insert(n) {
                return Err(format!("the volume {n} is named twice"));
            }
        }
        if image.is_some_and(|i| !image_ok(i)) {
            return Err(format!("disk {i}'s image is not <namespace>/<id>"));
        }
        if let Some(storage) = d.get("storage") {
            let on: OnStorage = serde_json::from_value(storage.clone())
                .map_err(|e| format!("disk {i}'s storage does not read: {e}"))?;
            on.check().map_err(|e| format!("disk {i}: {e}"))?;
            if image.is_some() {
                return Err(format!(
                    "disk {i} is on a storage box, which has no image filled in yet"
                ));
            }
        }
        if text("serial")?.is_some_and(|s| !serial_ok(s)) {
            return Err(format!(
                "disk {i}'s serial is not 1 to 20 of A-Z, a-z, 0-9 and '-'"
            ));
        }
        if text("bus")?.is_some_and(|b| !matches!(b, "virtio" | "scsi" | "sata")) {
            return Err(format!("disk {i}'s bus is not virtio, scsi or sata"));
        }
    }
    if boots != 1 {
        return Err("not exactly one boot disk".to_owned());
    }
    if let Some(nics) = fields.get("nics") {
        let nics = nics.as_array().ok_or("nics is not a list")?;
        if nics.len() > MAX_NICS {
            return Err(format!("more than {MAX_NICS} cards"));
        }
        let mut fixed = BTreeSet::new();
        let mut macs = BTreeSet::new();
        for (i, nic) in nics.iter().enumerate() {
            let n = object(
                nic,
                &format!("card {i}"),
                &["network", "address", "mac", "security_groups", "firewall"],
            )?;
            let network = n
                .get("network")
                .and_then(Value::as_str)
                .filter(|n| valid_id(n))
                .ok_or_else(|| {
                    format!("card {i}'s network is not a name: 1 to 64 of a-z, 0-9 and '-'")
                })?;
            if let Some(mac) = n.get("mac").filter(|m| !m.is_null()) {
                let parsed = mac
                    .as_str()
                    .and_then(nl_vm_placement::body::parse_mac)
                    .ok_or_else(|| {
                        format!("card {i}'s mac is not a unicast non-zero aa:bb:cc:dd:ee:ff")
                    })?;
                if !macs.insert(parsed) {
                    return Err("two cards ask for one MAC".to_owned());
                }
            }
            if n.contains_key("security_groups") || n.contains_key("firewall") {
                let sgs: Vec<String> = match n.get("security_groups") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(v) => serde_json::from_value(v.clone())
                        .map_err(|e| format!("card {i}'s security_groups does not read: {e}"))?,
                };
                let rules: Vec<nl_vm_placement::body::FirewallRuleAsk> = match n.get("firewall") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(v) => serde_json::from_value(v.clone())
                        .map_err(|e| format!("card {i}'s firewall does not read: {e}"))?,
                };
                nl_vm_placement::body::check_nic_firewall_ask(&sgs, &rules)
                    .map_err(|e| format!("card {i}: {e}"))?;
            }
            // As serde reads an `Option<Ipv4Addr>`: null, or the address as
            // a string in its one spelling.
            let address = match n.get("address") {
                None | Some(Value::Null) => continue,
                Some(a) => a
                    .as_str()
                    .and_then(|a| a.parse::<Ipv4Addr>().ok())
                    .ok_or_else(|| format!("card {i}'s address is not an IPv4 address"))?,
            };
            if !fixed.insert((network, address)) {
                return Err(format!(
                    "two cards ask for {address} on {network}; an address is one card's"
                ));
            }
        }
    }
    if let Some(f) = fields.get("firmware").filter(|f| !f.is_null())
        && !f.as_str().is_some_and(|s| matches!(s, "uefi" | "bios"))
    {
        return Err("firmware is uefi or bios".to_owned());
    }
    if let Some(s) = fields.get("start").filter(|s| !s.is_null())
        && !s.is_boolean()
    {
        return Err("start is true or false".to_owned());
    }
    if fields.get("from").is_some_and(|f| !f.is_null())
        || fields.get("app").is_some_and(|a| !a.is_null())
    {
        nl_vm_placement::body::vm(&Value::Object(fields.clone())).map_err(|e| e.to_string())?;
    }
    if fields.get("undo").is_some() {
        nl_vm_placement::body::undo_meta(&Value::Object(fields.clone()))
            .map_err(|e| e.to_string())?;
    }
    if let Some(on) = fields.get("on") {
        let on = on.as_array().ok_or("on is not a list of labels")?;
        let ok = on.len() <= MAX_LABELS
            && on
                .iter()
                .all(|l| l.as_str().is_some_and(nl_vm_placement::body::label_ok));
        if !ok {
            return Err(format!(
                "on is more than {MAX_LABELS} labels, or one not a name: 1 to 64 of a-z, 0-9 \
                 and '-' (or key=value of those)"
            ));
        }
        let set: BTreeSet<String> = on
            .iter()
            .filter_map(|l| l.as_str().map(str::to_owned))
            .collect();
        if let Some(prefix) = nl_vm_placement::pick::exclusive_conflict(&set) {
            return Err(format!("on names conflicting {prefix} isolation labels"));
        }
    }
    // Null is none, as vm-placement reads it.
    if let Some(m) = fields.get("machine").filter(|m| !m.is_null())
        && !m.as_str().is_some_and(valid_id)
    {
        return Err("machine is not a name: 1 to 64 of a-z, 0-9 and '-'".to_owned());
    }
    if let Some(s) = fields.get("spread").filter(|s| !s.is_null())
        && !s.as_str().is_some_and(spread_ok)
    {
        return Err(format!(
            "spread is not 1 to {MAX_SPREAD} of a-z, 0-9 and '-'"
        ));
    }
    if let Some(p) = fields.get("priority").filter(|p| !p.is_null())
        && !p
            .as_str()
            .is_some_and(|s| matches!(s, "critical" | "high" | "normal" | "low"))
    {
        return Err("priority is critical, high, normal or low".to_owned());
    }
    if let Some(g) = fields.get("grace_s").filter(|g| !g.is_null()) {
        let ok = g
            .as_u64()
            .is_some_and(|n| n <= u64::from(nl_vm_placement::body::MAX_GRACE_S));
        if !ok {
            return Err(format!(
                "grace_s is a whole number of seconds from 0 to {}",
                nl_vm_placement::body::MAX_GRACE_S
            ));
        }
        if fields.get("machine").is_some_and(|m| !m.is_null()) {
            return Err(
                "a VM pinned to a machine does not fail over; drop grace_s or machine".to_owned(),
            );
        }
    }
    if let Some(c) = cloud_init {
        if !c.get("user").is_some_and(Value::is_string) {
            return Err("cloud_init.user is not a string".to_owned());
        }
        if let Some(keys) = c.get("ssh_keys") {
            let ok = keys
                .as_array()
                .is_some_and(|k| k.iter().all(Value::is_string));
            if !ok {
                return Err("cloud_init.ssh_keys is not a list of strings".to_owned());
            }
        }
        if let Some(host) = c.get("host_name")
            && !host.as_str().is_some_and(valid_id)
        {
            return Err(
                "cloud_init.host_name is not a name: 1 to 64 of a-z, 0-9 and '-'".to_owned(),
            );
        }
    }
    Ok(())
}

/// `value` as an object with no field but `known`.
fn object<'a>(
    value: &'a Value,
    what: &str,
    known: &[&str],
) -> Result<&'a Map<String, Value>, String> {
    let fields = value
        .as_object()
        .ok_or_else(|| format!("{what} is not an object"))?;
    if let Some(field) = fields.keys().find(|k| !known.contains(&k.as_str())) {
        return Err(format!(
            "{what} has {:?}, not a field vm-placement knows",
            escape(field.as_bytes())
        ));
    }
    Ok(fields)
}

/// What `fx vm describe` prints: the description, for people as JSON to edit
/// and give back with `-f`, and with `--json` beside where it was read.
pub(crate) fn described(name: &str, body: &Value, decision: u64, seen: u64, json: bool) -> String {
    // What came from the log is made safe to print, as everywhere in fx.
    let body = crate::render::escaped(body.clone());
    if json {
        let value = json!({"vm": name, "decision": decision, "if": seen, "body": body});
        return value.to_string() + "\n";
    }
    serde_json::to_string_pretty(&body).unwrap_or_default() + "\n"
}

mod firewall;
#[cfg(test)]
mod tests;

pub(crate) use firewall::{FirewallList, render_list as firewall_listed};
