//! A VM's description from what a person gives, and whether `vm-placement`
//! takes it (vm-placement.md): the body of `ninelives:vm/create@1` and
//! `vm/reconfigure@1`. `fx vm create` and mission control's form both make it
//! here, so the same is sent for the same input, and a mistake is said before
//! it reaches the cluster.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use ninelives_reader::path::valid_id;
use serde_json::{Map, Value, json};

use crate::given::{self, MAX_GIB, MAX_VOLUME_NAME, escape, image_ok, serial_ok, volume_name_ok};

/// Most vCPUs, as vm-qemu takes them.
const MAX_VCPUS: u64 = 64;
/// Least and most memory, in MiB, as vm-qemu takes it.
const MIN_MIB: u64 = 128;
const MAX_MIB: u64 = 1 << 20;
/// Most disks, counting cloud-init's seed as one, and most cards.
const MAX_DISKS: usize = 8;
const MAX_NICS: usize = 4;
/// Most labels a VM may ask its machine for.
const MAX_LABELS: usize = 16;

/// The fields of a description, and of one of its disks.
const FIELDS: [&str; 6] = ["vcpus", "memory_mib", "disks", "nics", "cloud_init", "on"];
const DISK_FIELDS: [&str; 7] = [
    "size_gib",
    "volume",
    "name",
    "image",
    "serial",
    "boot",
    "read_only",
];
const CLOUD_INIT_FIELDS: [&str; 3] = ["user", "ssh_keys", "host_name"];

/// What `fx vm create` takes as flags, in their own form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    pub vcpus: Option<String>,
    pub memory: Option<String>,
    /// Fills the boot disk.
    pub image: Option<String>,
    /// The user cloud-init makes.
    pub user: Option<String>,
    pub host_name: Option<String>,
    /// As [`disk`] reads each.
    pub disks: Vec<String>,
    /// As [`nic`] reads each.
    pub networks: Vec<String>,
    pub labels: Vec<String>,
    /// What each stands for is the caller's: `fx` is given files.
    pub ssh_keys: Vec<String>,
}

/// A description from flags: the disks in the order given, the boot disk
/// the one that says `boot`, or else the first, and `--image` on it.
/// `keys` gives the public keys behind one of `flags.ssh_keys`.
pub fn described(
    name: &str,
    flags: &Flags,
    keys: impl Fn(&str) -> Result<Vec<String>, String>,
) -> Result<Value, String> {
    let vcpus = vcpus(
        "--vcpus",
        flags
            .vcpus
            .as_deref()
            .ok_or("give its vCPUs with --vcpus <n>, or the VM whole with -f <file>")?,
    )?;
    let memory = memory(
        "--memory",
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
        given::image("--image", image)?;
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
            .map(|n| nic("--network", n))
            .collect::<Result<Vec<_>, _>>()?;
        body.insert("nics".to_owned(), Value::Array(nics));
    }
    if !flags.labels.is_empty() {
        body.insert("on".to_owned(), json!(flags.labels));
    }
    match &flags.user {
        Some(user) => {
            let mut all = Vec::new();
            for given in &flags.ssh_keys {
                all.extend(keys(given)?);
            }
            let mut cloud_init = Map::new();
            cloud_init.insert("user".to_owned(), user.as_str().into());
            if !all.is_empty() {
                cloud_init.insert("ssh_keys".to_owned(), json!(all));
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

/// One `--network`: `<network>`, or `<network>=<address>` for a card that
/// asks for that address on it (volumes-and-networks.md, "Networks").
/// `what` is what the text was given as, for messages.
pub fn nic(what: &str, text: &str) -> Result<Value, String> {
    let (network, address) = match text.split_once('=') {
        Some((network, address)) => (network, Some(address)),
        None => (text, None),
    };
    if !valid_id(network) {
        return Err(format!(
            "{what} {}: {} is not a network's name: 1 to 64 of a-z, 0-9 and '-'",
            escape(text.as_bytes()),
            escape(network.as_bytes())
        ));
    }
    let mut card = Map::new();
    card.insert("network".to_owned(), network.into());
    if let Some(address) = address {
        let address = address.parse::<Ipv4Addr>().map_err(|_| {
            format!(
                "{what} {}: the address is an IPv4 address, such as office=10.20.0.40",
                escape(text.as_bytes())
            )
        })?;
        card.insert("address".to_owned(), address.to_string().into());
    }
    Ok(Value::Object(card))
}

/// One `--disk`: `new:<size>` or a volume's name, then `,`-separated
/// `image=`, `name=` (new ones only), `serial=`, `boot` and `ro`.
pub fn disk(text: &str) -> Result<Value, String> {
    let mut parts = text.split(',');
    let first = parts.next().unwrap_or("");
    let mut disk = Map::new();
    let new = match first.strip_prefix("new:") {
        Some(size) => {
            disk.insert("size_gib".to_owned(), new_disk(size)?.into());
            true
        }
        None => {
            disk.insert("volume".to_owned(), named_disk(first)?.into());
            false
        }
    };
    for part in parts {
        let (key, value) = match part.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            None => (part, None),
        };
        let field = match (key, value) {
            ("image", Some(_)) if new => "image",
            ("name", Some(_)) if new => "name",
            ("serial", Some(_)) => "serial",
            ("boot", None) => "boot",
            ("ro", None) => "read_only",
            _ => {
                return Err(format!(
                    "--disk {}: {} is not one of image=, name= (for a new disk), serial=, boot \
                     or ro",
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
            return Err(format!(
                "--disk {}: {key} given twice",
                escape(text.as_bytes())
            ));
        }
    }
    Ok(Value::Object(disk))
}

/// `what` is what the text was given as, for messages.
pub fn vcpus(what: &str, text: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .ok()
        .filter(|n| (1..=MAX_VCPUS).contains(n) && n.to_string() == text)
        .ok_or_else(|| format!("{what} is 1 to {MAX_VCPUS}"))
}

/// `2048`, `2048M`, `2048MiB`, `2G` or `2GiB`, in MiB: 128 to 1048576, a
/// multiple of 2.
pub fn memory(what: &str, text: &str) -> Result<u64, String> {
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
                "{what} {} is not 128MiB to 1024GiB, a whole number of MiB that is even, such \
                 as 2GiB",
                escape(text.as_bytes())
            )
        })
}

/// The size of a `new:<size>`.
fn new_disk(text: &str) -> Result<u32, String> {
    given::whole_gib(text).ok_or_else(|| {
        format!(
            "--disk new:{} is not 1 to {MAX_GIB} GiB, such as new:20GiB",
            escape(text.as_bytes())
        )
    })
}

fn named_disk(name: &str) -> Result<String, String> {
    match volume_name_ok(name) {
        true => Ok(name.to_owned()),
        false => Err(format!(
            "--disk {}: not new:<size> or a volume's name, 1 to {MAX_VOLUME_NAME} of a-z, 0-9 \
             and '-'",
            escape(name.as_bytes())
        )),
    }
}

/// A host name that cloud-init is told.
pub fn host_name(what: &str, text: &str) -> Result<(), String> {
    match valid_id(text) {
        true => Ok(()),
        false => Err(format!("{what} is not a name: 1 to 64 of a-z, 0-9 and '-'")),
    }
}

/// Whether a VM takes this many disks beside its cloud-init seed, if it has one.
pub(crate) fn disks_fit(disks: usize, cloud_init: bool) -> Result<(), String> {
    match disks.saturating_add(usize::from(cloud_init)) > MAX_DISKS || disks == 0 {
        true => Err("not 1 to 8 disks, counting the cloud-init seed as one".to_owned()),
        false => Ok(()),
    }
}

/// Whether `body` is a description `vm-placement` takes (its `body::vm`):
/// read strictly, a field it doesn't know is refused, and within vm-qemu's
/// limits. What needs the cluster, such as whether a volume or a network is
/// there, is the controller's to say.
pub fn check(body: &Value) -> Result<(), String> {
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
    disks_fit(disks.len(), cloud_init.is_some())?;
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
                let ok = size
                    .as_u64()
                    .is_some_and(|g| (1..=u64::from(MAX_GIB)).contains(&g));
                if !ok {
                    return Err(format!("disk {i}'s size_gib is not 1 to {MAX_GIB}"));
                }
            }
            (None, Some(_)) => {
                if image.is_some() || name.is_some() {
                    return Err(format!(
                        "disk {i} names a volume, so it has no image or name of its own"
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
        if text("serial")?.is_some_and(|s| !serial_ok(s)) {
            return Err(format!(
                "disk {i}'s serial is not 1 to 20 of A-Z, a-z, 0-9 and '-'"
            ));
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
        for (i, nic) in nics.iter().enumerate() {
            let n = object(nic, &format!("card {i}"), &["network", "address"])?;
            let network = n
                .get("network")
                .and_then(Value::as_str)
                .filter(|n| valid_id(n))
                .ok_or_else(|| {
                    format!("card {i}'s network is not a name: 1 to 64 of a-z, 0-9 and '-'")
                })?;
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
    if let Some(on) = fields.get("on") {
        let on = on.as_array().ok_or("on is not a list of labels")?;
        let ok = on.len() <= MAX_LABELS && on.iter().all(|l| l.as_str().is_some_and(valid_id));
        if !ok {
            return Err(format!(
                "on is more than {MAX_LABELS} labels, or one not a name: 1 to 64 of a-z, 0-9 \
                 and '-'"
            ));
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
        if let Some(host) = c.get("host_name") {
            host_name("cloud_init.host_name", host.as_str().unwrap_or(""))?;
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

#[cfg(test)]
mod tests;
