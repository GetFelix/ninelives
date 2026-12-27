//! A VM's description, as admission last granted it, and the volumes its
//! disks are (volumes-and-networks.md, "Attaching").
//!
//! What a VM has is in its description, whole: the body of the latest
//! granted `ninelives:vm/create@1` or `vm/reconfigure@1` about it. Attaching
//! and detaching send that body again, changed, as a `reconfigure` with `if`
//! set to the latest granted request about the VM, so admission refuses it
//! as `changed_since` when someone changed the VM in between. Admission and
//! `vm-placement` run in `system` (0019), so both are read there.
//!
//! A reconfigure names every disk the VM keeps by its volume. A disk the
//! description makes new has the name `vm-placement` gave it, which is in
//! its record of the volume: the volume whose id is `v<hex>-d<i>`, from the
//! offset of the decision and the disk's place in the list
//! (vm-placement.md, "Outputs").
//!
//! felixd-core at the release this crate pins knows no `granted` decision,
//! so decisions are read as JSON, as [`crate::apps`] reads them.

use std::collections::BTreeSet;

use felixd_core::{names, output};
use serde_json::{Map, Value};

use crate::path::StreamRef;
use crate::volumes::{self, Volumes};
use crate::walk::{self, Log, ReadError, Rec};

/// The types that set a VM's description.
pub const CREATE: &str = "ninelives:vm/create@1";
pub const RECONFIGURE: &str = "ninelives:vm/reconfigure@1";
/// The type that deletes it.
pub const DELETE: &str = "ninelives:vm/delete@1";

/// The output `vm-placement` answers each decision under, by its offset.
const ANSWERS: &str = "answers";

/// How many of admission's latest records a look reads back over. A VM last
/// changed further back is not found; the look says so.
pub const SCAN: u64 = 65_536;

/// Records read at a time.
const PAGE: u64 = 256;

/// Where a VM is, as `vm-placement`'s record of it, format 1, says:
/// `{"format": 1, "host", "owner", "made", "refused"?}` (vm-placement.md,
/// "Outputs"). [`Volumes`] folds these with the volumes' records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placed {
    /// The machine it is on. It is placed when it is made, and stays there.
    pub host: String,
    /// Who asked for it.
    pub owner: String,
    /// The offset of the decision that made it.
    pub made: u64,
    /// What its machine refuses to do for it now, and why. It is tried again.
    pub refused: Option<String>,
}

/// Decodes a VM's record. Fields this build does not know are passed over.
pub fn placed(bytes: &[u8]) -> Result<Placed, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
    let Value::Object(map) = value else {
        return Err("not a JSON object".to_owned());
    };
    match map.get("format").and_then(Value::as_u64) {
        Some(1) => {}
        Some(other) => {
            return Err(format!(
                "format {other}, not 1, the VM records this build reads"
            ));
        }
        None => return Err("no format".to_owned()),
    }
    Ok(Placed {
        host: volumes::text(&map, "host")?,
        owner: volumes::text(&map, "owner")?,
        made: volumes::number(&map, "made")?,
        refused: volumes::maybe_text(&map, "refused")?,
    })
}

/// What `vm-placement` wants of a VM: its entry in the view `desired`, as
/// [`crate::resources::Resource::desired`] holds it (`wire::vm_desired` of
/// plugins/vm-driver reads the same). It is written once the VM's volumes are
/// there, and again when a change of them is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub on: bool,
    pub vcpus: u64,
    pub memory_mib: u64,
    pub disks: Vec<WantedDisk>,
    /// The MAC of each network card.
    pub cards: Vec<String>,
}

/// A disk of [`Wanted`], by its volume's id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WantedDisk {
    pub id: String,
    pub serial: Option<String>,
    pub boot: bool,
    pub read_only: bool,
}

/// Decodes a VM's desired entry. What is not read here, such as the
/// cloud-init a person gave, is passed over.
pub fn wanted(bytes: &[u8]) -> Result<Wanted, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
    if value.get("format").and_then(Value::as_u64) != Some(1) {
        return Err("not format 1, the VM entries this build reads".to_owned());
    }
    let on = match value.get("power").and_then(Value::as_str) {
        Some("on") => true,
        Some("off") => false,
        _ => return Err("power is neither on nor off".to_owned()),
    };
    let spec = value
        .get("spec")
        .and_then(Value::as_object)
        .ok_or("no spec")?;
    let list = |field: &str| spec.get(field).and_then(Value::as_array);
    let flag = |of: &Value, field: &str| of.get(field).and_then(Value::as_bool) == Some(true);
    let disk = |disk: &Value| {
        let text = |field: &str| disk.get(field).and_then(Value::as_str).map(str::to_owned);
        Ok(WantedDisk {
            id: text("volume").ok_or("a disk has no volume")?,
            serial: text("serial"),
            boot: flag(disk, "boot"),
            read_only: flag(disk, "read_only"),
        })
    };
    let disks: Result<_, String> = list("disks")
        .ok_or("no list of disks")?
        .iter()
        .map(disk)
        .collect();
    let mac = |nic: &Value| nic.get("mac").and_then(Value::as_str).map(str::to_owned);
    Ok(Wanted {
        on,
        vcpus: volumes::number(spec, "vcpus")?,
        memory_mib: volumes::number(spec, "memory_mib")?,
        disks: disks?,
        cards: list("nics").into_iter().flatten().filter_map(mac).collect(),
    })
}

/// The first part of the key of a VM's firewall rules, in the view that its
/// entry is in.
pub const RULES: &str = "vm-rules.vm.";

/// Who may begin a connection to a VM by one of its cards (0023).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardRules {
    pub mac: String,
    /// `None` is everybody that its network lets in, and none at all nobody.
    pub allow: Option<Vec<String>>,
}

/// Decodes a VM's firewall rules, as `vm-placement` writes them for its
/// machine: `{"format": 1, "nics": [{"mac", "vlan", "allow"?}]}`.
pub fn rules(bytes: &[u8]) -> Result<Vec<CardRules>, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
    if value.get("format").and_then(Value::as_u64) != Some(1) {
        return Err("not format 1, the firewall rules this build reads".to_owned());
    }
    let card = |nic: &Value| {
        let text = |v: &Value| v.as_str().map(str::to_owned);
        let allow = match nic.get("allow") {
            None => None,
            Some(rules) => {
                let rules = rules.as_array().ok_or("allow is not a list")?;
                let rules: Option<_> = rules.iter().map(text).collect();
                Some(rules.ok_or("a rule is not a string")?)
            }
        };
        Ok(CardRules {
            mac: nic.get("mac").and_then(text).ok_or("a card has no MAC")?,
            allow,
        })
    };
    let nics = value.get("nics").and_then(Value::as_array);
    nics.ok_or("no list of cards")?.iter().map(card).collect()
}

/// A VM's description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Described {
    /// The body of the create or reconfigure, whole.
    pub body: Value,
    /// That decision's offset on `wl.admission.out`.
    pub decision: u64,
    /// The `request` of the latest granted decision about the VM, of any
    /// type: what a change of it names as `if`.
    pub seen: u64,
}

/// What a look for a VM's description found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    There(Described),
    /// Its latest granted decision deletes it, at this offset.
    Deleted {
        decision: u64,
    },
    /// No granted decision about it that `vm-placement` didn't refuse, from
    /// the stream's first record.
    Never,
    /// None from this offset on, and nothing before is read: the look read
    /// back [`SCAN`] records, or Felix had trimmed the rest.
    Unread {
        from: u64,
    },
}

/// A granted decision about a VM, read.
struct Granted {
    kind: String,
    request: u64,
    body: Value,
}

/// The granted decision about `key` of `resource` (`vm` for
/// `ninelives:vm/*`) that `record` holds, if it holds one.
fn granted(record: &Rec, resource: &str, key: &str) -> Option<Granted> {
    let output::Record::Output(_, addressed) = output::decode(&record.payload).ok()? else {
        return None;
    };
    if addressed.name != "out" {
        return None;
    }
    let value: Value = serde_json::from_slice(addressed.payload).ok()?;
    if value.get("format")?.as_u64()? != 1 || value.get("outcome")?.as_str()? != "granted" {
        return None;
    }
    let kind = value.get("type")?.as_str()?;
    let of = kind.strip_prefix("ninelives:")?.split_once('/')?.0;
    if of != resource || value.get("key")?.as_str()? != key {
        return None;
    }
    Some(Granted {
        kind: kind.to_owned(),
        request: value.get("request")?.as_u64()?,
        body: value.get("body").cloned().unwrap_or(Value::Null),
    })
}

/// What a look back over admission's decisions came to.
enum Scanned<T> {
    Hit(T),
    Never,
    Unread { from: u64 },
}

/// Reads admission's decisions in `control` back from the end, and gives
/// each granted one about `key` of `resource`, with its offset, to `hit`,
/// latest first, until `hit` has an answer.
async fn scan<C: Log, T>(
    control: &C,
    resource: &str,
    key: &str,
    mut hit: impl FnMut(Granted, u64) -> Option<T>,
) -> Result<Scanned<T>, ReadError> {
    let stream = StreamRef::named(&names::output_stream(names::ADMISSION));
    let Some(tail) = walk::known_tail(control, &stream).await? else {
        return Ok(Scanned::Never);
    };
    let floor = tail.saturating_sub(SCAN);
    let mut hi = tail;
    while hi > floor {
        let lo = hi.saturating_sub(PAGE).max(floor);
        let (records, trimmed) = match walk::read(control, &stream, lo, hi).await {
            Ok(records) => (records, None),
            Err(ReadError::Trimmed { oldest }) if oldest >= hi => {
                return Ok(Scanned::Unread { from: oldest });
            }
            Err(ReadError::Trimmed { oldest }) if oldest > lo => {
                let records = walk::read(control, &stream, oldest, hi).await?;
                (records, Some(oldest))
            }
            Err(e) => return Err(e),
        };
        for record in records.iter().rev() {
            let Some(granted) = granted(record, resource, key) else {
                continue;
            };
            if let Some(found) = hit(granted, record.offset) {
                return Ok(Scanned::Hit(found));
            }
        }
        if let Some(oldest) = trimmed {
            return Ok(Scanned::Unread { from: oldest });
        }
        hi = lo;
    }
    if floor > 0 {
        return Ok(Scanned::Unread { from: floor });
    }
    Ok(Scanned::Never)
}

/// Whether `vm-placement` refused the granted decision at `decision`: what
/// the latest answer to it says, on `wl.vm-placement.out` in `control`, read
/// back over at most [`SCAN`] records. `false` when no answer to it is
/// there, as one not carried out yet.
async fn refused<C: Log>(control: &C, decision: u64) -> Result<bool, ReadError> {
    let stream = StreamRef::named(&volumes::stream());
    let Some(tail) = walk::known_tail(control, &stream).await? else {
        return Ok(false);
    };
    let key = decision.to_string();
    let floor = tail.saturating_sub(SCAN);
    let mut hi = tail;
    while hi > floor {
        let mut lo = hi.saturating_sub(PAGE).max(floor);
        let records = match walk::read(control, &stream, lo, hi).await {
            Err(ReadError::Trimmed { oldest }) if oldest >= hi => return Ok(false),
            Err(ReadError::Trimmed { oldest }) if oldest > lo => {
                lo = oldest;
                walk::read(control, &stream, lo, hi).await?
            }
            read => read?,
        };
        let trimmed = lo > hi.saturating_sub(PAGE).max(floor);
        for record in records.iter().rev() {
            let Ok(output::Record::Output(_, said)) = output::decode(&record.payload) else {
                continue;
            };
            if said.name == ANSWERS && said.key == Some(key.as_bytes()) {
                let answer: Option<Value> = serde_json::from_slice(said.payload).ok();
                return Ok(answer
                    .is_some_and(|a| a.get("outcome").and_then(Value::as_str) == Some("refused")));
            }
        }
        if trimmed {
            return Ok(false);
        }
        hi = lo;
    }
    Ok(false)
}

/// VM `vm`'s description, read back from the end of admission's decisions in
/// `control`, the namespace admission and `vm-placement` run in. One that
/// `vm-placement` refused, as a reconfigure that names a volume it hasn't
/// got, changed nothing and is passed over.
pub async fn described<C: Log>(control: &C, vm: &str) -> Result<Found, ReadError> {
    let mut passed = BTreeSet::new();
    loop {
        let mut seen = None;
        let scanned = scan(control, "vm", vm, |granted, offset| {
            let seen = *seen.get_or_insert(granted.request);
            if passed.contains(&offset) {
                return None;
            }
            match granted.kind.as_str() {
                CREATE | RECONFIGURE => Some(Found::There(Described {
                    body: granted.body,
                    decision: offset,
                    seen,
                })),
                // What is granted about the name after a delete is refused
                // by vm-placement, as there is no VM.
                DELETE => Some(Found::Deleted { decision: offset }),
                _ => None,
            }
        })
        .await?;
        let found = match scanned {
            Scanned::Hit(found) => found,
            Scanned::Never => return Ok(Found::Never),
            Scanned::Unread { from } => return Ok(Found::Unread { from }),
        };
        let decision = match &found {
            Found::There(Described { decision, .. }) | Found::Deleted { decision } => *decision,
            Found::Never | Found::Unread { .. } => return Ok(found),
        };
        if !refused(control, decision).await? {
            return Ok(found);
        }
        passed.insert(decision);
    }
}

/// The `request` of the latest granted decision about `key` of `resource`,
/// such as `network`: what a change of it names as `if`. `None` when there
/// is none in admission's last [`SCAN`] records.
pub async fn seen<C: Log>(
    control: &C,
    resource: &str,
    key: &str,
) -> Result<Option<u64>, ReadError> {
    let scanned = scan(control, resource, key, |granted, _| Some(granted.request)).await?;
    Ok(match scanned {
        Scanned::Hit(request) => Some(request),
        Scanned::Never | Scanned::Unread { .. } => None,
    })
}

/// One of a VM's disks, by its volume, as a reconfigure names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    pub volume: String,
    pub serial: Option<String>,
    /// As it was asked for: a guest without virtio's driver boots from no
    /// other than its own.
    pub bus: Option<String>,
    pub boot: bool,
    pub read_only: bool,
}

impl Disk {
    /// The disk as a request's body has it: what is not asked for is left out.
    pub fn json(&self) -> Value {
        let mut fields = Map::new();
        fields.insert("volume".to_owned(), self.volume.as_str().into());
        if let Some(serial) = &self.serial {
            fields.insert("serial".to_owned(), serial.as_str().into());
        }
        if let Some(bus) = &self.bus {
            fields.insert("bus".to_owned(), bus.as_str().into());
        }
        if self.boot {
            fields.insert("boot".to_owned(), true.into());
        }
        if self.read_only {
            fields.insert("read_only".to_owned(), true.into());
        }
        Value::Object(fields)
    }
}

/// The disks of `described`, each by its volume: the one it names, or the
/// one `vm-placement` made for it, found in `volumes`. Says which disk has no
/// volume yet, as one whose VM found no room.
pub fn disks(described: &Described, volumes: &Volumes) -> Result<Vec<Disk>, String> {
    let list = described
        .body
        .get("disks")
        .and_then(Value::as_array)
        .ok_or("the description has no list of disks")?;
    let flag = |disk: &Value, field: &str| disk.get(field).and_then(Value::as_bool) == Some(true);
    let mut disks = Vec::with_capacity(list.len());
    for (i, disk) in list.iter().enumerate() {
        let volume = match disk.get("volume").and_then(Value::as_str) {
            Some(volume) => volume.to_owned(),
            None => {
                let id = format!("v{:x}-d{i}", described.decision);
                let made = volumes.volumes.iter().find(|(_, found)| {
                    found
                        .volume
                        .as_ref()
                        .is_ok_and(|v| v.id == id && !v.deleting)
                });
                match made {
                    Some((name, _)) => name.clone(),
                    None => {
                        return Err(format!(
                            "disk {i} of the description at wl.admission.out:{} has no volume \
                             (id {id}) in vm-placement's records: it was not made, or it is \
                             further back than they were read",
                            described.decision
                        ));
                    }
                }
            }
        };
        let text = |field: &str| disk.get(field).and_then(Value::as_str).map(str::to_owned);
        disks.push(Disk {
            volume,
            serial: text("serial"),
            bus: text("bus"),
            boot: flag(disk, "boot"),
            read_only: flag(disk, "read_only"),
        });
    }
    Ok(disks)
}

#[cfg(test)]
mod tests;
