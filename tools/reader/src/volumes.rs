//! Volumes, as `vm-placement` keeps them (docs/components/vm-placement.md,
//! "Outputs"): one `out` output per volume, keyed `volume/<name>`, on
//! `wl.vm-placement.out` in `system` (0019), and an empty one when the
//! volume is gone.
//!
//! A volume has a name, the person's, and an id, its file's. The record says
//! both, whose it is, its length, the decision that made it, the image it
//! was made from, the machine it is on once it is on one, the VM that has
//! it, and whether it is being deleted. A volume made by itself and not yet
//! used by a VM is on no machine and has no `desired` entry, so the record is
//! the only place it is.
//!
//! `vm-placement`'s view is `desired`, which its drivers read, and a spec
//! has one view, so `out` is not in the `views` cache: it is read from the
//! stream. [`Volumes`] folds it from the start, or from [`SCAN`] records
//! back, and folds on from where it stopped when asked again, as
//! [`crate::follow`] does at each look. [`one`] reads back from the end for
//! one volume's latest record.
//!
//! `vm-placement` keeps a VM's machine, its owner and what its machine
//! refuses on the same stream, keyed `vm/<name>`, so [`Volumes`] folds those
//! too ([`crate::vms::Placed`]) and nothing is read twice.
//!
//! fx's `/vol` and mission control read through here.

use std::collections::{BTreeMap, BTreeSet};

use felixd_core::{names, output};
use serde_json::{Map, Value};

use crate::path::{StreamRef, valid_id};
use crate::vms::Placed;
use crate::walk::{self, Log, ReadError, Rec};

/// The workload that keeps the records.
pub const WORKLOAD: &str = "vm-placement";

/// The output its records are written under.
pub const OUTPUT: &str = "out";

/// The namespace it runs in (0019).
pub const NAMESPACE: &str = crate::resources::SYSTEM;

/// The first part of a volume's output key.
pub const PREFIX: &str = "volume/";

/// The first part of a VM's output key.
pub const VM_PREFIX: &str = "vm/";

/// The plugin that holds volumes' files, whose claim keys, in `observed`,
/// on its event stream and among `vm-placement`'s `desired` outputs, are
/// `storage-local.volume.<id>`.
pub const PLUGIN: &str = "storage-local";

/// The workload that keeps the record of each volume of two copies.
pub const COPIES_WORKLOAD: &str = "volume-copies";

/// The plugin that holds the copies of a volume of two
/// (docs/components/storage-replicated.md).
pub const COPIES_PLUGIN: &str = "storage-replicated";

/// How many of the stream's latest records a read folds, or reads back over
/// for one volume. The stream holds every output `vm-placement` writes, so a
/// volume whose record was last written further back than this is not
/// found; the read says so.
pub const SCAN: u64 = 1 << 20;

/// Records read at a time.
const PAGE: u64 = 256;

/// The stream the records are on.
pub fn stream() -> String {
    names::output_stream(WORKLOAD)
}

/// A volume's output key.
pub fn key(name: &str) -> String {
    format!("{PREFIX}{name}")
}

/// The plugin that sees to the volumes on storage boxes (storage-box.md).
pub const BOXES: &str = "storage-box";

/// The claim key of the volume with id `id`, which `plugin` sees to.
pub fn file_key(plugin: &str, id: &str) -> String {
    format!("{plugin}.volume.{id}")
}

/// The stream `plugin`'s drivers on every machine write their events to, in
/// [`NAMESPACE`].
pub fn events(plugin: &str) -> String {
    crate::resources::events(plugin)
}

/// What `vm-placement` wants of the volume whose claim key is `key`, from its
/// view `desired` in `control`, its namespace. `None` while the volume is on no
/// machine, and once its file is deleted.
pub async fn wanted<C: Log>(
    control: &C,
    key: &str,
) -> Result<Option<crate::resources::Wanted>, ReadError> {
    crate::resources::wanted(control, WORKLOAD, key).await
}

/// The claim key of volume `id`'s record among [`COPIES_WORKLOAD`]'s
/// `desired` outputs. Its driver on machine `m` reports under this key, a dot
/// and `m`.
pub fn copies_key(id: &str) -> String {
    format!("{COPIES_PLUGIN}.volume.{id}")
}

/// The copies of a volume of two, as [`COPIES_WORKLOAD`]'s record says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Copies {
    /// The machine that writes: where the VM that has the volume is, or was
    /// last.
    pub holder: Option<String>,
    /// Each machine with a copy, and whether that copy holds every write that
    /// a VM was told is made.
    pub on: Vec<(String, bool)>,
}

/// Decodes the record in a `desired` output of [`COPIES_WORKLOAD`]:
/// `{"format": 1, "record": {"holder"?, "copies": {<copy>: <machine>},
/// "current": [<copy>], ..}, ..}`.
pub fn decode_copies(bytes: &[u8]) -> Result<Copies, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
    if value.get("format").and_then(Value::as_u64) != Some(1) {
        return Err("not format 1, the records of copies this build reads".to_owned());
    }
    let record = value.get("record").ok_or("no record")?;
    let current = record.get("current").and_then(Value::as_array);
    let current: BTreeSet<&str> = current
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let copies = record.get("copies").and_then(Value::as_object);
    let mut on: Vec<(String, bool)> = copies
        .ok_or("no copies")?
        .iter()
        .filter_map(|(copy, machine)| {
            let machine = machine.as_str()?;
            Some((machine.to_owned(), current.contains(copy.as_str())))
        })
        .collect();
    on.sort();
    let holder = record.get("holder").and_then(Value::as_str);
    Ok(Copies {
        holder: holder.map(str::to_owned),
        on,
    })
}

/// What [`COPIES_WORKLOAD`] keeps of volume `id`, from its view `desired` in
/// `control`. `None` before its first copy is made.
pub async fn copies<C: Log>(
    control: &C,
    id: &str,
) -> Result<Option<Result<Copies, String>>, ReadError> {
    let key = copies_key(id);
    let wanted = crate::resources::wanted(control, COPIES_WORKLOAD, &key).await?;
    Ok(wanted
        .filter(|wanted| !wanted.value.is_empty())
        .map(|wanted| decode_copies(&wanted.value)))
}

/// One volume, as `vm-placement`'s record, format 1, says:
/// `{"format": 1, "id", "length", "owner", "made", "image"? or "from"?,
/// "host"?, "vm"?, "deleting"?, "snapshots"?, "restoring"?, "refused"?,
/// "copies"?, "storage"?}` (`nl_vm_placement::VolumeOut::write`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    /// Its file's name, which no other volume ever has.
    pub id: String,
    /// In bytes.
    pub length: u64,
    /// The person it belongs to.
    pub owner: String,
    /// The offset of the decision that made it.
    pub made: u64,
    /// The library image it was made from.
    pub image: Option<String>,
    /// The machine it is on, once it is on one.
    pub host: Option<String>,
    /// The VM that has it.
    pub vm: Option<String>,
    /// Its delete is under way: it goes once its machine reports so.
    pub deleting: bool,
    /// What its machine refuses to do for it now, and why. It is tried again.
    pub refused: Option<String>,
    /// How many machines it is kept on: 1, or 2, whose copies are
    /// [`copies`]'s to say. It has no `host` then.
    pub copies: u64,
    /// Its snapshots, the oldest first (volume/snapshot@1).
    pub snapshots: Vec<Snapshot>,
    /// The snapshot it is being put back to (volume/rollback@1), until that
    /// is done.
    pub restoring: Option<String>,
    /// The snapshot it was made from, as `<volume>/<snapshot>`.
    pub from: Option<String>,
    /// The storage box it is on. `host` is then the machine that sees to it.
    pub storage: Option<String>,
}

impl Volume {
    /// The plugin that sees to it on its machine.
    pub fn plugin(&self) -> &'static str {
        match self.storage {
            Some(_) => BOXES,
            None => PLUGIN,
        }
    }

    /// Its claim key.
    pub fn file_key(&self) -> String {
        file_key(self.plugin(), &self.id)
    }
}

/// One of a volume's snapshots, as its record says:
/// `{"name", "length", "made", "state"?}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub name: String,
    /// The volume's length when it was taken, in bytes.
    pub length: u64,
    /// The offset of the decision that asked for it.
    pub made: u64,
    /// `taking` until its machine has taken it, `deleting` once its delete
    /// is asked for; `None` while it is just there.
    pub state: Option<String>,
}

/// Decodes a record. Fields this build does not know are passed over, so a
/// later `vm-placement` can add some.
pub fn decode(bytes: &[u8]) -> Result<Volume, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
    let Value::Object(map) = value else {
        return Err("not a JSON object".to_owned());
    };
    match map.get("format").and_then(Value::as_u64) {
        Some(1) => {}
        Some(other) => {
            return Err(format!(
                "format {other}, not 1, the volume records this build reads"
            ));
        }
        None => return Err("no format".to_owned()),
    }
    Ok(Volume {
        id: text(&map, "id")?,
        length: number(&map, "length")?,
        owner: text(&map, "owner")?,
        made: number(&map, "made")?,
        image: maybe_text(&map, "image")?,
        host: maybe_text(&map, "host")?,
        vm: maybe_text(&map, "vm")?,
        deleting: match map.get("deleting") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(deleting)) => *deleting,
            Some(_) => return Err("deleting is not true or false".to_owned()),
        },
        refused: maybe_text(&map, "refused")?,
        copies: match map.get("copies") {
            None | Some(Value::Null) => 1,
            Some(_) => number(&map, "copies")?,
        },
        snapshots: match map.get("snapshots") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(all)) => all.iter().map(snapshot).collect::<Result<_, _>>()?,
            Some(_) => return Err("snapshots is not a list".to_owned()),
        },
        restoring: maybe_text(&map, "restoring")?,
        from: maybe_text(&map, "from")?,
        storage: maybe_text(&map, "storage")?,
    })
}

fn snapshot(value: &Value) -> Result<Snapshot, String> {
    let Value::Object(map) = value else {
        return Err("a snapshot is not a JSON object".to_owned());
    };
    let said = |why: String| format!("a snapshot's {why}");
    Ok(Snapshot {
        name: text(map, "name").map_err(said)?,
        length: number(map, "length").map_err(said)?,
        made: number(map, "made").map_err(said)?,
        state: maybe_text(map, "state").map_err(said)?,
    })
}

pub(crate) fn text(map: &Map<String, Value>, field: &str) -> Result<String, String> {
    maybe_text(map, field)?.ok_or_else(|| format!("no {field}"))
}

pub(crate) fn maybe_text(map: &Map<String, Value>, field: &str) -> Result<Option<String>, String> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{field} is not a string")),
    }
}

pub(crate) fn number(map: &Map<String, Value>, field: &str) -> Result<u64, String> {
    map.get(field)
        .ok_or_else(|| format!("no {field}"))?
        .as_u64()
        .ok_or_else(|| format!("{field} is not a whole number"))
}

/// A volume's latest record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The record's offset on [`stream`].
    pub at: u64,
    /// What it says, or why it does not read.
    pub volume: Result<Volume, String>,
}

/// What one output record on [`stream`] says of a volume, or of whatever
/// else its key's prefix names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Said {
    /// Of the one named so, which is a path segment: its value, empty when
    /// it is gone.
    Named(String, Vec<u8>),
    /// Of one whose name is no path segment, by its key.
    Unnamed(Vec<u8>, bool),
}

/// The volume an output record speaks of, if it is a volume's record.
fn said(record: &Rec) -> Option<Said> {
    said_under(record, PREFIX)
}

/// What an `out` output record keyed `<prefix><name>` speaks of, if it is
/// one: a volume's under [`PREFIX`], a VM's under `vm/` ([`crate::placed`]).
pub(crate) fn said_under(record: &Rec, prefix: &str) -> Option<Said> {
    let output::Record::Output(_, addressed) = output::decode(&record.payload).ok()? else {
        return None;
    };
    if addressed.name != OUTPUT {
        return None;
    }
    let key = addressed.key?;
    let rest = key.strip_prefix(prefix.as_bytes())?;
    match std::str::from_utf8(rest) {
        Ok(name) if valid_id(name) => {
            Some(Said::Named(name.to_owned(), addressed.payload.to_vec()))
        }
        _ => Some(Said::Unnamed(key.to_vec(), addressed.payload.is_empty())),
    }
}

/// The VM an output record speaks of, if it is a VM's record: its name and
/// its value, empty when it is gone.
fn vm_said(record: &Rec) -> Option<(String, Vec<u8>)> {
    let output::Record::Output(_, addressed) = output::decode(&record.payload).ok()? else {
        return None;
    };
    if addressed.name != OUTPUT {
        return None;
    }
    let name = std::str::from_utf8(addressed.key?).ok()?;
    let name = name.strip_prefix(VM_PREFIX).filter(|n| valid_id(n))?;
    Some((name.to_owned(), addressed.payload.to_vec()))
}

/// The storage box an output record speaks of, if it is a `storage/<name>` record:
/// its name and its value, empty when it is removed.
fn storage_said(record: &Rec) -> Option<(String, Vec<u8>)> {
    let output::Record::Output(_, addressed) = output::decode(&record.payload).ok()? else {
        return None;
    };
    if addressed.name != OUTPUT {
        return None;
    }
    let name = std::str::from_utf8(addressed.key?).ok()?;
    let name = name.strip_prefix("storage/").filter(|n| valid_id(n))?;
    Some((name.to_owned(), addressed.payload.to_vec()))
}

/// Every volume a read found, and how much of the stream it read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Volumes {
    /// By name.
    pub volumes: BTreeMap<String, Found>,
    /// What the same records say of each VM, by name.
    pub vms: BTreeMap<String, crate::networks::Found<Placed>>,
    /// What the same stream says of each storage box (`storage/<name>`).
    pub boxes: BTreeMap<String, Value>,
    /// The keys of volumes whose names are no path segment, left out.
    unnamed: BTreeSet<Vec<u8>>,
    /// The offsets folded, `from..next`.
    pub from: u64,
    pub next: u64,
    /// Whether every record from the stream's first was folded, so no volume
    /// is missing. False when the read began [`SCAN`] records back, or Felix
    /// had trimmed records before it got to them.
    pub whole: bool,
    /// Whether the stream has been read once.
    begun: bool,
}

impl Volumes {
    /// Every decoded storage box folded from `wl.vm-placement.out`, by name.
    pub fn storage_boxes(&self) -> Vec<crate::storage::StorageBox> {
        self.boxes
            .iter()
            .filter_map(|(name, value)| crate::storage::decode_value(name, value).ok())
            .collect()
    }

    /// Every volume, folded from the stream's last [`SCAN`] records, read in
    /// `control`, `vm-placement`'s namespace.
    pub async fn read<C: Log>(control: &C) -> Result<Volumes, ReadError> {
        let stream = StreamRef::named(&stream());
        let tail = walk::known_tail(control, &stream).await?;
        let mut volumes = Volumes::default();
        volumes.fold_to(control, &stream, tail).await?;
        Ok(volumes)
    }

    /// Folds the records written since the last read. A stream that is
    /// shorter than what was folded was made again, and is folded anew. A
    /// stream Felix does not serve is asked for once, not again after a
    /// pause as [`Volumes::read`] does: the next look asks again.
    pub async fn more<C: Log>(&mut self, control: &C) -> Result<(), ReadError> {
        let stream = StreamRef::named(&stream());
        let tail = match control.tail(&stream).await {
            Ok(tail) => Some(tail),
            Err(ReadError::NoStream | ReadError::Unassigned) => None,
            Err(e) => return Err(e),
        };
        self.fold_to(control, &stream, tail).await
    }

    async fn fold_to<C: Log>(
        &mut self,
        control: &C,
        stream: &StreamRef,
        tail: Option<u64>,
    ) -> Result<(), ReadError> {
        let Some(tail) = tail else {
            // vm-placement has written nothing yet, or no broker serves its
            // stream for now: what was folded stays.
            if !self.begun {
                self.whole = true;
            }
            return Ok(());
        };
        if self.begun && tail < self.next {
            *self = Volumes::default();
        }
        if !self.begun {
            self.from = tail.saturating_sub(SCAN);
            self.next = self.from;
            self.whole = self.from == 0;
            self.begun = true;
        }
        while self.next < tail {
            let end = self.next.saturating_add(PAGE).min(tail);
            match walk::read(control, stream, self.next, end).await {
                Ok(records) => records.iter().for_each(|r| self.fold(r)),
                Err(ReadError::Trimmed { oldest }) if oldest > self.next => {
                    // What was before is gone, and a volume last written
                    // there with it.
                    if self.next == self.from {
                        self.from = oldest;
                    }
                    self.whole = false;
                    self.next = oldest;
                    continue;
                }
                Err(e) => return Err(e),
            }
            self.next = end;
        }
        Ok(())
    }

    fn fold(&mut self, record: &Rec) {
        match said(record) {
            Some(Said::Named(name, value)) if value.is_empty() => {
                self.volumes.remove(&name);
            }
            Some(Said::Named(name, value)) => {
                let found = Found {
                    at: record.offset,
                    volume: decode(&value),
                };
                self.volumes.insert(name, found);
            }
            Some(Said::Unnamed(key, true)) => {
                self.unnamed.remove(&key);
            }
            Some(Said::Unnamed(key, false)) => {
                self.unnamed.insert(key);
            }
            None => {
                self.fold_vm(record);
                self.fold_storage(record);
            }
        }
    }

    fn fold_vm(&mut self, record: &Rec) {
        let Some((name, value)) = vm_said(record) else {
            return;
        };
        if value.is_empty() {
            self.vms.remove(&name);
            return;
        }
        let found = crate::networks::Found {
            at: record.offset,
            value: crate::vms::placed(&value),
        };
        self.vms.insert(name, found);
    }

    fn fold_storage(&mut self, record: &Rec) {
        let Some((name, value)) = storage_said(record) else {
            return;
        };
        match serde_json::from_slice::<Value>(&value) {
            Ok(parsed) if parsed.get("format") == Some(&1.into()) => {
                self.boxes.insert(name, parsed);
            }
            _ => {
                self.boxes.remove(&name);
            }
        }
    }

    /// How many volumes were left out because their names are no path
    /// segment. `vm-placement` takes no such name.
    pub fn unnamed(&self) -> usize {
        self.unnamed.len()
    }
}

/// What reading back for one volume found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum One {
    /// Its latest record, boxed: a volume's record is large beside the rest.
    There(Box<Found>),
    /// Its latest record, at this offset, says it is gone.
    Gone { at: u64 },
    /// No record of it from the stream's first: never made.
    Never,
    /// No record of it from this offset on, and none before is read: fx
    /// read back [`SCAN`] records, or Felix had trimmed the rest.
    Unread { from: u64 },
}

/// Volume `name`'s latest record, read back from the end of the stream in
/// `control`, `vm-placement`'s namespace.
pub async fn one<C: Log>(control: &C, name: &str) -> Result<One, ReadError> {
    Ok(match back_for(control, PREFIX, name).await? {
        Back::There { at, value } => One::There(Box::new(Found {
            at,
            volume: decode(&value),
        })),
        Back::Gone { at } => One::Gone { at },
        Back::Never => One::Never,
        Back::Unread { from } => One::Unread { from },
    })
}

/// What reading back for one `out` record found, its value as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Back {
    There { at: u64, value: Vec<u8> },
    Gone { at: u64 },
    Never,
    Unread { from: u64 },
}

/// The latest `out` record keyed `<prefix><name>` on [`stream`], read back
/// from its end, [`SCAN`] records at most.
pub(crate) async fn back_for<C: Log>(
    control: &C,
    prefix: &str,
    name: &str,
) -> Result<Back, ReadError> {
    let stream = StreamRef::named(&stream());
    let Some(tail) = walk::known_tail(control, &stream).await? else {
        return Ok(Back::Never);
    };
    let floor = tail.saturating_sub(SCAN);
    let mut hi = tail;
    while hi > floor {
        let lo = hi.saturating_sub(PAGE).max(floor);
        let records = match walk::read(control, &stream, lo, hi).await {
            Ok(records) => records,
            Err(ReadError::Trimmed { oldest }) if oldest > lo => {
                if oldest >= hi {
                    return Ok(Back::Unread { from: oldest });
                }
                let records = walk::read(control, &stream, oldest, hi).await?;
                if let Some(found) = latest(&records, prefix, name) {
                    return Ok(found);
                }
                return Ok(Back::Unread { from: oldest });
            }
            Err(e) => return Err(e),
        };
        if let Some(found) = latest(&records, prefix, name) {
            return Ok(found);
        }
        hi = lo;
    }
    if floor > 0 {
        return Ok(Back::Unread { from: floor });
    }
    Ok(Back::Never)
}

/// The newest of `records` keyed `<prefix><name>`.
fn latest(records: &[Rec], prefix: &str, name: &str) -> Option<Back> {
    records
        .iter()
        .rev()
        .find_map(|record| match said_under(record, prefix) {
            Some(Said::Named(n, value)) if n == name => Some(if value.is_empty() {
                Back::Gone { at: record.offset }
            } else {
                Back::There {
                    at: record.offset,
                    value,
                }
            }),
            _ => None,
        })
}

#[cfg(test)]
mod tests;
