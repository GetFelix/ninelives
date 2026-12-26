//! Where VMs were placed, as `vm-placement` keeps them (docs/components/
//! vm-placement.md, "Outputs"): one `out` output per VM, keyed `vm/<name>`,
//! on `wl.vm-placement.out` in `system` (0019), and an empty one when the VM
//! is deleted.
//!
//! The record says the machine the VM is on, whose it is, the decision that
//! made it, and what its machine refuses to do for it now
//! ("What a machine refuses"). A VM is on a machine from the moment it is
//! placed, but its `desired` entry, which vm-qemu's driver reads and fx's
//! `/vm` lists, is written only once its disks are there: a VM whose disk
//! its machine refuses has this record and no entry, and the record is the
//! only place that says why.
//!
//! [`Placed::read`] folds the stream's last [`SCAN`] records, as
//! [`crate::volumes::Volumes::read`] does for volumes, and [`one`] reads
//! back from the end for one VM.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::path::StreamRef;
use crate::volumes::{self, Back, SCAN, Said, said_under};
use crate::walk::{self, Log, ReadError};

/// The first part of a VM's output key.
pub const PREFIX: &str = "vm/";

/// Records read at a time.
const PAGE: u64 = 256;

/// A VM's output key.
pub fn key(name: &str) -> String {
    format!("{PREFIX}{name}")
}

/// One VM, as `vm-placement`'s record, format 1, says:
/// `{"format": 1, "host", "owner", "made", "refused"?}`
/// (`nl_vm_placement::Whereabouts::write`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vm {
    /// The machine it is on.
    pub host: String,
    /// The person it belongs to.
    pub owner: String,
    /// The offset of the decision that made it.
    pub made: u64,
    /// What its machine refuses to do for it now, and why: that a disk of it
    /// isn't there, or why vm-qemu doesn't start it. It is tried again.
    pub refused: Option<String>,
}

/// Decodes a record. Fields this build does not know are passed over.
pub fn decode(bytes: &[u8]) -> Result<Vm, String> {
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
    let text = |field: &str| match map.get(field) {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(format!("{field} is not a string")),
        None => Err(format!("no {field}")),
    };
    Ok(Vm {
        host: text("host")?,
        owner: text("owner")?,
        made: map
            .get("made")
            .ok_or("no made")?
            .as_u64()
            .ok_or("made is not a whole number")?,
        refused: maybe_text(&map, "refused")?,
    })
}

fn maybe_text(map: &Map<String, Value>, field: &str) -> Result<Option<String>, String> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{field} is not a string")),
    }
}

/// A VM's latest record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The record's offset on [`volumes::stream`].
    pub at: u64,
    /// What it says, or why it does not read.
    pub vm: Result<Vm, String>,
}

/// Every VM a read found, and how much of the stream it read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Placed {
    /// By name. VMs whose names are no path segment are left out:
    /// `vm-placement` takes no such name.
    pub vms: BTreeMap<String, Found>,
    /// The offsets folded, `from..next`.
    pub from: u64,
    pub next: u64,
    /// Whether every record from the stream's first was folded, so no VM is
    /// missing.
    pub whole: bool,
}

impl Placed {
    /// Every VM, folded from the stream's last [`SCAN`] records, read in
    /// `control`, `vm-placement`'s namespace. No stream is no VMs.
    pub async fn read<C: Log>(control: &C) -> Result<Placed, ReadError> {
        let stream = StreamRef::named(&volumes::stream());
        let Some(tail) = walk::known_tail(control, &stream).await? else {
            return Ok(Placed {
                whole: true,
                ..Placed::default()
            });
        };
        let from = tail.saturating_sub(SCAN);
        let mut placed = Placed {
            from,
            next: from,
            whole: from == 0,
            ..Placed::default()
        };
        while placed.next < tail {
            let end = placed.next.saturating_add(PAGE).min(tail);
            match walk::read(control, &stream, placed.next, end).await {
                Ok(records) => {
                    for record in &records {
                        match said_under(record, PREFIX) {
                            Some(Said::Named(name, value)) if value.is_empty() => {
                                placed.vms.remove(&name);
                            }
                            Some(Said::Named(name, value)) => {
                                let found = Found {
                                    at: record.offset,
                                    vm: decode(&value),
                                };
                                placed.vms.insert(name, found);
                            }
                            Some(Said::Unnamed(..)) | None => {}
                        }
                    }
                }
                Err(ReadError::Trimmed { oldest }) if oldest > placed.next => {
                    if placed.next == placed.from {
                        placed.from = oldest;
                    }
                    placed.whole = false;
                    placed.next = oldest;
                    continue;
                }
                Err(e) => return Err(e),
            }
            placed.next = end;
        }
        Ok(placed)
    }
}

/// What reading back for one VM found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum One {
    /// Its latest record.
    There(Found),
    /// Its latest record, at this offset, says it is deleted.
    Gone { at: u64 },
    /// No record of it from the stream's first.
    Never,
    /// No record of it from this offset on, and none before is read.
    Unread { from: u64 },
}

/// VM `name`'s latest record, read back from the end of the stream in
/// `control`, `vm-placement`'s namespace.
pub async fn one<C: Log>(control: &C, name: &str) -> Result<One, ReadError> {
    Ok(match volumes::back_for(control, PREFIX, name).await? {
        Back::There { at, value } => One::There(Found {
            at,
            vm: decode(&value),
        }),
        Back::Gone { at } => One::Gone { at },
        Back::Never => One::Never,
        Back::Unread { from } => One::Unread { from },
    })
}

#[cfg(test)]
mod tests;
