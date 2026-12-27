//! A machine's labels, as `vm-placement` keeps them (docs/components/
//! vm-placement.md, "Labels an operator sets"): one `out` output per machine,
//! keyed `labels/<machine>`, on `wl.vm-placement.out` in `system` (0019),
//! written when the machine is first heard from and whenever its image's
//! labels or those an operator set change, and empty once the machine is gone
//! for good.
//!
//! [`one`] reads back from the end of the stream for one machine's latest
//! record, as [`crate::volumes::one`] does for a volume. `fx machine labels`
//! reads through here.

use std::collections::{BTreeMap, BTreeSet};

use felixd_core::output;
use serde_json::{Map, Value};

use crate::path::StreamRef;
use crate::volumes::{OUTPUT, SCAN, stream};
use crate::walk::{self, Log, ReadError, Rec};

/// The first part of a machine's labels' output key.
pub const PREFIX: &str = "labels/";

/// Records read at a time.
const PAGE: u64 = 256;

/// A machine's labels' output key.
pub fn key(machine: &str) -> String {
    format!("{PREFIX}{machine}")
}

/// One machine's labels, as `vm-placement`'s record, format 1, says:
/// `{"format": 1, "image", "set", "labels"}`
/// (`nl_vm_placement::placement::MachineLabels::write`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Labels {
    /// What its image gives it, as its vm-qemu driver says.
    pub image: BTreeSet<String>,
    /// What an operator set over them: `true` when it carries the label,
    /// `false` when it doesn't whatever the image says.
    pub set: BTreeMap<String, bool>,
    /// The labels VMs and volumes are placed by: the image's with those set
    /// over them.
    pub labels: BTreeSet<String>,
}

/// Decodes a record. Fields this build does not know are passed over, so a
/// later `vm-placement` can add some.
pub fn decode(bytes: &[u8]) -> Result<Labels, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
    let Value::Object(map) = value else {
        return Err("not a JSON object".to_owned());
    };
    match map.get("format").and_then(Value::as_u64) {
        Some(1) => {}
        Some(other) => {
            return Err(format!(
                "format {other}, not 1, the label records this build reads"
            ));
        }
        None => return Err("no format".to_owned()),
    }
    let set = match map.get("set") {
        Some(Value::Object(set)) => set
            .iter()
            .map(|(label, carries)| match carries {
                Value::Bool(carries) => Ok((label.clone(), *carries)),
                _ => Err(format!("set.{label} is not true or false")),
            })
            .collect::<Result<_, _>>()?,
        _ => return Err("set is not an object".to_owned()),
    };
    Ok(Labels {
        image: names(&map, "image")?,
        set,
        labels: names(&map, "labels")?,
    })
}

fn names(map: &Map<String, Value>, field: &str) -> Result<BTreeSet<String>, String> {
    let Some(Value::Array(all)) = map.get(field) else {
        return Err(format!("{field} is not a list"));
    };
    all.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{field} holds what is not a label"))
        })
        .collect()
}

/// What reading back for one machine found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum One {
    /// Its latest record, at this offset on [`stream`], and what it says or
    /// why it does not read.
    There {
        at: u64,
        labels: Result<Labels, String>,
    },
    /// Its latest record, at this offset, says it is gone for good.
    Gone { at: u64 },
    /// No record of it from the stream's first: never heard from.
    Never,
    /// No record of it from this offset on, and none before is read: the
    /// read went back [`SCAN`] records, or Felix had trimmed the rest.
    Unread { from: u64 },
}

/// Machine `machine`'s latest record, read back from the end of the stream
/// in `control`, `vm-placement`'s namespace.
pub async fn one<C: Log>(control: &C, machine: &str) -> Result<One, ReadError> {
    let stream = StreamRef::named(&stream());
    let Some(tail) = walk::known_tail(control, &stream).await? else {
        return Ok(One::Never);
    };
    let key = key(machine);
    let floor = tail.saturating_sub(SCAN);
    let mut hi = tail;
    while hi > floor {
        let lo = hi.saturating_sub(PAGE).max(floor);
        let records = match walk::read(control, &stream, lo, hi).await {
            Ok(records) => records,
            Err(ReadError::Trimmed { oldest }) if oldest > lo => {
                if oldest >= hi {
                    return Ok(One::Unread { from: oldest });
                }
                let records = walk::read(control, &stream, oldest, hi).await?;
                return Ok(latest(&records, &key).unwrap_or(One::Unread { from: oldest }));
            }
            Err(e) => return Err(e),
        };
        if let Some(found) = latest(&records, &key) {
            return Ok(found);
        }
        hi = lo;
    }
    if floor > 0 {
        return Ok(One::Unread { from: floor });
    }
    Ok(One::Never)
}

/// The newest of `records` that is keyed `key` on [`OUTPUT`].
fn latest(records: &[Rec], key: &str) -> Option<One> {
    records.iter().rev().find_map(|record| {
        let output::Record::Output(_, addressed) = output::decode(&record.payload).ok()? else {
            return None;
        };
        if addressed.name != OUTPUT || addressed.key != Some(key.as_bytes()) {
            return None;
        }
        Some(match addressed.payload {
            [] => One::Gone { at: record.offset },
            value => One::There {
                at: record.offset,
                labels: decode(value),
            },
        })
    })
}

#[cfg(test)]
mod tests;
