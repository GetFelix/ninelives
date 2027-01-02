//! The storage boxes on record (docs/components/storage-box.md), as
//! `vm-placement` keeps them: its `out` output keyed `storage/<name>` in
//! `system` (0019), empty once a box is removed.

use std::collections::BTreeMap;

use felixd_core::{names, output};
use serde_json::Value;

use crate::path::StreamRef;
use crate::volumes::{OUTPUT, WORKLOAD};
use crate::walk::{self, Log, ReadError};

/// The first part of a box's output key.
const PREFIX: &str = "storage/";
/// How many of the stream's latest records are read back over.
const SCAN: u64 = 1 << 20;
/// Records read at a time.
const PAGE: u64 = 256;

/// The boxes that a read found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Boxes {
    /// Each record as it is, by the box's name.
    pub boxes: BTreeMap<String, Value>,
    /// Whether the stream was read from its first record. If not, a box that
    /// was added long ago may be missing.
    pub whole: bool,
}

/// Typed backend details of a storage box from `vm-placement`'s `storage/<name>` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageKind {
    Nfs {
        address: String,
        path: String,
        user: u32,
        group: u32,
    },
    Iscsi {
        address: String,
        port: u16,
        target: String,
        initiator: Option<String>,
        user: Option<String>,
        credential: Option<String>,
    },
    Ceph {
        monitors: Vec<String>,
        osd_cidrs: Vec<String>,
        osd_ports: Option<(u16, u16)>,
        pool: String,
        rados_namespace: Option<String>,
        user: String,
        credential: String,
        encryption: String,
    },
    Other(String),
}

/// One decoded storage box record on `wl.vm-placement.out`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageBox {
    pub name: String,
    pub kind: StorageKind,
    pub owner: String,
    pub made: Option<u64>,
}

/// Decodes a `storage/<name>` JSON object into a typed [`StorageBox`].
pub fn decode_value(name: &str, value: &Value) -> Result<StorageBox, String> {
    let Some(map) = value.as_object() else {
        return Err("storage box record is not a JSON object".to_owned());
    };
    if map.get("format").and_then(Value::as_u64) != Some(1) {
        return Err("storage box record is not format 1".to_owned());
    }
    let str_field = |key: &str| {
        map.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("storage box {name}: missing {key}"))
    };
    let opt_str = |key: &str| map.get(key).and_then(Value::as_str).map(str::to_owned);
    let u32_or = |key: &str, default: u32| {
        map.get(key)
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(default)
    };
    let u16_or = |key: &str, default: u16| {
        map.get(key)
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(default)
    };
    let str_list = |key: &str| -> Vec<String> {
        map.get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let kind_str = str_field("kind")?;
    let kind = match kind_str.as_str() {
        "nfs" => StorageKind::Nfs {
            address: str_field("address")?,
            path: str_field("path")?,
            user: u32_or("user", 0),
            group: u32_or("group", 0),
        },
        "iscsi" => StorageKind::Iscsi {
            address: str_field("address")?,
            port: u16_or("port", 3260),
            target: str_field("target")?,
            initiator: opt_str("initiator"),
            user: opt_str("user"),
            credential: opt_str("credential"),
        },
        "ceph" => {
            let osd_ports = map
                .get("osd_ports")
                .and_then(Value::as_object)
                .and_then(|p| {
                    let min = u16::try_from(p.get("min")?.as_u64()?).ok()?;
                    let max = u16::try_from(p.get("max")?.as_u64()?).ok()?;
                    Some((min, max))
                });
            StorageKind::Ceph {
                monitors: str_list("monitors"),
                osd_cidrs: str_list("osd_cidrs"),
                osd_ports,
                pool: str_field("pool")?,
                rados_namespace: opt_str("rados_namespace"),
                user: str_field("user")?,
                credential: str_field("credential")?,
                encryption: opt_str("encryption").unwrap_or_else(|| "secure".to_owned()),
            }
        }
        other => StorageKind::Other(other.to_owned()),
    };
    Ok(StorageBox {
        name: name.to_owned(),
        kind,
        owner: opt_str("owner").unwrap_or_default(),
        made: map.get("made").and_then(Value::as_u64),
    })
}

impl Boxes {
    /// Decodes every known storage box in deterministic name order.
    pub fn parsed(&self) -> Vec<StorageBox> {
        self.boxes
            .iter()
            .filter_map(|(name, value)| decode_value(name, value).ok())
            .collect()
    }

    /// Every box, read in `control`, `vm-placement`'s namespace.
    pub async fn read<C: Log>(control: &C) -> Result<Boxes, ReadError> {
        let stream = StreamRef::named(&names::output_stream(WORKLOAD));
        let mut found = Boxes {
            whole: true,
            ..Boxes::default()
        };
        let Some(tail) = walk::known_tail(control, &stream).await? else {
            return Ok(found);
        };
        let mut next = tail.saturating_sub(SCAN);
        found.whole = next == 0;
        while next < tail {
            let end = next.saturating_add(PAGE).min(tail);
            match walk::read(control, &stream, next, end).await {
                Ok(records) => records.iter().for_each(|r| found.fold(&r.payload)),
                Err(ReadError::Trimmed { oldest }) if oldest > next => {
                    found.whole = false;
                    next = oldest;
                    continue;
                }
                Err(e) => return Err(e),
            }
            next = end;
        }
        Ok(found)
    }

    fn fold(&mut self, payload: &[u8]) {
        let Ok(output::Record::Output(_, said)) = output::decode(payload) else {
            return;
        };
        let key = said.key.and_then(|key| std::str::from_utf8(key).ok());
        let Some(name) = key.and_then(|key| key.strip_prefix(PREFIX)) else {
            return;
        };
        if said.name != OUTPUT {
            return;
        }
        match serde_json::from_slice::<Value>(said.payload) {
            Ok(value) if value.get("format") == Some(&1.into()) => {
                self.boxes.insert(name.to_owned(), value);
            }
            // Removed, or in a form that this build doesn't know.
            _ => {
                self.boxes.remove(name);
            }
        }
    }
}

#[cfg(test)]
mod tests;
