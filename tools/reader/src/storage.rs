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

impl Boxes {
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
