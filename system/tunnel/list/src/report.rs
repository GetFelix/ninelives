//! What a machine says of itself on `inputs.tunnel`.

use std::fmt;

use serde_json::{Value, json};

use crate::{Key, Place, is_incarnation, is_name, is_reachable};

/// The stream of the reports.
pub const STREAM: &str = "inputs.tunnel";
/// The last part of the subject that a machine reports as.
pub const SERVICE: &str = "tunnel";
/// How often a machine reports, whether or not anything changed.
pub const EVERY_MS: u64 = 30_000;
/// The longest report, in bytes.
pub const MAX: usize = 1024;

/// Why a record doesn't count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Not the JSON of a report.
    Unreadable,
    /// About another machine than the one that wrote it (K3).
    Machine,
    /// From a joining of the cluster that a later one replaced.
    Replaced,
    /// Another machine has the key, or one with the same place in the tunnel.
    Key,
    /// The machine changed a moment ago. Its next report counts.
    Often,
    /// There are [`crate::MAX_MACHINES`] already.
    Full,
}

impl Refused {
    /// One word for a log line or a count.
    pub fn word(self) -> &'static str {
        match self {
            Refused::Unreadable => "unreadable",
            Refused::Machine => "machine",
            Refused::Replaced => "replaced",
            Refused::Key => "key",
            Refused::Often => "often",
            Refused::Full => "full",
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// One machine, its key and its address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub machine: String,
    pub incarnation: String,
    pub place: Place,
}

impl Report {
    pub fn write(&self) -> Vec<u8> {
        json!({
            "format": 1,
            "machine": self.machine,
            "incarnation": self.incarnation,
            "key": self.place.key.to_string(),
            "address": self.place.address.to_string(),
        })
        .to_string()
        .into_bytes()
    }

    /// Reads a record. Who wrote it is for the list to check. What a newer
    /// machine says beyond this is passed over.
    pub fn read(raw: &[u8]) -> Result<Report, Refused> {
        let read = || {
            let value: Value = (raw.len() <= MAX)
                .then(|| serde_json::from_slice(raw).ok())
                .flatten()?;
            let text = |key: &str| value.get(key).and_then(Value::as_str);
            let report = Report {
                machine: text("machine")?.to_owned(),
                incarnation: text("incarnation")?.to_owned(),
                place: Place {
                    key: Key::read(text("key")?)?,
                    address: text("address")?.parse().ok()?,
                },
            };
            let fits = value.get("format").and_then(Value::as_u64) == Some(1)
                && is_name(&report.machine)
                && is_incarnation(&report.incarnation)
                && is_reachable(report.place.address);
            fits.then_some(report)
        };
        read().ok_or(Refused::Unreadable)
    }
}
