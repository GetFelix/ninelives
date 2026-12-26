//! The record that a machine writes to `inputs.figures`.
//!
//! [`Report::write`] is for `nl-figures` and [`Report::read`] for the
//! workloads. Reading is strict about sizes and lax about what it doesn't
//! know: a machine that already has a newer build may say more, and the rest of
//! its report still counts.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{Figure, Figures, is_name};

/// The stream of the reports.
pub const STREAM: &str = "inputs.figures";
/// The last part of the subject that a machine reports as.
pub const SERVICE: &str = "figures";
/// The longest report, in bytes.
pub const MAX: usize = 64 << 10;
/// How long ago a report's span may have ended when it is appended.
pub const MAX_AGO_MS: u64 = 60_000;
/// How often a machine reports.
pub const EVERY_MS: u64 = 10_000;
/// Reports of one machine that count in one minute: the 6 of that minute, the
/// 6 that waited, and 2 for clocks that don't agree.
pub const MAX_IN_A_MINUTE: u32 = 14;
/// The longest span of one report. A machine that slept for longer starts
/// its counters anew.
const MAX_SPAN_MS: u64 = 120_000;
/// Entries in `vms` and in `services`, and figures of one service.
const MAX_ENTRIES: usize = 512;

/// Why a record isn't a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Longer than [`MAX`].
    Long,
    /// Not the JSON of a report.
    Unreadable,
    /// A format this doesn't know.
    Format,
    /// `span_ms` or `ago_ms` out of its bounds.
    Span,
    /// More VMs or services than a machine has.
    Entries,
    /// About another machine than the one that wrote it (F1).
    Machine,
}

impl Refused {
    /// One word for a log line or a count.
    pub fn word(self) -> &'static str {
        match self {
            Refused::Long => "long",
            Refused::Unreadable => "unreadable",
            Refused::Format => "format",
            Refused::Span => "span",
            Refused::Entries => "entries",
            Refused::Machine => "machine",
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// How one machine and what runs on it were, over one span of time.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    pub machine: String,
    /// Which joining of the cluster this machine is by, as its certificates
    /// name it (0009): 16 bytes in hex.
    pub incarnation: String,
    /// The kernel's id of this boot.
    pub boot: String,
    /// How long the machine had been up when the span ended.
    pub up_ms: u64,
    pub span_ms: u64,
    /// How long ago the span ended when the report was sent.
    pub ago_ms: u64,
    pub node: Figures,
    pub vms: BTreeMap<String, Figures>,
    /// What each service says of itself, by names that are the service's.
    pub services: BTreeMap<String, BTreeMap<String, u64>>,
}

impl Report {
    /// The record's bytes, unless they are more than [`MAX`].
    pub fn write(&self) -> Result<Vec<u8>, Refused> {
        let vms: Map<String, Value> = self
            .vms
            .iter()
            .map(|(name, f)| (name.clone(), object(f)))
            .collect();
        let services: Map<String, Value> = self
            .services
            .iter()
            .map(|(name, says)| {
                let says: Map<String, Value> =
                    says.iter().map(|(k, v)| (k.clone(), (*v).into())).collect();
                (name.clone(), says.into())
            })
            .collect();
        let mut out = Map::new();
        out.insert("format".to_owned(), 1.into());
        out.insert("machine".to_owned(), self.machine.clone().into());
        out.insert("incarnation".to_owned(), self.incarnation.clone().into());
        out.insert("boot".to_owned(), self.boot.clone().into());
        out.insert("up_ms".to_owned(), self.up_ms.into());
        out.insert("span_ms".to_owned(), self.span_ms.into());
        out.insert("ago_ms".to_owned(), self.ago_ms.into());
        out.insert("node".to_owned(), object(&self.node));
        out.insert("vms".to_owned(), vms.into());
        out.insert("services".to_owned(), services.into());
        let raw = Value::from(out).to_string().into_bytes();
        // Checked as its reader will.
        Report::read(&raw)?;
        Ok(raw)
    }

    /// Reads a record. Who wrote it is for [`Report::take`].
    pub fn read(raw: &[u8]) -> Result<Report, Refused> {
        if raw.len() > MAX {
            return Err(Refused::Long);
        }
        let value: Value = serde_json::from_slice(raw).map_err(|_| Refused::Unreadable)?;
        if value.get("format").and_then(Value::as_u64) != Some(1) {
            return Err(Refused::Format);
        }
        let text = |key: &str| {
            let text = value.get(key).and_then(Value::as_str);
            text.map(str::to_owned).ok_or(Refused::Unreadable)
        };
        let number = |key: &str| value.get(key).and_then(Value::as_u64);
        let up_ms = number("up_ms").ok_or(Refused::Unreadable)?;
        let span_ms = number("span_ms").ok_or(Refused::Unreadable)?;
        let ago_ms = number("ago_ms").ok_or(Refused::Unreadable)?;
        if !(1..=MAX_SPAN_MS).contains(&span_ms) || ago_ms > MAX_AGO_MS {
            return Err(Refused::Span);
        }
        let mut report = Report {
            machine: text("machine")?,
            incarnation: text("incarnation")?,
            boot: text("boot")?,
            up_ms,
            span_ms,
            ago_ms,
            node: value.get("node").map(figures).unwrap_or_default(),
            ..Report::default()
        };
        for (name, vm) in entries(value.get("vms"))? {
            report.vms.insert(name.clone(), figures(vm));
        }
        for (name, says) in entries(value.get("services"))? {
            let says = entries(Some(says))?
                .filter_map(|(k, v)| Some((k.clone(), v.as_u64()?)))
                .collect();
            report.services.insert(name.clone(), says);
        }
        Ok(report)
    }

    /// Reads a record that `publisher` appended, and refuses it unless that is
    /// the machine it is about, as `issuer` names it (F1). Leaves out each VM
    /// that `placed` doesn't have on that machine.
    pub fn take(
        raw: &[u8],
        issuer: &str,
        publisher: &str,
        placed: impl Fn(&str, &str) -> bool,
    ) -> Result<Report, Refused> {
        let mut report = Report::read(raw)?;
        if principal(issuer, &report.machine, &report.incarnation).as_deref() != Some(publisher) {
            return Err(Refused::Machine);
        }
        let machine = &report.machine;
        report.vms.retain(|name, _| placed(machine, name));
        Ok(report)
    }

    /// When its span ended, for a record appended at `appended_ms`.
    pub fn ended(&self, appended_ms: u64) -> u64 {
        appended_ms.saturating_sub(self.ago_ms)
    }
}

/// Felix's name for `nl-figures` on a machine: the SHA-256 in hex of the
/// issuer's name, `|` and the service's subject (0009). Nothing for a machine or
/// an incarnation that isn't written as one, since a `/` in either would name
/// something else.
pub fn principal(issuer: &str, machine: &str, incarnation: &str) -> Option<String> {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if !is_name(machine) || incarnation.len() != 32 || !incarnation.bytes().all(hex) {
        return None;
    }
    let subject = format!("{issuer}|nl/{machine}/{incarnation}/{SERVICE}");
    let hash = Sha256::digest(subject.as_bytes());
    Some(hash.iter().map(|b| format!("{b:02x}")).collect())
}

/// Counts the reports of one machine, and passes over what is too many.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Flood {
    minute: u64,
    seen: u32,
}

impl Flood {
    /// Whether a record appended at `appended_ms` still counts.
    pub fn admits(&mut self, appended_ms: u64) -> bool {
        let minute = appended_ms / 60_000;
        if minute != self.minute {
            *self = Flood { minute, seen: 0 };
        }
        self.seen = self.seen.saturating_add(1);
        self.seen <= MAX_IN_A_MINUTE
    }
}

/// Passes over what one machine sends again. A machine whose answer from Felix
/// was lost can't know whether its report is on the log.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Repeats {
    boot: String,
    up_ms: u64,
}

impl Repeats {
    /// Whether the report is about a later time than the last one that was
    /// admitted. A machine sends its reports in order.
    pub fn admits(&mut self, report: &Report) -> bool {
        if report.boot == self.boot && report.up_ms <= self.up_ms {
            return false;
        }
        self.boot.clone_from(&report.boot);
        self.up_ms = report.up_ms;
        true
    }
}

fn object(figures: &Figures) -> Value {
    let map: Map<String, Value> = figures
        .iter()
        .map(|(f, v)| (f.name().to_owned(), v.into()))
        .collect();
    map.into()
}

fn figures(value: &Value) -> Figures {
    let mut out = Figures::default();
    for figure in Figure::ALL {
        out.set(figure, value.get(figure.name()).and_then(Value::as_u64));
    }
    out
}

fn entries(value: Option<&Value>) -> Result<impl Iterator<Item = (&String, &Value)>, Refused> {
    let map = match value {
        None => None,
        Some(value) => Some(value.as_object().ok_or(Refused::Unreadable)?),
    };
    if map.is_some_and(|m| m.len() > MAX_ENTRIES) {
        return Err(Refused::Entries);
    }
    Ok(map.into_iter().flatten())
}
