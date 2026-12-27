//! VM backups, as the backup controller keeps them (vm-backup.md, "As built:
//! the controller's workload"): on `wl.vm-backup.out` in `system` (0019),
//! `out` outputs keyed `backup/<vm>/<backup>` for each backup taken,
//! `schedule/<vm>` for each VM's schedule and `missed/<vm>` for a VM whose last
//! backup was not taken, and `desired` outputs keyed
//! `vm-backup.step.<step>` for each step a machine's driver is asked to run.
//! An empty record takes its key out: a backup once pruned, a schedule once
//! taken away, a step once it ended or can no longer be running.
//!
//! The records are the ones `nl_vm_backup::workload` writes (on
//! backup/workload): a backup `{"format": 1, "vm", "backup", "time"}`, a
//! schedule `{"format": 1, "every_s", "keep": {"last", "daily", "weekly",
//! "monthly"}}`, a missed backup `{"format": 1, "vm", "backup", "at_s",
//! "why"}`, a step `{"format": 1, "host", "what", "deadline_s"}` with
//! `what` `{"kind": "back_up", "vm", "backup"}`, `{"kind": "prune", "vm",
//! "backups"}` or `{"kind": "collect"}`, and `"go": true` and `started_s`
//! once its driver said it started. A step's end is the driver's event on
//! `obs.vm-backup`, which the controller takes only from the right machine's
//! driver; those are not folded here.
//!
//! [`Backups`] folds the last [`SCAN`] records, as [`crate::networks`] folds
//! the address controller's. fx's `fx backup list` reads through here, and
//! so can mission control.

use std::collections::BTreeMap;

use felixd_core::{names, output};
use serde_json::{Map, Value};

use crate::path::StreamRef;
use crate::walk::{self, Log, ReadError, Rec};

/// The workload that keeps the records.
pub const WORKLOAD: &str = "vm-backup";

/// The output its backups and schedules are written under.
pub const OUTPUT: &str = "out";

/// The output the steps its drivers run are written under, which felixd
/// keeps as its view.
pub const DESIRED: &str = "desired";

/// The namespace it runs in (0019).
pub const NAMESPACE: &str = crate::resources::SYSTEM;

/// The first part of a backup's output key.
pub const BACKUP: &str = "backup/";

/// The first part of a schedule's output key.
pub const SCHEDULE: &str = "schedule/";

/// The first part of the output key of a VM's missed backup.
pub const MISSED: &str = "missed/";

/// The first part of a step's output key.
pub const STEP: &str = "vm-backup.step.";

/// How many of the stream's latest records a read folds. A backup whose
/// record was last written further back is not found; the read says so.
pub const SCAN: u64 = 1 << 20;

/// Records read at a time.
const PAGE: u64 = 256;

/// Longest backup or step id the controller writes: `b-<hex>-<n>`.
const MAX_ID: usize = 64;

/// The stream the records are on.
pub fn stream() -> String {
    names::output_stream(WORKLOAD)
}

/// A backup's or a step's id: 1 to 64 of `a-z`, `0-9` and `-`.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A backup taken, as its record, format 1, says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    pub vm: String,
    /// Its id, the name of the step that took it.
    pub backup: String,
    /// When it was taken, in seconds since 1970 by the log's clock: the time
    /// of its driver's report that it started.
    pub time: i64,
}

/// A VM's schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// Seconds between backups.
    pub every_s: i64,
    pub keep: Keep,
}

/// What retention keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keep {
    pub last: u32,
    pub daily: u32,
    pub weekly: u32,
    pub monthly: u32,
}

/// A backup that was not taken, the last of its VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Missed {
    pub vm: String,
    /// The step that should have taken it.
    pub backup: String,
    /// When it failed or was given up, in seconds since 1970 by the log's
    /// clock.
    pub at_s: i64,
    /// The machine's reason, or the controller's.
    pub why: String,
}

/// What a step does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// Backs `vm` up as `backup`.
    BackUp { vm: String, backup: String },
    /// Deletes these backups of `vm`.
    Prune { vm: String, backups: Vec<String> },
    /// Deletes what no backup names any more.
    Collect,
}

/// A step a machine's driver is asked to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// The machine.
    pub host: String,
    pub what: What,
    /// How long it may take, in seconds.
    pub deadline_s: i64,
    /// When its driver said it started, by the log's clock, once it did.
    pub started_s: Option<i64>,
}

impl Step {
    /// The VM it is about, if it is about one.
    pub fn vm(&self) -> Option<&str> {
        match &self.what {
            What::BackUp { vm, .. } | What::Prune { vm, .. } => Some(vm),
            What::Collect => None,
        }
    }
}

fn format_1(bytes: &[u8]) -> Result<Map<String, Value>, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
    let Value::Object(map) = value else {
        return Err("not a JSON object".to_owned());
    };
    match map.get("format").and_then(Value::as_u64) {
        Some(1) => Ok(map),
        Some(other) => Err(format!(
            "format {other}, not 1, the records this build reads"
        )),
        None => Err("no format".to_owned()),
    }
}

fn text(map: &Map<String, Value>, field: &str) -> Result<String, String> {
    map.get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("no {field}, or not a string"))
}

fn whole(map: &Map<String, Value>, field: &str) -> Result<i64, String> {
    map.get(field)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("no {field}, or not a whole number"))
}

fn count(map: &Map<String, Value>, field: &str) -> Result<u32, String> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(0),
        Some(value) => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("keep's {field} is not a count")),
    }
}

/// Decodes a backup's record. Fields this build does not know are passed
/// over, so a later controller can add some.
pub fn backup(bytes: &[u8]) -> Result<Backup, String> {
    let map = format_1(bytes)?;
    Ok(Backup {
        vm: text(&map, "vm")?,
        backup: text(&map, "backup")?,
        time: whole(&map, "time")?,
    })
}

/// Decodes the record of a missed backup.
pub fn missed(bytes: &[u8]) -> Result<Missed, String> {
    let map = format_1(bytes)?;
    Ok(Missed {
        vm: text(&map, "vm")?,
        backup: text(&map, "backup")?,
        at_s: whole(&map, "at_s")?,
        why: text(&map, "why")?,
    })
}

/// Decodes a schedule's record.
pub fn schedule(bytes: &[u8]) -> Result<Schedule, String> {
    let map = format_1(bytes)?;
    let Some(Value::Object(keep)) = map.get("keep") else {
        return Err("no keep".to_owned());
    };
    Ok(Schedule {
        every_s: whole(&map, "every_s")?,
        keep: Keep {
            last: count(keep, "last")?,
            daily: count(keep, "daily")?,
            weekly: count(keep, "weekly")?,
            monthly: count(keep, "monthly")?,
        },
    })
}

/// Decodes a step's record.
pub fn step(bytes: &[u8]) -> Result<Step, String> {
    let map = format_1(bytes)?;
    let Some(Value::Object(what)) = map.get("what") else {
        return Err("no what".to_owned());
    };
    let what = match what.get("kind").and_then(Value::as_str) {
        Some("back_up") => What::BackUp {
            vm: text(what, "vm")?,
            backup: text(what, "backup")?,
        },
        Some("prune") => What::Prune {
            vm: text(what, "vm")?,
            backups: what
                .get("backups")
                .and_then(Value::as_array)
                .ok_or("a prune names no backups")?
                .iter()
                .map(|b| {
                    b.as_str()
                        .map(str::to_owned)
                        .ok_or("a backup is not a string")
                })
                .collect::<Result<_, _>>()?,
        },
        Some("collect") => What::Collect,
        Some(other) => return Err(format!("a step of a kind this build doesn't know: {other}")),
        None => return Err("what has no kind".to_owned()),
    };
    let started_s = match map.get("go") {
        Some(Value::Bool(true)) => Some(whole(&map, "started_s")?),
        _ => None,
    };
    Ok(Step {
        host: text(&map, "host")?,
        what,
        deadline_s: whole(&map, "deadline_s")?,
        started_s,
    })
}

/// A record's offset, and what it says or why it does not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found<T> {
    pub at: u64,
    pub value: Result<T, String>,
}

/// Every backup, schedule and step a read found, and how much of the
/// stream it read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Backups {
    /// By VM and backup.
    pub backups: BTreeMap<(String, String), Found<Backup>>,
    /// By VM.
    pub schedules: BTreeMap<String, Found<Schedule>>,
    /// By VM.
    pub missed: BTreeMap<String, Found<Missed>>,
    /// By step.
    pub steps: BTreeMap<String, Found<Step>>,
    /// The offsets folded, `from..next`.
    pub from: u64,
    pub next: u64,
    /// Whether every record from the stream's first was folded.
    pub whole: bool,
}

impl Backups {
    /// Every backup, schedule and step, folded from the stream's last
    /// [`SCAN`] records, read in `control`, the controller's namespace.
    pub async fn read<C: Log>(control: &C) -> Result<Backups, ReadError> {
        let stream = StreamRef::named(&stream());
        let mut read = Backups::default();
        let Some(tail) = walk::known_tail(control, &stream).await? else {
            // The controller has written nothing yet.
            read.whole = true;
            return Ok(read);
        };
        read.from = tail.saturating_sub(SCAN);
        read.next = read.from;
        read.whole = read.from == 0;
        while read.next < tail {
            let end = read.next.saturating_add(PAGE).min(tail);
            match walk::read(control, &stream, read.next, end).await {
                Ok(records) => records.iter().for_each(|r| read.fold(r)),
                Err(ReadError::Trimmed { oldest }) if oldest > read.next => {
                    if read.next == read.from {
                        read.from = oldest;
                    }
                    read.whole = false;
                    read.next = oldest;
                    continue;
                }
                Err(e) => return Err(e),
            }
            read.next = end;
        }
        Ok(read)
    }

    fn fold(&mut self, record: &Rec) {
        let Ok(output::Record::Output(_, addressed)) = output::decode(&record.payload) else {
            return;
        };
        let Some(key) = addressed.key.and_then(|k| std::str::from_utf8(k).ok()) else {
            return;
        };
        let value = addressed.payload;
        let at = record.offset;
        match addressed.name {
            OUTPUT => {
                if let Some(rest) = key.strip_prefix(BACKUP) {
                    let Some((vm, id)) = rest.split_once('/') else {
                        return;
                    };
                    if !crate::path::valid_id(vm) || !valid_id(id) {
                        return;
                    }
                    let key = (vm.to_owned(), id.to_owned());
                    put(&mut self.backups, key, at, value, backup);
                } else if let Some(vm) = key.strip_prefix(SCHEDULE)
                    && crate::path::valid_id(vm)
                {
                    put(&mut self.schedules, vm.to_owned(), at, value, schedule);
                } else if let Some(vm) = key.strip_prefix(MISSED)
                    && crate::path::valid_id(vm)
                {
                    put(&mut self.missed, vm.to_owned(), at, value, missed);
                }
            }
            DESIRED => {
                if let Some(id) = key.strip_prefix(STEP).filter(|id| valid_id(id)) {
                    put(&mut self.steps, id.to_owned(), at, value, step);
                }
            }
            _ => {}
        }
    }

    /// The VMs that have a backup, a schedule or a step, in name order.
    pub fn vms(&self) -> Vec<&str> {
        let mut vms: Vec<&str> = self
            .backups
            .keys()
            .map(|(vm, _)| vm.as_str())
            .chain(self.schedules.keys().map(String::as_str))
            .chain(self.missed.keys().map(String::as_str))
            .chain(
                self.steps
                    .values()
                    .filter_map(|s| s.value.as_ref().ok()?.vm()),
            )
            .collect();
        vms.sort_unstable();
        vms.dedup();
        vms
    }

    /// The backups of `vm`, oldest first, and those whose record does not
    /// read last.
    pub fn of<'a>(&'a self, vm: &str) -> Vec<&'a Found<Backup>> {
        let mut of: Vec<&Found<Backup>> = self
            .backups
            .iter()
            .filter(|((v, _), _)| v == vm)
            .map(|(_, found)| found)
            .collect();
        of.sort_by_key(|f| (f.value.as_ref().map_or(i64::MAX, |b| b.time), f.at));
        of
    }

    /// The steps about `vm`, by id; and with `None`, those about no VM.
    pub fn steps_of<'a>(
        &'a self,
        vm: Option<&'a str>,
    ) -> impl Iterator<Item = (&'a String, &'a Found<Step>)> + 'a {
        self.steps
            .iter()
            .filter(move |(_, found)| match &found.value {
                Ok(step) => step.vm() == vm,
                Err(_) => vm.is_none(),
            })
    }
}

/// Puts what `value` says at `key`, or takes `key` out for an empty one.
fn put<K: Ord, T>(
    map: &mut BTreeMap<K, Found<T>>,
    key: K,
    at: u64,
    value: &[u8],
    decode: fn(&[u8]) -> Result<T, String>,
) {
    if value.is_empty() {
        map.remove(&key);
    } else {
        map.insert(
            key,
            Found {
                at,
                value: decode(value),
            },
        );
    }
}

#[cfg(test)]
mod tests;
