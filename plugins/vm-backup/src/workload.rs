//! The backup controller as a felixd workload reads and writes it
//! (vm-backup.md, "As built: the controller's workload"): which records are
//! its inputs, and the records its outputs become. What it decides is
//! [`controller`]'s. Read with serde_json alone, so the workload links
//! nothing of felixd's host side and builds for Wasm.
//!
//! | Reads | |
//! |---|---|
//! | [`DECISIONS`] | Granted [`SCHEDULE`] and [`NOW`] requests, keyed by the VM |
//! | [`PLACEMENT`] | `vm/<name>`, the machine each VM is on |
//! | [`OBSERVED`] | The drivers' events: what each machine's driver says of it, and each step's report |
//!
//! Every record is the log's time too, which is how a schedule falls due:
//! the drivers say what their machine has every two minutes.
//!
//! | Writes | Key | |
//! |---|---|---|
//! | `desired` | `vm-backup.host.<host>` | `{"format": 1, "steps": [...]}`, the steps that machine's driver runs |
//! | `desired` | `vm-backup.step.<step>` | `{"format": 1, "host", "what", "deadline_s"}`, and `go` and `started_s` once its start report is taken |
//! | `out` | `backup/<vm>/<backup>` | `{"format": 1, "vm", "backup", "time"}`; gone once pruned |
//! | `out` | `missed/<vm>` | `{"format": 1, "vm", "backup", "at_s", "why"}`: the VM's last backup was not taken; gone once one is |
//! | `out` | `schedule/<vm>` | `{"format": 1, "every_s", "keep"}`; gone once taken away |
//! | `answers` | the request's offset | `{"format": 1, "request", "vm", "outcome"}`: `scheduled`, `unscheduled`, `asked`, `no_vm`, `too_many` or `invalid` |
//!
//! A step's driver reports `started` and waits for its entry to say `go`
//! before it sends anything to the bucket; `started_s` is the backup's time.
//! No `go`, or the step off its machine's list, means that it does not begin
//! (vm-backup.md, "Retention and collection").
//!
//! [`controller`]: crate::controller
//! [`SCHEDULE`]: crate::body::SCHEDULE
//! [`NOW`]: crate::body::NOW

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::body;
use crate::controller::{Controller, Ended, Input, Output, Record, What};

/// Admission's decisions.
pub const DECISIONS: &str = "wl.admission.out";
/// vm-placement's output, which says where each VM is.
pub const PLACEMENT: &str = "wl.vm-placement.out";
/// The backup drivers' events, one stream for every machine.
pub const OBSERVED: &str = "obs.vm-backup";
/// The plugin's name, which its claim keys carry.
pub const PLUGIN: &str = "vm-backup";
/// The service whose program runs the backup steps on a machine: they need
/// the volume store's snapshots, so storage-local's driver runs them, and
/// its principal is the one that reports them.
pub const SERVICE: &str = "storage-local";

/// The longest record read.
pub const MAX_RECORD: usize = 64 * 1024;
/// The most VMs with a schedule: past it a new one is answered `too_many`,
/// so nobody can grow the state past what a snapshot holds.
pub const MAX_SCHEDULES: usize = 8192;
/// The format of the events this build reads.
const EVENT_FORMAT: u32 = 1;

const HOST: &str = "vm-backup.host.";
const STEP: &str = "vm-backup.step.";

/// The workload's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The name of the cluster's issuer, as its assertions have it. It is a
    /// part of the principal of each machine's drivers.
    pub issuer: String,
}

impl Settings {
    /// `issuer`, which has to be given.
    pub fn read<'a>(set: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Self, String> {
        let mut issuer = None;
        for (name, value) in set {
            match name {
                "issuer" if value.is_empty() => return Err("issuer is empty".to_owned()),
                "issuer" => issuer = Some(value.to_owned()),
                other => return Err(format!("vm-backup has no setting {other}")),
            }
        }
        Ok(Settings {
            issuer: issuer.ok_or("issuer is not set")?,
        })
    }
}

/// Where a record goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To {
    /// What the drivers do, which felixd keeps as the workload's view.
    Desired,
    /// The default output, the one that other workloads and people read.
    Out,
    /// The answer to each request, for who asked.
    Answers,
}

/// A record to write. Without a value its key is taken out of the view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub to: To,
    pub key: String,
    pub value: Option<Vec<u8>>,
}

/// Why a record isn't taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTaken {
    /// It is passed over, and the log says why.
    Unreadable(&'static str),
    /// The workload's spec has an input that it doesn't know.
    Input(String),
}

/// A record read.
#[derive(Debug, Clone, Copy)]
pub struct Read<'a> {
    pub stream: &'a str,
    pub offset: u64,
    pub key: &'a [u8],
    pub payload: &'a [u8],
    /// The principal that the broker took the record from.
    pub publisher: Option<&'a str>,
    /// When the broker appended it, in milliseconds.
    pub at_ms: u64,
}

/// The workload's state, as a snapshot has it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Workload {
    controller: Controller,
    /// Each step whose outcome still counts: its machine, and its entry in
    /// `desired` as first written.
    steps: BTreeMap<String, Placed>,
    /// The highest claim epoch heard of per step: an event under a lower
    /// one is from a driver that has lost it.
    epochs: BTreeMap<String, u64>,
    /// The steps each machine's list names now.
    listed: BTreeMap<String, BTreeSet<String>>,
    /// Each machine's driver, by the principal it said its machine with.
    drivers: BTreeMap<String, String>,
}

/// A step on a machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Placed {
    host: String,
    /// JSON text: a snapshot is postcard's, which reads no free-form value.
    entry: String,
}

#[derive(Deserialize)]
struct Decision {
    format: u32,
    request: u64,
    outcome: String,
    #[serde(rename = "type")]
    kind: Option<String>,
    key: Option<String>,
    #[serde(default)]
    body: Value,
}

#[derive(Deserialize)]
struct Whereabouts {
    format: u32,
    host: String,
}

#[derive(Deserialize)]
struct Envelope {
    format: u32,
    value: EventWire,
}

#[derive(Deserialize)]
struct EventWire {
    resource: String,
    observed: ObservedWire,
}

#[derive(Deserialize)]
struct ObservedWire {
    status: Value,
    epoch: u64,
    host: String,
}

/// What a step's input caused besides the controller's outputs.
enum Also {
    Nothing,
    Answer {
        request: u64,
        vm: String,
        outcome: &'static str,
    },
    Schedule {
        request: u64,
        vm: String,
        value: Option<Vec<u8>>,
    },
    Started(String),
}

impl Workload {
    /// What the controller decides, for `fx` and for tests.
    pub fn controller(&self) -> &Controller {
        &self.controller
    }

    /// The state for a person.
    pub fn inspect(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Takes one record, and gives what it causes, in order.
    pub fn step(&mut self, settings: &Settings, read: Read) -> Result<Vec<Written>, NotTaken> {
        if read.payload.len() > MAX_RECORD {
            return Err(NotTaken::Unreadable("it is over 64 KiB"));
        }
        let (input, also) = match read.stream {
            DECISIONS => self.decided(read)?,
            PLACEMENT => (placed(read)?, Also::Nothing),
            OBSERVED => self.observed(settings, read)?,
            stream => return Err(NotTaken::Input(stream.to_owned())),
        };
        let at_s = i64::try_from(read.at_ms / 1000).unwrap_or(i64::MAX);
        let out = self.controller.step(Record {
            at_s,
            offset: read.offset,
            input,
        });
        let mut written = Vec::new();
        let refused: BTreeSet<&str> = out
            .iter()
            .filter_map(|o| match o {
                Output::Refuse { step } => Some(step.as_str()),
                _ => None,
            })
            .collect();
        match also {
            Also::Nothing => {}
            Also::Answer {
                request,
                vm,
                outcome,
            } => written.push(Written {
                to: To::Answers,
                key: read.offset.to_string(),
                value: Some(bytes(&json!({"format": 1, "request": request, "vm": vm,
                    "outcome": outcome}))),
            }),
            Also::Schedule { request, vm, value } => {
                let outcome = if value.is_some() {
                    "scheduled"
                } else {
                    "unscheduled"
                };
                written.push(Written {
                    to: To::Answers,
                    key: read.offset.to_string(),
                    value: Some(bytes(&json!({"format": 1, "request": request, "vm": vm,
                        "outcome": outcome}))),
                });
                written.push(Written {
                    to: To::Out,
                    key: format!("schedule/{vm}"),
                    value,
                });
            }
            Also::Started(step) => {
                // The go is the step's entry again, with the time of the
                // report, which the backup carries as its own.
                let placed = self.steps.get(&step);
                if let Some(placed) = placed
                    .filter(|_| !refused.contains(step.as_str()) && self.controller.is_live(&step))
                {
                    let mut entry: Value =
                        serde_json::from_str(&placed.entry).unwrap_or(Value::Null);
                    if let Some(map) = entry.as_object_mut() {
                        map.insert("go".to_owned(), json!(true));
                        map.insert("started_s".to_owned(), json!(at_s));
                    }
                    written.push(Written {
                        to: To::Desired,
                        key: step_key(&step),
                        value: Some(bytes(&entry)),
                    });
                }
            }
        }
        for o in out {
            self.output(o, &mut written);
        }
        self.list(&mut written);
        Ok(written)
    }

    fn output(&mut self, o: Output, written: &mut Vec<Written>) {
        match o {
            Output::Ask {
                step,
                host,
                what,
                deadline_s,
            } => {
                let entry = json!({"format": 1, "host": host, "what": what_wire(&what),
                    "deadline_s": deadline_s});
                written.push(Written {
                    to: To::Desired,
                    key: step_key(&step),
                    value: Some(bytes(&entry)),
                });
                self.steps.insert(
                    step,
                    Placed {
                        host,
                        entry: entry.to_string(),
                    },
                );
            }
            // A step that may not begin is on no machine's list, which says
            // enough.
            Output::Refuse { .. } => {}
            // It leaves its machine's list in this step, which says enough.
            Output::GaveUp { .. } => {}
            Output::Recorded { vm, backup, time } => written.push(Written {
                to: To::Out,
                key: format!("backup/{vm}/{backup}"),
                value: Some(bytes(&json!({"format": 1, "vm": vm, "backup": backup,
                    "time": time}))),
            }),
            Output::Pruned { vm, backups } => {
                for backup in backups {
                    written.push(Written {
                        to: To::Out,
                        key: format!("backup/{vm}/{backup}"),
                        value: None,
                    });
                }
            }
            Output::Missed {
                vm,
                backup,
                at_s,
                why,
            } => written.push(Written {
                to: To::Out,
                key: format!("missed/{vm}"),
                value: Some(bytes(&json!({"format": 1, "vm": vm, "backup": backup,
                    "at_s": at_s, "why": why}))),
            }),
            Output::Mended { vm } => written.push(Written {
                to: To::Out,
                key: format!("missed/{vm}"),
                value: None,
            }),
        }
    }

    /// Writes each machine's list where it changed, and takes out the steps
    /// that are no longer live. A step whose outcome can't count any more is
    /// forgotten.
    fn list(&mut self, written: &mut Vec<Written>) {
        let controller = &self.controller;
        self.steps.retain(|step, _| controller.knows(step));
        let steps = &self.steps;
        self.epochs.retain(|step, _| steps.contains_key(step));
        let mut now: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (step, placed) in &self.steps {
            if self.controller.is_live(step) {
                now.entry(placed.host.clone())
                    .or_default()
                    .insert(step.clone());
            }
        }
        let hosts: BTreeSet<String> = self.listed.keys().chain(now.keys()).cloned().collect();
        for host in hosts {
            let was = self.listed.get(&host);
            let is = now.get(&host);
            if was == is {
                continue;
            }
            for gone in was.into_iter().flatten() {
                if !is.is_some_and(|is| is.contains(gone)) {
                    written.push(Written {
                        to: To::Desired,
                        key: format!("{STEP}{gone}"),
                        value: None,
                    });
                }
            }
            let value = is.map(|is| bytes(&json!({"format": 1, "steps": is})));
            written.push(Written {
                to: To::Desired,
                key: format!("{HOST}{host}"),
                value,
            });
        }
        self.listed = now;
    }

    /// A driver's event. It counts only from the driver of the machine it
    /// speaks for, which is known by what that driver said of its machine.
    fn observed(&mut self, settings: &Settings, read: Read) -> Result<(Input, Also), NotTaken> {
        let event = event(read.payload).ok_or(NotTaken::Unreadable("it isn't a driver's event"))?;
        let publisher = read
            .publisher
            .ok_or(NotTaken::Unreadable("nobody knows who published it"))?;
        if let Some(of) = event.resource.strip_prefix(HOST) {
            if of != event.observed.host {
                return Err(NotTaken::Unreadable("it is about another machine's claim"));
            }
            let incarnation = event
                .observed
                .status
                .get("incarnation")
                .and_then(Value::as_str)
                .ok_or(NotTaken::Unreadable("it doesn't say which machine it is"))?;
            let who = principal(&settings.issuer, of, incarnation);
            if who.as_deref() != Some(publisher) {
                return Err(NotTaken::Unreadable(ANOTHER));
            }
            self.drivers.insert(of.to_owned(), publisher.to_owned());
            return Ok((Input::Tick, Also::Nothing));
        }
        let host = &event.observed.host;
        if self.drivers.get(host).map(String::as_str) != Some(publisher) {
            return Err(NotTaken::Unreadable(ANOTHER));
        }
        let Some(step) = event.resource.strip_prefix(STEP) else {
            if event.resource.starts_with("vm-backup.") {
                return Ok((Input::Tick, Also::Nothing));
            }
            return Err(NotTaken::Unreadable("it is about another plugin's"));
        };
        // Only the machine it was asked of speaks for a step.
        if self.steps.get(step).map(|p| &p.host) != Some(host) {
            return Ok((Input::Tick, Also::Nothing));
        }
        let epoch = self.epochs.entry(step.to_owned()).or_default();
        if event.observed.epoch < *epoch {
            return Ok((Input::Tick, Also::Nothing));
        }
        *epoch = event.observed.epoch;
        let state = event.observed.status.get("state").and_then(Value::as_str);
        let ended = match state {
            Some("started") => {
                let step = step.to_owned();
                return Ok((Input::Started { step: step.clone() }, Also::Started(step)));
            }
            Some("backed_up") => Ended::BackedUp,
            Some("pruned") => Ended::Pruned,
            Some("collected") => Ended::Collected,
            Some("failed") => {
                let why = event.observed.status.get("reason").and_then(Value::as_str);
                Ended::Failed(why.unwrap_or_default().chars().take(200).collect())
            }
            Some("unknown") => Ended::Unknown,
            _ => return Ok((Input::Tick, Also::Nothing)),
        };
        Ok((
            Input::Ended {
                step: step.to_owned(),
                ended,
            },
            Also::Nothing,
        ))
    }
}

const ANOTHER: &str = "it isn't from that machine's driver";

impl Workload {
    /// A decision of admission's. Only a granted request about backups is
    /// for this controller, and each such request gets an answer; any other
    /// decision is the log's time.
    fn decided(&self, read: Read) -> Result<(Input, Also), NotTaken> {
        let decision: Decision = serde_json::from_slice(read.payload)
            .ok()
            .filter(|d: &Decision| d.format == 1)
            .ok_or(NotTaken::Unreadable("it isn't a decision"))?;
        let kind = decision.kind.as_deref().unwrap_or_default();
        if decision.outcome != "granted" || (kind != body::SCHEDULE && kind != body::NOW) {
            return Ok((Input::Tick, Also::Nothing));
        }
        let vm = decision.key.unwrap_or_default();
        let answer = |outcome: &'static str| Also::Answer {
            request: decision.request,
            vm: vm.clone(),
            outcome,
        };
        if !vm_name_ok(&vm) {
            return Ok((Input::Tick, answer("invalid")));
        }
        if kind == body::NOW {
            if body::now(&decision.body).is_err() {
                return Ok((Input::Tick, answer("invalid")));
            }
            // A name with no VM would wait in the state for ever.
            if !self.controller.is_placed(&vm) {
                return Ok((Input::Tick, answer("no_vm")));
            }
            return Ok((Input::Now { vm: vm.clone() }, answer("asked")));
        }
        let Ok(schedule) = body::schedule(&decision.body) else {
            return Ok((Input::Tick, answer("invalid")));
        };
        let (has, count) = self.controller.schedules(&vm);
        if schedule.is_some() && !has && count >= MAX_SCHEDULES {
            return Ok((Input::Tick, answer("too_many")));
        }
        let value = schedule.map(|s| {
            bytes(
                &json!({"format": 1, "every_s": s.every_s, "keep": {"last": s.keep.last,
                "daily": s.keep.daily, "weekly": s.keep.weekly, "monthly": s.keep.monthly}}),
            )
        });
        Ok((
            Input::Schedule {
                vm: vm.clone(),
                schedule,
            },
            Also::Schedule {
                request: decision.request,
                vm,
                value,
            },
        ))
    }
}

/// What vm-placement says of a VM: where it is, or that it is gone.
fn placed(read: Read) -> Result<Input, NotTaken> {
    let key = std::str::from_utf8(read.key).map_err(|_| NotTaken::Unreadable("its key"))?;
    let Some(vm) = key.strip_prefix("vm/") else {
        return Ok(Input::Tick);
    };
    let host = match read.payload {
        [] => None,
        bytes => {
            let w: Whereabouts = serde_json::from_slice(bytes)
                .ok()
                .filter(|w: &Whereabouts| w.format == 1 && vm_name_ok(&w.host))
                .ok_or(NotTaken::Unreadable("it isn't a VM's whereabouts"))?;
            Some(w.host)
        }
    };
    Ok(Input::Placed {
        vm: vm.to_owned(),
        host,
    })
}

fn event(bytes: &[u8]) -> Option<EventWire> {
    let e: Envelope = serde_json::from_slice(bytes).ok()?;
    (e.format == EVENT_FORMAT).then_some(e.value)
}

fn what_wire(what: &What) -> Value {
    match what {
        What::BackUp { vm, backup } => json!({"kind": "back_up", "vm": vm, "backup": backup}),
        What::Prune { vm, backups } => json!({"kind": "prune", "vm": vm, "backups": backups}),
        What::Collect => json!({"kind": "collect"}),
    }
}

/// The key of a step's entry in `desired`.
pub fn step_key(step: &str) -> String {
    format!("{STEP}{step}")
}

/// A step that has its go, as its entry says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Going {
    pub host: String,
    pub what: What,
    /// When it has to be over, in seconds since 1970.
    pub until_s: i64,
}

/// Reads a step's entry. `None` without the go: such a step does nothing yet.
pub fn going(entry: &[u8]) -> Option<Going> {
    let entry: Value = serde_json::from_slice(entry).ok()?;
    let text = |of: &Value, name: &str| of.get(name)?.as_str().map(str::to_owned);
    let go = entry.get("go")?.as_bool()? && entry.get("format")?.as_u64()? == 1;
    let what = entry.get("what")?;
    let what = match what.get("kind")?.as_str()? {
        "back_up" => What::BackUp {
            vm: text(what, "vm")?,
            backup: text(what, "backup")?,
        },
        "prune" => What::Prune {
            vm: text(what, "vm")?,
            backups: what
                .get("backups")?
                .as_array()?
                .iter()
                .map(|b| b.as_str().map(str::to_owned))
                .collect::<Option<_>>()?,
        },
        "collect" => What::Collect,
        _ => return None,
    };
    let started_s = entry.get("started_s")?.as_i64()?;
    let until_s = started_s.checked_add(entry.get("deadline_s")?.as_i64()?)?;
    let host = text(&entry, "host")?;
    go.then_some(Going {
        host,
        what,
        until_s,
    })
}

fn bytes(v: &Value) -> Vec<u8> {
    v.to_string().into_bytes()
}

/// A VM's or a machine's name: 1 to 64 of a-z, 0-9 and `-`.
pub fn vm_name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Felix's name for the service that runs the backup steps on a machine,
/// [`SERVICE`]: the SHA-256 in hex of the issuer's name, `|` and the
/// service's subject (0009). Nothing for a machine or an incarnation that
/// isn't written as one.
pub fn principal(issuer: &str, host: &str, incarnation: &str) -> Option<String> {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if !vm_name_ok(host) || incarnation.len() != 32 || !incarnation.bytes().all(hex) {
        return None;
    }
    let subject = format!("{issuer}|nl/{host}/{incarnation}/{SERVICE}");
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(subject.as_bytes()) {
        // Writing to a String can't fail.
        let _ = write!(out, "{b:02x}");
    }
    Some(out)
}

#[cfg(test)]
mod tests;
