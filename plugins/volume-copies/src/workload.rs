//! `volume-copies` as a felixd workload reads and writes it
//! (storage-replicated.md, "As built: the workload's records"). What it
//! decides is [`controller`]'s. Read with serde_json alone, so it builds for
//! Wasm.
//!
//! | Reads | Key | |
//! |---|---|---|
//! | [`DECISIONS`] | | Granted [`USE_COPY`] orders, keyed by the volume |
//! | [`PLACEMENT`] | `copies/<volume>` | A volume of two copies to make (`{"format": 1, "length", "labels"}`), or deleted (no value) |
//! | [`PLACEMENT`], [`HA`] | `start/<volume>` | A new start of the VM that uses it: `{"format": 1, "number", "machine"}` |
//! | [`OBSERVED`] | `storage-replicated.host.<host>` | What a machine's service says of its machine: `incarnation`, `room_bytes`, `labels`, `plugins`, and `peer`, the address its keeper takes sessions on |
//! | [`OBSERVED`] | `storage-replicated.ask.<volume>` | A machine's request: `open`, `drop`, `add`, `close`, `made` |
//!
//! A request counts only from the machine's own service, by the principal
//! its machine's claim gives (0009). felixd's leases are not on the log, so
//! a machine has its lease here while its service is heard from: one heard
//! from no more for [`LAPSE_S`] of the plugin's own time, while others are,
//! has lost it, as felixd counts a node gone after three intervals without
//! its facts. The plugin's time ([`Clock`]) moves on by what each report is
//! newer than the newest before it, at most [`MOST_S`] a report, as
//! vm-placement's does: a log that was quiet for everyone, or a broker whose
//! clock is far ahead for a while, moves it on by no more than one report's
//! worth, so neither makes a machine lapse.
//!
//! | Writes | Key | |
//! |---|---|---|
//! | `desired` | `storage-replicated.volume.<volume>` | `{"format": 1, "hosts", "peers", "record"}`: the machines of the current copies, the keepers' addresses of the machines with a copy, and the record |
//! | `out` | `volume/<volume>` | The same, for vm-ha and vm-placement |
//! | `desired` | `storage-replicated.host.<host>` | `{"format": 1, "volumes": [...]}`: the volumes with a copy placed or kept there |
//! | `out` | `unplaced/<volume>`, `rebuild/<volume>`, `stale-start/<volume>` | Why a volume has no machines yet (it is tried again whenever a machine's facts change, a machine is back or a volume goes), a copy being made again, a start passed over. Each is taken out once the volume is placed, the copy is made or the volume is deleted |
//! | `answers` | the request's offset | `{"format": 1, "volume", "from", "outcome"}`, and `word` when refused |
//!
//! [`controller`]: crate::controller

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::controller::{Controller, Input, Output};
use crate::place::{Machine, PLUGIN};
use crate::record::{Ask, Record, Start};

/// Admission's decisions.
pub const DECISIONS: &str = "wl.admission.out";
/// vm-placement's output: volumes of two copies, and starts.
pub const PLACEMENT: &str = "wl.vm-placement.out";
/// vm-ha's output: its starts on another machine.
pub const HA: &str = "wl.vm-ha.out";
/// The machines' services' events.
pub const OBSERVED: &str = "obs.storage-replicated";
/// An operator's order to accept a copy that is behind:
/// `{"machine", "confirmed_off"}`, keyed by the volume, grant `volume.force`.
pub const USE_COPY: &str = "ninelives:volume/use-copy@1";

/// How often a machine's service says what its machine is.
pub const REPORT_S: i64 = 10;
/// How long a machine goes unheard, by the plugin's time, before it counts
/// as without its lease.
pub const LAPSE_S: i64 = 3 * REPORT_S;

/// The most the plugin's time moves on for one report: a little more than
/// the time between two reports of one machine.
pub const MOST_S: i64 = REPORT_S + 5;

/// The plugin's own time, in seconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Clock {
    /// The plugin's time.
    pub now: i64,
    /// The log's time of the newest report.
    pub newest: i64,
}

impl Clock {
    /// A report at `at`, by the log's time. Gives the plugin's time.
    pub fn spoke(&mut self, at: i64) -> i64 {
        if self.newest == 0 {
            // The first report starts the plugin's time where the log's is.
            self.newest = at;
            self.now = at;
            return at;
        }
        let passed = at.saturating_sub(self.newest).clamp(0, MOST_S);
        self.now = self.now.saturating_add(passed);
        self.newest = self.newest.max(at);
        self.now
    }
}

/// The longest record read.
pub const MAX_RECORD: usize = 64 * 1024;

const HOST: &str = "storage-replicated.host.";
const ASK: &str = "storage-replicated.ask.";
const VOLUME: &str = "storage-replicated.volume.";

/// The workload's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The name of the cluster's issuer, part of each service's principal.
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
                other => return Err(format!("volume-copies has no setting {other}")),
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
    Desired,
    Out,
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
    Unreadable(&'static str),
    Input(String),
}

/// A record read.
#[derive(Debug, Clone, Copy)]
pub struct Read<'a> {
    pub stream: &'a str,
    pub offset: u64,
    pub key: &'a [u8],
    pub payload: &'a [u8],
    pub publisher: Option<&'a str>,
    pub at_ms: u64,
}

/// The workload's state, as a snapshot has it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Workload {
    controller: Controller,
    /// Each machine's service, by the principal it said its machine with.
    services: BTreeMap<String, String>,
    /// When each machine's service was last heard from, by the plugin's time.
    heard: BTreeMap<String, i64>,
    clock: Clock,
    /// The keys in `out` that say why of a volume: `unplaced/`, `rebuild/`
    /// and `stale-start/`, so each is taken out when it no longer holds.
    noted: BTreeSet<String>,
    /// The machines of each volume's list.
    on: BTreeMap<String, BTreeSet<String>>,
    /// Each machine's list.
    listed: BTreeMap<String, BTreeSet<String>>,
    /// Where each machine's keeper takes sessions, as its service says.
    peers: BTreeMap<String, String>,
    /// Each volume's name, by its id, as vm-placement wrote it: an
    /// operator's `use-copy` names the volume.
    names: BTreeMap<String, String>,
    /// Machines whose address changed in this step: their volumes' entries
    /// are written again.
    #[serde(skip)]
    readdressed: Vec<String>,
}

#[derive(Deserialize)]
struct Decision {
    format: u32,
    outcome: String,
    #[serde(rename = "type")]
    kind: Option<String>,
    key: Option<String>,
    #[serde(default)]
    body: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UseCopyBody {
    machine: String,
    #[serde(default)]
    confirmed_off: bool,
}

#[derive(Deserialize)]
struct Make {
    format: u32,
    length: u64,
    #[serde(default)]
    labels: BTreeSet<String>,
    /// vm-placement's name for it, which an operator's order names.
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct StartWire {
    format: u32,
    number: u64,
    machine: String,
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
    host: String,
}

#[derive(Deserialize)]
struct HostWire {
    incarnation: String,
    #[serde(default)]
    room_bytes: u64,
    #[serde(default)]
    labels: BTreeSet<String>,
    #[serde(default)]
    plugins: BTreeSet<String>,
    #[serde(default)]
    peer: Option<String>,
}

/// An address a keeper takes sessions on: `ADDR:PORT`.
fn peer_ok(peer: &str) -> bool {
    peer.len() <= 64 && peer.parse::<std::net::SocketAddr>().is_ok()
}

/// The longest volume name taken: vm-placement's are 80 bytes at most.
const MAX_NAME: usize = 128;

/// The most labels or plugins a machine has.
const MAX_LABELS: usize = 64;

impl Workload {
    /// What the controller holds, for `fx` and for tests.
    pub fn controller(&self) -> &Controller {
        &self.controller
    }

    /// Populates derived caches skipped by snapshots.
    pub fn warm(&mut self) {
        self.controller.warm();
    }

    /// The state for a person: how much of each thing there is. The whole
    /// state of a large cluster would take more than a step's fuel to write.
    pub fn inspect(&self) -> Value {
        let c = &self.controller;
        let rebuilding = c
            .volumes
            .values()
            .filter(|r| !r.replacing.is_empty())
            .count();
        json!({"format": 1, "machines": c.machines.len(), "leases": c.leases.len(),
            "lost": c.lost.len(), "volumes": c.volumes.len(), "unplaced": c.unplaced.len(),
            "rebuilding": rebuilding})
    }

    /// Takes one record, and gives what it causes, in order.
    pub fn step(&mut self, settings: &Settings, read: Read) -> Result<Vec<Written>, NotTaken> {
        if read.payload.len() > MAX_RECORD {
            return Err(NotTaken::Unreadable("it is over 64 KiB"));
        }
        let inputs = match read.stream {
            DECISIONS => decided(read, &self.names)?,
            PLACEMENT => placement(read, Some(&mut self.names))?,
            HA => placement(read, None)?,
            OBSERVED => self.observed(settings, read)?,
            stream => return Err(NotTaken::Input(stream.to_owned())),
        };
        let mut out = Vec::new();
        for input in inputs {
            out.extend(self.controller.step(input));
        }
        // Machines that stopped being heard from, and what their being away
        // for long has come to.
        for input in self.lapses() {
            out.extend(self.controller.step(input));
        }
        out.extend(self.controller.step(Input::Tick { at: self.clock.now }));
        let mut written = Vec::new();
        let mut touched = BTreeSet::new();
        for o in out {
            self.output(o, read.offset, &mut touched, &mut written);
        }
        self.list(&touched, &mut written);
        self.readdress(&mut written);
        Ok(written)
    }

    /// Writes again the entry of each volume on a machine whose keeper's
    /// address changed, so its holder finds it there.
    fn readdress(&mut self, written: &mut Vec<Written>) {
        for machine in std::mem::take(&mut self.readdressed) {
            let volumes = self.listed.get(&machine).cloned().unwrap_or_default();
            for volume in volumes {
                let Some(record) = self.controller.volumes.get(&volume) else {
                    continue;
                };
                let value = self.volume_value(record);
                written.push(Written {
                    to: To::Desired,
                    key: format!("{VOLUME}{volume}"),
                    value: Some(value.clone()),
                });
                written.push(Written {
                    to: To::Out,
                    key: format!("volume/{volume}"),
                    value: Some(value),
                });
            }
        }
    }

    /// A volume's entry: the machines of its current copies, the keepers'
    /// addresses of the machines with a copy, and its record. Written straight
    /// to bytes, which costs a large step far less fuel than a `Value` first.
    fn volume_value(&self, record: &Record) -> Vec<u8> {
        let hosts = record
            .current
            .iter()
            .filter_map(|c| record.copies.get(c))
            .collect();
        let peers = record
            .copies
            .values()
            .chain(&record.placed)
            .filter_map(|m| Some((m, self.peers.get(m)?)))
            .collect();
        serde_json::to_vec(&VolumeOut {
            format: 1,
            hosts,
            peers,
            record,
        })
        .unwrap_or_default()
    }

    /// A machine heard from again gets its lease back; one unheard for
    /// [`LAPSE_S`] of the plugin's time loses it, at the time it lapsed.
    fn lapses(&mut self) -> Vec<Input> {
        let mut inputs = Vec::new();
        for (machine, at) in &self.heard {
            let lapse = at.saturating_add(LAPSE_S);
            if lapse <= self.clock.now && self.controller.leases.contains(machine) {
                inputs.push(Input::Lease {
                    machine: machine.clone(),
                    held: false,
                    at: lapse,
                });
            }
        }
        inputs
    }

    fn heard_from(&mut self, machine: &str, at: i64) -> Vec<Input> {
        let at = self.clock.spoke(at);
        self.heard.insert(machine.to_owned(), at);
        if self.controller.leases.contains(machine) {
            return Vec::new();
        }
        vec![Input::Lease {
            machine: machine.to_owned(),
            held: true,
            at,
        }]
    }

    fn output(
        &mut self,
        o: Output,
        offset: u64,
        touched: &mut BTreeSet<String>,
        written: &mut Vec<Written>,
    ) {
        match o {
            Output::Record { volume, record } => {
                if record.replacing.is_empty() {
                    self.unnote(format!("rebuild/{volume}"), written);
                }
                self.unnote(format!("open-refused/{volume}"), written);
                let value = self.volume_value(&record);
                written.push(Written {
                    to: To::Desired,
                    key: format!("{VOLUME}{volume}"),
                    value: Some(value.clone()),
                });
                written.push(Written {
                    to: To::Out,
                    key: format!("volume/{volume}"),
                    value: Some(value),
                });
                touched.insert(volume);
            }
            Output::Placed { volume, .. } => {
                self.unnote(format!("unplaced/{volume}"), written);
                self.unnote(format!("stale-start/{volume}"), written);
                touched.insert(volume);
            }
            Output::Dropped { volume, .. } => {
                touched.insert(volume);
            }
            Output::Unplaced { volume, passed } => self.note(
                format!("unplaced/{volume}"),
                &json!({"format": 1, "passed": passed}),
                written,
            ),
            Output::Answer {
                volume,
                from,
                outcome,
            } => {
                let mut value = json!({"format": 1, "volume": volume, "from": from});
                if let Some(map) = value.as_object_mut() {
                    match outcome {
                        Ok(()) => {
                            map.insert("outcome".to_owned(), json!("accepted"));
                        }
                        Err(refusal) => {
                            map.insert("outcome".to_owned(), json!("refused"));
                            map.insert("word".to_owned(), json!(refusal));
                        }
                    }
                }
                written.push(Written {
                    to: To::Answers,
                    key: offset.to_string(),
                    value: Some(bytes(&value)),
                });
            }
            Output::StaleStart { volume, start } => self.note(
                format!("stale-start/{volume}"),
                &json!({"format": 1, "number": start.number, "machine": start.machine}),
                written,
            ),
            Output::Deleted { volume, machines } => {
                for why in ["unplaced", "rebuild", "stale-start", "open-refused"] {
                    self.unnote(format!("{why}/{volume}"), written);
                }
                // One that only waited had no record.
                if !machines.is_empty() {
                    written.push(Written {
                        to: To::Desired,
                        key: format!("{VOLUME}{volume}"),
                        value: None,
                    });
                    written.push(Written {
                        to: To::Out,
                        key: format!("volume/{volume}"),
                        value: None,
                    });
                }
                touched.insert(volume);
            }
            Output::Rebuild { volume, gone, new } => self.note(
                format!("rebuild/{volume}"),
                &json!({"format": 1, "gone": gone, "new": new}),
                written,
            ),
            Output::OpenRefused {
                volume,
                machine,
                start,
            } => self.note(
                format!("open-refused/{volume}"),
                &json!({"format": 1, "machine": machine, "start": start}),
                written,
            ),
        }
    }

    /// Writes why of a volume in `out`, and keeps its key.
    fn note(&mut self, key: String, value: &Value, written: &mut Vec<Written>) {
        written.push(Written {
            to: To::Out,
            key: key.clone(),
            value: Some(bytes(value)),
        });
        self.noted.insert(key);
    }

    /// Takes a why out of `out`, if it is there.
    fn unnote(&mut self, key: String, written: &mut Vec<Written>) {
        if self.noted.remove(&key) {
            written.push(Written {
                to: To::Out,
                key,
                value: None,
            });
        }
    }

    /// Writes the list of every machine whose volumes changed.
    fn list(&mut self, touched: &BTreeSet<String>, written: &mut Vec<Written>) {
        let mut changed = BTreeSet::new();
        for volume in touched {
            let now: BTreeSet<String> = self
                .controller
                .volumes
                .get(volume)
                .map(|r| r.placed.iter().chain(r.copies.values()).cloned().collect())
                .unwrap_or_default();
            let was = self.on.remove(volume).unwrap_or_default();
            for gone in was.difference(&now) {
                if let Some(list) = self.listed.get_mut(gone) {
                    list.remove(volume);
                }
                changed.insert(gone.clone());
            }
            for new in now.difference(&was) {
                self.listed
                    .entry(new.clone())
                    .or_default()
                    .insert(volume.clone());
                changed.insert(new.clone());
            }
            if !now.is_empty() {
                self.on.insert(volume.clone(), now);
            }
        }
        for machine in changed {
            let list = self.listed.get(&machine).filter(|l| !l.is_empty());
            let value = list.map(|volumes| {
                serde_json::to_vec(&ListOut { format: 1, volumes }).unwrap_or_default()
            });
            if value.is_none() {
                self.listed.remove(&machine);
            }
            written.push(Written {
                to: To::Desired,
                key: format!("{HOST}{machine}"),
                value,
            });
        }
    }

    /// A service's event, which counts only from the machine's own service.
    fn observed(&mut self, settings: &Settings, read: Read) -> Result<Vec<Input>, NotTaken> {
        let e: Envelope = serde_json::from_slice(read.payload)
            .ok()
            .filter(|e: &Envelope| e.format == 1)
            .ok_or(NotTaken::Unreadable("it isn't a service's event"))?;
        let event = e.value;
        let publisher = read
            .publisher
            .ok_or(NotTaken::Unreadable("nobody knows who published it"))?;
        let at = i64::try_from(read.at_ms / 1000).unwrap_or(i64::MAX);
        let machine = event.observed.host;
        if let Some(of) = event.resource.strip_prefix(HOST) {
            if of != machine {
                return Err(NotTaken::Unreadable("it is about another machine's claim"));
            }
            let said = HostWire::deserialize(&event.observed.status)
                .ok()
                .filter(|h| h.labels.len() <= MAX_LABELS && h.plugins.len() <= MAX_LABELS)
                .filter(|h| h.peer.as_deref().is_none_or(peer_ok))
                .ok_or(NotTaken::Unreadable("it doesn't say what the machine is"))?;
            let who = principal(&settings.issuer, of, &said.incarnation);
            if who.as_deref() != Some(publisher) {
                return Err(NotTaken::Unreadable(ANOTHER));
            }
            self.services.insert(machine.clone(), publisher.to_owned());
            if self.peers.get(&machine) != said.peer.as_ref() {
                match &said.peer {
                    Some(peer) => self.peers.insert(machine.clone(), peer.clone()),
                    None => self.peers.remove(&machine),
                };
                self.readdressed.push(machine.clone());
            }
            let mut inputs = vec![Input::Machine {
                name: machine.clone(),
                facts: Machine {
                    room_bytes: said.room_bytes,
                    labels: said.labels,
                    plugins: said.plugins,
                },
            }];
            inputs.extend(self.heard_from(&machine, at));
            return Ok(inputs);
        }
        if self.services.get(&machine).map(String::as_str) != Some(publisher) {
            return Err(NotTaken::Unreadable(ANOTHER));
        }
        let mut inputs = self.heard_from(&machine, at);
        if let Some(volume) = event.resource.strip_prefix(ASK) {
            let ask = Ask::deserialize(&event.observed.status)
                .map_err(|_| NotTaken::Unreadable("it isn't a request about a volume"))?;
            inputs.push(Input::Asked {
                from: machine,
                volume: volume.to_owned(),
                ask,
            });
        } else if !event.resource.starts_with("storage-replicated.") {
            return Err(NotTaken::Unreadable("it is about another plugin's"));
        }
        Ok(inputs)
    }
}

const ANOTHER: &str = "it isn't from that machine's service";

/// An operator's order to use a copy; any other decision is for others.
fn decided(read: Read, names: &BTreeMap<String, String>) -> Result<Vec<Input>, NotTaken> {
    let decision: Decision = serde_json::from_slice(read.payload)
        .ok()
        .filter(|d: &Decision| d.format == 1)
        .ok_or(NotTaken::Unreadable("it isn't a decision"))?;
    if decision.outcome != "granted" || decision.kind.as_deref() != Some(USE_COPY) {
        return Ok(Vec::new());
    }
    let name = decision
        .key
        .ok_or(NotTaken::Unreadable("an order without a volume"))?;
    // By its name, as the operator knows it; one vm-placement never named
    // is taken as an id, and the record answers for an unknown one.
    let volume = names
        .iter()
        .find(|(_, n)| **n == name)
        .map_or(name.clone(), |(id, _)| id.clone());
    let body = UseCopyBody::deserialize(&decision.body).map_err(|_| {
        NotTaken::Unreadable("a use-copy order is {\"machine\", \"confirmed_off\"}")
    })?;
    Ok(vec![Input::UseCopy {
        volume,
        machine: body.machine,
        confirmed_off: body.confirmed_off,
    }])
}

/// What vm-placement or vm-ha writes of a volume of two copies. Only
/// vm-placement, which keeps the volumes' `names`, makes and deletes them.
fn placement(
    read: Read,
    names: Option<&mut BTreeMap<String, String>>,
) -> Result<Vec<Input>, NotTaken> {
    let key = std::str::from_utf8(read.key).map_err(|_| NotTaken::Unreadable("its key"))?;
    if let Some(volume) = key.strip_prefix("start/") {
        // A deleted VM's starts are taken out; the record keeps the newest.
        if read.payload.is_empty() {
            return Ok(Vec::new());
        }
        let s: StartWire = serde_json::from_slice(read.payload)
            .ok()
            .filter(|s: &StartWire| s.format == 1)
            .ok_or(NotTaken::Unreadable("it isn't a start"))?;
        return Ok(vec![Input::Start {
            volume: volume.to_owned(),
            start: Start {
                number: s.number,
                machine: s.machine,
            },
        }]);
    }
    let (Some(volume), Some(names)) = (key.strip_prefix("copies/"), names) else {
        return Ok(Vec::new());
    };
    if read.payload.is_empty() {
        names.remove(volume);
        return Ok(vec![Input::Delete {
            volume: volume.to_owned(),
        }]);
    }
    let m: Make = serde_json::from_slice(read.payload)
        .ok()
        .filter(|m: &Make| m.format == 1 && m.labels.len() <= MAX_LABELS)
        .filter(|m: &Make| m.name.as_ref().is_none_or(|n| n.len() <= MAX_NAME))
        .ok_or(NotTaken::Unreadable("it isn't a volume to make"))?;
    if let Some(name) = m.name {
        names.insert(volume.to_owned(), name);
    }
    Ok(vec![Input::Make {
        volume: volume.to_owned(),
        length: m.length,
        labels: m.labels,
    }])
}

#[derive(Serialize)]
struct VolumeOut<'a> {
    format: u32,
    hosts: BTreeSet<&'a String>,
    peers: BTreeMap<&'a String, &'a String>,
    record: &'a Record,
}

#[derive(Serialize)]
struct ListOut<'a> {
    format: u32,
    volumes: &'a BTreeSet<String>,
}

fn bytes(v: &Value) -> Vec<u8> {
    v.to_string().into_bytes()
}

/// A machine's name: 1 to 64 of a-z, 0-9 and `-`.
fn name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Felix's name for the service on a machine: the SHA-256 in hex of the
/// issuer's name, `|` and the service's subject (0009).
pub fn principal(issuer: &str, host: &str, incarnation: &str) -> Option<String> {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if !name_ok(host) || incarnation.len() != 32 || !incarnation.bytes().all(hex) {
        return None;
    }
    let subject = format!("{issuer}|nl/{host}/{incarnation}/{PLUGIN}");
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(subject.as_bytes()) {
        // Writing to a String can't fail.
        let _ = write!(out, "{b:02x}");
    }
    Some(out)
}

#[cfg(test)]
mod tests;
