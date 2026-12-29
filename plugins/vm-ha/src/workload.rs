//! `vm-ha` as a felixd workload reads and writes it (vm-ha.md, "As built:
//! the workload's records"). What it decides is [`step`]'s. Read with
//! serde_json alone, so it builds for Wasm.
//!
//! | Reads | Key | |
//! |---|---|---|
//! | [`PLACEMENT`] | `ha/<vm>` | Where a VM runs: `{"format": 1, "machine", "start", "vcpus", "memory_mib", "disks", "grace_s", "spread"?}`, `spread` as `<owner>/<spread>`; no value once it is deleted |
//! | [`COPIES`] | `volume/<volume>` | volume-copies' record: `hosts`, the machines with a current copy. Opening it elsewhere fences the old holder |
//! | [`NETWORK`] | `port/<vm>` | The machine the VM's port is on now: `{"format": 1, "machine"}` |
//! | [`OBSERVED`] | `vm-qemu.host.<host>` | What a machine's VM driver says of it: `incarnation`, `vcpus`, `memory_mib` |
//!
//! A disk that no record here says is fenced, such as a file on one
//! machine, is not: its VM is reported `lost` and stays. felixd's leases are
//! not on the log, so a machine has its lease while its VM driver is heard
//! from, as volume-copies counts it: one heard from no more for [`LAPSE_S`]
//! of the plugin's time, while others are, has lost it. The plugin's time
//! moves on by at most [`MOST_S`] a report, so neither a gap in which none
//! was heard from nor a broker whose clock is far ahead makes a machine
//! lapse.
//!
//! | Writes | Key | |
//! |---|---|---|
//! | `out` | `port/<vm>` | Move the VM's port: `{"format": 1, "from", "to"}` |
//! | `out` | `moved/<vm>` | The VM's new start: `{"format": 1, "number", "machine"}`, which vm-placement takes as its own. Not `start/`, which is a volume's and volume-copies reads |
//! | `out` | `start/<volume>` | The same start for each of its disks, which volume-copies takes |
//! | `out` | `report/<vm>` | `{"format": 1, "state", ...}`: `moving`, `moved`, `lost`, `waiting`, `refused`; a move that couldn't keep the VM's spread has `"apart": false` |
//!
//! A deleted VM's keys are taken out, its disks' starts among them.
//!
//! [`step`]: crate::step

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::step::{Input, Machine, Need, Output, Priority, Report, Step};

/// vm-placement's output, which says where each VM runs.
pub const PLACEMENT: &str = "wl.vm-placement.out";
/// volume-copies' output: each volume of two copies.
pub const COPIES: &str = "wl.volume-copies.out";
/// The network controller's output: where each VM's port is.
pub const NETWORK: &str = "wl.ipam.out";
/// The VM drivers' events.
pub const OBSERVED: &str = "obs.vm-qemu";
/// The plugin whose drivers say what a machine has.
pub const PLUGIN: &str = "vm-qemu";

/// How often a machine's driver says what its machine is.
pub const REPORT_S: i64 = 10;
/// How long a machine goes unheard, by the plugin's time, before it counts
/// as without its lease.
pub const LAPSE_S: i64 = 3 * REPORT_S;

/// The most the plugin's time moves on for one report: a little more than
/// the time between two reports of one machine.
pub const MOST_S: i64 = REPORT_S + 5;

/// The plugin's own time, in seconds, as volume-copies keeps it.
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
/// The most disks a VM has.
const MAX_DISKS: usize = 64;

const HOST: &str = "vm-qemu.host.";

/// The workload's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The name of the cluster's issuer, part of each driver's principal.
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
                other => return Err(format!("vm-ha has no setting {other}")),
            }
        }
        Ok(Settings {
            issuer: issuer.ok_or("issuer is not set")?,
        })
    }
}

/// A record to write to the output. Without a value its key is taken out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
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
    step: Step,
    /// Each machine's driver, by the principal it said its machine with.
    drivers: BTreeMap<String, String>,
    /// When each machine's driver was last heard from, by the plugin's time.
    heard: BTreeMap<String, i64>,
    /// The machines whose lease is held, as this workload has told the step.
    held: BTreeSet<String>,
    clock: Clock,
    /// Each VM's disks, for the starts of its volumes.
    disks: BTreeMap<String, Vec<String>>,
    /// The keys each VM has in the output, so they go with it.
    keys: BTreeMap<String, BTreeSet<String>>,
    /// Storage-box volume IDs announced on `PLACEMENT` (`box-volume/<id>`).
    /// Unlike `volume-copies` volumes, these are reassigned by `vm-placement`
    /// via `moved/<vm>` and do not use `start/<disk>` on `volume-copies`.
    #[serde(default)]
    boxed_volumes: BTreeSet<String>,
}

/// A move's report, with `"apart": false` if its spread couldn't be kept.
fn apart(mut report: Value, beside: bool) -> Value {
    if let (true, Some(map)) = (beside, report.as_object_mut()) {
        map.insert("apart".to_owned(), Value::Bool(false));
    }
    report
}

#[derive(Deserialize)]
struct PlacedWire {
    format: u32,
    machine: String,
    start: u64,
    #[serde(default)]
    vcpus: u32,
    #[serde(default)]
    memory_mib: u64,
    #[serde(default)]
    disks: Vec<String>,
    grace_s: Option<i64>,
    #[serde(default)]
    spread: Option<String>,
    #[serde(default)]
    priority: Priority,
}

#[derive(Deserialize)]
struct VolumeWire {
    format: u32,
    #[serde(default)]
    hosts: BTreeSet<String>,
}

#[derive(Deserialize)]
struct OpenRefusedWire {
    format: u32,
    machine: String,
    start: u64,
}

#[derive(Deserialize)]
struct PortWire {
    format: u32,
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
    vcpus: u32,
    #[serde(default)]
    memory_mib: u64,
}

impl Workload {
    /// The underlying failover state machine, for read-only inspection and
    /// what-if node-loss simulation (`crate::simulate`).
    pub fn state(&self) -> &Step {
        &self.step
    }

    /// The state for a person: how much of each thing there is. The whole
    /// state of a large cluster would take more than a step's fuel to write.
    pub fn inspect(&self) -> Value {
        let [machines, leases, lost, vms, volumes, moving, waiting] = self.step.counts();
        json!({"format": 1, "machines": machines, "leases": leases, "lost": lost,
            "vms": vms, "volumes": volumes, "moving": moving, "waiting": waiting})
    }

    /// Takes one record, and gives what it causes, in order.
    pub fn step(&mut self, settings: &Settings, read: Read) -> Result<Vec<Written>, NotTaken> {
        if read.payload.len() > MAX_RECORD {
            return Err(NotTaken::Unreadable("it is over 64 KiB"));
        }
        let key = std::str::from_utf8(read.key).map_err(|_| NotTaken::Unreadable("its key"))?;
        let inputs = match read.stream {
            PLACEMENT => self.placed(key, read.payload)?,
            COPIES => self.copies(key, read.payload)?,
            NETWORK => port(key, read.payload)?,
            OBSERVED => self.observed(settings, read)?,
            stream => return Err(NotTaken::Input(stream.to_owned())),
        };
        let mut out = Vec::new();
        for input in inputs {
            out.extend(self.step.step(input));
        }
        for input in self.lapses() {
            out.extend(self.step.step(input));
        }
        out.extend(self.step.step(Input::Tick { at: self.clock.now }));
        let mut written = Vec::new();
        if read.stream == PLACEMENT
            && read.payload.is_empty()
            && let Some(vm) = key.strip_prefix("ha/")
        {
            for key in self.keys.remove(vm).into_iter().flatten() {
                written.push(Written { key, value: None });
            }
        }
        for o in out {
            self.output(o, &mut written);
        }
        Ok(written)
    }

    fn write(&mut self, vm: &str, key: String, value: Vec<u8>, written: &mut Vec<Written>) {
        self.keys
            .entry(vm.to_owned())
            .or_default()
            .insert(key.clone());
        written.push(Written {
            key,
            value: Some(value),
        });
    }

    fn output(&mut self, o: Output, written: &mut Vec<Written>) {
        match o {
            Output::MovePort { vm, from, to } => {
                let value = bytes(&json!({"format": 1, "from": from, "to": to}));
                self.write(&vm, format!("port/{vm}"), value, written);
            }
            Output::Start { vm, start, machine } => {
                let value = bytes(&json!({"format": 1, "number": start, "machine": machine}));
                let disks = self.disks.get(&vm).cloned().unwrap_or_default();
                for disk in disks {
                    if !self.boxed_volumes.contains(&disk) {
                        self.write(&vm, format!("start/{disk}"), value.clone(), written);
                    }
                }
                self.write(&vm, format!("moved/{vm}"), value, written);
            }
            Output::Report { vm, report } => {
                let value = match report {
                    Report::Moving { to, beside } => {
                        apart(json!({"format": 1, "state": "moving", "to": to}), beside)
                    }
                    Report::Moved { to, start, beside } => apart(
                        json!({"format": 1, "state": "moved", "to": to, "start": start}),
                        beside,
                    ),
                    Report::Lost { disk } => json!({"format": 1, "state": "lost", "disk": disk}),
                    Report::Waiting => json!({"format": 1, "state": "waiting"}),
                    Report::Refused => json!({"format": 1, "state": "refused"}),
                };
                self.write(&vm, format!("report/{vm}"), bytes(&value), written);
            }
        }
    }

    fn lapses(&mut self) -> Vec<Input> {
        let mut inputs = Vec::new();
        for (machine, at) in &self.heard {
            let lapse = at.saturating_add(LAPSE_S);
            if lapse <= self.clock.now && self.held.remove(machine) {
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
        if !self.held.insert(machine.to_owned()) {
            return Vec::new();
        }
        vec![Input::Lease {
            machine: machine.to_owned(),
            held: true,
            at,
        }]
    }

    fn placed(&mut self, key: &str, payload: &[u8]) -> Result<Vec<Input>, NotTaken> {
        if let Some(volume) = key.strip_prefix("box-volume/") {
            if payload.is_empty() {
                self.boxed_volumes.remove(volume);
                return Ok(vec![Input::VolumeDeleted {
                    id: volume.to_owned(),
                }]);
            }
            let hosts = serde_json::from_slice(payload)
                .ok()
                .filter(|v: &VolumeWire| v.format == 1)
                .ok_or(NotTaken::Unreadable(
                    "it isn't a storage-box volume's record",
                ))?
                .hosts;
            self.boxed_volumes.insert(volume.to_owned());
            return Ok(vec![Input::Volume {
                id: volume.to_owned(),
                hosts,
                fenced: true,
            }]);
        }
        let Some(vm) = key.strip_prefix("ha/") else {
            return Ok(Vec::new());
        };
        if payload.is_empty() {
            self.disks.remove(vm);
            return Ok(vec![Input::Deleted { vm: vm.to_owned() }]);
        }
        let p: PlacedWire = serde_json::from_slice(payload)
            .ok()
            .filter(|p: &PlacedWire| p.format == 1 && p.disks.len() <= MAX_DISKS)
            .ok_or(NotTaken::Unreadable("it isn't where a VM runs"))?;
        self.disks.insert(vm.to_owned(), p.disks.clone());
        Ok(vec![Input::Placed {
            vm: vm.to_owned(),
            machine: p.machine,
            start: p.start,
            need: Need {
                vcpus: p.vcpus,
                memory_mib: p.memory_mib,
            },
            disks: p.disks,
            grace_s: p.grace_s,
            group: p.spread,
            priority: p.priority,
        }])
    }

    /// A volume of two copies, or a refused open for one: opened elsewhere,
    /// it fences the old holder; a refused open (`NotCurrent`) means the old
    /// holder dropped it first, so any VM using it at that start is reported
    /// `refused`.
    fn copies(&self, key: &str, payload: &[u8]) -> Result<Vec<Input>, NotTaken> {
        if let Some(volume) = key.strip_prefix("volume/") {
            if payload.is_empty() {
                return Ok(vec![Input::VolumeDeleted {
                    id: volume.to_owned(),
                }]);
            }
            let hosts = serde_json::from_slice(payload)
                .ok()
                .filter(|v: &VolumeWire| v.format == 1)
                .ok_or(NotTaken::Unreadable("it isn't a volume's record"))?
                .hosts;
            return Ok(vec![Input::Volume {
                id: volume.to_owned(),
                hosts,
                fenced: true,
            }]);
        }
        if let Some(volume) = key.strip_prefix("open-refused/") {
            if payload.is_empty() {
                return Ok(Vec::new());
            }
            let r: OpenRefusedWire = serde_json::from_slice(payload)
                .ok()
                .filter(|r: &OpenRefusedWire| r.format == 1)
                .ok_or(NotTaken::Unreadable("it isn't a refused open"))?;
            let inputs = self
                .disks
                .iter()
                .filter(|(vm, disks)| {
                    disks.iter().any(|d| d == volume)
                        && self.step.vm_at(vm) == Some((r.machine.as_str(), r.start))
                })
                .map(|(vm, _)| Input::OpenRefused { vm: vm.clone() })
                .collect();
            return Ok(inputs);
        }
        Ok(Vec::new())
    }

    fn observed(&mut self, settings: &Settings, read: Read) -> Result<Vec<Input>, NotTaken> {
        let e: Envelope = serde_json::from_slice(read.payload)
            .ok()
            .filter(|e: &Envelope| e.format == 1)
            .ok_or(NotTaken::Unreadable("it isn't a driver's event"))?;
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
                .map_err(|_| NotTaken::Unreadable("it doesn't say what the machine has"))?;
            let who = principal(&settings.issuer, of, &said.incarnation);
            if who.as_deref() != Some(publisher) {
                return Err(NotTaken::Unreadable(ANOTHER));
            }
            self.drivers.insert(machine.clone(), publisher.to_owned());
            let mut inputs = vec![Input::Machine {
                name: machine.clone(),
                facts: Machine {
                    vcpus: said.vcpus,
                    memory_mib: said.memory_mib,
                },
            }];
            inputs.extend(self.heard_from(&machine, at));
            return Ok(inputs);
        }
        if self.drivers.get(&machine).map(String::as_str) != Some(publisher) {
            return Err(NotTaken::Unreadable(ANOTHER));
        }
        Ok(self.heard_from(&machine, at))
    }
}

const ANOTHER: &str = "it isn't from that machine's driver";

fn port(key: &str, payload: &[u8]) -> Result<Vec<Input>, NotTaken> {
    let Some(vm) = key.strip_prefix("port/") else {
        return Ok(Vec::new());
    };
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    let p: PortWire = serde_json::from_slice(payload)
        .ok()
        .filter(|p: &PortWire| p.format == 1)
        .ok_or(NotTaken::Unreadable("it isn't where a port is"))?;
    Ok(vec![Input::PortMoved {
        vm: vm.to_owned(),
        machine: p.machine,
    }])
}

fn bytes(v: &Value) -> Vec<u8> {
    v.to_string().into_bytes()
}

fn name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Felix's name for the VM driver on a machine: the SHA-256 in hex of the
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
