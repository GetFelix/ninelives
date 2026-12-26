//! The controller's state and its step: one input record in, the records it
//! causes out. Nothing here reads a clock or the node it runs on, so a
//! replay of the same inputs writes the same desired state.

use std::collections::{BTreeMap, BTreeSet};

use nl_vm_qemu::{Addressing, Bus, CloudInit, Disk, Firmware, Mac, Nic, Source, VmId, VmSpec};
use serde_json::json;

use crate::body::{self, BodyError, Need, StopAsk, VmAsk, VolumeAsk, Volumes};
use crate::pick::{self, Machine, Promised, Reason};

pub mod undo;

/// Where an input came from: the stream and the offset, which `fx why`
/// follows back to the request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cause {
    pub stream: String,
    pub offset: u64,
}

/// What an accepted decision asks of a VM or a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Create(VmAsk),
    Reconfigure(VmAsk),
    Start,
    Stop(StopAsk),
    Delete(Volumes),
    VolumeCreate(VolumeAsk),
    /// Grow to this many GiB.
    VolumeGrow(u32),
    VolumeDelete,
}

impl Action {
    fn of_volume(&self) -> bool {
        matches!(
            self,
            Self::VolumeCreate(_) | Self::VolumeGrow(_) | Self::VolumeDelete
        )
    }
}

/// The request types this controller acts on. A volume's snapshots, roll
/// backs and copies come with 0033's XFS partition.
pub const TYPES: [&str; 8] = [
    "ninelives:vm/create@1",
    "ninelives:vm/reconfigure@1",
    "ninelives:vm/start@1",
    "ninelives:vm/stop@1",
    "ninelives:vm/delete@1",
    "ninelives:volume/create@1",
    "ninelives:volume/grow@1",
    "ninelives:volume/delete@1",
];

/// An accepted decision's type and body, read. `None` for a type that is
/// not this controller's, which it passes over without an answer.
pub fn action(kind: &str, body: &serde_json::Value) -> Option<Result<Action, BodyError>> {
    Some(match kind {
        "ninelives:vm/create@1" => body::vm(body).map(Action::Create),
        "ninelives:vm/reconfigure@1" => body::vm(body).map(Action::Reconfigure),
        "ninelives:vm/start@1" => body::start(body).map(|_| Action::Start),
        "ninelives:vm/stop@1" => body::stop(body).map(Action::Stop),
        "ninelives:vm/delete@1" => body::delete(body).map(|d| Action::Delete(d.volumes)),
        "ninelives:volume/create@1" => body::volume(body).map(Action::VolumeCreate),
        "ninelives:volume/grow@1" => body::grow(body).map(|g| Action::VolumeGrow(g.size_gib)),
        "ninelives:volume/delete@1" => body::empty(body).map(|_| Action::VolumeDelete),
        _ => return None,
    })
}

/// One input record, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Admission accepted a request for the VM or volume `name`, the
    /// decision's key. A body that does not read is answered with its
    /// reason, as no other input could make it read later.
    Decision {
        cause: Cause,
        /// Who asked, as admission recorded it. A VM is whose request made it.
        by: String,
        name: String,
        action: Result<Action, BodyError>,
    },
    /// A machine's facts, or its leaving (`None`). A machine that goes
    /// quiet sends nothing, and keeps its VMs.
    Machine {
        host: String,
        facts: Option<Machine>,
    },
    /// A network's VLAN, or its deletion. A VM keeps the VLAN its NICs were
    /// given until it is reconfigured; nothing else reads it.
    Network { name: String, vlan: Option<u16> },
    /// storage-local on `host` observed a volume at `length` bytes and
    /// handed to `owner`, or gone.
    Volume {
        host: String,
        id: String,
        length: Option<u64>,
        owner: Option<String>,
    },
    /// vm-qemu on `host` observed the VM `name`: whether anything of it is
    /// still there (a QEMU, a fence, open volumes).
    Vm {
        host: String,
        name: String,
        here: bool,
    },
}

/// Why a request was refused. Each is final for that request: the person
/// asks again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Body(BodyError),
    /// A VM of that name exists, or is still being deleted.
    Exists,
    NoSuchVm,
    /// The VM or the volume is being deleted.
    Deleting,
    /// No network of that name.
    NoNetwork(String),
    /// No machine fits; the answer lists why each was passed over.
    NoRoom,
    /// The VM's own machine has no room for what a reconfigure asks.
    NoRoomHere(Reason),
    /// The spec vm-qemu would be given does not check.
    Spec(String),
    /// The name is not a VM id, or not a volume name.
    Name,
    /// A volume of that name exists.
    VolumeExists(String),
    /// No volume of that name.
    NoVolume(String),
    /// The volume is attached to this VM.
    Attached {
        volume: String,
        vm: String,
    },
    /// The volumes are on two machines, which no VM can use together.
    Apart(String, String),
    /// The machine its volumes are on can't take it, and why.
    NoRoomOn(String, Reason),
    /// The machine its volumes are on has no facts: it left, or never came.
    MachineDown(String),
    /// A grow to no more than the volume has.
    NotLarger,
    /// Part of the form that is not built yet.
    NotOffered(&'static str),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Body(e) => write!(f, "{e}"),
            Self::Exists => f.write_str("a VM of that name exists"),
            Self::NoSuchVm => f.write_str("no such VM"),
            Self::Deleting => f.write_str("it is being deleted"),
            Self::NoNetwork(n) => write!(f, "no network {n}"),
            Self::NoRoom => f.write_str("no machine has room for it"),
            Self::NoRoomHere(r) => write!(f, "its machine {r}"),
            Self::Spec(e) => write!(f, "{e}"),
            Self::Name => f.write_str("the name is not one this request takes"),
            Self::VolumeExists(v) => write!(f, "a volume named {v} exists"),
            Self::NoVolume(v) => write!(f, "no volume {v}"),
            Self::Attached { volume, vm } => write!(f, "{volume} is attached to {vm}"),
            Self::Apart(a, b) => write!(f, "its volumes are on {a} and {b}"),
            Self::NoRoomOn(host, r) => write!(f, "its volumes are on {host}, which {r}"),
            Self::MachineDown(host) => write!(f, "its volumes are on {host}, which is down"),
            Self::NotLarger => f.write_str("a volume only grows"),
            Self::NotOffered(what) => write!(f, "{what} is not offered yet"),
        }
    }
}

/// What came of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Created on `host`. Its volumes are asked for now and the VM once
    /// they are there.
    Placed {
        host: String,
    },
    /// A volume made by itself: on the machine a person chose, or on none
    /// until a VM uses it.
    Made {
        host: Option<String>,
    },
    /// Started, stopped, reconfigured or grown: desired state says so now.
    Changed,
    /// The delete is under way.
    Deleting,
    /// Every driver reports it gone.
    Deleted,
    Refused(Refusal),
}

/// The answer to one request, for the person and for `fx why`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub cause: Cause,
    /// The request's key: the VM, or the volume.
    pub name: String,
    pub outcome: Outcome,
    /// The machines passed over for a create, and why.
    pub passed: Vec<(String, Reason)>,
}

/// One of a VM's NICs, for the IPAM controller, which leases its address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NicOut {
    pub nic: u8,
    pub mac: [u8; 6],
    pub network: String,
}

/// Where a VM is and whose, for the programs that follow VMs and not their
/// descriptions: figures and alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Whereabouts {
    pub host: String,
    pub owner: String,
    /// The offset of the decision that made it, which tells it from another VM
    /// of its name.
    pub made: u64,
}

impl Whereabouts {
    /// The record's value.
    pub fn write(&self) -> Vec<u8> {
        json!({"format": 1, "host": self.host, "owner": self.owner, "made": self.made})
            .to_string()
            .into_bytes()
    }
}

/// The key of a VM's whereabouts in the output that other workloads read.
pub fn where_key(vm: &str) -> String {
    format!("vm/{vm}")
}

/// What a step writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// A `desired` entry, or its deletion (`None`).
    Desired {
        key: String,
        value: Option<Vec<u8>>,
    },
    Answer(Answer),
    /// A VM's NICs for IPAM, or the VM gone (`None`).
    Nics {
        vm: String,
        nics: Option<Vec<NicOut>>,
    },
    /// Where a VM is, or the VM gone (`None`).
    Where {
        vm: String,
        at: Option<Whereabouts>,
    },
}

/// A volume, known by its name (volumes-and-networks.md). Its file is named
/// by `id`, which is never used again.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Vol {
    id: String,
    bytes: u64,
    image: Option<String>,
    /// Its machine: the first VM that used it decided, or the person.
    host: Option<String>,
    /// The VM it was made with, until it is detached from it or attached to
    /// another. Deleting that VM may delete it; no other.
    made_for: Option<String>,
    /// The VM whose description names it.
    attached: Option<String>,
    /// The VM storage-local hands it to: the one it was last attached to.
    /// Its entry is written once it has one, since a file always has a VM.
    owner: Option<String>,
    /// Its delete: the request's cause and whether the answer is the
    /// volume's own, rather than the VM's it was made for.
    deleting: Option<(Cause, bool)>,
    /// Its entry as last written.
    written: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Live,
    /// Taken off its machine; waiting for vm-qemu, then storage-local, to
    /// report it gone.
    Deleting {
        cause: Cause,
        volumes: Volumes,
        /// vm-qemu has said, since the delete, that nothing of the VM is
        /// left on its machine; or its entry was never written, so nothing
        /// could have started it.
        gone: bool,
        /// The ids whose deletes were asked for, once they were: its
        /// variable store, and the volumes made for it if they go.
        doomed: Option<Vec<String>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Vm {
    host: String,
    /// Who asked for it, and the offset of the decision that made it.
    owner: String,
    made: u64,
    ask: VmAsk,
    on: bool,
    /// Its disks' volumes, by name, in the order of `ask.disks`.
    disks: Vec<String>,
    vars: String,
    /// Its variable store's entry is written.
    vars_written: bool,
    /// One per NIC, with its VLAN, given once and kept.
    nics: Vec<([u8; 6], u16)>,
    phase: Phase,
    /// The VM entry last written, if any.
    written: Option<Vec<u8>>,
}

/// A disk of a request, resolved against the volumes there are.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Resolved {
    New {
        name: String,
        id: String,
        bytes: u64,
        image: Option<String>,
    },
    Existing(String),
}

impl Resolved {
    fn name(&self) -> &str {
        match self {
            Self::New { name, .. } | Self::Existing(name) => name,
        }
    }
}

/// The controller. One for every VM, since a workload per VM would use up
/// what felixd plans for.
#[derive(Debug, Clone, Default)]
pub struct Placement {
    machines: BTreeMap<String, Machine>,
    networks: BTreeMap<String, u16>,
    vms: BTreeMap<String, Vm>,
    /// Every volume, by name.
    vols: BTreeMap<String, Vol>,
    /// Volumes storage-local reports, by machine and id, with their length
    /// and owner.
    seen: BTreeMap<(String, String), (u64, Option<String>)>,
    /// Volumes storage-local has reported gone since their delete was
    /// asked for, by machine and id.
    deleted: BTreeSet<(String, String)>,
    /// Each machine's VM list as last written.
    listed: BTreeMap<String, Vec<u8>>,
    /// Each machine's volume list as last written.
    volume_lists: BTreeMap<String, Vec<u8>>,
    /// The next MAC's number.
    next_mac: u32,
    /// The highest claim epoch an observed event carried, per machine and
    /// resource, for what is placed there.
    epochs: BTreeMap<(String, String), u64>,
}

/// The `desired` key of a volume, a VM and a machine's list.
pub fn volume_key(id: &str) -> String {
    format!("storage-local.volume.{id}")
}

pub fn vm_key(name: &str) -> String {
    format!("vm-qemu.vm.{name}")
}

pub fn host_key(host: &str) -> String {
    format!("vm-qemu.host.{host}")
}

/// The `desired` key of a machine's volume list, which storage-local's
/// driver there follows.
pub fn volumes_key(host: &str) -> String {
    format!("storage-local.host.{host}")
}

/// Locally administered, unicast: `02:4e:` then the number. The number is
/// the controller's, so no two NICs it gives one share it.
fn mac(n: u32) -> [u8; 6] {
    let [a, b, c, d] = n.to_be_bytes();
    [0x02, 0x4e, a, b, c, d]
}

impl Placement {
    pub fn new() -> Self {
        Self::default()
    }

    /// Steps one observed event from the stream of `host`, `obs.<host>.<plugin>`
    /// (`crate::read`). Passed over if it does not read, says nothing the
    /// controller uses, speaks for another machine or of something not
    /// placed on this one, or was written under an older claim than an event
    /// already read from it for the same resource. Only the machine itself
    /// may write its stream, so one that is broken into says nothing of
    /// what runs on the others.
    pub fn observed(&mut self, host: &str, bytes: &[u8]) -> Vec<Output> {
        let Ok(event) = crate::read::event(bytes) else {
            return Vec::new();
        };
        let key = (host.to_owned(), event.resource.clone());
        if event.host != host || !self.placed().contains(&key) {
            return Vec::new();
        }
        let seen = self.epochs.get(&key).copied().unwrap_or(0);
        if event.epoch < seen {
            return Vec::new();
        }
        self.epochs.insert(key, event.epoch);
        match crate::read::input(&event) {
            Some(input) => self.step(input),
            None => Vec::new(),
        }
    }

    /// The `desired` keys of every VM and volume, each with its machine.
    fn placed(&self) -> BTreeSet<(String, String)> {
        let vms = self.vms.iter().flat_map(|(name, vm)| {
            [vm_key(name), volume_key(&vm.vars)]
                .into_iter()
                .map(|key| (vm.host.clone(), key))
        });
        let vols = self
            .vols
            .values()
            .filter_map(|v| Some((v.host.clone()?, volume_key(&v.id))));
        vms.chain(vols).collect()
    }

    /// Steps one input.
    pub fn step(&mut self, input: Input) -> Vec<Output> {
        let mut out = Vec::new();
        match input {
            Input::Decision {
                cause,
                by,
                name,
                action,
            } => {
                let answer = match action {
                    Err(e) => refused(cause, name, Refusal::Body(e), Vec::new()),
                    Ok(action) => self.decide(cause, by, name, action, &mut out),
                };
                out.push(Output::Answer(answer));
            }
            Input::Machine { host, facts } => match facts {
                Some(f) => {
                    self.machines.insert(host, f);
                }
                None => {
                    self.machines.remove(&host);
                }
            },
            Input::Network { name, vlan } => match vlan {
                Some(v) => {
                    self.networks.insert(name, v);
                }
                None => {
                    self.networks.remove(&name);
                }
            },
            Input::Volume {
                host,
                id,
                length,
                owner,
            } => match length {
                Some(l) => {
                    self.deleted.remove(&(host.clone(), id.clone()));
                    self.seen.insert((host, id), (l, owner));
                }
                None => {
                    self.seen.remove(&(host.clone(), id.clone()));
                    self.deleted.insert((host, id));
                }
            },
            Input::Vm { host, name, here } => {
                if let Some(vm) = self.vms.get_mut(&name)
                    && vm.host == host
                    && let Phase::Deleting { gone, .. } = &mut vm.phase
                {
                    *gone = !here;
                }
            }
        }
        self.settle(&mut out);
        out
    }

    /// What each machine has promised: every VM on it with its variable
    /// store, and every volume on it, attached or not.
    fn promised(&self) -> BTreeMap<String, Promised> {
        let mut p: BTreeMap<String, Promised> = BTreeMap::new();
        for vm in self.vms.values() {
            let e = p.entry(vm.host.clone()).or_default();
            e.need = e.need.plus(vm.ask.base());
            e.vms = e.vms.saturating_add(1);
        }
        for v in self.vols.values() {
            if let Some(host) = &v.host {
                let e = p.entry(host.clone()).or_default();
                e.need.pool_bytes = e.need.pool_bytes.saturating_add(v.bytes);
            }
        }
        p
    }

    fn decide(
        &mut self,
        cause: Cause,
        by: String,
        name: String,
        action: Action,
        out: &mut Vec<Output>,
    ) -> Answer {
        let name_ok = if action.of_volume() {
            body::volume_name_ok(&name)
        } else {
            VmId::new(&name).is_ok()
        };
        if !name_ok {
            return refused(cause, name, Refusal::Name, Vec::new());
        }
        let deleting = self
            .vms
            .get(&name)
            .is_some_and(|vm| matches!(vm.phase, Phase::Deleting { .. }));
        let outcome = match action {
            Action::Create(ask) => {
                if self.vms.contains_key(&name) {
                    return refused(cause, name, Refusal::Exists, Vec::new());
                }
                return self.create(cause, by, name, ask, out);
            }
            Action::VolumeCreate(ask) => return self.volume_create(cause, name, ask),
            Action::VolumeGrow(gib) => self.volume_grow(&name, gib),
            Action::VolumeDelete => self.volume_delete(&cause, &name, out),
            _ if !self.vms.contains_key(&name) => Err(Refusal::NoSuchVm),
            _ if deleting => Err(Refusal::Deleting),
            Action::Reconfigure(ask) => self.reconfigure(&cause, &name, ask, out),
            Action::Start | Action::Stop(_) => {
                let on = matches!(action, Action::Start);
                if let Some(vm) = self.vms.get_mut(&name) {
                    vm.on = on;
                }
                Ok(Outcome::Changed)
            }
            Action::Delete(volumes) => {
                if let Some(vm) = self.vms.get_mut(&name) {
                    let written = vm.written.is_some();
                    vm.phase = Phase::Deleting {
                        cause: cause.clone(),
                        volumes,
                        gone: !written,
                        doomed: None,
                    };
                    if vm.written.take().is_some() {
                        out.push(Output::Desired {
                            key: vm_key(&name),
                            value: None,
                        });
                    }
                }
                out.push(Output::Nics {
                    vm: name.clone(),
                    nics: None,
                });
                out.push(Output::Where {
                    vm: name.clone(),
                    at: None,
                });
                Ok(Outcome::Deleting)
            }
        };
        Answer {
            cause,
            name,
            outcome: outcome.unwrap_or_else(Outcome::Refused),
            passed: Vec::new(),
        }
    }

    /// The VLAN of each NIC asked for, or the network that has none.
    fn vlans(&self, ask: &VmAsk) -> Result<Vec<u16>, Refusal> {
        ask.nics
            .iter()
            .map(|n| {
                self.networks
                    .get(&n.network)
                    .copied()
                    .ok_or_else(|| Refusal::NoNetwork(n.network.clone()))
            })
            .collect()
    }

    /// `ask`'s disks for the VM `vm`, against the volumes there are: each
    /// new one named and given an id from the decision at `offset`, each
    /// existing one free for this VM; and the machine the existing ones are
    /// on, if any is placed.
    fn resolve(
        &self,
        vm: &str,
        ask: &VmAsk,
        offset: u64,
    ) -> Result<(Vec<Resolved>, Option<String>), Refusal> {
        let mut taken: BTreeSet<String> = self.vols.keys().cloned().collect();
        // A name the request uses itself is not free for a default.
        taken.extend(
            ask.disks
                .iter()
                .filter_map(|d| d.name.clone().or_else(|| d.volume.clone())),
        );
        let mut host: Option<String> = None;
        let mut disks = Vec::new();
        for (i, d) in ask.disks.iter().enumerate() {
            if let Some(v) = &d.volume {
                let vol = self
                    .vols
                    .get(v)
                    .filter(|vol| vol.deleting.is_none())
                    .ok_or_else(|| Refusal::NoVolume(v.clone()))?;
                if let Some(other) = &vol.attached
                    && other != vm
                {
                    return Err(Refusal::Attached {
                        volume: v.clone(),
                        vm: other.clone(),
                    });
                }
                if let Some(h) = &vol.host {
                    match &host {
                        Some(a) if a != h => return Err(Refusal::Apart(a.clone(), h.clone())),
                        _ => host = Some(h.clone()),
                    }
                }
                disks.push(Resolved::Existing(v.clone()));
                continue;
            }
            let name = match &d.name {
                Some(n) if self.vols.contains_key(n) => {
                    return Err(Refusal::VolumeExists(n.clone()));
                }
                Some(n) => n.clone(),
                None => {
                    let free = (i..)
                        .map(|n| format!("{vm}-disk{n}"))
                        .find(|n| !taken.contains(n))
                        .unwrap_or_default();
                    taken.insert(free.clone());
                    free
                }
            };
            disks.push(Resolved::New {
                name,
                id: format!("v{offset:x}-d{i}"),
                bytes: body::gib(d.size_gib.unwrap_or(0)),
                image: d.image.clone(),
            });
        }
        Ok((disks, host))
    }

    /// What `disks` add to a machine: the new volumes, and those not placed
    /// yet, which go with the VM.
    fn added(&self, disks: &[Resolved]) -> u64 {
        disks
            .iter()
            .map(|d| match d {
                Resolved::New { bytes, .. } => *bytes,
                Resolved::Existing(n) => self
                    .vols
                    .get(n)
                    .filter(|v| v.host.is_none())
                    .map_or(0, |v| v.bytes),
            })
            .fold(0, u64::saturating_add)
    }

    /// Whether the machine `host`, which a VM's volumes tie it to, can take
    /// `need` beside what it has promised less `freed`.
    fn fits_on(
        &self,
        host: &str,
        freed: Need,
        need: Need,
        labels: &BTreeSet<String>,
    ) -> Result<(), Refusal> {
        let machine = self
            .machines
            .get(host)
            .ok_or_else(|| Refusal::MachineDown(host.to_owned()))?;
        let promised = self
            .promised()
            .get(host)
            .map(|p| p.need.minus(freed))
            .unwrap_or_default();
        match pick::passed(machine, promised, need, labels) {
            Some(reason) => Err(Refusal::NoRoomOn(host.to_owned(), reason)),
            None => Ok(()),
        }
    }

    fn create(
        &mut self,
        cause: Cause,
        by: String,
        name: String,
        ask: VmAsk,
        out: &mut Vec<Output>,
    ) -> Answer {
        let checked = self
            .vlans(&ask)
            .and_then(|vlans| Ok((vlans, self.resolve(&name, &ask, cause.offset)?)));
        let (vlans, (disks, fixed)) = match checked {
            Ok(c) => c,
            Err(r) => return refused(cause, name, r, Vec::new()),
        };
        let need = Need {
            pool_bytes: ask.base().pool_bytes.saturating_add(self.added(&disks)),
            ..ask.base()
        };
        let (host, passed) = match fixed {
            Some(host) => match self.fits_on(&host, Need::default(), need, &ask.on) {
                Ok(()) => (host, Vec::new()),
                Err(r) => return refused(cause, name, r, Vec::new()),
            },
            None => match pick::choose(&self.machines, &self.promised(), need, &ask.on) {
                (Some(host), passed) => (host, passed),
                (None, passed) => return refused(cause, name, Refusal::NoRoom, passed),
            },
        };
        let mut vm = Vm {
            host: host.clone(),
            owner: by,
            made: cause.offset,
            on: true,
            disks: disks.iter().map(|d| d.name().to_owned()).collect(),
            vars: format!("v{:x}-vars", cause.offset),
            vars_written: false,
            nics: Vec::new(),
            phase: Phase::Live,
            written: None,
            ask,
        };
        self.add_nics(&mut vm, &vlans);
        if let Err(e) = self.spec_with(&name, &vm, &disks) {
            return refused(cause, name, Refusal::Spec(e), passed);
        }
        self.next_mac = self
            .next_mac
            .wrapping_add(u32::try_from(vm.nics.len()).unwrap_or(0));
        self.attach(&name, &host, disks);
        out.push(nics_out(&name, &vm));
        out.push(Output::Where {
            vm: name.clone(),
            at: Some(Whereabouts {
                host: vm.host.clone(),
                owner: vm.owner.clone(),
                made: vm.made,
            }),
        });
        self.vms.insert(name.clone(), vm);
        Answer {
            cause,
            name,
            outcome: Outcome::Placed { host },
            passed,
        }
    }

    /// Makes `disks` the VM `vm`'s on `host`: new volumes made for it,
    /// existing ones placed there and attached to it. One attached to a VM
    /// it was not made for loses the mark.
    fn attach(&mut self, vm: &str, host: &str, disks: Vec<Resolved>) {
        for d in disks {
            match d {
                Resolved::New {
                    name,
                    id,
                    bytes,
                    image,
                } => {
                    self.vols.insert(
                        name,
                        Vol {
                            id,
                            bytes,
                            image,
                            host: Some(host.to_owned()),
                            made_for: Some(vm.to_owned()),
                            attached: Some(vm.to_owned()),
                            owner: Some(vm.to_owned()),
                            deleting: None,
                            written: None,
                        },
                    );
                }
                Resolved::Existing(name) => {
                    if let Some(v) = self.vols.get_mut(&name) {
                        v.host.get_or_insert_with(|| host.to_owned());
                        if v.made_for.as_deref() != Some(vm) {
                            v.made_for = None;
                        }
                        v.attached = Some(vm.to_owned());
                        v.owner = Some(vm.to_owned());
                    }
                }
            }
        }
    }

    /// Gives `vm` the NICs `vlans` has beyond what it has, in order, and
    /// the VLANs of those it keeps.
    fn add_nics(&self, vm: &mut Vm, vlans: &[u16]) {
        let mut n = self.next_mac;
        for (i, vlan) in vlans.iter().enumerate() {
            match vm.nics.get_mut(i) {
                Some(nic) => nic.1 = *vlan,
                None => {
                    vm.nics.push((mac(n), *vlan));
                    n = n.wrapping_add(1);
                }
            }
        }
        vm.nics.truncate(vlans.len());
    }

    /// A reconfigure: the whole description again. A disk it no longer
    /// names is detached, never deleted; one it names is attached; a new
    /// one is made for it. It stays on its machine.
    fn reconfigure(
        &mut self,
        cause: &Cause,
        name: &str,
        ask: VmAsk,
        out: &mut Vec<Output>,
    ) -> Result<Outcome, Refusal> {
        let vlans = self.vlans(&ask)?;
        let (disks, fixed) = self.resolve(name, &ask, cause.offset)?;
        let vm = self.vms.get(name).ok_or(Refusal::NoSuchVm)?;
        if let Some(h) = fixed
            && h != vm.host
        {
            return Err(Refusal::Apart(vm.host.clone(), h));
        }
        let need = Need {
            pool_bytes: ask.base().pool_bytes.saturating_add(self.added(&disks)),
            ..ask.base()
        };
        // Its own share counted once: what it has now comes off.
        if let Err(r) = self.fits_on(&vm.host, vm.ask.base(), need, &ask.on) {
            return Err(match r {
                Refusal::NoRoomOn(_, reason) => Refusal::NoRoomHere(reason),
                other => other,
            });
        }
        let mut next = vm.clone();
        next.ask = ask;
        next.disks = disks.iter().map(|d| d.name().to_owned()).collect();
        self.add_nics(&mut next, &vlans);
        self.spec_with(name, &next, &disks).map_err(Refusal::Spec)?;
        let added = next.nics.len().saturating_sub(vm.nics.len());
        self.next_mac = self
            .next_mac
            .wrapping_add(u32::try_from(added).unwrap_or(0));
        if next.nics != vm.nics || next.ask.nics != vm.ask.nics {
            out.push(nics_out(name, &next));
        }
        let detached: Vec<String> = vm
            .disks
            .iter()
            .filter(|d| !next.disks.contains(d))
            .cloned()
            .collect();
        for gone in detached {
            if let Some(v) = self.vols.get_mut(&gone) {
                v.attached = None;
                v.made_for = None;
            }
        }
        let host = next.host.clone();
        self.attach(name, &host, disks);
        self.vms.insert(name.to_owned(), next);
        Ok(Outcome::Changed)
    }

    fn volume_create(&mut self, cause: Cause, name: String, ask: VolumeAsk) -> Answer {
        if self.vols.contains_key(&name) {
            return refused(cause, name.clone(), Refusal::VolumeExists(name), Vec::new());
        }
        if ask.copies > 1 {
            return refused(cause, name, Refusal::NotOffered("two copies"), Vec::new());
        }
        if ask.from.is_some() {
            return refused(
                cause,
                name,
                Refusal::NotOffered("a volume from a snapshot or a backup"),
                Vec::new(),
            );
        }
        let bytes = body::gib(ask.size_gib);
        // Placed now only when the person says where. Its file is made with
        // the first VM that uses it, since a file always has a VM.
        let (host, passed) = match &ask.on {
            None => (None, Vec::new()),
            Some(on) => {
                let need = Need {
                    pool_bytes: bytes,
                    ..Need::default()
                };
                let machines: BTreeMap<String, Machine> = self
                    .machines
                    .iter()
                    .filter(|(h, _)| on.machine.as_ref().is_none_or(|m| m == *h))
                    .map(|(h, m)| (h.clone(), m.clone()))
                    .collect();
                match pick::choose(&machines, &self.promised(), need, &on.labels) {
                    (Some(host), passed) => (Some(host), passed),
                    (None, passed) => return refused(cause, name, Refusal::NoRoom, passed),
                }
            }
        };
        self.vols.insert(
            name.clone(),
            Vol {
                id: format!("v{:x}", cause.offset),
                bytes,
                image: ask.image,
                host: host.clone(),
                made_for: None,
                attached: None,
                owner: None,
                deleting: None,
                written: None,
            },
        );
        Answer {
            cause,
            name,
            outcome: Outcome::Made { host },
            passed,
        }
    }

    fn volume_grow(&mut self, name: &str, gib: u32) -> Result<Outcome, Refusal> {
        let v = self
            .vols
            .get(name)
            .filter(|v| v.deleting.is_none())
            .ok_or_else(|| Refusal::NoVolume(name.to_owned()))?;
        let bytes = body::gib(gib);
        if bytes <= v.bytes {
            return Err(Refusal::NotLarger);
        }
        if let Some(host) = &v.host {
            let more = Need {
                pool_bytes: bytes.saturating_sub(v.bytes),
                ..Need::default()
            };
            self.fits_on(host, Need::default(), more, &BTreeSet::new())?;
        }
        if let Some(v) = self.vols.get_mut(name) {
            v.bytes = bytes;
        }
        Ok(Outcome::Changed)
    }

    fn volume_delete(
        &mut self,
        cause: &Cause,
        name: &str,
        out: &mut Vec<Output>,
    ) -> Result<Outcome, Refusal> {
        let v = self
            .vols
            .get_mut(name)
            .ok_or_else(|| Refusal::NoVolume(name.to_owned()))?;
        if v.deleting.is_some() {
            return Err(Refusal::Deleting);
        }
        if let Some(vm) = &v.attached {
            return Err(Refusal::Attached {
                volume: name.to_owned(),
                vm: vm.clone(),
            });
        }
        if v.owner.is_none() {
            // No file was ever made.
            self.vols.remove(name);
            return Ok(Outcome::Deleted);
        }
        v.deleting = Some((cause.clone(), true));
        v.written = None;
        out.push(Output::Desired {
            key: volume_key(&v.id),
            value: None,
        });
        Ok(Outcome::Deleting)
    }

    /// Whether storage-local reports `id` on `host` at `bytes` or longer,
    /// handed to `owner`.
    fn there(&self, host: &str, id: &str, bytes: u64, owner: &str) -> bool {
        self.seen
            .get(&(host.to_owned(), id.to_owned()))
            .is_some_and(|(l, o)| *l >= bytes && o.as_deref() == Some(owner))
    }

    /// Writes what the inputs so far make ready: each volume's entry, a VM's
    /// entry once all its volumes are there at their sizes and handed to
    /// it, each machine's list, and the steps of each delete.
    fn settle(&mut self, out: &mut Vec<Output>) {
        for v in self.vols.values_mut() {
            let (Some(host), Some(owner), None) = (&v.host, &v.owner, &v.deleting) else {
                continue;
            };
            let entry = volume_entry(host, owner, v.bytes, v.image.as_deref());
            if v.written.as_ref() != Some(&entry) {
                v.written = Some(entry.clone());
                out.push(Output::Desired {
                    key: volume_key(&v.id),
                    value: Some(entry),
                });
            }
        }
        let mut done = Vec::new();
        let names: Vec<String> = self.vms.keys().cloned().collect();
        for name in names {
            let Some(vm) = self.vms.get(&name) else {
                continue;
            };
            let Phase::Deleting {
                cause,
                volumes,
                gone,
                doomed,
            } = &vm.phase
            else {
                self.settle_live(&name, out);
                continue;
            };
            if !*gone {
                continue;
            }
            let (cause, volumes, host) = (cause.clone(), *volumes, vm.host.clone());
            let doomed = match doomed {
                Some(d) => d.clone(),
                None => self.doom(&name, &cause, volumes, out),
            };
            if doomed
                .iter()
                .all(|id| self.deleted.contains(&(host.clone(), id.clone())))
            {
                for id in &doomed {
                    self.deleted.remove(&(host.clone(), id.clone()));
                }
                self.vols.retain(|_, v| !doomed.contains(&v.id));
                done.push((name, cause));
            }
        }
        // Volumes deleted by their own request, once storage-local reports
        // them gone.
        let gone: Vec<(String, Cause)> = self
            .vols
            .iter()
            .filter_map(|(name, v)| match (&v.deleting, &v.host) {
                (Some((cause, true)), Some(host))
                    if self.deleted.contains(&(host.clone(), v.id.clone())) =>
                {
                    Some((name.clone(), cause.clone()))
                }
                _ => None,
            })
            .collect();
        let over = !done.is_empty() || !gone.is_empty();
        for (name, cause) in gone {
            if let Some(v) = self.vols.remove(&name)
                && let Some(host) = v.host
            {
                self.deleted.remove(&(host, v.id));
            }
            out.push(Output::Answer(Answer {
                cause,
                name,
                outcome: Outcome::Deleted,
                passed: Vec::new(),
            }));
        }
        // Only the volumes of deletes under way are waited for.
        let waited: BTreeSet<(String, String)> = self
            .vms
            .values()
            .filter_map(|vm| match &vm.phase {
                Phase::Deleting {
                    doomed: Some(d), ..
                } => Some(d.iter().map(|id| (vm.host.clone(), id.clone())).collect()),
                _ => None,
            })
            .flat_map(|ids: Vec<(String, String)>| ids)
            .chain(self.vols.values().filter_map(|v| {
                v.deleting.as_ref()?;
                Some((v.host.clone()?, v.id.clone()))
            }))
            .collect();
        self.deleted.retain(|k| waited.contains(k));
        for (name, cause) in done {
            self.vms.remove(&name);
            out.push(Output::Answer(Answer {
                cause,
                name,
                outcome: Outcome::Deleted,
                passed: Vec::new(),
            }));
        }
        if over {
            let placed = self.placed();
            self.epochs.retain(|key, _| placed.contains(key));
        }
        self.lists(out);
    }

    /// A live VM's entry, once its volumes are ready; until then only its
    /// power changes, on the spec it has.
    fn settle_live(&mut self, name: &str, out: &mut Vec<Output>) {
        let Some(vm) = self.vms.get_mut(name) else {
            return;
        };
        if !vm.vars_written {
            vm.vars_written = true;
            out.push(Output::Desired {
                key: volume_key(&vm.vars),
                value: Some(volume_entry(&vm.host, name, crate::VARS_BYTES, None)),
            });
        }
        let Some(vm) = self.vms.get(name) else {
            return;
        };
        let ready = self.there(&vm.host, &vm.vars, crate::VARS_BYTES, name)
            && vm.disks.iter().all(|d| {
                self.vols.get(d).is_some_and(|v| {
                    v.host.as_ref() == Some(&vm.host) && self.there(&vm.host, &v.id, v.bytes, name)
                })
            });
        let entry = if ready {
            self.vm_entry(name, vm).ok()
        } else {
            // Its new disks are on their way. A start or stop does not wait
            // for them: it is written at once, on the spec the VM has.
            vm.written.as_deref().and_then(|w| with_power(w, vm.on))
        };
        let Some(entry) = entry.filter(|e| vm.written.as_ref() != Some(e)) else {
            return;
        };
        if let Some(vm) = self.vms.get_mut(name) {
            vm.written = Some(entry.clone());
        }
        out.push(Output::Desired {
            key: vm_key(name),
            value: Some(entry),
        });
    }

    /// Asks for the deletes a VM's delete makes once nothing of it is left:
    /// its variable store, and with `volumes: delete` the volumes made for
    /// it. Every other volume of it is detached. Returns the doomed ids.
    fn doom(
        &mut self,
        name: &str,
        cause: &Cause,
        volumes: Volumes,
        out: &mut Vec<Output>,
    ) -> Vec<String> {
        let Some(vm) = self.vms.get(name) else {
            return Vec::new();
        };
        let (host, vars, disks) = (vm.host.clone(), vm.vars.clone(), vm.disks.clone());
        let mut doomed = vec![vars];
        for d in &disks {
            let Some(v) = self.vols.get_mut(d) else {
                continue;
            };
            if volumes == Volumes::Delete && v.made_for.as_deref() == Some(name) {
                v.deleting = Some((cause.clone(), false));
                v.written = None;
                doomed.push(v.id.clone());
            } else {
                v.attached = None;
                v.made_for = None;
            }
        }
        for id in &doomed {
            // Only a report after the ask counts.
            self.deleted.remove(&(host.clone(), id.clone()));
            out.push(Output::Desired {
                key: volume_key(id),
                value: None,
            });
        }
        if let Some(vm) = self.vms.get_mut(name)
            && let Phase::Deleting { doomed: d, .. } = &mut vm.phase
        {
            *d = Some(doomed.clone());
        }
        doomed
    }

    /// Each machine's VM list and volume list.
    fn lists(&mut self, out: &mut Vec<Output>) {
        let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for host in self.listed.keys() {
            lists.entry(host.clone()).or_default();
        }
        for (name, vm) in &self.vms {
            if vm.phase == Phase::Live && vm.written.is_some() {
                lists.entry(vm.host.clone()).or_default().push(name.clone());
            }
        }
        for (host, names) in lists {
            let entry = serde_json::to_vec(&json!({"format": 1, "vms": names})).unwrap_or_default();
            if self.listed.get(&host) != Some(&entry) {
                self.listed.insert(host.clone(), entry.clone());
                out.push(Output::Desired {
                    key: host_key(&host),
                    value: Some(entry),
                });
            }
        }
        // A volume stays listed until storage-local reports it gone after
        // its delete was asked for: a driver that loses a volume from its
        // list only lets go of it, so its delete must be taken first. One
        // with no file yet is not listed.
        let mut volumes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for host in self.volume_lists.keys() {
            volumes.entry(host.clone()).or_default();
        }
        for vm in self.vms.values() {
            if !self.deleted.contains(&(vm.host.clone(), vm.vars.clone())) {
                volumes
                    .entry(vm.host.clone())
                    .or_default()
                    .insert(vm.vars.clone());
            }
        }
        for v in self.vols.values() {
            let (Some(host), Some(_)) = (&v.host, &v.owner) else {
                continue;
            };
            if !(v.deleting.is_some() && self.deleted.contains(&(host.clone(), v.id.clone()))) {
                volumes
                    .entry(host.clone())
                    .or_default()
                    .insert(v.id.clone());
            }
        }
        for (host, ids) in volumes {
            let entry =
                serde_json::to_vec(&json!({"format": 1, "volumes": ids})).unwrap_or_default();
            if self.volume_lists.get(&host) != Some(&entry) {
                self.volume_lists.insert(host.clone(), entry.clone());
                out.push(Output::Desired {
                    key: volumes_key(&host),
                    value: Some(entry),
                });
            }
        }
    }

    /// Each of `names`' volume name and id.
    fn ids<'a>(&self, names: impl Iterator<Item = &'a str>) -> Vec<(String, String)> {
        names
            .map(|n| {
                (
                    n.to_owned(),
                    self.vols.get(n).map(|v| v.id.clone()).unwrap_or_default(),
                )
            })
            .collect()
    }

    /// The spec vm-qemu will be given for `vm` with `disks`, checked as the
    /// driver checks it.
    fn spec_with(&self, name: &str, vm: &Vm, disks: &[Resolved]) -> Result<VmSpec, String> {
        let ids: Vec<(String, String)> = disks
            .iter()
            .map(|d| match d {
                Resolved::New { name, id, .. } => (name.clone(), id.clone()),
                Resolved::Existing(n) => self
                    .ids(std::iter::once(n.as_str()))
                    .into_iter()
                    .next()
                    .unwrap_or_default(),
            })
            .collect();
        spec(name, vm, &ids)
    }

    /// The VM's entry, in the form vm-driver reads (`wire::vm_desired`).
    fn vm_entry(&self, name: &str, vm: &Vm) -> Result<Vec<u8>, String> {
        vm_entry(name, vm, &self.ids(vm.disks.iter().map(String::as_str)))
    }

    #[cfg(test)]
    pub(crate) fn epochs_of(&self, host: &str, resource: &str) -> Option<u64> {
        self.epochs
            .get(&(host.to_owned(), resource.to_owned()))
            .copied()
    }

    #[cfg(test)]
    pub(crate) fn volume_length(&self, host: &str, id: &str) -> Option<u64> {
        self.seen
            .get(&(host.to_owned(), id.to_owned()))
            .map(|(l, _)| *l)
    }

    /// The machine a VM is on, if the controller knows the VM.
    pub fn host_of(&self, vm: &str) -> Option<&str> {
        self.vms.get(vm).map(|v| v.host.as_str())
    }

    /// What the controller knows of a volume.
    pub fn volume(&self, name: &str) -> Option<VolumeView<'_>> {
        self.vols.get(name).map(|v| VolumeView {
            id: &v.id,
            bytes: v.bytes,
            host: v.host.as_deref(),
            attached: v.attached.as_deref(),
            made_for: v.made_for.as_deref(),
        })
    }
}

/// What [`Placement::volume`] says of a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeView<'a> {
    pub id: &'a str,
    pub bytes: u64,
    pub host: Option<&'a str>,
    pub attached: Option<&'a str>,
    pub made_for: Option<&'a str>,
}

fn refused(cause: Cause, name: String, r: Refusal, passed: Vec<(String, Reason)>) -> Answer {
    Answer {
        cause,
        name,
        outcome: Outcome::Refused(r),
        passed,
    }
}

fn volume_entry(host: &str, owner: &str, bytes: u64, image: Option<&str>) -> Vec<u8> {
    let mut v = json!({"format": 1, "host": host, "owner": owner, "length": bytes});
    if let (Some(image), Some(map)) = (image, v.as_object_mut()) {
        map.insert("image".to_owned(), json!(image));
    }
    serde_json::to_vec(&v).unwrap_or_default()
}

fn nics_out(name: &str, vm: &Vm) -> Output {
    Output::Nics {
        vm: name.to_owned(),
        nics: Some(
            vm.nics
                .iter()
                .zip(&vm.ask.nics)
                .enumerate()
                .map(|(i, ((mac, _), ask))| NicOut {
                    nic: u8::try_from(i).unwrap_or(u8::MAX),
                    mac: *mac,
                    network: ask.network.clone(),
                })
                .collect(),
        ),
    }
}

/// The serial a disk's guest sees: the one asked for, else the volume's
/// name if vm-qemu takes it, else the `disk<n>` that a default name ends in,
/// else the volume's id. It is never the disk's place in the list: a guest
/// mounts by it, and would find another disk under it once one before it is
/// detached.
fn serial(asked: Option<&str>, volume: &str, id: &str) -> String {
    let numbered = || {
        let (_, n) = volume.rsplit_once("-disk")?;
        let ok = !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit());
        ok.then(|| format!("disk{n}"))
    };
    match asked {
        Some(s) => s.to_owned(),
        None if body::serial_ok(volume) => volume.to_owned(),
        None => numbered().unwrap_or_else(|| id.to_owned()),
    }
}

/// The spec vm-qemu will be given, with each disk's volume name and id,
/// checked as the driver checks it.
fn spec(name: &str, vm: &Vm, disks: &[(String, String)]) -> Result<VmSpec, String> {
    let id = VmId::new(name).map_err(|e| e.to_string())?;
    let nics = vm
        .nics
        .iter()
        .map(|(mac, vlan)| {
            Ok(Nic {
                mac: Mac::new(*mac).map_err(|e| e.to_string())?,
                vlan: *vlan,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let spec = VmSpec {
        id,
        vcpus: vm.ask.vcpus,
        memory_mib: vm.ask.memory_mib,
        disks: disks
            .iter()
            .zip(&vm.ask.disks)
            .map(|((volume, id), d)| Disk {
                bus: Bus::Virtio,
                source: Source::Volume(id.clone()),
                serial: serial(d.serial.as_deref(), volume, id),
                read_only: d.read_only,
                boot: d.boot,
            })
            .collect(),
        nics,
        // The request has no field for either yet (#341, piece 3).
        firmware: Firmware::Uefi {
            vars: vm.vars.clone(),
        },
        cloud_init: vm.ask.cloud_init.as_ref().map(|c| CloudInit {
            user: c.user.clone(),
            ssh_keys: c.ssh_keys.clone(),
            host_name: c.host_name.clone().unwrap_or_else(|| name.to_owned()),
            networks: vm.nics.iter().map(|_| Addressing::Dhcp).collect(),
        }),
        // The create body's `app` (app-runner.md) comes with admission's
        // checks of it (#504).
        app: None,
    };
    spec.check().map_err(|e| e.to_string())?;
    Ok(spec)
}

/// The VM's entry, in the form vm-driver reads (`wire::vm_desired`).
fn vm_entry(name: &str, vm: &Vm, disks: &[(String, String)]) -> Result<Vec<u8>, String> {
    let s = spec(name, vm, disks)?;
    let disks: Vec<_> = s
        .disks
        .iter()
        .map(|d| match &d.source {
            Source::Volume(v) => {
                json!({"volume": v, "serial": d.serial, "read_only": d.read_only, "boot": d.boot})
            }
            Source::Image { id, namespace } => json!({
                "image": id, "namespace": namespace, "serial": d.serial,
                "read_only": d.read_only, "boot": d.boot
            }),
        })
        .collect();
    let nics: Vec<_> = s
        .nics
        .iter()
        .map(|n| json!({"mac": n.mac.to_string(), "vlan": n.vlan}))
        .collect();
    let mut spec = json!({
        "vcpus": s.vcpus,
        "memory_mib": s.memory_mib,
        "vars": s.firmware.vars(),
        "disks": disks,
        "nics": nics,
    });
    if let (Some(c), Some(map)) = (&s.cloud_init, spec.as_object_mut()) {
        let networks: Vec<_> = c.networks.iter().map(|_| json!({"dhcp": true})).collect();
        map.insert(
            "cloud_init".to_owned(),
            json!({"user": c.user, "ssh_keys": c.ssh_keys, "host_name": c.host_name, "networks": networks}),
        );
    }
    serde_json::to_vec(&json!({"format": 1, "power": power(vm.on), "spec": spec}))
        .map_err(|e| e.to_string())
}

fn power(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// `entry`, a VM's entry as [`vm_entry`] wrote it, with its power set.
fn with_power(entry: &[u8], on: bool) -> Option<Vec<u8>> {
    let mut entry: serde_json::Value = serde_json::from_slice(entry).ok()?;
    entry
        .as_object_mut()?
        .insert("power".to_owned(), json!(power(on)));
    serde_json::to_vec(&entry).ok()
}

#[cfg(test)]
mod tests;
