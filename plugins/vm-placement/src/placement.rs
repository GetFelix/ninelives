//! The controller's state and its step: one input record in, the records it
//! causes out. Nothing here reads a clock or the node it runs on, so a
//! replay of the same inputs writes the same desired state.

use std::collections::{BTreeMap, BTreeSet};

use nl_vm_qemu::{Addressing, CloudInit, Disk, Mac, Nic, Source, VmId, VmSpec};
use serde_json::json;

use crate::body::{self, BodyError, Need, StopAsk, VmAsk, Volumes};
use crate::pick::{self, Machine, Promised, Reason};

/// Where an input came from: the stream and the offset, which `fx why`
/// follows back to the request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cause {
    pub stream: String,
    pub offset: u64,
}

/// What an accepted decision asks of a VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Create(VmAsk),
    Reconfigure(VmAsk),
    Start,
    Stop(StopAsk),
    Delete(Volumes),
}

/// The request types this controller acts on.
pub const TYPES: [&str; 5] = [
    "ninelives:vm/create@1",
    "ninelives:vm/reconfigure@1",
    "ninelives:vm/start@1",
    "ninelives:vm/stop@1",
    "ninelives:vm/delete@1",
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
        _ => return None,
    })
}

/// One input record, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Admission accepted a VM request for the VM `name`. A body that does
    /// not read is answered with its reason, as no other input could make
    /// it read later.
    Decision {
        cause: Cause,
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
    /// storage-local on `host` observed a volume at `length` bytes, or gone.
    Volume {
        host: String,
        id: String,
        length: Option<u64>,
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
    /// The VM is being deleted.
    Deleting,
    /// No network of that name.
    NoNetwork(String),
    /// No machine fits; the answer lists why each was passed over.
    NoRoom,
    /// A reconfigure would shrink this disk, by index.
    Shrink(usize),
    /// A reconfigure would remove disks.
    Remove,
    /// A reconfigure names another image for this disk, by index. A disk is
    /// filled once, when it is made.
    Image(usize),
    /// The VM's own machine has no room for what a reconfigure asks.
    NoRoomHere(Reason),
    /// The spec vm-qemu would be given does not check.
    Spec(String),
    /// The VM name is not a VM id.
    Name,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Body(e) => write!(f, "{e}"),
            Self::Exists => f.write_str("a VM of that name exists"),
            Self::NoSuchVm => f.write_str("no such VM"),
            Self::Deleting => f.write_str("the VM is being deleted"),
            Self::NoNetwork(n) => write!(f, "no network {n}"),
            Self::NoRoom => f.write_str("no machine has room for it"),
            Self::Shrink(i) => write!(f, "disk {i} would shrink"),
            Self::Remove => f.write_str("disks would be removed"),
            Self::Image(i) => write!(f, "disk {i} was made already, from another image or none"),
            Self::NoRoomHere(r) => write!(f, "its machine {r}"),
            Self::Spec(e) => write!(f, "{e}"),
            Self::Name => f.write_str("the name is not 1 to 64 of a-z, 0-9 and '-'"),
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
    /// Started, stopped or reconfigured: desired state says so now.
    Changed,
    /// The delete is under way: the VM is stopped and taken off its machine.
    Deleting,
    /// Every driver reports the VM gone, and its volumes too unless kept.
    Deleted,
    Refused(Refusal),
}

/// The answer to one request, for the person and for `fx why`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub cause: Cause,
    pub vm: String,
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
}

/// One disk's volume, as the controller named and sized it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Volume {
    id: String,
    bytes: u64,
    image: Option<String>,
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
        /// The volume deletes were asked for.
        asked: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Vm {
    /// The offset of the decision that created it: its volumes' names.
    created: u64,
    host: String,
    ask: VmAsk,
    on: bool,
    volumes: Vec<Volume>,
    vars: String,
    /// One per NIC, with its VLAN, given once and kept.
    nics: Vec<([u8; 6], u16)>,
    phase: Phase,
    /// The VM entry last written, if any.
    written: Option<Vec<u8>>,
}

impl Vm {
    fn need(&self) -> Need {
        self.ask.need()
    }

    fn volume_ids(&self) -> impl Iterator<Item = (&str, u64)> {
        std::iter::once((self.vars.as_str(), crate::VARS_BYTES))
            .chain(self.volumes.iter().map(|v| (v.id.as_str(), v.bytes)))
    }
}

/// The controller. One for every VM, since a workload per VM would use up
/// what felixd plans for.
#[derive(Debug, Clone, Default)]
pub struct Placement {
    machines: BTreeMap<String, Machine>,
    networks: BTreeMap<String, u16>,
    vms: BTreeMap<String, Vm>,
    /// Volumes storage-local reports, by machine and id, with their length.
    volumes: BTreeMap<(String, String), u64>,
    /// Volumes storage-local has reported gone since their delete was
    /// asked for, by machine and id.
    deleted: BTreeSet<(String, String)>,
    /// Volumes of deleted VMs that were kept, by machine, in bytes.
    kept: BTreeMap<String, BTreeMap<String, u64>>,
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
            std::iter::once(vm_key(name))
                .chain(vm.volume_ids().map(|(id, _)| volume_key(id)))
                .map(|key| (vm.host.clone(), key))
        });
        let kept = self
            .kept
            .iter()
            .flat_map(|(host, volumes)| volumes.keys().map(|id| (host.clone(), volume_key(id))));
        vms.chain(kept).collect()
    }

    /// Steps one input.
    pub fn step(&mut self, input: Input) -> Vec<Output> {
        let mut out = Vec::new();
        match input {
            Input::Decision {
                cause,
                name,
                action,
            } => {
                let answer = match action {
                    Err(e) => self.refused(cause, name, Refusal::Body(e), Vec::new()),
                    Ok(action) => self.decide(cause, name, action, &mut out),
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
            Input::Volume { host, id, length } => match length {
                Some(l) => {
                    self.deleted.remove(&(host.clone(), id.clone()));
                    self.volumes.insert((host, id), l);
                }
                None => {
                    self.volumes.remove(&(host.clone(), id.clone()));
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

    fn refused(
        &self,
        cause: Cause,
        vm: String,
        r: Refusal,
        passed: Vec<(String, Reason)>,
    ) -> Answer {
        Answer {
            cause,
            vm,
            outcome: Outcome::Refused(r),
            passed,
        }
    }

    fn promised(&self) -> BTreeMap<String, Promised> {
        let mut p: BTreeMap<String, Promised> = BTreeMap::new();
        for vm in self.vms.values() {
            let e = p.entry(vm.host.clone()).or_default();
            e.need = e.need.plus(vm.need());
            e.vms = e.vms.saturating_add(1);
        }
        for (host, kept) in &self.kept {
            let e = p.entry(host.clone()).or_default();
            e.need.pool_bytes = kept
                .values()
                .fold(e.need.pool_bytes, |a, b| a.saturating_add(*b));
        }
        p
    }

    fn decide(
        &mut self,
        cause: Cause,
        name: String,
        action: Action,
        out: &mut Vec<Output>,
    ) -> Answer {
        if VmId::new(&name).is_err() {
            return self.refused(cause, name, Refusal::Name, Vec::new());
        }
        let deleting = self
            .vms
            .get(&name)
            .is_some_and(|vm| matches!(vm.phase, Phase::Deleting { .. }));
        let outcome = match action {
            Action::Create(ask) => {
                if self.vms.contains_key(&name) {
                    return self.refused(cause, name, Refusal::Exists, Vec::new());
                }
                return self.create(cause, name, ask, out);
            }
            _ if !self.vms.contains_key(&name) => Err(Refusal::NoSuchVm),
            _ if deleting => Err(Refusal::Deleting),
            Action::Reconfigure(ask) => self.reconfigure(&name, ask, out),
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
                        asked: false,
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
                Ok(Outcome::Deleting)
            }
        };
        Answer {
            cause,
            vm: name,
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

    fn create(&mut self, cause: Cause, name: String, ask: VmAsk, out: &mut Vec<Output>) -> Answer {
        let vlans = match self.vlans(&ask) {
            Ok(v) => v,
            Err(r) => return self.refused(cause, name, r, Vec::new()),
        };
        let (host, passed) = pick::choose(&self.machines, &self.promised(), ask.need(), &ask.on);
        let Some(host) = host else {
            return self.refused(cause, name, Refusal::NoRoom, passed);
        };
        let created = cause.offset;
        let mut vm = Vm {
            created,
            host: host.clone(),
            on: true,
            volumes: Vec::new(),
            vars: format!("v{created:x}-vars"),
            nics: Vec::new(),
            phase: Phase::Live,
            written: None,
            ask: ask.clone(),
        };
        self.grow(&mut vm, &ask, &vlans);
        if let Err(e) = spec(&name, &vm) {
            return self.refused(cause, name, Refusal::Spec(e), passed);
        }
        self.next_mac = self
            .next_mac
            .wrapping_add(u32::try_from(vm.nics.len()).unwrap_or(0));
        for (id, bytes) in vm.volume_ids() {
            let image = vm
                .volumes
                .iter()
                .find(|v| v.id == id)
                .and_then(|v| v.image.clone());
            out.push(volume_entry(&host, &name, id, bytes, image.as_deref()));
        }
        out.push(nics_out(&name, &vm));
        self.vms.insert(name.clone(), vm);
        Answer {
            cause,
            vm: name,
            outcome: Outcome::Placed { host },
            passed,
        }
    }

    /// Gives `vm` the disks and NICs `ask` has beyond what it has, in
    /// order, and grows the disks it has to `ask`'s sizes.
    fn grow(&self, vm: &mut Vm, ask: &VmAsk, vlans: &[u16]) {
        for (i, d) in ask.disks.iter().enumerate() {
            let bytes = body::gib(d.size_gib);
            match vm.volumes.get_mut(i) {
                Some(v) => v.bytes = v.bytes.max(bytes),
                None => vm.volumes.push(Volume {
                    id: format!("v{:x}-d{i}", vm.created),
                    bytes,
                    image: d.image.clone(),
                }),
            }
        }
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
        vm.ask = ask.clone();
    }

    fn reconfigure(
        &mut self,
        name: &str,
        ask: VmAsk,
        out: &mut Vec<Output>,
    ) -> Result<Outcome, Refusal> {
        let vlans = self.vlans(&ask)?;
        let promised = self.promised();
        let vm = self.vms.get(name).ok_or(Refusal::NoSuchVm)?;
        if ask.disks.len() < vm.volumes.len() {
            return Err(Refusal::Remove);
        }
        if let Some(i) = vm
            .volumes
            .iter()
            .zip(&ask.disks)
            .position(|(v, d)| body::gib(d.size_gib) < v.bytes)
        {
            return Err(Refusal::Shrink(i));
        }
        if let Some(i) = vm
            .volumes
            .iter()
            .zip(&ask.disks)
            .position(|(v, d)| d.image.is_some() && d.image != v.image)
        {
            return Err(Refusal::Image(i));
        }
        // Its own share counted once: what it has now comes off.
        let others = promised
            .get(&vm.host)
            .map(|p| p.need.minus(vm.need()))
            .unwrap_or_default();
        if let Some(machine) = self.machines.get(&vm.host)
            && let Some(reason) = pick::passed(machine, others, ask.need(), &ask.on)
        {
            return Err(Refusal::NoRoomHere(reason));
        }
        let mut next = vm.clone();
        let before = next.nics.len();
        self.grow(&mut next, &ask, &vlans);
        spec(name, &next).map_err(Refusal::Spec)?;
        let added = next.nics.len().saturating_sub(before);
        self.next_mac = self
            .next_mac
            .wrapping_add(u32::try_from(added).unwrap_or(0));
        for v in &next.volumes {
            if vm.volumes.iter().all(|o| o != v) {
                out.push(volume_entry(
                    &next.host,
                    name,
                    &v.id,
                    v.bytes,
                    v.image.as_deref(),
                ));
            }
        }
        if next.nics != vm.nics || next.ask.nics != vm.ask.nics {
            out.push(nics_out(name, &next));
        }
        self.vms.insert(name.to_owned(), next);
        Ok(Outcome::Changed)
    }

    /// Writes what the inputs so far make ready: a VM's entry once all its
    /// volumes are there at their sizes, each machine's list, and the
    /// steps of each delete.
    fn settle(&mut self, out: &mut Vec<Output>) {
        let mut done = Vec::new();
        for (name, vm) in &mut self.vms {
            match &mut vm.phase {
                Phase::Live => {
                    let ready = vm.volume_ids().all(|(id, bytes)| {
                        self.volumes
                            .get(&(vm.host.clone(), id.to_owned()))
                            .is_some_and(|l| *l >= bytes)
                    });
                    if !ready {
                        // Its new disks are on their way. A start or stop
                        // does not wait for them: it is written at once, on
                        // the spec the VM has.
                        if let Some(entry) = vm
                            .written
                            .as_deref()
                            .and_then(|w| with_power(w, vm.on))
                            .filter(|e| vm.written.as_ref() != Some(e))
                        {
                            vm.written = Some(entry.clone());
                            out.push(Output::Desired {
                                key: vm_key(name),
                                value: Some(entry),
                            });
                        }
                        continue;
                    }
                    let Ok(entry) = vm_entry(name, vm) else {
                        continue;
                    };
                    if vm.written.as_ref() != Some(&entry) {
                        vm.written = Some(entry.clone());
                        out.push(Output::Desired {
                            key: vm_key(name),
                            value: Some(entry),
                        });
                    }
                }
                Phase::Deleting {
                    cause,
                    volumes,
                    gone,
                    asked,
                } => {
                    if !*gone {
                        continue;
                    }
                    let ids: Vec<(String, u64)> =
                        std::iter::once((vm.vars.clone(), crate::VARS_BYTES))
                            .chain(vm.volumes.iter().map(|v| (v.id.clone(), v.bytes)))
                            .collect();
                    match volumes {
                        Volumes::Keep => {
                            let kept = self.kept.entry(vm.host.clone()).or_default();
                            kept.extend(ids);
                            done.push((name.clone(), cause.clone()));
                        }
                        Volumes::Delete => {
                            if !*asked {
                                *asked = true;
                                for (id, _) in &ids {
                                    // Only a report after the ask counts.
                                    self.deleted.remove(&(vm.host.clone(), id.clone()));
                                    out.push(Output::Desired {
                                        key: volume_key(id),
                                        value: None,
                                    });
                                }
                            }
                            let all = ids.iter().all(|(id, _)| {
                                self.deleted.contains(&(vm.host.clone(), id.clone()))
                            });
                            if all {
                                for (id, _) in &ids {
                                    self.deleted.remove(&(vm.host.clone(), id.clone()));
                                }
                                done.push((name.clone(), cause.clone()));
                            }
                        }
                    }
                }
            }
        }
        // Only the volumes of deletes under way are waited for.
        let waited: BTreeSet<(String, String)> = self
            .vms
            .values()
            .filter(|vm| matches!(vm.phase, Phase::Deleting { asked: true, .. }))
            .flat_map(|vm| {
                vm.volume_ids()
                    .map(|(id, _)| (vm.host.clone(), id.to_owned()))
                    .collect::<Vec<_>>()
            })
            .collect();
        self.deleted.retain(|k| waited.contains(k));
        let over = !done.is_empty();
        for (name, cause) in done {
            self.vms.remove(&name);
            out.push(Output::Answer(Answer {
                cause,
                vm: name,
                outcome: Outcome::Deleted,
                passed: Vec::new(),
            }));
        }
        if over {
            let placed = self.placed();
            self.epochs.retain(|key, _| placed.contains(key));
        }
        let mut lists: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for host in self.listed.keys() {
            lists.entry(host.clone()).or_default();
        }
        for (name, vm) in &self.vms {
            if vm.phase == Phase::Live && vm.written.is_some() {
                lists.entry(vm.host.clone()).or_default().push(name);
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
        // list only lets go of it, so its delete must be taken first.
        let mut volumes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for host in self.volume_lists.keys() {
            volumes.entry(host.clone()).or_default();
        }
        for vm in self.vms.values() {
            let asked = matches!(vm.phase, Phase::Deleting { asked: true, .. });
            let list = volumes.entry(vm.host.clone()).or_default();
            for (id, _) in vm.volume_ids() {
                if !(asked && self.deleted.contains(&(vm.host.clone(), id.to_owned()))) {
                    list.insert(id.to_owned());
                }
            }
        }
        for (host, kept) in &self.kept {
            volumes
                .entry(host.clone())
                .or_default()
                .extend(kept.keys().cloned());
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

    #[cfg(test)]
    pub(crate) fn epochs_of(&self, host: &str, resource: &str) -> Option<u64> {
        self.epochs
            .get(&(host.to_owned(), resource.to_owned()))
            .copied()
    }

    #[cfg(test)]
    pub(crate) fn volume_length(&self, host: &str, id: &str) -> Option<u64> {
        self.volumes.get(&(host.to_owned(), id.to_owned())).copied()
    }

    /// The machine a VM is on, if the controller knows the VM.
    pub fn host_of(&self, vm: &str) -> Option<&str> {
        self.vms.get(vm).map(|v| v.host.as_str())
    }
}

fn volume_entry(host: &str, owner: &str, id: &str, bytes: u64, image: Option<&str>) -> Output {
    let mut v = json!({"format": 1, "host": host, "owner": owner, "length": bytes});
    if let (Some(image), Some(map)) = (image, v.as_object_mut()) {
        map.insert("image".to_owned(), json!(image));
    }
    Output::Desired {
        key: volume_key(id),
        value: Some(serde_json::to_vec(&v).unwrap_or_default()),
    }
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

/// The spec vm-qemu will be given, checked as the driver checks it.
fn spec(name: &str, vm: &Vm) -> Result<VmSpec, String> {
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
        disks: vm
            .volumes
            .iter()
            .zip(&vm.ask.disks)
            .enumerate()
            .map(|(i, (v, d))| Disk {
                source: Source::Volume(v.id.clone()),
                serial: format!("d{i}"),
                read_only: d.read_only,
                boot: d.boot,
            })
            .collect(),
        nics,
        vars: vm.vars.clone(),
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
fn vm_entry(name: &str, vm: &Vm) -> Result<Vec<u8>, String> {
    let s = spec(name, vm)?;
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
        "vars": s.vars,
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
