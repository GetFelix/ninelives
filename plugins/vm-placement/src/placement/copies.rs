//! Copies of an app's VMs, made to try something on and gone after some hours
//! (copies-and-undo.md, 0035). The machines do the work, a phase at a time
//! (vm-driver's `copy`), since the volumes are to be of one moment on all of
//! them: no machine pauses a VM before every machine is ready, and none lets one
//! go on before all have cloned.
//!
//! A copy is made whole or not at all. Its VMs are placed, with their names and
//! rooms taken, when the request is accepted, and nothing is written for them
//! before every machine says that it is done. If one gives up, or says nothing
//! for [`LIMIT_MS`], the clones that there may be are deleted.
//!
//! A copied VM is on its original's machine, where the clones are. It has the
//! original's description, MAC addresses, disk serials and cloud-init instance, so
//! its guest finds itself where it was, and it is on the networks that were made
//! for the copy alone.

use std::collections::{BTreeMap, BTreeSet};
use std::mem;

use nl_quota::Used;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    Answer, Cause, File, Has, Lists, Of, Outcome, Output, Phase, Placement, RareVm, RareVol,
    Refusal, Resolved, Step, Vm, Vol, Whose, nics_out, quota, refused, serial,
};
use crate::body::{self, CopiedAsk, CopyAsk, DiskAsk, Need, Volumes};

/// What the key of a machine's part of a copy starts with, `<id>.<host>` after
/// it.
pub(crate) const COPY: &str = "vm-qemu.copy.";

/// How long a copy may take, by the clock of vm-qemu's drivers. That clock moves
/// only when one speaks, so it is minutes behind at times.
pub(super) const LIMIT_MS: u64 = 10 * 60 * 1000;

/// How far a machine says it is with its part.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Said {
    #[default]
    New,
    Ready,
    Cloned,
    /// Its VMs go on, and stood still for this long at most, in milliseconds.
    Done(u64),
    GaveUp(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Part {
    said: Said,
    /// The highest claim epoch that a report carried.
    epoch: u64,
}

/// How far a copy is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Stage {
    /// Its networks aren't there yet.
    Networks,
    Ready,
    Clone,
    GoOn,
    /// All of it at once, for one that is on one machine.
    Whole,
    Made,
    /// It isn't for a try any more.
    Kept,
    /// It ended or was given up, and is being deleted.
    Over,
}

impl Stage {
    /// What the machines are told to do, as vm-driver reads it.
    fn told(self) -> Option<&'static str> {
        match self {
            Self::Ready => Some("ready"),
            Self::Clone => Some("clone"),
            Self::GoOn => Some("go-on"),
            Self::Whole => Some("whole"),
            Self::Networks | Self::Made | Self::Kept | Self::Over => None,
        }
    }

    fn making(self) -> bool {
        self == Self::Networks || self.told().is_some()
    }

    /// What others are told of it ([`Output::Copy`]).
    fn state(self) -> &'static str {
        match self {
            Self::Made => "made",
            Self::Kept => "kept",
            Self::Over => "ending",
            _ => "making",
        }
    }
}

/// A copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Copy {
    /// What the machines call it, which no other copy ever has. A name can be
    /// used again, and what a machine says late of the one before would count.
    id: String,
    cause: Cause,
    /// When it ends, in seconds since 1970.
    ends: u64,
    /// When it is given up if it isn't made, by the clock of vm-qemu's drivers.
    until_ms: u64,
    vms: BTreeSet<String>,
    networks: BTreeSet<String>,
    stage: Stage,
    parts: BTreeMap<String, Part>,
}

/// What a VM knows of the copy that it is of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct OfCopy {
    /// The copy's name and id.
    pub(super) name: String,
    pub(super) id: String,
    /// The VM that it is a copy of.
    of: String,
    /// The one that cloud-init knows it as.
    pub(super) instance: String,
    /// The copy's networks.
    pub(super) networks: BTreeSet<String>,
    /// It goes when the copy ends.
    pub(super) trying: bool,
}

/// A VM of a copy that is to be made, with its volumes by name.
struct New {
    name: String,
    vm: Vm,
    volumes: Vec<(String, Vol)>,
}

impl Placement {
    /// The copy that is being made of the VM `vm`.
    pub(super) fn being_copied(&self, vm: &str) -> Option<String> {
        let of = |new: &String| {
            let copy = self.vms.get(new).and_then(|new| new.rare.copy.as_ref());
            copy.is_some_and(|copy| copy.of == vm)
        };
        let mut copies = self.copies.iter();
        let copy = copies.find(|(_, c)| c.stage.making() && c.vms.iter().any(of))?;
        Some(copy.0.clone())
    }

    pub(super) fn copy(
        &mut self,
        cause: Cause,
        by: String,
        name: String,
        ask: &CopyAsk,
        step: &mut Step,
    ) -> Answer {
        let news = match self.copied_vms(&cause, &by, &name, ask) {
            Ok(news) => news,
            Err(r) => {
                // Its networks were asked for beside it, and nothing will be on
                // them. The copy that has the name has others.
                if r != Refusal::CopyExists {
                    step.out.push(over(&name, &cause));
                }
                return refused(cause, Of::Copy, name, r, Vec::new());
            }
        };
        let mut parts = BTreeMap::new();
        let mut vms = BTreeSet::new();
        for new in news {
            parts.insert(new.vm.host.clone(), Part::default());
            vms.insert(new.name.clone());
            for (volume, vol) in new.volumes {
                self.touch_vol(step, &volume);
                self.vols.insert(volume, vol);
            }
            self.touch_vm(step, &new.name);
            self.vms.insert(new.name, new.vm);
        }
        let hosts = parts.keys().cloned().collect();
        let copy = Copy {
            id: copy_id(&cause),
            ends: ask.ends,
            until_ms: self.clocks.now("vm-qemu").saturating_add(LIMIT_MS),
            vms,
            networks: ask.networks.values().cloned().collect(),
            stage: Stage::Networks,
            parts,
            cause: cause.clone(),
        };
        self.copies.insert(name.clone(), copy);
        self.tell_state(&name, step);
        self.advance(&name, step);
        Answer {
            cause,
            of: Of::Copy,
            name,
            outcome: Outcome::Copying { hosts },
            passed: Vec::new(),
        }
    }

    /// The VMs that `ask` is for, or why not one of them is made.
    fn copied_vms(
        &self,
        cause: &Cause,
        by: &str,
        name: &str,
        ask: &CopyAsk,
    ) -> Result<Vec<New>, Refusal> {
        if self.copies.contains_key(name) {
            return Err(Refusal::CopyExists);
        }
        let networks: BTreeSet<String> = ask.networks.values().cloned().collect();
        for (of, to) in &ask.networks {
            let there = self.networks.get(of);
            if there.ok_or_else(|| Refusal::NoNetwork(of.clone()))?.vlan == 0 {
                return Err(Refusal::NotOffered("a copy of the home network"));
            }
            // One that is there already is this copy's, made just before.
            let there = self.networks.get(to);
            if there.is_some_and(|n| n.copy.as_deref() != Some(name)) {
                return Err(Refusal::Taken(to.clone()));
            }
        }
        let mut taken: BTreeSet<String> = BTreeSet::new();
        let mut files = 0;
        let mut need: BTreeMap<&String, Need> = BTreeMap::new();
        let mut news = Vec::with_capacity(ask.vms.len());
        for (new, asked) in &ask.vms {
            let original = self.vms.get(&asked.of);
            let original = original.ok_or_else(|| Refusal::NoOriginal(asked.of.clone()))?;
            if original.of_try().is_some() {
                return Err(Refusal::OfCopy(asked.of.clone()));
            }
            let ready = original.phase == Phase::Live && original.written.is_some();
            if !ready || !self.has_disks(&asked.of, original) {
                return Err(Refusal::NotReady(asked.of.clone()));
            }
            if self.vms.contains_key(new) {
                return Err(Refusal::Taken(new.clone()));
            }
            if self.is_closed(&original.host) {
                return Err(Refusal::MachineDown(original.host.clone()));
            }
            let id = |files: &mut u32| {
                let id = format!("v{:x}-c{files}", cause.offset);
                *files = files.saturating_add(1);
                id
            };
            let vars = id(&mut files);
            let mut volumes = Vec::with_capacity(original.disks.len());
            for (i, disk) in original.disks.iter().enumerate() {
                let vol = self.vols.get(disk);
                let vol = vol.ok_or_else(|| Refusal::NoVolume(disk.clone()))?;
                if vol.rare.two.is_some() {
                    return Err(Refusal::NotOffered(
                        "a copy of a VM with a disk of two copies",
                    ));
                }
                if vol.rare.boxed.is_some() {
                    return Err(Refusal::NotOffered(
                        "a copy of a VM with a disk on a storage box",
                    ));
                }
                let free = (i..)
                    .map(|n| body::default_name(new, n))
                    .find(|n| !taken.contains(n) && !self.vols.contains_key(n))
                    .unwrap_or_default();
                taken.insert(free.clone());
                volumes.push((
                    free,
                    Vol {
                        id: id(&mut files),
                        by: by.to_owned(),
                        made: cause.offset,
                        made_for: Some(new.clone()),
                        attached: Some(new.clone()),
                        // Its entry is written once the clone is there.
                        owner: None,
                        written: None,
                        file: File::default(),
                        bytes: vol.bytes,
                        image: vol.image.clone(),
                        host: vol.host.clone(),
                        rare: RareVol {
                            of_try: Some(copy_id(cause)),
                            ..RareVol::default()
                        }
                        .into(),
                    },
                ));
            }
            let of_copy = OfCopy {
                name: name.to_owned(),
                id: copy_id(cause),
                of: asked.of.clone(),
                instance: instance(&asked.of, original),
                networks: networks.clone(),
                trying: true,
            };
            let vm = Vm {
                host: original.host.clone(),
                owner: by.to_owned(),
                made: cause.offset,
                ask: self.described_again(&asked.of, original, asked, &volumes, &ask.networks)?,
                on: original.on,
                disks: volumes.iter().map(|(name, _)| name.clone()).collect(),
                vars,
                vars_written: false,
                vars_file: File::default(),
                epoch: 0,
                nics: original.nics.iter().map(|(mac, _)| (*mac, None)).collect(),
                phase: Phase::Cloning,
                written: None,
                leases: BTreeMap::new(),
                rare: RareVm {
                    copy: Some(of_copy),
                    // The same ISOs: they are shared, and never written.
                    cds: original.rare.cds.clone(),
                    arm: original.rare.arm,
                    ..RareVm::default()
                }
                .into(),
                start: 0,
            };
            let disks: Vec<Resolved> = volumes.iter().map(resolved).collect();
            self.spec_with(new, &vm, &disks).map_err(Refusal::Spec)?;
            let here = need.entry(&original.host).or_default();
            *here = here.plus(vm.need());
            for (_, vol) in &volumes {
                *here = here.plus(vol.need());
            }
            news.push(New {
                name: new.clone(),
                vm,
                volumes,
            });
        }
        let used = news.iter().map(|new| new.vm.used());
        let used = used.fold(Used::default(), |all, vm| all.plus(&vm));
        self.within(by, &Used::default(), &used)?;
        for (host, need) in need {
            self.fits_on(host, Need::default(), need, &BTreeSet::new())?;
        }
        Ok(news)
    }

    /// The description of `original`, the VM `of`, for a copy with `volumes` that
    /// is on `networks`.
    fn described_again(
        &self,
        of: &str,
        original: &Vm,
        asked: &CopiedAsk,
        volumes: &[(String, Vol)],
        networks: &BTreeMap<String, String>,
    ) -> Result<body::VmAsk, Refusal> {
        let mut ask = original.ask.clone();
        ask.vcpus = asked.vcpus.unwrap_or(ask.vcpus);
        ask.memory_mib = asked.memory_mib.unwrap_or(ask.memory_mib);
        if ask.vcpus > original.ask.vcpus || ask.memory_mib > original.ask.memory_mib {
            return Err(Refusal::NotOffered("a copy larger than its original"));
        }
        let had = original.disks.iter().zip(&original.ask.disks);
        ask.disks = had
            .zip(volumes)
            .map(|((name, disk), (new, _))| {
                let id = self.vols.get(name).map_or("", |v| v.id.as_str());
                DiskAsk {
                    size_gib: None,
                    volume: Some(new.clone()),
                    name: None,
                    image: None,
                    storage: None,
                    serial: Some(serial(disk.serial.as_deref(), name, id)),
                    boot: disk.boot,
                    read_only: disk.read_only,
                    bus: disk.bus,
                }
            })
            .collect();
        for nic in &mut ask.nics {
            nic.mac = None;
            if let Some(to) = networks.get(&nic.network) {
                nic.network.clone_from(to);
            }
        }
        if let Some(c) = &mut ask.cloud_init {
            c.host_name.get_or_insert_with(|| of.to_owned());
        }
        Ok(ask)
    }

    /// Goes on with the copy `name` as far as its networks and what its machines
    /// said allow.
    pub(super) fn advance(&mut self, name: &str, step: &mut Step) {
        while let Some(copy) = self.copies.get(name).filter(|c| c.stage.making()) {
            let said = |ok: fn(&Said) -> bool| copy.parts.values().all(|p| ok(&p.said));
            let gave_up = copy.parts.iter().find_map(|(host, p)| match &p.said {
                Said::GaveUp(why) => Some(format!("{host}: {why}")),
                _ => None,
            });
            if let Some(why) = gave_up {
                self.give_up(name, why, step);
                return;
            }
            let next = match copy.stage {
                Stage::Networks => {
                    let there = |n: &String| {
                        let there = self.networks.get(n);
                        there.is_some_and(|n| n.copy.as_deref() == Some(name))
                    };
                    let next = match copy.parts.len() {
                        1 => Stage::Whole,
                        _ => Stage::Ready,
                    };
                    copy.networks.iter().all(there).then_some(next)
                }
                Stage::Ready => said(|s| *s != Said::New).then_some(Stage::Clone),
                Stage::Clone => {
                    said(|s| matches!(s, Said::Cloned | Said::Done(_))).then_some(Stage::GoOn)
                }
                _ => said(|s| matches!(s, Said::Done(_))).then_some(Stage::Made),
            };
            match next {
                None => return,
                Some(Stage::Made) => self.made(name, step),
                Some(stage) => {
                    if let Some(copy) = self.copies.get_mut(name) {
                        copy.stage = stage;
                    }
                    self.tell_parts(name, step);
                }
            }
        }
    }

    /// Writes how far the copy `name` is.
    fn tell_state(&self, name: &str, step: &mut Step) {
        if let Some(copy) = self.copies.get(name) {
            step.out.push(Output::Copy {
                name: name.to_owned(),
                request: copy.cause.request,
                state: copy.stage.state(),
            });
        }
    }

    /// Writes what each machine of the copy `name` is to do now, or takes it
    /// back.
    fn tell_parts(&self, name: &str, step: &mut Step) {
        let Some(copy) = self.copies.get(name) else {
            return;
        };
        for host in copy.parts.keys() {
            let part = format!("{}.{host}", copy.id);
            let value = copy.stage.told().map(|told| {
                let vms: Vec<_> = copy
                    .vms
                    .iter()
                    .filter_map(|vm| self.asked(host, vm))
                    .collect();
                let entry = json!({"format": 1, "copy": copy.id, "ends": copy.ends,
                    "do": told, "vms": vms});
                entry.to_string().into_bytes()
            });
            let listed = value.is_some();
            step.out.push(Output::Desired {
                key: format!("{COPY}{part}"),
                value,
            });
            step.parts.push((host.clone(), part, listed));
        }
    }

    /// What `host` is asked for the copied VM `name`, if it is there.
    fn asked(&self, host: &str, name: &str) -> Option<serde_json::Value> {
        let vm = self.vms.get(name).filter(|vm| vm.host == host)?;
        let of = &vm.rare.copy.as_ref()?.of;
        let original = self.vms.get(of)?;
        let mut volumes = vec![[original.vars.as_str(), vm.vars.as_str()]];
        for (from, to) in original.disks.iter().zip(&vm.disks) {
            volumes.push([&self.vols.get(from)?.id, &self.vols.get(to)?.id]);
        }
        Some(json!({"vm": of, "as": name, "volumes": volumes}))
    }

    /// Every clone is there: the VMs of the copy `name` are as any other now.
    fn made(&mut self, name: &str, step: &mut Step) {
        let Some(copy) = self.copies.get_mut(name) else {
            return;
        };
        copy.stage = Stage::Made;
        let still_ms = copy.parts.values().map(|p| match p.said {
            Said::Done(ms) => ms,
            _ => 0,
        });
        let still_ms = still_ms.max().unwrap_or(0);
        let (cause, vms) = (copy.cause.clone(), copy.vms.clone());
        self.tell_parts(name, step);
        self.tell_state(name, step);
        for vm in &vms {
            self.own_clones(vm, None, step);
            let vlans = self.vms.get(vm).map(|vm| self.vlans(&vm.ask, Some(name)));
            let Some(now) = self.vm_mut(step, vm) else {
                continue;
            };
            now.phase = Phase::Live;
            for (nic, vlan) in now
                .nics
                .iter_mut()
                .zip(vlans.into_iter().flatten().flatten())
            {
                nic.1 = vlan;
            }
            step.out.push(nics_out(vm, now));
            step.out.push(Output::Where {
                vm: vm.clone(),
                at: now.at(),
            });
        }
        step.out.push(Output::Answer(Answer {
            cause,
            of: Of::Copy,
            name: name.to_owned(),
            outcome: Outcome::Copied { still_ms },
            passed: Vec::new(),
        }));
    }

    /// Hands the VM `name` the clones that are its disks, so that they have
    /// entries and are listed until they are gone. With `deleted_for` they are to
    /// go at once, and never have an entry.
    fn own_clones(&mut self, name: &str, deleted_for: Option<&Cause>, step: &mut Step) {
        let disks = self.vms.get(name).map(|vm| vm.disks.clone());
        for disk in disks.unwrap_or_default() {
            if let Some(vol) = self.vol_mut(step, &disk) {
                vol.owner = Some(name.to_owned());
                vol.rare.deleting = deleted_for.map(|cause| (cause.clone(), false));
            }
        }
    }

    /// The copy `name` isn't made. There may be clones on any of its machines, or
    /// be some yet, so each is deleted and none of their ids can be used again.
    fn give_up(&mut self, name: &str, why: String, step: &mut Step) {
        let Some(copy) = self.copies.get(name) else {
            return;
        };
        let refusal = refused(
            copy.cause.clone(),
            Of::Copy,
            name.to_owned(),
            Refusal::GivenUp(why),
            Vec::new(),
        );
        let (cause, vms) = (copy.cause.clone(), copy.vms.clone());
        for vm in vms {
            self.own_clones(&vm, Some(&cause), step);
        }
        self.end(name, step);
        step.out.push(Output::Answer(refusal));
    }

    /// Takes every VM of the copy `name` away, with its volumes.
    fn end(&mut self, name: &str, step: &mut Step) {
        let Some(copy) = self.copies.get_mut(name) else {
            return;
        };
        let told = mem::replace(&mut copy.stage, Stage::Over).told().is_some();
        let (cause, vms) = (copy.cause.clone(), copy.vms.clone());
        if told {
            self.tell_parts(name, step);
        }
        self.tell_state(name, step);
        for vm in vms {
            let there = self.vms.get(&vm);
            if there.is_some_and(|vm| !matches!(vm.phase, Phase::Deleting { .. })) {
                self.take_off(&vm, &cause, Volumes::Delete, false, step);
            }
        }
    }

    /// `host` said how far it is with its part of the copy `id`.
    pub(super) fn copied(&mut self, step: &mut Step, host: &str, id: &str, said: Said) {
        let Some((name, copy)) = self.copies.iter_mut().find(|(_, c)| c.id == id) else {
            // A running VM's snapshot, asked for in a copy's entry.
            self.live_said(step, host, id, said);
            return;
        };
        let (name, part) = (name.clone(), copy.parts.get_mut(host));
        if let Some(part) = part {
            part.said = said;
            self.advance(&name, step);
        }
    }

    /// storage-local on `host` has no file for the volume `id` any more, or never
    /// got all of it. The app's copy is one thing, so the rest goes too while it is
    /// a try.
    pub(super) fn ended(&mut self, step: &mut Step, host: &str, id: &str) {
        let vm = match self.files.get(id) {
            Some(Whose::Vars(vm)) => Some(vm),
            Some(Whose::Volume(name)) => self.vols.get(name).and_then(|v| v.attached.as_ref()),
            None => None,
        };
        let vm = vm
            .and_then(|vm| self.vms.get(vm))
            .filter(|vm| vm.host == host);
        let Some(of) = vm.and_then(|vm| vm.rare.copy.as_ref()) else {
            return;
        };
        let copy = self.copies.get(&of.name).filter(|c| c.id == of.id);
        match copy.map(|c| c.stage) {
            Some(Stage::Made) => {
                let name = of.name.clone();
                self.end(&name, step);
            }
            // Somebody has kept it, and one machine's word takes nothing of
            // theirs away: it is a volume that isn't there.
            Some(Stage::Kept) => {
                let why = "its machine ended it before it was kept".to_owned();
                self.reported(step, host, id, Some((0, None)), Has::default(), Some(why));
            }
            _ => {}
        }
    }

    /// Gives up each copy that takes too long.
    pub(super) fn late(&mut self, step: &mut Step) {
        let now = self.clocks.now("vm-qemu");
        let late = |c: &Copy| c.stage.making() && c.until_ms <= now;
        let late: Vec<(String, String)> = (self.copies.iter())
            .filter(|(_, c)| late(c))
            .map(|(name, c)| {
                let silent = c.parts.iter().find(|(_, p)| p.said == Said::New);
                let why = match (c.stage, silent) {
                    (Stage::Networks, _) => "its networks weren't made in time".to_owned(),
                    (_, Some((host, _))) => format!("{host} didn't begin in time"),
                    _ => "it took too long".to_owned(),
                };
                (name.clone(), why)
            })
            .collect();
        for (name, why) in late {
            self.give_up(&name, why, step);
        }
    }

    /// The copy `name` stays: its volumes are promised their room as any others,
    /// if there is as much.
    pub(super) fn keep_copy(&mut self, name: &str, step: &mut Step) -> Result<Outcome, Refusal> {
        let copy = self.copies.get(name).ok_or(Refusal::NoSuchCopy)?;
        match copy.stage {
            Stage::Made => {}
            Stage::Kept => return Ok(Outcome::Changed),
            Stage::Over => return Err(Refusal::Deleting),
            _ => return Err(Refusal::NotReady(name.to_owned())),
        }
        let id = copy.id.clone();
        let vms = copy.vms.clone();
        let mut more: BTreeMap<&String, Need> = BTreeMap::new();
        for vm in vms.iter().filter_map(|vm| self.vms.get(vm)) {
            let disks = vm.disks.iter().filter_map(|d| self.vols.get(d));
            let of_try = disks.filter(|v| v.rare.of_try.as_ref() == Some(&id));
            let bytes = of_try.map(|v| Need::volume(v.bytes).pool_bytes);
            let bytes = bytes.fold(vm.base().pool_bytes, u64::saturating_add);
            let here = more.entry(&vm.host).or_default();
            here.pool_bytes = here.pool_bytes.saturating_add(bytes);
        }
        for (host, more) in more {
            self.fits_on(host, Need::default(), more, &BTreeSet::new())?;
        }
        // Its volumes count from here on.
        let mut by = None;
        let mut used = Used::default();
        for vm in vms.iter().filter_map(|vm| self.vms.get(vm)) {
            let disks = vm.disks.iter().filter_map(|d| self.vols.get(d));
            for v in disks.filter(|v| v.rare.of_try.as_ref() == Some(&id)) {
                by = Some(&v.by);
                used = used.plus(&quota::volume(v.bytes));
            }
        }
        if let Some(by) = by {
            self.within(by, &Used::default(), &used)?;
        }
        for vm in &vms {
            let Some(now) = self.vm_mut(step, vm) else {
                continue;
            };
            if matches!(now.phase, Phase::Deleting { .. }) {
                continue;
            }
            if let Some(copy) = &mut now.rare.copy {
                copy.trying = false;
            }
            // Its entry says whose try it is.
            now.vars_written = false;
            for disk in now.disks.clone() {
                if let Some(vol) = self.vol_mut(step, &disk) {
                    vol.rare.of_try = None;
                }
            }
        }
        if let Some(copy) = self.copies.get_mut(name) {
            copy.stage = Stage::Kept;
        }
        self.tell_state(name, step);
        Ok(Outcome::Changed)
    }

    /// `by` wants the copy `name` to go now.
    pub(super) fn end_copy(
        &mut self,
        name: &str,
        by: &str,
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        let copy = self.copies.get(name).ok_or(Refusal::NoSuchCopy)?;
        match copy.stage {
            Stage::Made => self.end(name, step),
            Stage::Kept => return Err(Refusal::Kept),
            Stage::Over => return Err(Refusal::Deleting),
            // Who asked for it is told that too.
            _ => self.give_up(name, format!("{by} ended it"), step),
        }
        Ok(Outcome::Deleting)
    }

    /// The VM `vm` of the copy `name` is gone. With its last one the copy is too,
    /// and nothing is on its networks.
    pub(super) fn left_copy(&mut self, name: &str, vm: &str, step: &mut Step) {
        let Some(copy) = self.copies.get_mut(name) else {
            return;
        };
        copy.vms.remove(vm);
        if copy.vms.is_empty()
            && let Some(copy) = self.copies.remove(name)
        {
            step.out.push(over(name, &copy.cause));
        }
    }

    /// The claim epoch kept of `part`, `<id>.<host>`, if it is that machine's.
    pub(super) fn part_epoch(&mut self, host: &str, part: &str) -> Option<&mut u64> {
        let (id, of) = part.split_once('.')?;
        let copy = self.copies.values_mut().find(|c| c.id == id)?;
        let part = copy.parts.get_mut(host).filter(|_| of == host)?;
        Some(&mut part.epoch)
    }

    pub(super) fn forget_parts(&mut self, host: &str) {
        for part in self
            .copies
            .values_mut()
            .filter_map(|c| c.parts.get_mut(host))
        {
            part.epoch = 0;
        }
    }

    /// Brings the machines' lists up to the parts that the step told them of.
    pub(super) fn keep_parts(&mut self, lists: &mut BTreeMap<String, Lists>, step: &mut Step) {
        for (host, part, listed) in mem::take(&mut step.parts) {
            let copies = &mut self.lists_mut(lists, &host).copies;
            if listed {
                copies.insert(part);
            } else {
                copies.remove(&part);
            }
        }
    }
}

/// Nothing is left of the copy `name` that `cause` asked for.
fn over(name: &str, cause: &Cause) -> Output {
    Output::Copy {
        name: name.to_owned(),
        request: cause.request,
        state: "over",
    }
}

fn copy_id(cause: &Cause) -> String {
    format!("c{:x}", cause.offset)
}

/// The VM that cloud-init in `vm`, called `name`, was told that it is.
fn instance(name: &str, vm: &Vm) -> String {
    let copy = vm.rare.copy.as_ref();
    copy.map_or_else(|| name.to_owned(), |copy| copy.instance.clone())
}

fn resolved((name, vol): &(String, Vol)) -> Resolved {
    Resolved::New {
        name: name.clone(),
        id: vol.id.clone(),
        bytes: vol.bytes,
        image: vol.image.clone(),
        boxed: None,
    }
}

/// `part` of a key that starts with [`COPY`], as the copy's id, if `host` may
/// speak of it.
pub(crate) fn id_of<'a>(host: &str, part: &'a str) -> Option<&'a str> {
    let (id, of) = part.split_once('.')?;
    (of == host).then_some(id)
}

#[cfg(test)]
pub(super) mod tests;
