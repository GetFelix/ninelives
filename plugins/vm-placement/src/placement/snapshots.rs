//! A volume's snapshots by request (volumes-and-networks.md, "Requests"; 0033):
//! taking one, putting the volume back to one, deleting one, and another volume
//! made from one.
//!
//! storage-local is told which snapshots a volume is to have and which roll back
//! was asked for last, in the volume's own entry. On a machine each has an id
//! from the decision that asked for it, so a snapshot that takes the name of a
//! deleted one is another, and a roll back is never done twice.
//!
//! A volume is snapshotted and rolled back while no VM has it open. Until that is
//! done no VM starts on it, nothing else of the kind is asked for, and it doesn't
//! grow. Whoever asked gets two answers, one now and one when it is done.
//!
//! With `live_snapshots` on (0033), a snapshot is also taken while its VM runs:
//! the VM's machine is asked for it in a copy's entry that says `snapshot`
//! (vm-qemu pauses the VM, storage-local clones the file, the VM goes on), and
//! the entry is taken back once storage-local has the snapshot, or once the
//! machine gave up, which is told to whoever asked.

use std::collections::{BTreeMap, BTreeSet};
use std::mem;

use nl_quota::Used;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{
    Answer, Cause, File, Need, Of, Outcome, Output, Phase, Placement, RareVol, Refusal, Said, Step,
    Vol, Whose, quota,
};
use crate::body::{self, OnAsk};
use crate::rare::{Few, Rare};

/// How many snapshots a person may keep of a volume. storage-local has room for
/// one more, for a backup to take its own.
pub const MAX_SNAPSHOTS: usize = 15;

/// What a snapshot's id starts with. The driver deletes no other.
const ID: &str = "snap-";

/// What storage-local says of a volume beside its length and owner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Has {
    /// A VM has it open.
    pub open: bool,
    /// Its snapshots there, by id.
    pub snapshots: Vec<String>,
    /// The number of the last roll back that was done.
    pub rolled: u64,
}

impl Few for Has {
    const NONE: &'static Self = &Self {
        open: false,
        snapshots: Vec::new(),
        rolled: 0,
    };
}

/// A snapshot, for the programs that list volumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOut {
    pub name: String,
    /// The length that the volume had.
    pub bytes: u64,
    /// The offset of the decision that made it.
    pub made: u64,
    /// `taking` or `deleting`, if it isn't just there.
    pub state: Option<&'static str>,
}

impl SnapshotOut {
    pub(super) fn write(&self) -> Value {
        let mut v = json!({"name": self.name, "length": self.bytes, "made": self.made});
        if let (Some(state), Some(map)) = (self.state, v.as_object_mut()) {
            map.insert("state".to_owned(), json!(state));
        }
        v
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Stage {
    /// Asked for by this request.
    Taking(Cause),
    Kept,
    /// Its delete was, by this one.
    Going(Cause),
    /// Asked for by this request while its VM runs on `host`, whose vm-qemu is
    /// asked for it in a copy's entry.
    Live {
        cause: Cause,
        host: String,
    },
    /// Asked for by `vm/snapshot@1` across all disks of `vm` while it is off.
    VmTaking {
        cause: Cause,
        vm: String,
    },
    /// Asked for by `vm/snapshot@1` across all disks of `vm` while it runs on
    /// `host`, whose vm-qemu pauses `vm` and snapshots all its volumes at once.
    VmLive {
        cause: Cause,
        vm: String,
        host: String,
    },
}

/// What a volume has of snapshots. Most have nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Past {
    /// Its snapshots, the oldest first.
    pub(super) snaps: Vec<Snap>,
    /// The last roll back that was asked for.
    pub(super) back: Option<Back>,
    /// The snapshot that it was made from.
    pub(super) from: Option<From>,
    /// The backup's disk that it was made from: its machine writes the disk
    /// into its file before it is the volume.
    pub(super) backup: Option<crate::body::BackupAsk>,
}

impl Past {
    pub(super) const NEW: Self = Self {
        snaps: Vec::new(),
        back: None,
        from: None,
        backup: None,
    };
}

/// A snapshot. It takes its whole length of its machine's room until it is gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Snap {
    name: String,
    /// What its machine calls it, which no other snapshot ever has.
    id: String,
    pub(super) bytes: u64,
    made: u64,
    stage: Stage,
    /// The volumes that are being made from it, by id. It stays for them.
    pub(super) copies: BTreeSet<String>,
}

impl Snap {
    pub(super) fn out(&self) -> SnapshotOut {
        SnapshotOut {
            name: self.name.clone(),
            bytes: self.bytes,
            made: self.made,
            state: match self.stage {
                Stage::Taking(_)
                | Stage::Live { .. }
                | Stage::VmTaking { .. }
                | Stage::VmLive { .. } => Some("taking"),
                Stage::Kept => None,
                Stage::Going(_) => Some("deleting"),
            },
        }
    }
}

/// The last roll back that was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Back {
    /// The snapshot, by name and id.
    name: String,
    id: String,
    /// The offset of its decision, so each is higher than the one before.
    number: u64,
    /// Who asked, until it is done.
    asked: Option<Cause>,
}

/// The snapshot a volume was made from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct From {
    /// As the person named it, `volume/snapshot`.
    pub(super) name: String,
    volume: String,
    snapshot: String,
    /// The volume isn't there yet.
    waits: bool,
}

/// What a volume's entry says that can change. Its machine and what fills it
/// never do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Told {
    owner: Option<String>,
    bytes: u64,
    of_try: bool,
    past: Rare<ToldPast>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ToldPast {
    /// The snapshots it is to have, by id. None if it never had one, and then
    /// the entry says nothing of them.
    snapshots: Option<Vec<String>>,
    /// The last roll back's number.
    back: u64,
}

impl Few for ToldPast {
    const NONE: &'static Self = &Self {
        snapshots: None,
        back: 0,
    };
}

impl Vol {
    /// A snapshot is being taken of it or put in its place.
    pub(super) fn busy(&self) -> bool {
        let taking = |s: &Snap| matches!(s.stage, Stage::Taking(_) | Stage::VmTaking { .. });
        self.restoring().is_some() || self.rare.past.snaps.iter().any(taking)
    }

    /// A snapshot is being taken of it while its VM runs.
    pub(super) fn taking_live(&self) -> bool {
        let live = |s: &Snap| matches!(s.stage, Stage::Live { .. } | Stage::VmLive { .. });
        self.rare.past.snaps.iter().any(live)
    }

    pub(super) fn restoring(&self) -> Option<String> {
        let back = self.rare.past.back.as_ref().filter(|b| b.asked.is_some())?;
        Some(back.name.clone())
    }

    /// What its entry is to say now.
    pub(super) fn told(&self) -> Told {
        let told = self.written.as_ref();
        let had = told.is_some_and(|w| w.past.snapshots.is_some());
        let stays = |s: &&Snap| !matches!(s.stage, Stage::Going(_));
        let ids = self
            .rare
            .past
            .snaps
            .iter()
            .filter(stays)
            .map(|s| s.id.clone());
        Told {
            owner: self.owner.clone(),
            bytes: self.bytes,
            of_try: self.rare.of_try.is_some(),
            past: ToldPast {
                snapshots: (had || !self.rare.past.snaps.is_empty()).then(|| ids.collect()),
                back: self.rare.past.back.as_ref().map_or(0, |b| b.number),
            }
            .into(),
        }
    }

    /// Adds to its entry what it is made from, its snapshots and its roll back.
    pub(super) fn tell_snapshots(&self, told: &Told, entry: &mut Map<String, Value>) {
        if let Some(from) = &self.rare.past.from {
            let of = json!({"volume": from.volume, "snapshot": from.snapshot});
            entry.insert("from".to_owned(), of);
        }
        if let Some(b) = &self.rare.past.backup {
            entry.insert("backup".to_owned(), json!(b));
        }
        if let Some(ids) = &told.past.snapshots {
            entry.insert("snapshots".to_owned(), json!(ids));
        }
        if let Some(back) = &self.rare.past.back {
            let back = json!({"to": back.id, "number": back.number});
            entry.insert("roll_back".to_owned(), back);
        }
    }
}

impl File {
    /// Whether it is there as `vol` says, whoever has it.
    fn as_asked(&self, vol: &Vol) -> bool {
        let there = self.there.as_ref();
        there.is_some_and(|(length, owner)| *length >= vol.bytes && *owner == vol.owner)
    }
}

impl Placement {
    pub(super) fn snapshot(
        &mut self,
        cause: &Cause,
        volume: &str,
        name: String,
        live: bool,
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        let (v, host, runs) = match self.still(volume) {
            Ok((v, host)) => (v, host, None),
            Err(Refusal::Running { vm, .. }) if live => {
                let (v, host) = self.running(volume, &vm)?;
                (v, host, Some(vm))
            }
            Err(e) => return Err(e),
        };
        if v.rare.past.snaps.iter().any(|s| s.name == name) {
            return Err(Refusal::SnapshotExists(name));
        }
        if v.rare.past.snaps.len() >= MAX_SNAPSHOTS {
            return Err(Refusal::TooManySnapshots);
        }
        let need = Need::volume(v.bytes);
        let used = v.used();
        self.within(&v.by, &used, &used.plus(&quota::room(v.bytes)))?;
        self.fits_on(host, Need::default(), need, &BTreeSet::new())?;
        let (host, id) = (host.to_owned(), format!("{ID}{:x}", cause.offset));
        let Some(v) = self.vol_mut(step, volume) else {
            return Ok(Outcome::Taking);
        };
        let stage = match &runs {
            Some(_) => Stage::Live {
                cause: cause.clone(),
                host: host.clone(),
            },
            None => Stage::Taking(cause.clone()),
        };
        v.rare.past.snaps.push(Snap {
            name,
            id: id.clone(),
            bytes: v.bytes,
            made: cause.offset,
            stage,
            copies: BTreeSet::new(),
        });
        if let Some(vm) = runs {
            let entry = json!({"format": 1, "copy": id, "ends": 0, "do": "snapshot",
                "vms": [{"vm": vm, "as": vm, "volumes": [[v.id, id]]}]});
            live_entry(step, &host, &id, Some(entry.to_string().into_bytes()));
        }
        Ok(Outcome::Taking)
    }

    /// Takes an atomic snapshot `name` across every volume attached to `vm_name`
    /// (`ninelives:vm/snapshot@1`, #584). Every disk is checked before any is
    /// mutated; when the VM is running (and `live` is on), one copy entry asks
    /// `vm-qemu` to pause the VM once and snapshot all its volumes together.
    pub(super) fn vm_snapshot(
        &mut self,
        cause: &Cause,
        vm_name: &str,
        name: String,
        live: bool,
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        let vm = self.vms.get(vm_name).ok_or(Refusal::NoSuchVm)?;
        if vm.of_try().is_some() {
            return Err(Refusal::NotOffered("a snapshot of a VM in a copy"));
        }
        if self.being_copied(vm_name).is_some() {
            return Err(Refusal::NotReady(vm_name.to_owned()));
        }
        if vm.disks.is_empty() {
            return Err(Refusal::NoDisk(vm_name.to_owned()));
        }
        let host = vm.host.clone();
        if self.is_closed(&host) {
            return Err(Refusal::MachineDown(host));
        }
        let disks = vm.disks.clone();
        let vm_on = vm.on;

        // Validate every disk before mutating any state (all-or-nothing).
        let mut total_need = Need::default();
        let mut by_owner: BTreeMap<String, Used> = BTreeMap::new();
        let mut file_ids = Vec::with_capacity(disks.len());
        let mut any_live = false;
        for disk in &disks {
            let (v, vol_host, is_live) = match self.still(disk) {
                Ok((v, h)) => (v, h, false),
                Err(Refusal::Running { vm: holder, .. }) if live && vm_on && holder == vm_name => {
                    let (v, h) = self.running(disk, vm_name)?;
                    (v, h, true)
                }
                Err(e) => return Err(e),
            };
            if vol_host != host {
                return Err(Refusal::Apart(host, vol_host.to_owned()));
            }
            if v.rare.past.snaps.iter().any(|s| s.name == name) {
                return Err(Refusal::SnapshotExists(name));
            }
            if v.rare.past.snaps.len() >= MAX_SNAPSHOTS {
                return Err(Refusal::TooManySnapshots);
            }
            total_need = total_need.plus(Need::volume(v.bytes));
            let entry = by_owner.entry(v.by.clone()).or_default();
            *entry = entry.plus(&quota::room(v.bytes));
            file_ids.push(v.id.clone());
            any_live |= is_live;
        }
        for (by, added) in &by_owner {
            self.within(by, &Used::default(), added)?;
        }
        self.fits_on(&host, Need::default(), total_need, &BTreeSet::new())?;

        let id = format!("{ID}{:x}", cause.offset);
        let pairs: Vec<(String, String)> = file_ids
            .into_iter()
            .map(|vol_id| (vol_id, id.clone()))
            .collect();
        for disk in &disks {
            let Some(v) = self.vol_mut(step, disk) else {
                continue;
            };
            let stage = if any_live {
                Stage::VmLive {
                    cause: cause.clone(),
                    vm: vm_name.to_owned(),
                    host: host.clone(),
                }
            } else {
                Stage::VmTaking {
                    cause: cause.clone(),
                    vm: vm_name.to_owned(),
                }
            };
            v.rare.past.snaps.push(Snap {
                name: name.clone(),
                id: id.clone(),
                bytes: v.bytes,
                made: cause.offset,
                stage,
                copies: BTreeSet::new(),
            });
        }
        if any_live {
            let entry = json!({"format": 1, "copy": id, "ends": 0, "do": "snapshot",
                "vms": [{"vm": vm_name, "as": vm_name, "volumes": pairs}]});
            live_entry(step, &host, &id, Some(entry.to_string().into_bytes()));
        }
        Ok(Outcome::Taking)
    }

    /// The volume `name` that the VM `vm` has open and runs with, if a snapshot
    /// may be taken of it while it runs: on its own machine, not being grown,
    /// rolled back or snapshotted, and as it was asked for.
    fn running(&self, name: &str, vm: &str) -> Result<(&Vol, &str), Refusal> {
        let v = self
            .vols
            .get(name)
            .ok_or_else(|| Refusal::NoVolume(name.to_owned()))?;
        let host = v
            .host
            .as_deref()
            .ok_or_else(|| Refusal::NoDisk(name.to_owned()))?;
        let on = self.vms.get(vm).filter(|vm| vm.on && vm.host == host);
        let running = || Refusal::Running {
            volume: name.to_owned(),
            vm: vm.to_owned(),
        };
        // A VM that it was detached from, or one that is stopping or elsewhere:
        // nobody here can keep it still.
        if on.is_none() || v.attached.as_deref() != Some(vm) {
            return Err(running());
        }
        self.stays(name, v)?;
        if v.busy() || v.taking_live() || !v.file.as_asked(v) {
            return Err(Refusal::NotReady(name.to_owned()));
        }
        Ok((v, host))
    }

    /// vm-qemu on `host` said how far it is with the snapshot `id` of a running
    /// VM. Done: storage-local says the rest. Given up: the snapshot is gone, and
    /// whoever asked is told why.
    pub(super) fn live_said(&mut self, step: &mut Step, host: &str, id: &str, said: Said) {
        let found: Vec<String> = self
            .vols
            .iter()
            .filter_map(|(name, v)| {
                let snap = v.rare.past.snaps.iter().find(|s| s.id == id)?;
                match &snap.stage {
                    Stage::Live { host: h, .. } | Stage::VmLive { host: h, .. } if h == host => {
                        Some(name.clone())
                    }
                    _ => None,
                }
            })
            .collect();
        if found.is_empty() {
            return;
        }
        match said {
            Said::Done(_) => {
                // Looked at again with what storage-local said last.
                for name in found {
                    let _ = self.vol_mut(step, &name);
                }
            }
            Said::GaveUp(why) => {
                let mut answered_vm = false;
                for name in found {
                    if let Some(v) = self.vol_mut(step, &name)
                        && let Some(at) = v.rare.past.snaps.iter().position(|s| s.id == id)
                    {
                        let snap = v.rare.past.snaps.remove(at);
                        match snap.stage {
                            Stage::Live { cause, .. } => {
                                let refusal = Refusal::SnapshotGivenUp(why.clone());
                                tell(step, &name, cause, Outcome::Refused(refusal));
                            }
                            Stage::VmLive { cause, vm, .. } if !answered_vm => {
                                answered_vm = true;
                                let refusal = Refusal::SnapshotGivenUp(why.clone());
                                tell_vm(step, &vm, cause, Outcome::Refused(refusal));
                            }
                            _ => {}
                        }
                    }
                }
                live_entry(step, host, id, None);
            }
            _ => {}
        }
    }

    /// Whether any volume other than `skip` still has snapshot `id` pending
    /// for a VM snapshot.
    fn vm_snapshot_pending(&self, id: &str, skip: Option<&str>) -> bool {
        self.vols.iter().any(|(name, v)| {
            skip.is_none_or(|s| s != name.as_str())
                && v.rare.past.snaps.iter().any(|s| {
                    s.id == id && matches!(s.stage, Stage::VmTaking { .. } | Stage::VmLive { .. })
                })
        })
    }

    /// Cancels any remaining sibling `VmLive` entries for snapshot `id` when
    /// one volume's live VM snapshot is deleted or given up.
    fn cancel_vm_live_siblings(&mut self, id: &str, skip: &str, step: &mut Step) {
        let siblings: Vec<String> = self
            .vols
            .iter()
            .filter_map(|(name, v)| {
                if name == skip {
                    return None;
                }
                v.rare
                    .past
                    .snaps
                    .iter()
                    .any(|s| s.id == id && matches!(s.stage, Stage::VmLive { .. }))
                    .then(|| name.clone())
            })
            .collect();
        for sibling in siblings {
            if let Some(v) = self.vol_mut(step, &sibling) {
                v.rare
                    .past
                    .snaps
                    .retain(|s| !(s.id == id && matches!(s.stage, Stage::VmLive { .. })));
            }
        }
    }

    pub(super) fn roll_back(
        &mut self,
        cause: &Cause,
        volume: &str,
        name: &str,
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        let (v, host) = self.still(volume)?;
        let snap = v.rare.past.snaps.iter().find(|s| s.name == name);
        let snap = snap.filter(|s| s.stage == Stage::Kept);
        let snap = snap.ok_or_else(|| Refusal::NoSnapshot(name.to_owned()))?;
        // It is as long as it was then, which may be more than it is.
        let more = Need {
            pool_bytes: snap.bytes.saturating_sub(v.bytes),
            ..Need::default()
        };
        self.within(&v.by, &v.used(), &v.used_at(snap.bytes))?;
        self.fits_on(host, Need::default(), more, &BTreeSet::new())?;
        // The copy's disks are to be of one moment.
        if let Some(copy) = v.attached.as_deref().and_then(|vm| self.being_copied(vm)) {
            return Err(Refusal::NotReady(copy));
        }
        let (id, bytes) = (snap.id.clone(), snap.bytes);
        if let Some(v) = self.vol_mut(step, volume) {
            v.bytes = bytes;
            v.rare.past.back = Some(Back {
                name: name.to_owned(),
                id,
                number: cause.offset,
                asked: Some(cause.clone()),
            });
        }
        Ok(Outcome::Restoring)
    }

    /// Deletes a snapshot, one that couldn't be taken too: that is how a person
    /// gives it up.
    pub(super) fn snapshot_delete(
        &mut self,
        cause: &Cause,
        volume: &str,
        name: &str,
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        let v = self
            .vols
            .get(volume)
            .filter(|v| v.rare.deleting.is_none())
            .ok_or_else(|| Refusal::NoVolume(volume.to_owned()))?;
        let at = v.rare.past.snaps.iter().position(|s| s.name == name);
        let snap = at.and_then(|at| v.rare.past.snaps.get(at));
        let snap = snap.ok_or_else(|| Refusal::NoSnapshot(name.to_owned()))?;
        if matches!(snap.stage, Stage::Going(_)) {
            return Err(Refusal::Deleting);
        }
        if let Some(copy) = snap.copies.first() {
            return Err(Refusal::NotReady(self.name_of(copy)));
        }
        if v.rare
            .past
            .back
            .as_ref()
            .is_some_and(|b| b.asked.is_some() && b.id == snap.id)
        {
            return Err(Refusal::NotReady(volume.to_owned()));
        }
        let mut cancel_vm_live: Option<(String, String, Cause, String)> = None;
        let mut vm_taking_gone: Option<(String, Cause, String)> = None;
        let snaps = self.vol_mut(step, volume).map(|v| &mut v.rare.past.snaps);
        if let Some(snap) = snaps.zip(at).and_then(|(snaps, at)| snaps.get_mut(at)) {
            let was = mem::replace(&mut snap.stage, Stage::Going(cause.clone()));
            let id = snap.id.clone();
            match was {
                Stage::Taking(asked) => tell(step, volume, asked, Outcome::Deleted),
                Stage::Live { cause: asked, host } => {
                    tell(step, volume, asked, Outcome::Deleted);
                    live_entry(step, &host, &id, None);
                }
                Stage::VmTaking { cause: asked, vm } => {
                    vm_taking_gone = Some((id, asked, vm));
                }
                Stage::VmLive {
                    cause: asked,
                    vm,
                    host,
                } => {
                    cancel_vm_live = Some((id, host, asked, vm));
                }
                Stage::Kept | Stage::Going(_) => {}
            }
        }
        if let Some((id, asked, vm)) = vm_taking_gone
            && !self.vm_snapshot_pending(&id, None)
        {
            tell_vm(step, &vm, asked, Outcome::Deleted);
        }
        if let Some((id, host, asked, vm)) = cancel_vm_live {
            self.cancel_vm_live_siblings(&id, volume, step);
            live_entry(step, &host, &id, None);
            tell_vm(step, &vm, asked, Outcome::Deleted);
        }
        Ok(Outcome::Deleting)
    }

    /// Makes the volume `name` of `bytes` from the snapshot `from`, on its
    /// machine. Its file is made at once, though no VM has had it: the snapshot
    /// may be deleted before one does.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn create_from(
        &mut self,
        cause: &Cause,
        by: String,
        name: &str,
        from: &str,
        bytes: u64,
        on: Option<&OnAsk>,
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        let none = || Refusal::NoSnapshot(from.to_owned());
        let (volume, snapshot) = body::snapshot_of(from).ok_or_else(none)?;
        let v = self.vols.get(volume).filter(|v| v.rare.deleting.is_none());
        let v = v.ok_or_else(|| Refusal::NoVolume(volume.to_owned()))?;
        let snap = v.rare.past.snaps.iter().find(|s| s.name == snapshot);
        let snap = snap.ok_or_else(none)?;
        match snap.stage {
            Stage::Kept => {}
            Stage::Taking(_)
            | Stage::Live { .. }
            | Stage::VmTaking { .. }
            | Stage::VmLive { .. } => {
                return Err(Refusal::NotReady(from.to_owned()));
            }
            Stage::Going(_) => return Err(none()),
        }
        if snap.bytes > bytes {
            return Err(Refusal::SnapshotLarger {
                snapshot: from.to_owned(),
                length: snap.bytes,
            });
        }
        self.stays(volume, v)?;
        let host = v.host.clone().ok_or_else(none)?;
        if on.is_some_and(|on| on.machine.as_ref().is_some_and(|m| *m != host)) {
            return Err(Refusal::SnapshotOn(host));
        }
        if self.is_closed(&host) {
            return Err(Refusal::MachineDown(host));
        }
        let labels = on.map(|on| on.labels.clone()).unwrap_or_default();
        self.within(&by, &Used::default(), &quota::volume(bytes))?;
        self.fits_on(&host, Need::default(), Need::volume(bytes), &labels)?;

        let id = format!("v{:x}", cause.offset);
        let from = From {
            name: from.to_owned(),
            volume: v.id.clone(),
            snapshot: snap.id.clone(),
            waits: true,
        };
        if let Some(v) = self.vol_mut(step, volume)
            && let Some(snap) = v.rare.past.snaps.iter_mut().find(|s| s.id == from.snapshot)
        {
            snap.copies.insert(id.clone());
        }
        self.touch_vol(step, name);
        self.vols.insert(
            name.to_owned(),
            Vol {
                id,
                by,
                made: cause.offset,
                bytes,
                image: None,
                host: Some(host.clone()),
                made_for: None,
                attached: None,
                owner: None,
                written: None,
                file: File::default(),
                rare: RareVol {
                    past: Past {
                        from: Some(from),
                        ..Past::default()
                    },
                    ..RareVol::default()
                }
                .into(),
            },
        );
        Ok(Outcome::Made { host: Some(host) })
    }

    /// The volume `name` and its machine, if it is there as it was asked for and
    /// nothing writes to it.
    fn still(&self, name: &str) -> Result<(&Vol, &str), Refusal> {
        let v = self
            .vols
            .get(name)
            .filter(|v| v.rare.deleting.is_none())
            .ok_or_else(|| Refusal::NoVolume(name.to_owned()))?;
        if v.rare.of_try.is_some() {
            return Err(Refusal::NotOffered("a snapshot of a volume in a copy"));
        }
        if v.rare.two.is_some() {
            return Err(Refusal::NotOffered("a snapshot of a volume of two copies"));
        }
        if v.rare.boxed.is_some() {
            return Err(Refusal::NotOffered(
                "a snapshot of a volume on a storage box",
            ));
        }
        let host = v.host.as_deref().filter(|_| v.filed());
        let host = host.ok_or_else(|| Refusal::NoDisk(name.to_owned()))?;
        if self.is_closed(host) {
            return Err(Refusal::MachineDown(host.to_owned()));
        }
        let vm = v.attached.as_ref();
        let runs = vm.filter(|vm| self.vms.get(*vm).is_some_and(|vm| vm.on));
        // A VM that it was detached from has it until it stops.
        let open = v.owner.as_ref().filter(|_| v.file.has.open);
        if let Some(vm) = runs.or(open) {
            return Err(Refusal::Running {
                volume: name.to_owned(),
                vm: vm.clone(),
            });
        }
        self.stays(name, v)?;
        if v.busy() || v.taking_live() || !v.file.as_asked(v) {
            return Err(Refusal::NotReady(name.to_owned()));
        }
        Ok((v, host))
    }

    /// Refuses the volume of a VM that is being deleted, which may go with it.
    fn stays(&self, name: &str, v: &Vol) -> Result<(), Refusal> {
        let vm = v.attached.as_ref().and_then(|vm| self.vms.get(vm));
        if vm.is_some_and(|vm| vm.phase != Phase::Live) {
            return Err(Refusal::NotReady(name.to_owned()));
        }
        Ok(())
    }

    /// Of the volumes that would go with the VM `name`, one that another is being
    /// made from: that other one.
    pub(super) fn needed(&self, name: &str) -> Option<String> {
        let disks = self.vms.get(name)?.disks.iter();
        let vols = disks.filter_map(|disk| self.vols.get(disk));
        let mut goes = vols.filter(|v| v.made_for.as_deref() == Some(name));
        let copy = goes.find_map(|v| v.rare.past.snaps.iter().find_map(|s| s.copies.first()))?;
        Some(self.name_of(copy))
    }

    /// The name of the volume `id`.
    pub(super) fn name_of(&self, id: &str) -> String {
        match self.files.get(id) {
            Some(Whose::Volume(name)) => name.clone(),
            _ => id.to_owned(),
        }
    }

    /// Moves on what the step's volumes were waiting for, by what storage-local
    /// said last of each.
    pub(super) fn settle_snapshots(&mut self, step: &mut Step) {
        let touched: Vec<String> = step.vols.keys().cloned().collect();
        let mut vm_done: BTreeMap<String, (Cause, String, Option<String>)> = BTreeMap::new();
        for name in touched {
            let Some(v) = self
                .vols
                .get_mut(&name)
                .filter(|v| v.rare.deleting.is_none())
            else {
                continue;
            };
            if !v.file.there.as_ref().is_some_and(|(length, _)| *length > 0) {
                continue;
            }
            let has = &v.file.has;
            v.rare.past.snaps.retain_mut(|snap| {
                let there = has.snapshots.contains(&snap.id);
                match (&snap.stage, there) {
                    (Stage::Taking(cause), true) => {
                        tell(step, &name, cause.clone(), Outcome::Taken);
                        snap.stage = Stage::Kept;
                    }
                    (Stage::Going(cause), false) => {
                        tell(step, &name, cause.clone(), Outcome::Deleted);
                        return false;
                    }
                    (Stage::Live { cause, host }, true) => {
                        tell(step, &name, cause.clone(), Outcome::Taken);
                        live_entry(step, host, &snap.id, None);
                        snap.stage = Stage::Kept;
                    }
                    (Stage::VmTaking { cause, vm }, true) => {
                        vm_done
                            .entry(snap.id.clone())
                            .or_insert_with(|| (cause.clone(), vm.clone(), None));
                        snap.stage = Stage::Kept;
                    }
                    (Stage::VmLive { cause, vm, host }, true) => {
                        vm_done
                            .entry(snap.id.clone())
                            .or_insert_with(|| (cause.clone(), vm.clone(), Some(host.clone())));
                        snap.stage = Stage::Kept;
                    }
                    _ => {}
                }
                true
            });
            if let Some(back) = v.rare.past.back.as_mut().filter(|b| has.rolled >= b.number)
                && let Some(cause) = back.asked.take()
            {
                tell(step, &name, cause, Outcome::Restored);
            }
            self.let_go(&name, step);
        }
        for (id, (cause, vm, host)) in vm_done {
            if !self.vm_snapshot_pending(&id, None) {
                tell_vm(step, &vm, cause, Outcome::Taken);
                if let Some(host) = host {
                    live_entry(step, &host, &id, None);
                }
            }
        }
    }

    /// The volume `name` no longer needs the snapshot it is made from.
    fn let_go(&mut self, name: &str, step: &mut Step) {
        let Some(v) = self.vols.get_mut(name) else {
            return;
        };
        let Some(from) = v.rare.past.from.as_mut().filter(|from| from.waits) else {
            return;
        };
        from.waits = false;
        let (id, volume, snapshot) = (v.id.clone(), from.volume.clone(), from.snapshot.clone());
        let of = self.name_of(&volume);
        if let Some(of) = self.vol_mut(step, &of)
            && let Some(snap) = of.rare.past.snaps.iter_mut().find(|s| s.id == snapshot)
        {
            snap.copies.remove(&id);
        }
    }

    /// The volume `name` is being deleted, and its snapshots go with it: whoever
    /// waits for one is told so.
    pub(super) fn give_up_snapshots(&mut self, name: &str, step: &mut Step) {
        let mut vm_taking_gone: Vec<(String, Cause, String)> = Vec::new();
        let mut vm_live_gone: Vec<(String, String, Cause, String)> = Vec::new();
        {
            let Some(v) = self.vols.get_mut(name) else {
                return;
            };
            for snap in &mut v.rare.past.snaps {
                match mem::replace(&mut snap.stage, Stage::Kept) {
                    Stage::Taking(cause) | Stage::Going(cause) => {
                        tell(step, name, cause, Outcome::Deleted);
                    }
                    Stage::Live { cause, host } => {
                        tell(step, name, cause, Outcome::Deleted);
                        live_entry(step, &host, &snap.id, None);
                    }
                    Stage::VmTaking { cause, vm } => {
                        vm_taking_gone.push((snap.id.clone(), cause, vm));
                    }
                    Stage::VmLive { cause, vm, host } => {
                        vm_live_gone.push((snap.id.clone(), host, cause, vm));
                    }
                    Stage::Kept => {}
                }
            }
            if let Some(cause) = v.rare.past.back.as_mut().and_then(|b| b.asked.take()) {
                tell(step, name, cause, Outcome::Deleted);
            }
        }
        for (id, cause, vm) in vm_taking_gone {
            if !self.vm_snapshot_pending(&id, Some(name)) {
                tell_vm(step, &vm, cause, Outcome::Deleted);
            }
        }
        for (id, host, cause, vm) in vm_live_gone {
            self.cancel_vm_live_siblings(&id, name, step);
            live_entry(step, &host, &id, None);
            tell_vm(step, &vm, cause, Outcome::Deleted);
        }
        self.let_go(name, step);
    }
}

/// Writes, or takes back with `None`, the copy's entry on `host` that asks for
/// the snapshot `id` of a running VM.
fn live_entry(step: &mut Step, host: &str, id: &str, value: Option<Vec<u8>>) {
    let part = format!("{id}.{host}");
    let listed = value.is_some();
    step.out.push(Output::Desired {
        key: format!("{}{part}", super::COPY),
        value,
    });
    step.parts.push((host.to_owned(), part, listed));
}

fn tell(step: &mut Step, volume: &str, cause: Cause, outcome: Outcome) {
    step.out.push(Output::Answer(Answer {
        cause,
        of: Of::Volume,
        name: volume.to_owned(),
        outcome,
        passed: Vec::new(),
    }));
}

fn tell_vm(step: &mut Step, vm: &str, cause: Cause, outcome: Outcome) {
    step.out.push(Output::Answer(Answer {
        cause,
        of: Of::Vm,
        name: vm.to_owned(),
        outcome,
        passed: Vec::new(),
    }));
}

#[cfg(test)]
pub(super) mod tests;
