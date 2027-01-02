//! Storage boxes, and the volumes on them (storage-box.md). A box belongs to no
//! machine, and neither does a volume on one: any machine that runs
//! `nl-storage-box` can see to it, one at a time. The machine of its VM does,
//! and the last one goes on with it while no VM has it.
//!
//! Two machines must never both write to a volume, and a box can't tell them
//! apart. So a volume goes to another machine only once the one it was on has
//! said that its disk isn't open, under an entry that lets nobody open it. Each
//! entry has a number of its own, `start`, which the report repeats: what a
//! machine said before it read the entry doesn't count.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{File, Of, Outcome, Output, Placement, Refusal, Resolved, Step, Vol};
use crate::body::{OnStorage, Storage};
use crate::pick::Reason;

/// What the keys of volumes on boxes start with, in `desired` and in the
/// drivers' events.
pub(crate) const BOXED: &str = "storage-box.volume.";
/// The plugin of the service, and what the VM driver knows it by.
pub(super) const PLUGIN: &str = "storage-box";

pub fn boxed_key(id: &str) -> String {
    format!("{BOXED}{id}")
}

/// The `desired` key of a machine's list of volumes on boxes.
pub fn boxes_key(host: &str) -> String {
    format!("{PLUGIN}.host.{host}")
}

/// A storage box on record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct OnRecord {
    at: Storage,
    /// What each file there starts with, which tells the clusters on one share
    /// apart.
    files: String,
    /// The person who added it, and the offset of the decision.
    by: String,
    made: u64,
}

/// What a volume on a box has beside any other volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Boxed {
    /// The box, by its name.
    pub(super) storage: String,
    lun: Option<u16>,
    /// The VM that its entry lets open it, and under which start.
    vm: Option<String>,
    start: u64,
    /// Its entry was written once, so there may be a file.
    made: bool,
    /// The start of the entry that its machine reported last, and whether the
    /// disk was open there then.
    said: u64,
    open: bool,
    /// What its entry says beside the start: its machine, its length and
    /// whether it is to be deleted.
    told: Option<(String, u64, bool)>,
}

impl Boxed {
    pub(super) fn is_made(&self) -> bool {
        self.made
    }

    pub(super) fn new(on: &OnStorage) -> Self {
        Self {
            storage: on.name.clone(),
            lun: on.lun,
            vm: None,
            start: 0,
            made: false,
            said: 0,
            open: false,
            told: None,
        }
    }

    /// Whether its machine can't open it any more, and hasn't it open.
    fn let_go(&self) -> bool {
        self.vm.is_none() && self.said == self.start && !self.open
    }

    /// The start its VM `vm` opens it for, once its machine knows of it.
    pub(super) fn ready_for(&self, vm: &str) -> Option<u64> {
        (self.vm.as_deref() == Some(vm) && self.said == self.start).then_some(self.start)
    }
}

/// What `nl-storage-box` on a machine says of a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxSaid {
    /// Its length, 0 while it isn't there, or that it is deleted.
    pub length: Option<u64>,
    /// The start of the entry it speaks of.
    pub start: u64,
    pub open: bool,
    pub why: Option<String>,
}

impl Placement {
    pub(super) fn storage_add(
        &mut self,
        name: &str,
        (by, made): (String, u64),
        (at, files): (Storage, String),
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        if self.boxes.contains_key(name) {
            return Err(Refusal::StorageExists);
        }
        let mut shown = at.shown();
        if let Some(map) = shown.as_object_mut() {
            map.insert("format".to_owned(), 1.into());
            map.insert("owner".to_owned(), by.as_str().into());
            map.insert("made".to_owned(), made.into());
        }
        step.out.push(Output::Storage {
            name: name.to_owned(),
            shown: Some(shown),
        });
        let on_record = OnRecord {
            at,
            files,
            by,
            made,
        };
        self.boxes.insert(name.to_owned(), on_record);
        Ok(Outcome::Made { host: None })
    }

    pub(super) fn storage_remove(
        &mut self,
        name: &str,
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        if !self.boxes.contains_key(name) {
            return Err(Refusal::NoStorage(name.to_owned()));
        }
        let on_it = |v: &Vol| v.rare.boxed.as_ref().is_some_and(|b| b.storage == name);
        if let Some((volume, _)) = self.vols.iter().find(|(_, v)| on_it(v)) {
            return Err(Refusal::StorageInUse(volume.clone()));
        }
        self.boxes.remove(name);
        step.out.push(Output::Storage {
            name: name.to_owned(),
            shown: None,
        });
        Ok(Outcome::Deleted)
    }

    /// A new volume on the box that `on` names, if it can have one there beside
    /// `others`, which the same request makes.
    pub(super) fn on_box(
        &self,
        on: &OnStorage,
        image: bool,
        others: &[Resolved],
    ) -> Result<Boxed, Refusal> {
        let at = self.boxes.get(&on.name);
        let at = at.ok_or_else(|| Refusal::NoStorage(on.name.clone()))?;
        if image {
            return Err(Refusal::NotOffered(
                "a volume on a storage box from an image",
            ));
        }
        match (&at.at, on.lun) {
            (Storage::Nfs { .. }, None) | (Storage::Ceph { .. }, None) => {}
            (Storage::Nfs { .. }, Some(_)) => {
                return Err(Refusal::Lun("a share has files and no numbered disks"));
            }
            (Storage::Ceph { .. }, Some(_)) => {
                return Err(Refusal::Lun("a Ceph pool has images and no numbered disks"));
            }
            (Storage::Iscsi { .. }, None) => {
                return Err(Refusal::Lun(
                    "name one of the target's disks by its number, as the box has it",
                ));
            }
            (Storage::Iscsi { .. }, Some(lun)) => {
                if let Some(volume) = self.has_disk(&at.at, lun, others) {
                    return Err(Refusal::LunTaken { lun, volume });
                }
            }
        }
        Ok(Boxed::new(on))
    }

    /// The volume that is the disk `lun` of the target `at`, whatever name its
    /// box was added under.
    fn has_disk(&self, at: &Storage, lun: u16, others: &[Resolved]) -> Option<String> {
        let target = |s: &Storage| match s {
            Storage::Iscsi {
                address, target, ..
            } => Some((*address, target.clone())),
            Storage::Nfs { .. } | Storage::Ceph { .. } => None,
        };
        let is = |b: &Boxed| {
            b.lun == Some(lun)
                && self
                    .boxes
                    .get(&b.storage)
                    .is_some_and(|o| target(&o.at) == target(at))
        };
        let there = self.vols.iter().map(|(n, v)| (n, v.rare.boxed.as_ref()));
        let new = others.iter().filter_map(|d| match d {
            Resolved::New { name, boxed, .. } => Some((name, boxed.as_ref())),
            Resolved::Existing(_) | Resolved::Image { .. } => None,
        });
        there
            .chain(new)
            .find(|(_, b)| b.is_some_and(is))
            .map(|(name, _)| name.clone())
    }

    /// Whether any of `disks` is on a storage box, which its machine has to
    /// reach.
    pub(super) fn any_boxed(&self, disks: &[Resolved]) -> bool {
        disks.iter().any(|d| match d {
            Resolved::New { boxed, .. } => boxed.is_some(),
            Resolved::Existing(n) => self.vols.get(n).is_some_and(|v| v.rare.boxed.is_some()),
            Resolved::Image { .. } => false,
        })
    }

    /// Whether `host` runs the service for storage boxes.
    pub(super) fn runs_boxes(&self, host: &str) -> Result<(), Reason> {
        let runs = self
            .machines
            .get(host)
            .is_some_and(|m| m.plugins.contains(PLUGIN));
        if runs {
            Ok(())
        } else {
            Err(Reason::NoPlugin(PLUGIN))
        }
    }

    /// What a machine's service says of a volume on a box.
    pub(super) fn box_said(&mut self, step: &mut Step, host: &str, id: &str, said: BoxSaid) {
        let Some(name) = self.boxed_on(host, id) else {
            return;
        };
        let Some(v) = self.vol_mut(step, &name) else {
            return;
        };
        let deleting = v.rare.deleting.is_some();
        // Of an entry before this one, that it is gone says nothing.
        if let Some(b) = v.rare.boxed.as_mut() {
            b.said = said.start;
            b.open = said.open;
            v.file.gone = deleting && said.length.is_none() && said.start == b.start;
        }
        v.file.there = said.length.map(|l| (l, None));
        v.file.refused = said.why;
        if let Some(vm) = v.attached.clone() {
            self.touch_vm(step, &vm);
        }
    }

    /// The name of the volume `id`, if it is on a box and `host` sees to it.
    pub(super) fn boxed_on(&self, host: &str, id: &str) -> Option<String> {
        let Some(super::Whose::Volume(name)) = self.files.get(id) else {
            return None;
        };
        let v = self.vols.get(name)?;
        (v.rare.boxed.is_some() && v.host.as_deref() == Some(host)).then(|| name.clone())
    }

    pub(super) fn settle_boxes(&mut self, step: &mut Step) {
        let boxed = |n: &&String| self.vols.get(*n).is_some_and(|v| v.rare.boxed.is_some());
        let names: Vec<String> = step.vols.keys().filter(boxed).cloned().collect();
        for name in names {
            self.settle_boxed(&name, step);
        }
    }

    /// Brings the volume `name`, if it is on a box, to the machine of its VM as
    /// far as what its last machine said allows, and writes its entry.
    fn settle_boxed(&mut self, name: &str, step: &mut Step) {
        let Some(v) = self.vols.get(name) else { return };
        let Some(boxed) = v.rare.boxed.clone() else {
            return;
        };
        let mut b = boxed;
        let deleting = v.rare.deleting.is_some();
        let wants = v.attached.clone().filter(|_| !deleting);
        let to = wants.as_ref().and_then(|vm| self.vms.get(vm));
        let to = to.map(|vm| vm.host.clone());
        let mut host = v.host.clone();
        let mut again = false;
        if to.is_some() && (host.is_none() || (b.let_go() && host != to)) {
            again = host.is_some();
            host.clone_from(&to);
        }
        let Some(on) = host.clone() else { return };
        let vm = wants.filter(|_| to.as_ref() == Some(&on));
        let new = b.vm != vm || b.start == 0;
        if new {
            b.vm = vm;
            b.start = self.starts.saturating_add(1);
        }
        let told = Some((on, v.bytes, deleting));
        let same = b.told == told && !new;
        b.told = told;
        if !same {
            b.made = true;
            if let Some(entry) = self.boxed_entry(v, &b) {
                step.out.push(Output::Desired {
                    key: boxed_key(&v.id),
                    value: Some(entry),
                });
            }
        }
        self.starts = self.starts.max(b.start);
        if let Some(v) = self.vols.get_mut(name) {
            if again {
                v.file = File::default();
            }
            v.host = host;
            v.rare.boxed = Some(b);
        }
    }

    /// The volume's entry, as `nl-storage-box` reads it.
    fn boxed_entry(&self, v: &Vol, b: &Boxed) -> Option<Vec<u8>> {
        let on = self.boxes.get(&b.storage)?;
        let (host, length, deleting) = b.told.as_ref()?;
        let at = match &on.at {
            Storage::Nfs {
                address,
                path,
                user,
                group,
            } => json!({"kind": "nfs", "address": address, "path": path, "user": user,
                "group": group, "file": format!("nl-{}-{}.raw", on.files, v.id)}),
            Storage::Iscsi {
                address,
                target,
                initiator,
                sign_in,
            } => {
                let mut at = json!({"kind": "iscsi", "address": address, "target": target,
                    "lun": b.lun});
                if let Some(map) = at.as_object_mut() {
                    if let Some(init) = initiator {
                        map.insert("initiator".to_owned(), init.as_str().into());
                    }
                    if let Some((user, credential)) = sign_in {
                        let sign_in = json!({"user": user, "credential": credential});
                        map.insert("sign_in".to_owned(), sign_in);
                    }
                }
                at
            }
            Storage::Ceph {
                monitors,
                osd_cidrs,
                osd_ports,
                pool,
                rados_namespace,
                user,
                credential,
                encryption,
            } => {
                let mons: Vec<String> = monitors
                    .iter()
                    .map(std::net::SocketAddr::to_string)
                    .collect();
                let mut at = json!({
                    "kind": "ceph",
                    "monitors": mons,
                    "osd_cidrs": osd_cidrs,
                    "osd_ports": {"min": osd_ports.min, "max": osd_ports.max},
                    "pool": pool,
                    "image": format!("nl-{}-{}", on.files, v.id),
                    "sign_in": {"user": user, "credential": credential},
                    "encryption": encryption.as_str(),
                });
                if let (Some(ns), Some(map)) = (rados_namespace, at.as_object_mut()) {
                    map.insert("rados_namespace".to_owned(), ns.as_str().into());
                }
                at
            }
        };
        let mut entry = json!({"format": 1, "host": host, "length": length, "at": at,
            "start": b.start});
        if let Some(map) = entry.as_object_mut() {
            if let Some(vm) = &b.vm {
                map.insert("vm".to_owned(), vm.as_str().into());
            }
            if *deleting {
                map.insert("deleting".to_owned(), true.into());
            }
        }
        Some(entry.to_string().into_bytes())
    }

    /// Whether the delete of the volume can begin: somebody has to see to it if
    /// there may be a file. `false` if there is nothing to delete.
    pub(super) fn delete_boxed(&mut self, step: &mut Step, name: &str) -> Result<bool, Refusal> {
        let Some(v) = self.vols.get(name) else {
            return Ok(false);
        };
        let Some(b) = v.rare.boxed.as_ref().filter(|b| b.made) else {
            return Ok(false);
        };
        let up = |h: &String| self.runs_boxes(h).is_ok() && !self.is_closed(h);
        // Another machine takes it over if its own is off, once it has let go.
        let stays = v
            .host
            .as_ref()
            .is_some_and(|h| up(h) || !(b.let_go() || v.host.is_none()));
        if stays {
            return Ok(true);
        }
        let other = self.machines.keys().find(|h| up(h)).cloned();
        match (other, &v.host) {
            (Some(other), _) => {
                if let Some(v) = self.vol_mut(step, name) {
                    v.host = Some(other);
                    v.file = File::default();
                }
                Ok(true)
            }
            (None, Some(_)) => Ok(true),
            (None, None) => Err(Refusal::NoStorageService),
        }
    }

    /// The machine `host` is gone for good, and its volumes on boxes aren't: any
    /// machine may see to them now.
    pub(super) fn free_boxed(&mut self, host: &str, step: &mut Step) {
        let there = |v: &&Vol| v.rare.boxed.is_some() && v.host.as_deref() == Some(host);
        let names: Vec<String> = (self.vols.iter())
            .filter(|(_, v)| there(v))
            .map(|(n, _)| n.clone())
            .collect();
        for name in names {
            let Some(v) = self.vol_mut(step, &name) else {
                continue;
            };
            v.host = None;
            v.attached = None;
            v.made_for = None;
            v.file = File::default();
            if let Some(b) = &mut v.rare.boxed {
                b.vm = None;
                b.start = 0;
                b.said = 0;
                b.open = false;
                b.told = None;
            }
            // Its delete was under way there. What is left is a file.
            v.file.gone = v.rare.deleting.is_some();
        }
    }

    /// Every machine that currently runs `nl-storage-box` and can reach shared
    /// storage boxes.
    pub(super) fn box_hosts(&self) -> std::collections::BTreeSet<String> {
        self.machines
            .iter()
            .filter(|(_, m)| m.plugins.contains(PLUGIN))
            .map(|(h, _)| h.clone())
            .collect()
    }

    /// Re-emits `box-volume/<id>` for every non-deleting storage-box volume
    /// when the set of machines running `nl-storage-box` changes.
    pub(super) fn tell_box_volumes(&self, step: &mut Step) {
        let hosts = self.box_hosts();
        for v in self.vols.values() {
            if v.rare.boxed.is_some() && v.rare.deleting.is_none() {
                step.out.push(Output::BoxVolume {
                    id: v.id.clone(),
                    hosts: Some(hosts.clone()),
                });
            }
        }
    }

    /// Reassigns `disks` (storage-box volumes belonging to `vm`) directly to
    /// `machine` during HA failover, bumping each volume's `start` strictly
    /// above any prior start so the new machine fences the old holder on the
    /// storage box (NFS `.epoch` sidecar or iSCSI SCSI-3 Persistent
    /// Reservation).
    pub(super) fn move_boxed_to(
        &mut self,
        step: &mut Step,
        vm: &str,
        disks: &[String],
        machine: &str,
    ) {
        for disk in disks {
            let Some(cur_start) = self
                .vols
                .get(disk)
                .and_then(|v| v.rare.boxed.as_ref())
                .map(|b| b.start)
            else {
                continue;
            };
            let next_start = self.starts.max(cur_start).saturating_add(1);
            self.starts = self.starts.max(next_start);
            if let Some(v) = self.vol_mut(step, disk) {
                v.host = Some(machine.to_owned());
                v.file = File::default();
                if let Some(b) = v.rare.boxed.as_mut() {
                    b.vm = Some(vm.to_owned());
                    b.start = next_start;
                    b.said = 0;
                    b.open = false;
                    b.told = None;
                }
            }
        }
    }

    /// The providers of the VM's disks that storage-local doesn't have, by their
    /// volumes' ids, with the start that each is opened for.
    pub(super) fn boxed_of(&self, vm: &str, disks: &[String]) -> BTreeMap<String, Offered> {
        let of = |d: &String| {
            let v = self.vols.get(d)?;
            let start = v.rare.boxed.as_ref()?.ready_for(vm)?;
            let offered = Offered {
                provider: PLUGIN,
                start,
            };
            Some((v.id.clone(), offered))
        };
        disks.iter().filter_map(of).collect()
    }
}

/// Who offers a disk to the VM driver, and for which start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Offered {
    pub(super) provider: &'static str,
    pub(super) start: u64,
}

/// A box's record for others, or that it is gone.
pub(crate) fn record(shown: Option<Value>) -> Option<Vec<u8>> {
    shown.map(|v| v.to_string().into_bytes())
}

/// The kind of request that is about a box.
pub(super) fn of(kind: &str) -> Option<Of> {
    kind.starts_with("ninelives:storage/")
        .then_some(Of::Storage)
}

#[cfg(test)]
mod tests;
