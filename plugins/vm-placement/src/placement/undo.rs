//! Putting a VM back as it was (copies-and-undo.md, "Putting back"): the
//! controller at two moments in, the one request that puts the VM's
//! description back out, with what it changes and what it can't.
//!
//! The controller itself says what a VM had: its volumes by id and not only
//! by name, without what was refused at the time. So both moments come from
//! a replay of its inputs. The request is tried on a copy of the later one,
//! which says beforehand whether it would be refused.

use std::fmt;

use super::{Action, Cause, Input, Of, Outcome, Output, Phase, Placement, Refusal, Vm, Vol};
use crate::body::{DiskAsk, FirmwareAsk, NicAsk, Priority, VmAsk};

/// What an undo comes to. It has sent nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undo {
    /// What the request changes, from now to then.
    pub changes: Vec<Change>,
    /// What isn't as it was after it.
    pub left: Vec<Left>,
    /// The request. `None` when nothing is to be put back, or nothing can be.
    pub request: Option<Request>,
    /// Why vm-placement would refuse the request as things are now.
    pub refused: Option<Refusal>,
}

/// A request for `sys.intake`, for a person to send as theirs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub kind: &'static str,
    pub key: String,
    pub body: VmAsk,
}

/// One difference that the request takes back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The VM is deleted and is made again, which starts it.
    Made,
    Vcpus {
        now: u16,
        then: u16,
    },
    MemoryMib {
        now: u32,
        then: u32,
    },
    /// The volume is attached again.
    Attach(String),
    /// The volume is detached, and stays.
    Detach(String),
    /// The volume stays attached: its serial or bus, or whether it is the
    /// boot disk or read only.
    Disk(String),
    /// The same disks in another order.
    DiskOrder,
    /// The networks of its cards, in order, each with the address asked for.
    Networks {
        now: Vec<String>,
        then: Vec<String>,
    },
    CloudInit,
    /// It boots with the firmware it had: BIOS, or UEFI.
    Firmware(FirmwareAsk),
    /// The labels its machine must carry.
    Labels,
    /// The ISO images in its CD drives.
    Cds,
    /// The machine it is pinned to, or none.
    Machine {
        now: Option<String>,
        then: Option<String>,
    },
    /// Its anti-affinity spread group, or none.
    Spread {
        now: Option<String>,
        then: Option<String>,
    },
    /// Its failover restart priority.
    Priority {
        now: Priority,
        then: Priority,
    },
    /// Its failover grace period in seconds, or the cluster default.
    GraceS {
        now: Option<u32>,
        then: Option<u32>,
    },
}

/// One thing that isn't put back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Left {
    /// There was no such VM then.
    NotThere,
    /// The VM is being deleted now. Ask again when it is gone.
    Deleting,
    /// The volume was deleted since. What was on it is in a backup or gone.
    VolumeGone(String),
    /// The volume was deleted, and its name is another volume's now.
    VolumeReplaced(String),
    /// The volume is attached to another VM now.
    VolumeTaken { volume: String, vm: String },
    /// The volume is on another machine than the rest of the VM.
    VolumeElsewhere { volume: String, host: String },
    /// The volume was grown. A volume can't shrink.
    VolumeGrown { volume: String, then: u64, now: u64 },
    /// The boot disk is one of the above, so there is nothing to start from.
    NoBootDisk,
    /// The network was deleted since. The VM has one card fewer.
    NetworkGone(String),
    /// The network has another VLAN than then: another one of that name, or
    /// changed.
    NetworkChanged(String),
    /// The VM was deleted since, and its firmware's variable store with it:
    /// boot entries that the guest wrote there are gone.
    FirmwareSettings,
    /// The card at this place, on this network, gets a new MAC address, so
    /// the guest may see a card it doesn't know.
    NewMac { card: usize, network: String },
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn opt(v: &Option<String>) -> &str {
            v.as_deref().unwrap_or("none")
        }
        match self {
            Self::Made => f.write_str("made again, and started"),
            Self::Vcpus { now, then } => write!(f, "vCPUs {now} -> {then}"),
            Self::MemoryMib { now, then } => write!(f, "memory {now} MiB -> {then} MiB"),
            Self::Attach(v) => write!(f, "{v} attached"),
            Self::Detach(v) => write!(f, "{v} detached, the volume stays"),
            Self::Disk(v) => write!(f, "{v} as it was attached then"),
            Self::DiskOrder => f.write_str("the order of the disks"),
            Self::Networks { now, then } => {
                write!(f, "networks {} -> {}", list(now), list(then))
            }
            Self::CloudInit => f.write_str("what cloud-init is told"),
            Self::Firmware(FirmwareAsk::Uefi) => f.write_str("UEFI firmware"),
            Self::Firmware(FirmwareAsk::Bios) => f.write_str("BIOS firmware"),
            Self::Labels => f.write_str("the labels its machine must carry"),
            Self::Cds => f.write_str("the ISO images in its CD drives"),
            Self::Machine { now, then } => write!(f, "machine {} -> {}", opt(now), opt(then)),
            Self::Spread { now, then } => write!(f, "spread {} -> {}", opt(now), opt(then)),
            Self::Priority { now, then } => {
                write!(f, "priority {} -> {}", now.as_str(), then.as_str())
            }
            Self::GraceS { now, then } => {
                let g =
                    |v: Option<u32>| v.map_or_else(|| "default".to_owned(), |s| format!("{s}s"));
                write!(f, "grace {} -> {}", g(*now), g(*then))
            }
        }
    }
}

fn list(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

impl fmt::Display for Left {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let gib = |b: &u64| b >> 30;
        match self {
            Self::NotThere => f.write_str("there was no such VM then"),
            Self::Deleting => f.write_str("the VM is being deleted"),
            Self::VolumeGone(v) => write!(f, "{v} was deleted"),
            Self::VolumeReplaced(v) => {
                write!(f, "{v} was deleted, and another volume has its name")
            }
            Self::VolumeTaken { volume, vm } => write!(f, "{volume} is attached to {vm}"),
            Self::VolumeElsewhere { volume, host } => write!(f, "{volume} is on {host}"),
            Self::VolumeGrown { volume, then, now } => write!(
                f,
                "{volume} was grown from {} to {} GiB, and a volume can't shrink",
                gib(then),
                gib(now)
            ),
            Self::NoBootDisk => f.write_str("its boot disk can't be put back"),
            Self::NetworkGone(n) => write!(f, "the network {n} was deleted"),
            Self::NetworkChanged(n) => write!(f, "the network {n} isn't the one it was"),
            Self::FirmwareSettings => {
                f.write_str("the boot entries that its firmware kept are gone")
            }
            Self::NewMac { card, network } => {
                write!(f, "card {card} on {network} gets a new MAC address")
            }
        }
    }
}

/// A disk as a VM has it: every volume by its name, and every shared read-only
/// image disk kept as asked.
fn disks(vm: &Vm) -> Vec<DiskAsk> {
    let mut vols = vm.disks.iter();
    vm.ask
        .disks
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let idx = u8::try_from(i).unwrap_or(u8::MAX);
            if vm.rare.image_disks.contains_key(&idx) {
                d.clone()
            } else {
                DiskAsk {
                    size_gib: None,
                    volume: vols.next().cloned(),
                    name: None,
                    image: None,
                    storage: None,
                    serial: d.serial.clone(),
                    boot: d.boot,
                    read_only: d.read_only,
                    bus: d.bus,
                }
            }
        })
        .collect()
}

/// The VM's description with nothing left to make: what a request that
/// changes nothing says.
fn described(vm: &Vm) -> VmAsk {
    VmAsk {
        disks: disks(vm),
        // It is a create's alone, and what is made again is started.
        start: true,
        ..vm.ask.clone()
    }
}

/// The volume `name` as `now` has it, if the VM can have it back.
fn available<'a>(
    name: &str,
    was: Option<&Vol>,
    now: &'a Placement,
    vm: &str,
) -> Result<&'a Vol, Left> {
    let is = now
        .vols
        .get(name)
        .filter(|v| v.rare.deleting.is_none())
        .ok_or_else(|| Left::VolumeGone(name.to_owned()))?;
    if was.is_none_or(|w| w.id != is.id) {
        return Err(Left::VolumeReplaced(name.to_owned()));
    }
    match &is.attached {
        Some(other) if other != vm => Err(Left::VolumeTaken {
            volume: name.to_owned(),
            vm: other.clone(),
        }),
        _ => Ok(is),
    }
}

/// What puts the VM `name` back from `now` to what it was at `then`. Both
/// are the controller, replayed up to a moment.
pub fn undo(then: &Placement, now: &Placement, name: &str) -> Undo {
    let nothing = |left| Undo {
        changes: Vec::new(),
        left: vec![left],
        request: None,
        refused: None,
    };
    let live = |vm: &&Vm| vm.phase == Phase::Live;
    let Some(was) = then.vms.get(name).filter(live) else {
        return nothing(Left::NotThere);
    };
    let is = now.vms.get(name);
    if is.is_some_and(|vm| vm.phase != Phase::Live) {
        return nothing(Left::Deleting);
    }

    let mut left = Vec::new();
    let mut body = described(was);
    put_disks(then, now, name, is, &mut body, &mut left);
    if is.is_none_or(|vm| vm.vars != was.vars) {
        left.push(Left::FirmwareSettings);
    }
    let mut cards = Vec::new();
    body.nics.clear();
    for (nic, (mac, vlan)) in was.ask.nics.iter().zip(&was.nics) {
        match now.networks.get(&nic.network) {
            None => left.push(Left::NetworkGone(nic.network.clone())),
            // The card of an app's copy isn't on another's network.
            Some(net) => {
                if vlan.is_some_and(|vlan| vlan != net.vlan) {
                    left.push(Left::NetworkChanged(nic.network.clone()));
                }
                body.nics.push(nic.clone());
                cards.push(*mac);
            }
        }
    }

    if !body.disks.iter().any(|d| d.boot) {
        left.push(Left::NoBootDisk);
        return Undo {
            changes: Vec::new(),
            left,
            request: None,
            refused: None,
        };
    }
    let changes = match is {
        Some(vm) => changes(&described(vm), &body),
        None => vec![Change::Made],
    };
    if changes.is_empty() {
        return Undo {
            changes,
            left,
            request: None,
            refused: None,
        };
    }
    let (kind, action) = match is {
        Some(_) => (
            "ninelives:vm/reconfigure@1",
            Action::Reconfigure(Box::new(body.clone())),
        ),
        None => (
            "ninelives:vm/create@1",
            Action::Create(Box::new(body.clone())),
        ),
    };
    let (refused, after) = tried(now, name, &was.owner, action);
    if let Some(vm) = after.vms.get(name).filter(|_| refused.is_none()) {
        for (i, ((mac, _), was)) in vm.nics.iter().zip(&cards).enumerate() {
            if mac != was
                && let Some(nic) = body.nics.get(i)
            {
                left.push(Left::NewMac {
                    card: i.saturating_add(1),
                    network: nic.network.clone(),
                });
            }
        }
    }
    Undo {
        changes,
        left,
        request: Some(Request {
            kind,
            key: name.to_owned(),
            body,
        }),
        refused,
    }
}

/// Takes the disks out of `body` that the VM can't have back, and says why.
fn put_disks(
    then: &Placement,
    now: &Placement,
    name: &str,
    is: Option<&Vm>,
    body: &mut VmAsk,
    left: &mut Vec<Left>,
) {
    let mut kept: Vec<(DiskAsk, Option<&Vol>)> = Vec::new();
    for d in std::mem::take(&mut body.disks) {
        let Some(volume) = d.volume.clone() else {
            if d.image.is_some() && d.read_only {
                kept.push((d, None));
            }
            continue;
        };
        let was = then.vols.get(&volume);
        match available(&volume, was, now, name) {
            Ok(v) => {
                if let Some(w) = was.filter(|w| w.bytes != v.bytes) {
                    left.push(Left::VolumeGrown {
                        volume,
                        then: w.bytes,
                        now: v.bytes,
                    });
                }
                kept.push((d, Some(v)));
            }
            Err(why) => left.push(why),
        }
    }
    // A VM stays on its machine; one that is made again goes where its boot
    // disk is.
    let host = match is {
        Some(vm) => Some(vm.host.clone()),
        None => kept
            .iter()
            .find(|(d, _)| d.boot)
            .and_then(|(_, v)| v.and_then(|v| v.tied().cloned())),
    };
    for (d, v) in kept {
        match (&host, v.and_then(Vol::tied), &d.volume) {
            (Some(h), Some(there), Some(volume)) if h != there => {
                left.push(Left::VolumeElsewhere {
                    volume: volume.clone(),
                    host: there.clone(),
                });
            }
            _ => body.disks.push(d),
        }
    }
}

/// What differs from `now` to `then`, both with every disk by its volume.
fn changes(now: &VmAsk, then: &VmAsk) -> Vec<Change> {
    let mut out = Vec::new();
    if now.vcpus != then.vcpus {
        out.push(Change::Vcpus {
            now: now.vcpus,
            then: then.vcpus,
        });
    }
    if now.memory_mib != then.memory_mib {
        out.push(Change::MemoryMib {
            now: now.memory_mib,
            then: then.memory_mib,
        });
    }
    let find = |ask: &VmAsk, volume: &Option<String>| {
        ask.disks.iter().find(|d| d.volume == *volume).cloned()
    };
    let mut same = true;
    for d in &now.disks {
        if find(then, &d.volume).is_none() {
            out.push(Change::Detach(d.volume.clone().unwrap_or_default()));
            same = false;
        }
    }
    for d in &then.disks {
        let volume = d.volume.clone().unwrap_or_default();
        match find(now, &d.volume) {
            None => out.push(Change::Attach(volume)),
            Some(n) if n != *d => out.push(Change::Disk(volume)),
            Some(_) => continue,
        }
        same = false;
    }
    if same && now.disks != then.disks {
        out.push(Change::DiskOrder);
    }
    if now.nics != then.nics {
        let name = |n: &NicAsk| match n.address {
            Some(address) => format!("{} at {address}", n.network),
            None => n.network.clone(),
        };
        let names = |ask: &VmAsk| ask.nics.iter().map(name).collect();
        out.push(Change::Networks {
            now: names(now),
            then: names(then),
        });
    }
    if now.cloud_init != then.cloud_init {
        out.push(Change::CloudInit);
    }
    if now.firmware != then.firmware {
        out.push(Change::Firmware(then.firmware));
    }
    if now.on != then.on {
        out.push(Change::Labels);
    }
    if now.cds != then.cds {
        out.push(Change::Cds);
    }
    if now.machine != then.machine {
        out.push(Change::Machine {
            now: now.machine.clone(),
            then: then.machine.clone(),
        });
    }
    if now.spread != then.spread {
        out.push(Change::Spread {
            now: now.spread.clone(),
            then: then.spread.clone(),
        });
    }
    if now.priority != then.priority {
        out.push(Change::Priority {
            now: now.priority,
            then: then.priority,
        });
    }
    if now.grace_s != then.grace_s {
        out.push(Change::GraceS {
            now: now.grace_s,
            then: then.grace_s,
        });
    }
    out
}

/// What the controller would answer the request now, and what it would be
/// after it.
fn tried(now: &Placement, name: &str, owner: &str, action: Action) -> (Option<Refusal>, Placement) {
    let mut after = now.clone();
    let checked = match action {
        Action::Create(ask) => ask.check().map(|()| Action::Create(ask)),
        Action::Reconfigure(ask) => ask.check().map(|()| Action::Reconfigure(ask)),
        other => Ok(other),
    };
    let out = after.step(Input::Decision {
        cause: Cause {
            stream: "undo".to_owned(),
            offset: 0,
            request: 0,
        },
        by: owner.to_owned(),
        of: Of::Vm,
        name: name.to_owned(),
        action: checked,
    });
    let refused = out.into_iter().find_map(|o| match o {
        Output::Answer(a) if a.name == name => match a.outcome {
            Outcome::Refused(r) => Some(r),
            _ => None,
        },
        _ => None,
    });
    (refused, after)
}

#[cfg(test)]
mod tests;
