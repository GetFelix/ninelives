//! The controller's state and its step: one input record in, the records it
//! causes out. Nothing here reads a clock or the node it runs on, so a
//! replay of the same inputs writes the same desired state.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::mem;
use std::net::Ipv4Addr;

use nl_vm_qemu::{
    Addressing, App, Board, Bus, CloudInit, Disk, Firmware, Mac, Nic, Source, VmId, VmSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::body::{
    self, BodyError, CopyAsk, MigrateAsk, Need, NicAsk, StopAsk, Storage, VmAsk, VolumeAsk, Volumes,
};
use crate::pick::{self, Clocks, Machine, Promised, Reason};
use crate::rare::{Few, Rare};

mod boxes;
mod copies;
mod quota;
mod snapshots;
pub mod undo;

pub(crate) use boxes::{BOXED, record};
pub use boxes::{BoxSaid, boxed_key, boxes_key};
use boxes::{Boxed, Offered, OnRecord};
pub use copies::Said;
pub(crate) use copies::{COPY, id_of};
use copies::{Copy, OfCopy};
use nl_quota::{Over, Quota, Quotas, Used};
pub use quota::COUNTED;
pub use snapshots::{Has, MAX_SNAPSHOTS, SnapshotOut};
use snapshots::{Past, Snap, Told};

/// Where an input came from: the stream and the offset, which `fx why`
/// follows back to the request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Cause {
    pub stream: String,
    pub offset: u64,
    /// The request's offset on `sys.intake`, by which who asked knows it.
    pub request: u64,
}

/// What an accepted decision asks of a VM or a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Create(Box<VmAsk>),
    Reconfigure(Box<VmAsk>),
    Start,
    Stop(StopAsk),
    /// Off by the ask's way, then on again with the newest spec.
    Restart(StopAsk),
    /// Planned live migration to an eligible peer machine (`#337`).
    Migrate(MigrateAsk),
    Delete(Volumes),
    VolumeCreate(VolumeAsk),
    /// Grow to this many GiB.
    VolumeGrow(u32),
    VolumeDelete,
    /// Take a snapshot of this name; while its VM runs if `live_snapshots` is
    /// on, which the controller sets.
    Snapshot(String, bool),
    /// Take an atomic snapshot of this name across every disk of a VM (#584);
    /// while the VM runs if `live_snapshots` is on, which the controller sets.
    VmSnapshot(String, bool),
    /// Make the volume what the snapshot of this name holds.
    RollBack(String),
    DeleteSnapshot(String),
    /// Every VM of an app's copy.
    Copy(CopyAsk),
    /// A copy that was made for a try is to stay.
    Keep,
    /// A copy is to go before its time.
    End,
    /// The machine is gone for good: what was on it is deleted at once.
    Forget,
    /// A storage box is put on record, with what each file on it is to start
    /// with.
    StorageAdd(Storage, String),
    StorageRemove,
    /// Labels an operator sets on a machine, over its image's: `None` takes
    /// back what was set.
    Labels(BTreeMap<String, Option<bool>>),
}

/// What a request is about. Things of different kinds may have the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Of {
    Vm,
    Volume,
    /// An app's copy, all its VMs together.
    Copy,
    /// The quota of a person, or everyone's.
    Quota,
    /// A machine, by its name.
    Machine,
    /// A storage box, by its name.
    Storage,
}

impl Of {
    /// What a request of the type `kind` is about.
    pub fn kind(kind: &str) -> Self {
        match kind {
            "ninelives:vm/copy@1" | "ninelives:vm/keep@1" | "ninelives:vm/end@1" => Self::Copy,
            FORGET | LABELS => Self::Machine,
            kind if let Some(of) = boxes::of(kind) => of,
            kind if kind.starts_with("ninelives:volume/") => Self::Volume,
            _ => Self::Vm,
        }
    }
}

/// Planned live migration of a VM to another machine (`#337`).
pub const MIGRATE: &str = "ninelives:vm/migrate@1";

/// Atomic multi-disk snapshot of a VM (`#584`).
pub const VM_SNAPSHOT: &str = "ninelives:vm/snapshot@1";

/// The request types this controller acts on.
pub const TYPES: [&str; 20] = [
    "ninelives:vm/create@1",
    "ninelives:vm/reconfigure@1",
    "ninelives:vm/start@1",
    "ninelives:vm/stop@1",
    "ninelives:vm/restart@1",
    MIGRATE,
    VM_SNAPSHOT,
    "ninelives:vm/delete@1",
    "ninelives:volume/create@1",
    "ninelives:volume/grow@1",
    "ninelives:volume/delete@1",
    "ninelives:volume/snapshot@1",
    "ninelives:volume/rollback@1",
    "ninelives:volume/delete-snapshot@1",
    "ninelives:storage/add@1",
    "ninelives:storage/remove@1",
    // Items of an app's request (copies-and-undo.md). No person asks for one by
    // itself.
    "ninelives:vm/copy@1",
    "ninelives:vm/keep@1",
    LABELS,
    "ninelives:vm/end@1",
];

/// Labels an operator sets on a machine (vm-placement.md, "Labels an operator
/// sets").
pub const LABELS: &str = "ninelives:machine/labels@1";

/// That a machine is gone for good (vm-placement.md, "A machine gone for good").
/// The controller reads it beside the requests that stop a machine, which are
/// not this controller's to answer; this one is.
pub const FORGET: &str = "ninelives:node/forget@1";

/// An accepted decision's type and body, read. `None` for a type that is
/// not this controller's, which it passes over without an answer.
pub fn action(kind: &str, body: &serde_json::Value) -> Option<Result<Action, BodyError>> {
    Some(match kind {
        "ninelives:vm/create@1" => body::vm(body).map(Box::new).map(Action::Create),
        "ninelives:vm/reconfigure@1" => body::reconfigure(body)
            .map(Box::new)
            .map(Action::Reconfigure),
        "ninelives:vm/start@1" => body::start(body).map(|_| Action::Start),
        "ninelives:vm/stop@1" => body::stop(body).map(Action::Stop),
        "ninelives:vm/restart@1" => body::stop(body).map(Action::Restart),
        MIGRATE => body::migrate(body).map(Action::Migrate),
        VM_SNAPSHOT => body::snapshot(body).map(|s| Action::VmSnapshot(s.name, false)),
        "ninelives:vm/delete@1" => body::delete(body).map(|d| Action::Delete(d.volumes)),
        "ninelives:volume/create@1" => body::volume(body).map(Action::VolumeCreate),
        "ninelives:volume/grow@1" => body::grow(body).map(|g| Action::VolumeGrow(g.size_gib)),
        "ninelives:volume/delete@1" => body::empty(body).map(|_| Action::VolumeDelete),
        "ninelives:volume/snapshot@1" => {
            body::snapshot(body).map(|s| Action::Snapshot(s.name, false))
        }
        "ninelives:volume/rollback@1" => body::snapshot(body).map(|s| Action::RollBack(s.name)),
        "ninelives:volume/delete-snapshot@1" => {
            body::snapshot(body).map(|s| Action::DeleteSnapshot(s.name))
        }
        "ninelives:storage/add@1" => {
            body::storage(body).map(|at| Action::StorageAdd(at, String::new()))
        }
        "ninelives:storage/remove@1" => body::empty(body).map(|_| Action::StorageRemove),
        "ninelives:vm/copy@1" => body::copy(body).map(Action::Copy),
        "ninelives:vm/keep@1" => body::empty(body).map(|_| Action::Keep),
        "ninelives:vm/end@1" => body::empty(body).map(|_| Action::End),
        FORGET => body::empty(body).map(|_| Action::Forget),
        LABELS => body::labels(body).map(|a| Action::Labels(a.labels)),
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
        of: Of,
        name: String,
        action: Result<Action, BodyError>,
    },
    /// A machine's facts, or its leaving (`None`). A machine that goes
    /// quiet sends nothing, and keeps its VMs.
    Machine {
        host: String,
        facts: Option<Machine>,
    },
    /// A network's VLAN, or its deletion. A VM's cards have the VLAN that their
    /// network has now: another network may get the one it had.
    Network {
        name: String,
        vlan: Option<u16>,
        /// The app's copy that the network is of.
        copy: Option<String>,
        /// What a guest on it sets beside its address, for cloud-init's
        /// static addressing (guest-leases.md, "cloud-init").
        addr: Option<NetAddr>,
    },
    /// ipam leased `address` to the VM's card `nic`, whose MAC is `mac`, or
    /// has no lease for it (`None`: none yet, refused, or released).
    Lease {
        vm: String,
        nic: u8,
        lease: Option<([u8; 6], Ipv4Addr)>,
    },
    /// An image of the library, by `namespace/name`, or its going.
    Image { name: String, image: Option<Image> },
    /// storage-local on `host` observed a volume at `length` bytes and
    /// handed to `owner`, or gone.
    Volume {
        host: String,
        id: String,
        length: Option<u64>,
        owner: Option<String>,
        /// Whether a VM has it open, its snapshots and the last roll back.
        has: Has,
        /// Why it isn't as it was asked to be, if the machine refused that.
        why: Option<String>,
    },
    /// nl-storage-box on `host` says how the volume `id` on a storage box is.
    Boxed {
        host: String,
        id: String,
        said: BoxSaid,
    },
    /// vm-qemu on `host` observed the VM `name`: whether anything of it is
    /// still there (a QEMU, a fence, open volumes).
    Vm {
        host: String,
        name: String,
        here: bool,
        /// Why it isn't as it was asked to be, if the machine refused that.
        why: Option<String>,
        /// Its guest powered itself off (`"by": "guest"`): taken as a stop,
        /// so its entry says off and a start turns it on again.
        guest_off: bool,
    },
    /// vm-qemu on `host` said how far it is with its part of the copy `id`.
    Copied {
        host: String,
        id: String,
        said: Said,
    },
    /// storage-local on `host` ended the volume `id`, which is a copy's: its time
    /// was over, or the machine needed the room (0035).
    Ended { host: String, id: String },
    /// volume-copies' record of the volume of two copies `id` (0022), or its
    /// going.
    Copies { id: String, copies: Option<Copied> },
    /// vm-ha started the VM on another machine, under a new start, since its
    /// own was lost (vm-ha.md).
    Moved {
        vm: String,
        number: u64,
        machine: String,
    },
    /// vm-qemu on `host` reported progress/completion/rollback for its side of
    /// a live migration (`vm-qemu.migrate.<vm>.<host>`, `#337`).
    Migrated {
        host: String,
        vm: String,
        start: u64,
        said: MigrationSaid,
    },
}

/// What a `vm-qemu` driver reports for its side of a live migration (`#337`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationSaid {
    /// Target spawned `-incoming defer` and is listening for the mTLS stream.
    Ready,
    /// Target completed RAM transfer, enforced epoch fencing, and resumed the guest.
    Completed,
    /// Live migration failed or was cancelled cleanly before target resumed.
    Failed(String),
}

/// What volume-copies says of a volume of two copies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Copied {
    /// The machines its copies are to be kept on.
    pub placed: BTreeSet<String>,
    /// The machines whose copy is current, where it may be attached.
    pub hosts: BTreeSet<String>,
}

impl Copied {
    /// Where a VM may use it: a machine with a current copy, or, before any
    /// copy is made, one its copies go to.
    fn machines(&self) -> &BTreeSet<String> {
        if self.hosts.is_empty() {
            &self.placed
        } else {
            &self.hosts
        }
    }
}

/// What vm-ha is told of a VM (vm-ha.md): where it runs, under which start,
/// what it needs, and its disks' volume ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaOut {
    pub machine: String,
    pub start: u64,
    pub vcpus: u32,
    pub memory_mib: u64,
    pub disks: Vec<String>,
    /// It names its machine and runs on no other.
    pub stays: bool,
    /// Its spread group, `<owner>/<spread>`, which vm-ha keeps apart where
    /// it has a choice.
    pub spread: Option<String>,
    /// Failover restart priority (`critical`, `high`, `normal`, `low`).
    pub priority: crate::body::Priority,
    /// Optional per-VM failover grace period in seconds (ignored when `stays`).
    pub grace_s: Option<u32>,
}

/// The grace of a VM that names its machine: a hundred years without the
/// machine before vm-ha would start it on another.
const STAYS_S: u64 = 100 * 365 * 86_400;

impl HaOut {
    /// The record's value.
    pub fn write(&self) -> Vec<u8> {
        let mut value = json!({"format": 1, "machine": self.machine, "start": self.start,
            "vcpus": self.vcpus, "memory_mib": self.memory_mib, "disks": self.disks});
        if let Some(map) = value.as_object_mut() {
            if self.stays {
                map.insert("grace_s".to_owned(), STAYS_S.into());
            } else if let Some(grace_s) = self.grace_s {
                map.insert("grace_s".to_owned(), grace_s.into());
            }
            if let Some(spread) = &self.spread {
                map.insert("spread".to_owned(), spread.as_str().into());
            }
            if self.priority != crate::body::Priority::Normal {
                map.insert("priority".to_owned(), self.priority.as_str().into());
            }
        }
        value.to_string().into_bytes()
    }
}

/// What the library says of an image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Image {
    /// The SHA-256 of its bytes, in hex: what a machine fetches it by.
    pub id: String,
    pub length: u64,
    /// All of it is in the bucket.
    pub ready: bool,
    /// It is a disk's bytes, and not a CD's.
    pub disk: bool,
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
    /// No image of that name or id.
    NoImage(String),
    /// The image isn't all there: its upload is under way, or was never finished.
    ImageNotReady(String),
    /// The image is a CD's, which no disk is filled from.
    ImageNotDisk(String),
    /// The image is a disk's, which no CD drive takes.
    ImageNotIso(String),
    /// The disk is smaller than the image that is to fill it.
    ImageLarger {
        image: String,
        length: u64,
    },
    /// The volume has a snapshot of that name.
    SnapshotExists(String),
    /// The volume has no snapshot of that name.
    NoSnapshot(String),
    /// The volume has [`MAX_SNAPSHOTS`].
    TooManySnapshots,
    /// The volume is smaller than the snapshot that is to fill it.
    SnapshotLarger {
        snapshot: String,
        length: u64,
    },
    /// The snapshot is on this machine, and the volume was to go elsewhere.
    SnapshotOn(String),
    /// The VM that has the volume isn't off.
    Running {
        volume: String,
        vm: String,
    },
    /// No VM has had the volume yet, so there is nothing in it.
    NoDisk(String),
    /// The volume is attached to this VM.
    Attached {
        volume: String,
        vm: String,
    },
    /// The volume is another person's than the VM (0032).
    NotTheirs(String),
    /// The volumes are on two machines, which no VM can use together.
    Apart(String, String),
    /// The machine its volumes are on can't take it, and why.
    NoRoomOn(String, Reason),
    /// The machine its volumes are on has no facts: it left, or never came.
    MachineDown(String),
    /// There are [`MAX_UNPLACED`] volumes on no machine already.
    Unplaced,
    /// A grow to no more than the volume has.
    NotLarger,
    /// Part of the form that is not built yet.
    NotOffered(&'static str),
    /// A VM or a network of that name exists, which the copy was to make.
    Taken(String),
    /// The VM that was to be copied isn't there.
    NoOriginal(String),
    /// A copy of that name exists.
    CopyExists,
    NoSuchCopy,
    /// Somebody has kept the copy, so it goes as any app's VMs do.
    Kept,
    /// This is still being made: its volumes aren't there yet, or it is of a copy
    /// that isn't made.
    NotReady(String),
    /// This network, volume or VM is an app's copy's.
    OfCopy(String),
    /// The copy was begun and given up, and why. Nothing of it is left.
    GivenUp(String),
    /// The snapshot of a running VM's volume was given up on its machine, and
    /// why. Nothing of it is left.
    SnapshotGivenUp(String),
    /// Not a quota, and why.
    Quota(String),
    /// Whoever it would belong to has as much as they may have.
    OverQuota(Over),
    /// The VM's machine keeps no copy of this volume of two copies.
    NotWithCopies(String),
    /// No machine of that name, and nothing on one.
    NoMachine,
    /// More labels would be set on the machine than it may have.
    TooManyLabels,
    /// The machine was heard from lately, or is only about to stop: it may
    /// still run what it has.
    NotQuiet,
    /// The machine the VM names can't take it, and why.
    NoRoomOnNamed(String, Reason),
    /// The machine the VM names has no facts, or is about to stop.
    NamedDown(String),
    /// Its volumes are on one machine and it names another.
    NotNamed(String, String),
    /// A reconfigure names another machine than the one the VM runs on, and
    /// nothing moves a VM.
    Moves(String),
    /// A storage box of that name is on record.
    StorageExists,
    /// No storage box of that name.
    NoStorage(String),
    /// This volume is on the storage box.
    StorageInUse(String),
    /// A disk's number that such a box doesn't take, or needs.
    Lun(&'static str),
    /// The target's disk is a volume already.
    LunTaken {
        lun: u16,
        volume: String,
    },
    /// No machine that is up runs the service for storage boxes.
    NoStorageService,
    /// A requested NIC MAC is already held by another VM (vm-import.md, N5).
    MacUsed(String),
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
            Self::NoImage(i) => write!(f, "no image {i}"),
            Self::ImageNotReady(i) => write!(f, "the image {i} isn't uploaded yet"),
            Self::ImageNotDisk(i) => write!(f, "the image {i} is a CD's and not a disk's"),
            Self::ImageNotIso(i) => write!(f, "the image {i} is a disk's and not a CD's"),
            Self::ImageLarger { image, length } => write!(
                f,
                "the image {image} needs a disk of {} GiB",
                length.div_ceil(1 << 30)
            ),
            Self::SnapshotExists(s) => write!(f, "a snapshot named {s} exists"),
            Self::NoSnapshot(s) => write!(f, "no snapshot {s}"),
            Self::TooManySnapshots => {
                write!(f, "it has {MAX_SNAPSHOTS} snapshots, the most a volume can")
            }
            Self::SnapshotLarger { snapshot, length } => write!(
                f,
                "the snapshot {snapshot} needs a disk of {} GiB",
                length.div_ceil(1 << 30)
            ),
            Self::SnapshotOn(host) => write!(f, "the snapshot is on {host}"),
            Self::Running { volume, vm } => {
                write!(f, "{vm} has {volume} open: it has to be off for this")
            }
            Self::NoDisk(v) => write!(f, "{v} is empty: no VM has had it yet"),
            Self::Attached { volume, vm } => write!(f, "{volume} is attached to {vm}"),
            Self::NotTheirs(v) => write!(f, "{v} isn't its owner's"),
            Self::Apart(a, b) => write!(f, "its volumes are on {a} and {b}"),
            Self::NoRoomOn(host, r) => write!(f, "its volumes are on {host}, which {r}"),
            Self::MachineDown(host) => write!(
                f,
                "its volumes are on {host}, which is off or about to stop"
            ),
            Self::Unplaced => write!(
                f,
                "{MAX_UNPLACED} volumes are on no machine yet, the most there can be"
            ),
            Self::NotLarger => f.write_str("a volume only grows"),
            Self::NotOffered(what) => write!(f, "{what} is not offered yet"),
            Self::Taken(name) => write!(f, "{name} exists already"),
            Self::NoOriginal(vm) => write!(f, "there is no VM {vm} to copy"),
            Self::CopyExists => f.write_str("a copy of that name exists"),
            Self::NoSuchCopy => f.write_str("no such copy"),
            Self::Kept => f.write_str("the copy is kept, so its VMs are deleted one by one"),
            Self::NotReady(what) => write!(f, "{what} is still being made"),
            Self::OfCopy(what) => write!(f, "{what} is an app's copy's"),
            Self::GivenUp(why) => write!(f, "the copy was given up: {why}"),
            Self::SnapshotGivenUp(why) => write!(f, "the snapshot was given up: {why}"),
            Self::Quota(why) => f.write_str(why),
            Self::OverQuota(over) => write!(f, "{over}"),
            Self::NotWithCopies(v) => write!(f, "no machine it can run on keeps a copy of {v}"),
            Self::NoMachine => f.write_str("no such machine"),
            Self::TooManyLabels => write!(
                f,
                "a machine has at most {} labels set over its image's",
                body::MAX_MACHINE_LABELS
            ),
            Self::NotQuiet => f.write_str(
                "it was heard from within five minutes, or is only about to stop, so it may still run what it has",
            ),
            Self::NoRoomOnNamed(host, r) => write!(f, "it names {host}, which {r}"),
            Self::NamedDown(host) => {
                write!(f, "it names {host}, which is off or about to stop")
            }
            Self::NotNamed(at, named) => {
                write!(f, "its volumes are on {at}, and it names {named}")
            }
            Self::Moves(host) => write!(f, "it runs on {host}, and nothing moves a VM yet"),
            Self::StorageExists => f.write_str("a storage box of that name exists"),
            Self::NoStorage(name) => write!(f, "no storage box {name}"),
            Self::StorageInUse(volume) => write!(f, "the volume {volume} is on it"),
            Self::Lun(why) => f.write_str(why),
            Self::LunTaken { lun, volume } => {
                write!(f, "the disk {lun} of that target is the volume {volume}")
            }
            Self::NoStorageService => {
                f.write_str("no machine that is up runs the service for storage boxes")
            }
            Self::MacUsed(mac) => write!(f, "MAC {mac} is already in use by another VM"),
        }
    }
}

impl Refusal {
    /// What a program compares.
    pub fn word(&self) -> &'static str {
        match self {
            Self::Body(_) => "body",
            Self::Exists => "exists",
            Self::NoSuchVm => "no_vm",
            Self::Deleting => "deleting",
            Self::NoNetwork(_) => "no_network",
            Self::NoRoom => "no_room",
            Self::NoRoomHere(_) => "no_room_here",
            Self::Spec(_) => "spec",
            Self::Name => "name",
            Self::VolumeExists(_) => "volume_exists",
            Self::NoVolume(_) => "no_volume",
            Self::NoImage(_) => "no_image",
            Self::ImageNotReady(_) => "image_not_ready",
            Self::ImageNotDisk(_) => "image_not_a_disk",
            Self::ImageNotIso(_) => "image_not_an_iso",
            Self::ImageLarger { .. } => "image_larger",
            Self::SnapshotExists(_) => "snapshot_exists",
            Self::NoSnapshot(_) => "no_snapshot",
            Self::TooManySnapshots => "too_many_snapshots",
            Self::SnapshotLarger { .. } => "snapshot_larger",
            Self::SnapshotOn(_) => "snapshot_elsewhere",
            Self::Running { .. } => "running",
            Self::NoDisk(_) => "no_disk",
            Self::Attached { .. } => "attached",
            Self::NotTheirs(_) => "not_theirs",
            Self::Apart(..) => "apart",
            Self::NoRoomOn(..) => "no_room_on",
            Self::MachineDown(_) => "machine_down",
            Self::Unplaced => "too_many_volumes",
            Self::NotLarger => "not_larger",
            Self::NotOffered(_) => "not_supported",
            Self::Taken(_) => "exists",
            Self::NoOriginal(_) => "no_vm",
            Self::CopyExists => "copy_exists",
            Self::NoSuchCopy => "no_copy",
            Self::Kept => "kept",
            Self::NotReady(_) => "not_ready",
            Self::OfCopy(_) => "of_copy",
            Self::GivenUp(_) => "given_up",
            Self::SnapshotGivenUp(_) => "snapshot_given_up",
            Self::Quota(_) => "body",
            Self::OverQuota(_) => "over_quota",
            Self::NotWithCopies(_) => "not_with_copies",
            Self::NoMachine => "no_machine",
            Self::TooManyLabels => "too_many_labels",
            Self::NotQuiet => "not_quiet",
            Self::NoRoomOnNamed(..) => "no_room_on",
            Self::NamedDown(_) => "machine_down",
            Self::NotNamed(..) => "not_named",
            Self::Moves(_) => "moves",
            Self::StorageExists => "storage_exists",
            Self::NoStorage(_) => "no_storage",
            Self::StorageInUse(_) => "storage_in_use",
            Self::Lun(_) => "lun",
            Self::LunTaken { .. } => "lun_taken",
            Self::NoStorageService => "no_storage_service",
            Self::MacUsed(_) => "mac_used",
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
    /// Planned live migration started from `from` to `to`.
    Migrating {
        from: String,
        to: String,
    },
    /// A volume made by itself: on the machine a person chose, or on none
    /// until a VM uses it.
    Made {
        host: Option<String>,
    },
    /// Started, stopped, reconfigured or grown: desired state says so now.
    Changed,
    /// A copy is being made of VMs on these machines.
    Copying {
        hosts: Vec<String>,
    },
    /// The copy is made. The original stood still for this long.
    Copied {
        still_ms: u64,
    },
    /// The delete is under way.
    Deleting,
    /// Every driver reports it gone.
    Deleted,
    /// A snapshot is asked for, then there.
    Taking,
    Taken,
    /// A roll back is asked for, then done.
    Restoring,
    Restored,
    /// A machine's labels are set: these are the ones it is placed by now.
    Labelled {
        labels: BTreeSet<String>,
    },
    /// The machine is gone for good, and with it these VMs and volumes.
    Forgotten {
        vms: Vec<String>,
        volumes: Vec<String>,
    },
    Refused(Refusal),
}

/// The answer to one request, for the person and for `fx why`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub cause: Cause,
    pub of: Of,
    /// The request's key: the VM, or the volume.
    pub name: String,
    pub outcome: Outcome,
    /// The machines passed over for a create, and why.
    pub passed: Vec<(String, Reason)>,
}

/// Summary of which VMs on a machine can be live-migrated during `fx node drain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DrainPlan {
    pub machine: String,
    pub migratable: Vec<String>,
    pub blocked: Vec<(String, String)>,
}

/// One of a VM's NICs, for the IPAM controller, which leases its address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NicOut {
    pub nic: u8,
    pub mac: [u8; 6],
    pub network: String,
    /// The address it asks for, if it does.
    pub address: Option<Ipv4Addr>,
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
    /// What its machine refuses to do for it now, and why. It is tried again.
    pub refused: Option<String>,
    /// Source machine while a planned live migration (`#337`) is in flight.
    pub migrating_from: Option<String>,
}

impl Whereabouts {
    /// The record's value.
    pub fn write(&self) -> Vec<u8> {
        let mut v = json!({"format": 1, "host": self.host, "owner": self.owner,
            "made": self.made});
        if let Some(map) = v.as_object_mut() {
            if let Some(why) = &self.refused {
                map.insert("refused".to_owned(), json!(why));
            }
            if let Some(from) = &self.migrating_from {
                map.insert("migrating_from".to_owned(), json!(from));
            }
        }
        v.to_string().into_bytes()
    }
}

/// A machine's labels: its image's, those an operator set over them, and so
/// the ones VMs and volumes are placed by (vm-placement.md, "Labels an operator
/// sets").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineLabels {
    /// What its vm-qemu driver says, from the machine's image.
    pub image: BTreeSet<String>,
    /// What an operator set: `true` when it carries the label, `false` when it
    /// doesn't whatever the image says.
    pub set: BTreeMap<String, bool>,
}

impl MachineLabels {
    /// The labels it is placed by: the image's, with those set over them.
    pub fn placed(&self) -> BTreeSet<String> {
        overlay(&self.image, Some(&self.set))
    }

    /// The record's value.
    pub fn write(&self) -> Vec<u8> {
        json!({"format": 1, "image": self.image, "set": self.set, "labels": self.placed()})
            .to_string()
            .into_bytes()
    }
}

/// `image` with the labels in `set` over it.
fn overlay(image: &BTreeSet<String>, set: Option<&BTreeMap<String, bool>>) -> BTreeSet<String> {
    let mut labels = image.clone();
    for (label, carries) in set.into_iter().flatten() {
        if *carries {
            labels.insert(label.clone());
        } else {
            labels.remove(label);
        }
    }
    labels
}

/// The key of a machine's labels in the output.
pub fn labels_key(host: &str) -> String {
    format!("labels/{host}")
}

/// The key of a VM's whereabouts in the output that other workloads read.
pub fn where_key(vm: &str) -> String {
    format!("vm/{vm}")
}

/// A volume, for who made it and for the programs that list them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeOut {
    /// Its file's name, which no other volume ever has.
    pub id: String,
    pub bytes: u64,
    pub image: Option<String>,
    /// The person it belongs to, and the offset of the decision that made it.
    pub owner: String,
    pub made: u64,
    /// The machine it is on, once it is on one.
    pub host: Option<String>,
    /// The VM that has it.
    pub vm: Option<String>,
    /// It goes once its machine reports so.
    pub deleting: bool,
    /// Its snapshots, the oldest first.
    pub snapshots: Vec<SnapshotOut>,
    /// The snapshot that is being put in its place.
    pub restoring: Option<String>,
    /// The snapshot it was made from, as `volume/snapshot`.
    pub from: Option<String>,
    /// The backup's disk it was made from.
    pub backup: Option<body::BackupAsk>,
    /// What its machine refuses to do for it now, and why. It is tried again.
    pub refused: Option<String>,
    /// Kept on two machines (0022), which volume-copies chooses.
    pub two: bool,
    /// The storage box that it is on.
    pub storage: Option<String>,
}

impl VolumeOut {
    /// The record's value.
    pub fn write(&self) -> Vec<u8> {
        let mut v = json!({"format": 1, "id": self.id, "length": self.bytes,
            "owner": self.owner, "made": self.made});
        if let Some(map) = v.as_object_mut() {
            for (name, value) in [
                ("image", &self.image),
                ("host", &self.host),
                ("vm", &self.vm),
                ("refused", &self.refused),
                ("restoring", &self.restoring),
                ("from", &self.from),
                ("storage", &self.storage),
            ] {
                if let Some(value) = value {
                    map.insert(name.to_owned(), json!(value));
                }
            }
            if let Some(b) = &self.backup {
                map.insert("backup".to_owned(), json!(b));
            }
            if self.deleting {
                map.insert("deleting".to_owned(), json!(true));
            }
            if !self.snapshots.is_empty() {
                let all: Vec<_> = self.snapshots.iter().map(SnapshotOut::write).collect();
                map.insert("snapshots".to_owned(), json!(all));
            }
            if self.two {
                map.insert("copies".to_owned(), json!(2));
            }
        }
        v.to_string().into_bytes()
    }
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
        /// The app's copy that the VM is of. It is on that one's networks alone.
        copy: Option<String>,
    },
    /// The quota of a person or of everyone, or that there is none (`None`).
    Quota {
        key: String,
        quota: Option<Quota>,
    },
    /// What a person's VMs and volumes take, or that they have none (`None`).
    Used {
        person: String,
        used: Option<Used>,
    },
    /// Where a VM is, or the VM gone (`None`).
    Where {
        vm: String,
        at: Option<Whereabouts>,
    },
    /// How far a copy is, for ipam, which made its networks, and for people.
    Copy {
        name: String,
        /// The offset of the request that it is of. A name can be used again.
        request: u64,
        /// `making`, `made`, `kept`, `ending` or `over`.
        state: &'static str,
    },
    /// What a volume is now, or the volume gone (`None`).
    Volume {
        name: String,
        volume: Option<VolumeOut>,
    },
    /// A volume of two copies for volume-copies to place and keep, by its id:
    /// its length, the labels its machines need, and its name, which an
    /// operator's `use-copy` names it by; `None` once it is deleted.
    Copies {
        id: String,
        make: Option<(u64, BTreeSet<String>, String)>,
    },
    /// The start a volume of two copies is to be opened for, by its id: the
    /// VM's start and its machine (storage-replicated.md, `start`).
    Start {
        id: String,
        number: u64,
        machine: String,
    },
    /// What vm-ha is told of a VM, or the VM gone (`None`).
    Ha {
        vm: String,
        ha: Option<HaOut>,
    },
    /// A storage box on record, or that it is gone (`None`).
    Storage {
        name: String,
        shown: Option<serde_json::Value>,
    },
    /// A storage-box volume's reachable hosts for vm-ha, by volume id, or
    /// `None` once it is deleted.
    BoxVolume {
        id: String,
        hosts: Option<BTreeSet<String>>,
    },
    /// A machine's labels, whenever its image's or those set change, or the
    /// machine gone for good (`None`).
    Labels {
        host: String,
        labels: Option<MachineLabels>,
    },
}

/// What storage-local says of a file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct File {
    /// Its length and the VM it is handed to, while it is there.
    there: Option<(u64, Option<String>)>,
    /// It was reported gone since its delete was asked for.
    gone: bool,
    /// The highest claim epoch that a report carried.
    epoch: u64,
    /// Why storage-local doesn't do what is asked for it.
    refused: Option<String>,
    has: Rare<Has>,
}

impl File {
    /// Whether it is there at `bytes` or longer, handed to `owner`.
    fn ready(&self, bytes: u64, owner: &str) -> bool {
        let there = self.there.as_ref();
        there.is_some_and(|(l, o)| *l >= bytes && o.as_deref() == Some(owner))
    }
}

/// A volume, known by its name (volumes-and-networks.md). Its file is named
/// by `id`, which is never used again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Vol {
    id: String,
    /// The person it belongs to: who asked for it, or whose VM it was made
    /// with. Only their VMs use it.
    by: String,
    made: u64,
    bytes: u64,
    /// The image that fills it, as the person named it, and the id that the name
    /// had then: another image may have the name later.
    image: Option<(String, String)>,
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
    /// What its entry says, once it is written.
    written: Option<Told>,
    file: File,
    rare: Rare<RareVol>,
}

/// What few volumes have.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RareVol {
    /// Its delete: the request's cause and whether the answer is the
    /// volume's own, rather than the VM's it was made for.
    deleting: Option<(Cause, bool)>,
    /// Its snapshots.
    past: Past,
    /// The id of the copy made for a try that it is a clone for (0035). No room
    /// is promised to it.
    of_try: Option<String>,
    /// Kept on two machines by volume-copies (0022), which chooses them by
    /// these labels. No machine of its own, no file of storage-local's, and
    /// no room promised here.
    two: Option<BTreeSet<String>>,
    /// On a storage box. `host` is then the machine that sees to it, and it has
    /// no room promised.
    boxed: Option<Boxed>,
}

impl Few for RareVol {
    const NONE: &'static Self = &Self {
        deleting: None,
        past: Past::NEW,
        of_try: None,
        two: None,
        boxed: None,
    };
}

impl Vol {
    /// What it takes of its machine.
    fn need(&self) -> Need {
        if self.rare.boxed.is_some() {
            return Need::default();
        }
        let snaps = self.rare.past.snaps.iter().map(|s| Need::volume(s.bytes));
        let need = snaps.fold(Need::volume(self.bytes), Need::plus);
        match &self.rare.of_try {
            Some(_) => Need {
                pool_bytes: 0,
                ..need
            },
            None => need,
        }
    }

    /// Whether its file is made, or is to be: once a VM has had it, since a file
    /// always has a VM, or at once from a snapshot, which may be deleted later.
    fn filed(&self) -> bool {
        let past = &self.rare.past;
        self.owner.is_some() || past.from.is_some() || past.backup.is_some()
    }

    /// What storage-local is told of it, if anything is.
    fn entry(&self, told: &Told) -> Option<Vec<u8>> {
        let host = self.host.as_deref()?;
        if !self.filed() || self.rare.deleting.is_some() {
            return None;
        }
        let (owner, of_try) = (self.owner.as_deref(), self.rare.of_try.as_deref());
        let mut entry = volume_entry(host, owner, self.bytes, of_try);
        // As storage-local fetches it: in the namespace, by its id.
        let image = self.image.as_ref();
        if let Some((namespace, id)) =
            image.and_then(|(name, id)| Some((name.split_once('/')?.0, id)))
        {
            entry.insert("image".to_owned(), json!(format!("{namespace}/{id}")));
        }
        self.tell_snapshots(told, &mut entry);
        serde_json::to_vec(&entry).ok()
    }

    /// Whether no machine's room holds it back.
    fn unplaced(&self) -> bool {
        self.rare.two.is_none() && (self.host.is_none() || self.rare.boxed.is_some())
    }

    /// The machine that it can't leave.
    fn tied(&self) -> Option<&String> {
        self.host.as_ref().filter(|_| self.rare.boxed.is_none())
    }

    fn out(&self) -> VolumeOut {
        VolumeOut {
            id: self.id.clone(),
            bytes: self.bytes,
            image: self.image.as_ref().map(|(name, _)| name.clone()),
            owner: self.by.clone(),
            made: self.made,
            host: self.host.clone(),
            vm: self.attached.clone(),
            deleting: self.rare.deleting.is_some(),
            refused: self.file.refused.clone(),
            snapshots: self.rare.past.snaps.iter().map(Snap::out).collect(),
            restoring: self.restoring(),
            from: self.rare.past.from.as_ref().map(|from| from.name.clone()),
            backup: self.rare.past.backup.clone(),
            two: self.rare.two.is_some(),
            storage: self.rare.boxed.as_ref().map(|b| b.storage.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    Live,
    /// Of a copy whose clones aren't made yet. Its name and room are taken, and
    /// nothing is written for it.
    Cloning,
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
        /// Somebody asked for it, and is told once it is gone. Not for the VMs of
        /// a copy that ended by itself.
        asked: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    vars_file: File,
    /// The highest claim epoch that a report of it carried.
    epoch: u64,
    /// One per NIC, with its VLAN, given once and kept. None is a card with its
    /// cable out, which only a copy's VM has.
    nics: Vec<([u8; 6], Option<u16>)>,
    phase: Phase,
    /// The VM entry last written, if any. Text, since a snapshot takes a list
    /// of bytes one by one, and thousands of these would use up its fuel.
    written: Option<String>,
    /// ipam's lease for each card, by its place: the MAC it was for and the
    /// address. A card whose lease is for its MAC gets the address as a
    /// static one in cloud-init.
    #[serde(default)]
    leases: BTreeMap<u8, ([u8; 6], Ipv4Addr)>,
    /// Its start: a number higher than any before it, new whenever it is told
    /// which machine to run on or gets a disk of two copies, which is opened
    /// for that start alone (storage-replicated.md).
    start: u64,
    rare: Rare<RareVm>,
}

/// What few VMs have.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RareVm {
    copy: Option<OfCopy>,
    /// Why vm-qemu doesn't do what is asked for it.
    refused: Option<String>,
    /// Its machine said last that its guest powered it off. The driver says so
    /// until it starts the VM, so only the first time turns it off here.
    guest_off: bool,
    /// How the last stop was asked for, while the VM is wanted off; a start
    /// clears it.
    stop: Option<StopAsk>,
    /// What its record says is refused: that, or what is of one of its disks.
    says: Option<String>,
    /// The ISO in each of its CD drives, by `ask.cds`' order: the image's id
    /// and namespace, as found when it was asked for (vm-images.md, G3).
    cds: Vec<(String, String)>,
    /// How many restarts were asked for. Its entry says so once it is written
    /// with every disk there, so a restart after an attach takes the new disk.
    restarts: u64,
    /// Its machine is an Arm one.
    #[serde(default)]
    arm: bool,
    /// Read-only shared image disks (app-runner.md), keyed by their position in
    /// `ask.disks`: `(image_id, namespace)`. Kept out of `vm.disks` so volume
    /// lifecycle operations only touch real volumes.
    #[serde(default)]
    image_disks: BTreeMap<u8, (String, String)>,
    /// Active inter-node live migration coordination state (`#337`).
    #[serde(default)]
    migration: Option<Migration>,
}

/// Active inter-node live migration coordination state (`#337`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Migration {
    /// Source machine running the VM before handover.
    from: String,
    /// Target machine receiving the live migration (`-incoming defer`).
    to: String,
    /// Monotonic start/fencing generation allocated for the handover.
    start: u64,
    /// Target machine's advertised mTLS migration listener `IP:PORT`, if known.
    #[serde(default)]
    target_addr: Option<String>,
    /// Highest observed claim epoch from source's migration coordination resource.
    #[serde(default)]
    from_epoch: u64,
    /// Highest observed claim epoch from target's migration coordination resource.
    #[serde(default)]
    to_epoch: u64,
}

impl Few for RareVm {
    const NONE: &'static Self = &Self {
        copy: None,
        refused: None,
        guest_off: false,
        stop: None,
        says: None,
        cds: Vec::new(),
        restarts: 0,
        arm: false,
        image_disks: BTreeMap::new(),
        migration: None,
    };
}

impl Vm {
    /// Its record. None once it is being deleted, or while it is a copy that
    /// isn't made.
    fn at(&self) -> Option<Whereabouts> {
        (self.phase == Phase::Live).then(|| Whereabouts {
            host: self.host.clone(),
            owner: self.owner.clone(),
            made: self.made,
            refused: self.rare.says.clone(),
            migrating_from: self.rare.migration.as_ref().map(|m| m.from.clone()),
        })
    }

    /// What it takes of its machine beside its volumes.
    fn need(&self) -> Need {
        let need = self.base();
        match self.of_try() {
            Some(_) => Need {
                pool_bytes: 0,
                ..need
            },
            None => need,
        }
    }

    /// [`VmAsk::base`] on the machine it is on.
    fn base(&self) -> Need {
        self.ask.base().plus(pick::more_on(self.rare.arm))
    }

    /// The length of its variable store.
    fn vars_bytes(&self) -> u64 {
        match self.rare.arm {
            true => Board::Virt.vars_bytes(),
            false => crate::VARS_BYTES,
        }
    }

    /// The id of the copy made for a try that it is of.
    fn of_try(&self) -> Option<&str> {
        let copy = self.rare.copy.as_ref()?;
        copy.trying.then_some(copy.id.as_str())
    }
}

/// A disk of a request, resolved against the volumes and images there are.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Resolved {
    New {
        name: String,
        id: String,
        bytes: u64,
        image: Option<(String, String)>,
        boxed: Option<Boxed>,
    },
    Existing(String),
    /// Read-only shared image disk (`Source::Image`), creating no volume.
    Image {
        id: String,
        namespace: String,
    },
}

impl Resolved {
    fn volume_name(&self) -> Option<&str> {
        match self {
            Self::New { name, .. } | Self::Existing(name) => Some(name.as_str()),
            Self::Image { .. } => None,
        }
    }
}

fn volume_names(disks: &[Resolved]) -> Vec<String> {
    disks
        .iter()
        .filter_map(|d| d.volume_name().map(str::to_owned))
        .collect()
}

fn image_disks_map(disks: &[Resolved]) -> BTreeMap<u8, (String, String)> {
    disks
        .iter()
        .enumerate()
        .filter_map(|(i, d)| match d {
            Resolved::Image { id, namespace } => {
                Some((u8::try_from(i).ok()?, (id.clone(), namespace.clone())))
            }
            Resolved::New { .. } | Resolved::Existing(_) => None,
        })
        .collect()
}

/// What a step causes, and the VMs and volumes it touches, each as it was
/// before. Only those are looked at once more at its end: a step that went
/// through everything would run out of felixd's fuel in a large cluster.
#[derive(Default)]
struct Step {
    out: Vec<Output>,
    vms: BTreeMap<String, Option<Vm>>,
    vols: BTreeMap<String, Option<Vol>>,
    /// The parts of copies that were written or taken back: the machine, the part
    /// as its list has it, and whether it is there now.
    parts: Vec<(String, String, bool)>,
    /// What each person had whose VMs or volumes it changes.
    used: BTreeMap<String, Used>,
}

/// Whose file a volume id is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Whose {
    /// The volume of this name.
    Volume(String),
    /// The variable store of this VM.
    Vars(String),
}

/// What a machine's drivers are told to have.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Lists {
    /// The VMs whose entry is written, by name.
    #[serde(deserialize_with = "crate::sorted::set")]
    vms: BTreeSet<String>,
    /// Its part of each copy that is being made, as its key has it.
    #[serde(deserialize_with = "crate::sorted::set")]
    copies: BTreeSet<String>,
    /// Its part of each active live migration (`<vm>.<host>`), as its key has it.
    #[serde(default, deserialize_with = "crate::sorted::set")]
    migrations: BTreeSet<String>,
    /// Every volume there, by id, until storage-local reports it gone.
    #[serde(deserialize_with = "crate::sorted::set")]
    volumes: BTreeSet<String>,
    /// Every volume on a storage box that it sees to, by id.
    #[serde(deserialize_with = "crate::sorted::set")]
    boxed: BTreeSet<String>,
}

/// The most volumes that are on no machine yet, or on a storage box. Those on a
/// machine are held back by its room, and these by nothing else: whoever may make them could make the
/// state too large to go on from.
pub const MAX_UNPLACED: u32 = 4096;

/// What is known of a network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Net {
    vlan: u16,
    /// The app's copy that it is of.
    copy: Option<String>,
    #[serde(default)]
    addr: Option<NetAddr>,
}

/// A network's prefix length, gateway and DNS servers, as ipam writes them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetAddr {
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

/// The controller. One for every VM, since a workload per VM would use up
/// what felixd plans for.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Placement {
    clocks: Clocks,
    machines: BTreeMap<String, Machine>,
    networks: BTreeMap<String, Net>,
    /// The library's images, by `namespace/name`.
    #[serde(deserialize_with = "crate::sorted::deserialize")]
    images: BTreeMap<String, Image>,
    #[serde(deserialize_with = "crate::sorted::deserialize")]
    vms: BTreeMap<String, Vm>,
    /// Every volume, by name.
    #[serde(deserialize_with = "crate::sorted::deserialize")]
    vols: BTreeMap<String, Vol>,
    /// Every copy made for a try, by its name, until all of it is gone or it was
    /// kept.
    copies: BTreeMap<String, Copy>,
    /// The next MAC's number.
    next_mac: u32,
    // What follows says no more than `vms` and `vols` do. It is kept beside
    // them so that no step has to read them all.
    /// What each machine has promised: every VM on it with its variable
    /// store, and every volume on it, attached or not.
    promised: BTreeMap<String, Promised>,
    /// How many volumes are on no machine yet, or on a storage box.
    unplaced: u32,
    /// Each file there is or will be, by its volume id.
    #[serde(deserialize_with = "crate::sorted::deserialize")]
    files: BTreeMap<String, Whose>,
    lists: BTreeMap<String, Lists>,
    /// What each person's VMs and volumes take.
    used: BTreeMap<String, Used>,
    quotas: Quotas,
    /// What volume-copies says of each volume of two copies, by its id.
    #[serde(deserialize_with = "crate::sorted::deserialize")]
    copied: BTreeMap<String, Copied>,
    /// The highest start given to any VM, by this or by vm-ha.
    starts: u64,
    /// The storage boxes on record, by name.
    boxes: BTreeMap<String, OnRecord>,
    /// The labels an operator set on each machine, over its image's: `true`
    /// when it carries one, `false` when it doesn't. Kept while the machine is
    /// quiet, and gone with it for good.
    // Never skipped: the snapshot is postcard.
    labels: BTreeMap<String, BTreeMap<String, bool>>,
}

/// The `desired` key of a volume, a VM and a machine's list.
pub fn volume_key(id: &str) -> String {
    format!("{VOLUME}{id}")
}

pub fn vm_key(name: &str) -> String {
    format!("{VM}{name}")
}

/// What the keys of VMs and of volumes start with, in `desired` and in the
/// drivers' events.
pub(crate) const VM: &str = "vm-qemu.vm.";
pub(crate) const VOLUME: &str = "storage-local.volume.";
/// Per-host live migration coordination key prefix: `vm-qemu.migrate.<vm>.<host>` (`#337`).
pub(crate) const MIGRATE_PART: &str = "vm-qemu.migrate.";

/// Desired/claim key for `host`'s side of live migration of `vm`.
pub fn migrate_key(vm: &str, host: &str) -> String {
    format!("{MIGRATE_PART}{vm}.{host}")
}

/// Host-list identifier for `host`'s side of live migration of `vm`.
fn migrate_listed(vm: &str, host: &str) -> String {
    format!("{vm}.{host}")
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

    /// Steps one event that a driver on its machine wrote ([`crate::read`]).
    /// Passed over if it says nothing the controller uses, is of something
    /// not placed on that machine, or was written under an older claim than an
    /// event already read from it for the same resource. A machine that is
    /// broken into says nothing of what runs on the others: who wrote the
    /// event was checked before ([`crate::controller`]).
    pub fn observed(&mut self, event: &crate::read::Event) -> Vec<Output> {
        let Some(epoch) = self.epoch_mut(&event.host, &event.resource) else {
            return Vec::new();
        };
        if event.epoch < *epoch {
            return Vec::new();
        }
        *epoch = event.epoch;
        match crate::read::input(event) {
            Some(input) => self.step(input),
            None => Vec::new(),
        }
    }

    /// Forgets the claim epochs of the resources of `plugin` on `host`, for
    /// another machine that has its name now.
    pub fn forget_epochs(&mut self, host: &str, plugin: &str) {
        for vm in self.vms.values_mut() {
            if vm.host == host {
                if VM.starts_with(plugin) {
                    vm.epoch = 0;
                } else if VOLUME.starts_with(plugin) {
                    vm.vars_file.epoch = 0;
                }
            }
            if VM.starts_with(plugin)
                && let Some(m) = vm.rare.migration.as_mut()
            {
                if m.from == host {
                    m.from_epoch = 0;
                }
                if m.to == host {
                    m.to_epoch = 0;
                }
            }
        }
        if VM.starts_with(plugin) {
            self.forget_parts(host);
        }
        for v in self.vols.values_mut() {
            let of = if v.rare.boxed.is_some() {
                BOXED
            } else {
                VOLUME
            };
            if of.starts_with(plugin) && v.host.as_deref() == Some(host) {
                v.file.epoch = 0;
            }
        }
    }

    /// The claim epoch kept of `resource`, a VM's or a volume's `desired` key,
    /// if it is placed on `host`.
    fn epoch_mut(&mut self, host: &str, resource: &str) -> Option<&mut u64> {
        if let Some(vm) = resource.strip_prefix(VM) {
            let vm = self.vms.get_mut(vm).filter(|vm| vm.host == host)?;
            return Some(&mut vm.epoch);
        }
        if let Some(part) = resource.strip_prefix(MIGRATE_PART) {
            let vm_name = id_of(host, part)?;
            let vm = self.vms.get_mut(vm_name)?;
            let m = vm.rare.migration.as_mut()?;
            if m.from == host {
                return Some(&mut m.from_epoch);
            }
            if m.to == host {
                return Some(&mut m.to_epoch);
            }
            return None;
        }
        if let Some(part) = resource.strip_prefix(COPY) {
            return self.part_epoch(host, part);
        }
        if let Some(id) = resource.strip_prefix(BOXED) {
            let name = self.boxed_on(host, id)?;
            return Some(&mut self.vols.get_mut(&name)?.file.epoch);
        }
        let file = self.file_mut(host, resource.strip_prefix(VOLUME)?)?;
        Some(&mut file.epoch)
    }

    /// The file `id`, if storage-local has it on `host`.
    fn file_mut(&mut self, host: &str, id: &str) -> Option<&mut File> {
        match self.files.get(id)? {
            Whose::Volume(name) => {
                let vol = self.vols.get_mut(name)?;
                (vol.tied().is_some_and(|h| h == host)).then_some(&mut vol.file)
            }
            Whose::Vars(vm) => {
                let vm = self.vms.get_mut(vm).filter(|vm| vm.host == host)?;
                Some(&mut vm.vars_file)
            }
        }
    }

    /// The VM `name`, to change it.
    fn vm_mut(&mut self, step: &mut Step, name: &str) -> Option<&mut Vm> {
        self.touch_vm(step, name);
        self.vms.get_mut(name)
    }

    fn touch_vm(&self, step: &mut Step, name: &str) {
        if !step.vms.contains_key(name) {
            step.vms
                .insert(name.to_owned(), self.vms.get(name).cloned());
        }
    }

    /// The volume `name`, to change it.
    fn vol_mut(&mut self, step: &mut Step, name: &str) -> Option<&mut Vol> {
        self.touch_vol(step, name);
        self.vols.get_mut(name)
    }

    fn touch_vol(&self, step: &mut Step, name: &str) {
        if !step.vols.contains_key(name) {
            step.vols
                .insert(name.to_owned(), self.vols.get(name).cloned());
        }
    }

    /// The next decision was made at `at_ms`, by the broker.
    pub fn decided(&mut self, at_ms: u64) {
        self.clocks.decided(at_ms);
    }

    /// A driver of `plugin` spoke at `at_ms`, by the broker. Gives the time on
    /// that plugin's clock.
    pub fn spoke(&mut self, plugin: &str, at_ms: u64) -> u64 {
        self.clocks.spoke(plugin, at_ms)
    }

    /// Steps one input.
    pub fn step(&mut self, input: Input) -> Vec<Output> {
        let mut step = Step::default();
        match input {
            Input::Decision {
                cause,
                by,
                of,
                name,
                action,
            } => {
                let answer = match action {
                    Err(e) => refused(cause, of, name, Refusal::Body(e), Vec::new()),
                    Ok(action) => self.decide(cause, by, of, name, action, &mut step),
                };
                step.out.push(Output::Answer(answer));
            }
            Input::Machine { host, facts } => {
                let had_box = self.box_hosts();
                match facts {
                    Some(f) => {
                        let image = f.labels.clone();
                        let was = self.machines.insert(host.clone(), f);
                        if was.is_none_or(|was| was.labels != image) {
                            let labels = Some(self.labels_of(&host, image));
                            step.out.push(Output::Labels { host, labels });
                        }
                        self.late(&mut step);
                    }
                    None => {
                        self.machines.remove(&host);
                    }
                }
                if self.box_hosts() != had_box {
                    self.tell_box_volumes(&mut step);
                }
            }
            Input::Lease { vm, nic, lease } => {
                let had = self.vms.get(&vm).map(|v| v.leases.get(&nic).copied());
                if let Some(had) = had
                    && had != lease
                    && let Some(v) = self.vm_mut(&mut step, &vm)
                {
                    match lease {
                        Some(l) => v.leases.insert(nic, l),
                        None => v.leases.remove(&nic),
                    };
                }
            }
            Input::Network {
                name,
                vlan,
                copy,
                addr,
            } => match vlan {
                Some(vlan) => {
                    let net = Net { vlan, copy, addr };
                    let of = net.copy.clone();
                    let was = self.networks.insert(name.clone(), net.clone());
                    if was.as_ref().map(|w| &w.addr) != Some(&net.addr) {
                        // Its cards' static addresses in cloud-init change.
                        let on: Vec<String> = self
                            .vms
                            .iter()
                            .filter(|(_, v)| v.ask.nics.iter().any(|n| n.network == name))
                            .map(|(vm, _)| vm.clone())
                            .collect();
                        for vm in on {
                            self.touch_vm(&mut step, &vm);
                        }
                    }
                    if was != Some(net) {
                        self.rewire(&name, &mut step);
                    }
                    if let Some(copy) = of {
                        self.advance(&copy, &mut step);
                    }
                }
                None => {
                    self.networks.remove(&name);
                    self.rewire(&name, &mut step);
                }
            },
            Input::Image { name, image } => match image {
                Some(image) => {
                    self.images.insert(name, image);
                }
                None => {
                    self.images.remove(&name);
                }
            },
            Input::Volume {
                host,
                id,
                length,
                owner,
                has,
                why,
            } => {
                let there = length.map(|l| (l, owner));
                self.reported(&mut step, &host, &id, there, has, why);
            }
            Input::Vm {
                host,
                name,
                here,
                why,
                guest_off,
            } => {
                if let Some(vm) = self.vm_mut(&mut step, &name)
                    && vm.host == host
                {
                    vm.rare.refused = why;
                    // As a stop asked of the machine: the entry follows what
                    // the guest did, and a start is a change again (F6).
                    if guest_off && !vm.rare.guest_off && vm.phase == Phase::Live {
                        vm.on = false;
                    }
                    vm.rare.guest_off = guest_off;
                    if let Phase::Deleting { gone, .. } = &mut vm.phase {
                        *gone = !here;
                    }
                }
            }
            Input::Boxed { host, id, said } => self.box_said(&mut step, &host, &id, said),
            Input::Copied { host, id, said } => self.copied(&mut step, &host, &id, said),
            Input::Ended { host, id } => self.ended(&mut step, &host, &id),
            Input::Copies { id, copies } => {
                match copies {
                    Some(c) => self.copied.insert(id.clone(), c),
                    None => self.copied.remove(&id),
                };
                // Its VM may be waiting for a copy on its machine.
                if let Some(Whose::Volume(volume)) = self.files.get(&id).cloned()
                    && let Some(vm) = self.vols.get(&volume).and_then(|v| v.attached.clone())
                {
                    self.touch_vm(&mut step, &vm);
                }
            }
            Input::Moved {
                vm,
                number,
                machine,
            } => self.moved(&mut step, &vm, number, machine),
            Input::Migrated {
                host,
                vm,
                start,
                said,
            } => self.migrated(&mut step, &host, &vm, start, said),
        }
        self.settle(&mut step);
        step.out
    }

    /// What storage-local says of a file. Of one that isn't on that machine
    /// it says nothing that counts.
    fn reported(
        &mut self,
        step: &mut Step,
        host: &str,
        id: &str,
        there: Option<(u64, Option<String>)>,
        has: Has,
        why: Option<String>,
    ) {
        // Whose turn it may be now: the VM that waits for it, or its delete.
        let deleting = match self.files.get(id) {
            Some(Whose::Volume(name)) => {
                self.touch_vol(step, name);
                let vol = self.vols.get(name);
                if let Some(vm) = vol.and_then(|v| v.attached.as_ref()) {
                    self.touch_vm(step, vm);
                }
                vol.is_some_and(|v| v.rare.deleting.is_some())
            }
            Some(Whose::Vars(vm)) => {
                self.touch_vm(step, vm);
                let asked = |vm: &Vm| {
                    matches!(
                        vm.phase,
                        Phase::Deleting {
                            doomed: Some(_),
                            ..
                        }
                    )
                };
                self.vms.get(vm).is_some_and(asked)
            }
            None => return,
        };
        if let Some(file) = self.file_mut(host, id) {
            file.gone = there.is_none() && deleting;
            file.there = there;
            file.has = has.into();
            file.refused = why;
        }
    }

    fn decide(
        &mut self,
        cause: Cause,
        by: String,
        of: Of,
        name: String,
        action: Action,
        step: &mut Step,
    ) -> Answer {
        let name_ok = match of {
            Of::Volume => body::volume_name_ok(&name),
            Of::Vm | Of::Copy | Of::Machine | Of::Storage => body::vm_name_ok(&name),
            Of::Quota => nl_quota::key_ok(&name),
        };
        if !name_ok {
            return refused(cause, of, name, Refusal::Name, Vec::new());
        }
        let deleting = self
            .vms
            .get(&name)
            .is_some_and(|vm| matches!(vm.phase, Phase::Deleting { .. }));
        let cloning = self
            .vms
            .get(&name)
            .is_some_and(|vm| vm.phase == Phase::Cloning);
        let outcome = match action {
            Action::Create(ask) => {
                if self.vms.contains_key(&name) {
                    return refused(cause, of, name, Refusal::Exists, Vec::new());
                }
                return self.create(cause, by, name, *ask, step);
            }
            Action::VolumeCreate(ask) => return self.volume_create(cause, by, name, ask, step),
            Action::VolumeGrow(gib) => self.volume_grow(&name, gib, step),
            Action::VolumeDelete => self.volume_delete(&cause, &name, step),
            Action::Snapshot(snap, live) => self.snapshot(&cause, &name, snap, live, step),
            Action::RollBack(snap) => self.roll_back(&cause, &name, &snap, step),
            Action::DeleteSnapshot(snap) => self.snapshot_delete(&cause, &name, &snap, step),
            Action::Copy(ask) => return self.copy(cause, by, name, &ask, step),
            Action::Keep => self.keep_copy(&name, step),
            Action::End => self.end_copy(&name, &by, step),
            Action::Forget => self.forget(&cause, &name, step),
            Action::StorageAdd(at, files) => {
                self.storage_add(&name, (by, cause.offset), (at, files), step)
            }
            Action::StorageRemove => self.storage_remove(&name, step),
            Action::Labels(asked) => self.set_labels(&name, asked, step),
            _ if !self.vms.contains_key(&name) => Err(Refusal::NoSuchVm),
            _ if deleting => Err(Refusal::Deleting),
            _ if cloning => Err(Refusal::NotReady(name.clone())),
            Action::Reconfigure(ask) => self.reconfigure(&cause, &name, *ask, step),
            Action::Start | Action::Stop(_) => {
                let stop = match action {
                    Action::Stop(ask) => Some(ask),
                    _ => None,
                };
                if let Some(vm) = self.vm_mut(step, &name) {
                    vm.on = stop.is_none();
                    vm.rare.stop = stop;
                    if stop.is_some() {
                        vm.rare.migration = None;
                    }
                }
                Ok(Outcome::Changed)
            }
            Action::Restart(ask) => {
                // One more than the entry the driver started it from: it is
                // stopped by the ask's way and started again, with what a
                // reconfigure changed since. A VM that is off is started.
                if let Some(vm) = self.vm_mut(step, &name) {
                    vm.on = true;
                    vm.rare.stop = Some(ask);
                    vm.rare.restarts = vm.rare.restarts.saturating_add(1);
                }
                Ok(Outcome::Changed)
            }
            Action::Migrate(ask) => return self.vm_migrate(cause, &name, ask, step),
            Action::VmSnapshot(snap, live) => self.vm_snapshot(&cause, &name, snap, live, step),
            Action::Delete(volumes) => {
                let needed = self.needed(&name).filter(|_| volumes == Volumes::Delete);
                match needed {
                    Some(copy) => Err(Refusal::NotReady(copy)),
                    None => {
                        self.take_off(&name, &cause, volumes, true, step);
                        Ok(Outcome::Deleting)
                    }
                }
            }
        };
        Answer {
            cause,
            of,
            name,
            outcome: outcome.unwrap_or_else(Outcome::Refused),
            passed: Vec::new(),
        }
    }

    /// The machine `host` is gone for good. It is quiet, so nothing of it is
    /// heard: its VMs and volumes are deleted here at once, without waiting for
    /// drivers that will never say so, and their names are free. Its VMs' own
    /// deletes and its volumes' end as they would have.
    fn forget(&mut self, cause: &Cause, host: &str, step: &mut Step) -> Result<Outcome, Refusal> {
        let on = |h: &str| h == host;
        let vms: Vec<String> = (self.vms.iter())
            .filter(|(_, v)| on(&v.host))
            .map(|(n, _)| n.clone())
            .collect();
        let vols: Vec<String> = (self.vols.iter())
            .filter(|(_, v)| v.tied().is_some_and(|h| on(h)))
            .map(|(n, _)| n.clone())
            .collect();
        match self.machines.get(host) {
            None if vms.is_empty() && vols.is_empty() => return Err(Refusal::NoMachine),
            Some(m) if !matches!(m.closed(&self.clocks), Some(Reason::Quiet { .. })) => {
                return Err(Refusal::NotQuiet);
            }
            _ => {}
        }
        let had_box = self.box_hosts();
        self.machines.remove(host);
        self.free_boxed(host, step);
        if self.box_hosts() != had_box {
            self.tell_box_volumes(step);
        }
        // Another machine that takes its name starts from its image's labels.
        self.labels.remove(host);
        step.out.push(Output::Labels {
            host: host.to_owned(),
            labels: None,
        });
        // Every volume there goes with the VM it is attached to, or by itself.
        let mut alone = Vec::new();
        for name in &vols {
            let Some(v) = self.vol_mut(step, name) else {
                continue;
            };
            v.file.gone = true;
            v.file.there = None;
            match v.attached.clone() {
                Some(vm) => v.made_for = Some(vm),
                None if v.rare.deleting.is_none() => alone.push((name.clone(), v.id.clone())),
                None => {}
            }
        }
        for name in &vms {
            let live = self
                .vms
                .get(name)
                .is_some_and(|v| !matches!(v.phase, Phase::Deleting { .. }));
            if live {
                self.take_off(name, cause, Volumes::Delete, false, step);
            }
            if let Some(vm) = self.vm_mut(step, name) {
                vm.vars_file.gone = true;
                vm.vars_file.there = None;
                // A disk that its delete was to keep is on the machine too.
                if let Phase::Deleting { gone, volumes, .. } = &mut vm.phase {
                    *gone = true;
                    *volumes = Volumes::Delete;
                }
            }
        }
        for (name, id) in &alone {
            self.touch_vol(step, name);
            self.give_up_snapshots(name, step);
            self.vols.remove(name);
            step.out.push(Output::Desired {
                key: volume_key(id),
                value: None,
            });
        }
        Ok(Outcome::Forgotten { vms, volumes: vols })
    }

    /// Takes the VM `name` off its machine. Its volumes go once nothing of it is
    /// left there.
    fn take_off(
        &mut self,
        name: &str,
        cause: &Cause,
        volumes: Volumes,
        asked: bool,
        step: &mut Step,
    ) {
        if let Some(vm) = self.vm_mut(step, name) {
            let written = vm.written.take().is_some();
            vm.rare.migration = None;
            vm.phase = Phase::Deleting {
                cause: cause.clone(),
                volumes,
                gone: !written,
                doomed: None,
                asked,
            };
            if written {
                step.out.push(Output::Desired {
                    key: vm_key(name),
                    value: None,
                });
            }
        }
        step.out.push(Output::Where {
            vm: name.to_owned(),
            at: None,
        });
    }

    /// Gives every card on the network `name` the VLAN that it has now, if it is
    /// there. ipam lets no network go that a card is on, but a VM may have been
    /// placed on it at that moment.
    fn rewire(&mut self, name: &str, step: &mut Step) {
        let net = self.networks.get(name).cloned();
        let mut changed = Vec::new();
        for (vm, v) in self.vms.iter().filter(|(_, v)| v.phase == Phase::Live) {
            let copy = v.rare.copy.as_ref().map(|c| &c.name);
            let on = net.as_ref().filter(|n| n.copy.as_ref() == copy);
            let on = on.map(|n| n.vlan);
            let cards = v.ask.nics.iter().zip(&v.nics);
            if cards
                .into_iter()
                .any(|(ask, (_, had))| ask.network == name && *had != on)
            {
                changed.push((vm.clone(), on));
            }
        }
        for (vm, on) in changed {
            if let Some(vm) = self.vm_mut(step, &vm) {
                for (ask, nic) in vm.ask.nics.iter().zip(&mut vm.nics) {
                    if ask.network == name {
                        nic.1 = on;
                    }
                }
            }
        }
    }

    /// The VLAN of each NIC asked for, or the network that has none. A copy's
    /// network takes that copy's VMs alone, and its VMs have the cable out on any
    /// other.
    fn vlans(&self, ask: &VmAsk, copy: Option<&str>) -> Result<Vec<Option<u16>>, Refusal> {
        ask.nics
            .iter()
            .map(|n| match (self.networks.get(&n.network), copy) {
                (Some(net), _) if net.copy.as_deref() == copy => Ok(Some(net.vlan)),
                (_, Some(_)) => Ok(None),
                (Some(_), None) => Err(Refusal::OfCopy(n.network.clone())),
                (None, None) => Err(Refusal::NoNetwork(n.network.clone())),
            })
            .collect()
    }

    /// `ask`'s disks for `owner`'s VM `vm`, against the volumes there are: each
    /// new one named and given an id from the decision at `offset`, each
    /// existing one free for this VM; and the machine the existing ones are
    /// on, if any is placed.
    fn resolve(
        &self,
        vm: &str,
        owner: &str,
        ask: &VmAsk,
        offset: u64,
    ) -> Result<(Vec<Resolved>, Option<String>), Refusal> {
        // A name the request uses itself is not free for a default.
        let mut taken: BTreeSet<String> = ask
            .disks
            .iter()
            .filter_map(|d| d.name.clone().or_else(|| d.volume.clone()))
            .collect();
        let mut host: Option<String> = None;
        let mut disks = Vec::new();
        for (i, d) in ask.disks.iter().enumerate() {
            if let Some(v) = &d.volume {
                let vol = self
                    .vols
                    .get(v)
                    .filter(|vol| vol.rare.deleting.is_none())
                    .ok_or_else(|| Refusal::NoVolume(v.clone()))?;
                if vol.by != owner {
                    return Err(Refusal::NotTheirs(v.clone()));
                }
                if let Some(other) = &vol.attached
                    && other != vm
                {
                    return Err(Refusal::Attached {
                        volume: v.clone(),
                        vm: other.clone(),
                    });
                }
                // A clone made for a try goes with its copy.
                let copy = self.vms.get(vm).and_then(Vm::of_try);
                if vol.rare.of_try.is_some() && vol.rare.of_try.as_deref() != copy {
                    return Err(Refusal::OfCopy(v.clone()));
                }
                if let Some(h) = vol.tied() {
                    match &host {
                        Some(a) if a != h => return Err(Refusal::Apart(a.clone(), h.clone())),
                        _ => host = Some(h.clone()),
                    }
                }
                disks.push(Resolved::Existing(v.clone()));
                continue;
            }
            if d.size_gib.is_none()
                && d.read_only
                && let Some(img_name) = &d.image
            {
                let img = self.image_named(img_name)?;
                if !img.ready {
                    return Err(Refusal::ImageNotReady(img_name.clone()));
                }
                if !img.disk {
                    return Err(Refusal::ImageNotDisk(img_name.clone()));
                }
                let ns = img_name.split_once('/').map_or("", |(ns, _)| ns);
                disks.push(Resolved::Image {
                    id: img.id.clone(),
                    namespace: ns.to_owned(),
                });
                continue;
            }
            let name = match &d.name {
                Some(n) if self.vols.contains_key(n) => {
                    return Err(Refusal::VolumeExists(n.clone()));
                }
                Some(n) => n.clone(),
                None => {
                    let free = (i..)
                        .map(|n| body::default_name(vm, n))
                        .find(|n| !taken.contains(n) && !self.vols.contains_key(n))
                        .unwrap_or_default();
                    taken.insert(free.clone());
                    free
                }
            };
            let bytes = body::gib(d.size_gib.unwrap_or(0));
            let on = d.storage.as_ref();
            let boxed = on.map(|on| self.on_box(on, d.image.is_some(), &disks));
            let boxed = boxed.transpose()?;
            disks.push(Resolved::New {
                name,
                id: format!("v{offset:x}-d{i}"),
                bytes,
                image: self.fill(d.image.as_deref(), bytes)?,
                boxed,
            });
        }
        Ok((disks, host))
    }

    /// The ISO in each CD drive that `ask` names: its id and namespace. One
    /// that isn't there, isn't uploaded or is a disk's is refused.
    fn isos(&self, ask: &VmAsk) -> Result<Vec<(String, String)>, Refusal> {
        ask.cds
            .iter()
            .map(|cd| {
                let i = self.image_named(&cd.image)?;
                if !i.ready {
                    return Err(Refusal::ImageNotReady(cd.image.clone()));
                }
                if i.disk {
                    return Err(Refusal::ImageNotIso(cd.image.clone()));
                }
                let ns = cd.image.split_once('/').map_or("", |(ns, _)| ns);
                Ok((i.id.clone(), ns.to_owned()))
            })
            .collect()
    }

    /// The image `namespace/name`, or `namespace/id`.
    fn image_named(&self, name: &str) -> Result<&Image, Refusal> {
        let by_id = || {
            let (ns, id) = name.split_once('/')?;
            let mut all = self.images.iter();
            let is = |(n, i): &(&String, &Image)| {
                i.id == id && n.split_once('/').is_some_and(|(of, _)| of == ns)
            };
            all.find(is).map(|(_, i)| i)
        };
        let found = self.images.get(name).or_else(by_id);
        found.ok_or_else(|| Refusal::NoImage(name.to_owned()))
    }

    /// The image that is to fill a volume of `bytes`, with its id. It is named by
    /// `namespace/name`, or by `namespace/id`.
    fn fill(&self, image: Option<&str>, bytes: u64) -> Result<Option<(String, String)>, Refusal> {
        let Some(name) = image else { return Ok(None) };
        let i = self.image_named(name)?;
        if !i.ready {
            return Err(Refusal::ImageNotReady(name.to_owned()));
        }
        if !i.disk {
            return Err(Refusal::ImageNotDisk(name.to_owned()));
        }
        if i.length > bytes {
            return Err(Refusal::ImageLarger {
                image: name.to_owned(),
                length: i.length,
            });
        }
        Ok(Some((name.to_owned(), i.id.clone())))
    }

    /// What `disks` add to a machine: the new volumes, and those not placed
    /// yet, which go with the VM.
    fn added(&self, disks: &[Resolved]) -> Need {
        disks
            .iter()
            .filter_map(|d| match d {
                Resolved::New { bytes, boxed, .. } => boxed.is_none().then_some(*bytes),
                Resolved::Existing(n) => {
                    let volume = self.vols.get(n);
                    let volume = volume.filter(|v| v.unplaced() && v.rare.boxed.is_none())?;
                    Some(volume.bytes)
                }
                Resolved::Image { .. } => None,
            })
            .map(Need::volume)
            .fold(Need::default(), Need::plus)
    }

    /// Whether `host` may be off or is about to stop, so that nothing new goes
    /// there. What is there already can still be changed: that is done once it is
    /// back.
    fn is_closed(&self, host: &str) -> bool {
        self.machines
            .get(host)
            .is_some_and(|m| m.closed(&self.clocks).is_some())
    }

    /// The machine for a new VM of `owner`'s that needs `need`: the one its
    /// volumes are on (`fixed`), the one it names, or the best of the others,
    /// none of which may run another VM of its `spread`. A disk of two copies
    /// leaves only the machines that have one.
    #[allow(clippy::type_complexity)]
    fn place(
        &self,
        fixed: Option<String>,
        need: Need,
        owner: &str,
        ask: &VmAsk,
        disks: &[Resolved],
    ) -> Result<(String, Vec<(String, Reason)>), (Refusal, Vec<(String, Reason)>)> {
        let none = |r: Refusal| (r, Vec::new());
        let allowed = self.with_copies(disks).map_err(none)?;
        let (boxed, pc) = (self.any_boxed(disks), ask.needs_pc());
        let reaches = |h: &str| {
            if pc && self.is_arm(h) {
                return Err(Reason::NoPc);
            }
            if boxed { self.runs_boxes(h) } else { Ok(()) }
        };
        let need = |m: &Machine| need.plus(pick::more_on(m.arm));
        let spread = self.spread_on(owner, ask.spread.as_deref(), None);
        let spread_reason = || Reason::Spread(ask.spread.clone().unwrap_or_default());
        let named = match (fixed, &ask.machine) {
            (Some(host), Some(named)) if host != *named => {
                return Err(none(Refusal::NotNamed(host, named.clone())));
            }
            (Some(host), _) if self.is_closed(&host) => {
                return Err(none(Refusal::MachineDown(host)));
            }
            (None, Some(named)) if !self.machines.contains_key(named) || self.is_closed(named) => {
                return Err(none(Refusal::NamedDown(named.clone())));
            }
            (Some(host), _) => Some(host),
            (None, named) => named.clone(),
        };
        if let Some(host) = named {
            if allowed.as_ref().is_some_and(|a| !a.contains(&host)) {
                return Err(none(Refusal::NotWithCopies(self.lacking(disks, &host))));
            }
            let fits = reaches(&host).map_err(|why| Refusal::NoRoomOn(host.clone(), why));
            let here = self.machines.get(&host).map(need).unwrap_or_default();
            let fits = fits.and_then(|()| self.fits_on(&host, Need::default(), here, &ask.on));
            let fits = fits.and_then(|()| match spread.contains(&host) {
                true => Err(Refusal::NoRoomOn(host.clone(), spread_reason())),
                false => Ok(()),
            });
            return match fits {
                Ok(()) => Ok((host, Vec::new())),
                Err(Refusal::NoRoomOn(h, r)) if ask.machine.is_some() => {
                    Err(none(Refusal::NoRoomOnNamed(h, r)))
                }
                Err(r) => Err(none(r)),
            };
        }
        let may = |h: &String| allowed.as_ref().is_none_or(|a| a.contains(h));
        let (host, mut passed) = if spread.is_empty() && allowed.is_none() && !boxed && !pc {
            self.choose(&self.machines, need, &ask.on)
        } else {
            let others: BTreeMap<String, Machine> = (self.machines.iter())
                .filter(|(h, _)| may(h) && !spread.contains(*h) && reaches(h).is_ok())
                .map(|(h, m)| (h.clone(), m.clone()))
                .collect();
            self.choose(&others, need, &ask.on)
        };
        // Listed by name, as `choose` lists the rest.
        for h in (self.machines.keys()).filter(|h| may(h) && spread.contains(*h)) {
            passed.push((h.clone(), spread_reason()));
        }
        for h in (self.machines.keys()).filter(|h| may(h) && !spread.contains(*h)) {
            if let Err(why) = reaches(h) {
                passed.push((h.clone(), why));
            }
        }
        passed.sort_by(|a, b| a.0.cmp(&b.0));
        match host {
            Some(host) => Ok((host, passed)),
            None => Err((Refusal::NoRoom, passed)),
        }
    }

    /// Whether `host` is an Arm machine.
    fn is_arm(&self, host: &str) -> bool {
        self.machines.get(host).is_some_and(|m| m.arm)
    }

    /// The machines that run a VM of `owner`'s with this `spread`, besides
    /// `except`. A copy's VMs don't count: they run beside their originals.
    fn spread_on(
        &self,
        owner: &str,
        spread: Option<&str>,
        except: Option<&str>,
    ) -> BTreeSet<String> {
        let Some(spread) = spread else {
            return BTreeSet::new();
        };
        (self.vms.iter())
            .filter(|(name, vm)| {
                Some(name.as_str()) != except
                    && vm.owner == owner
                    && vm.rare.copy.is_none()
                    && !matches!(vm.phase, Phase::Deleting { .. })
                    && vm.ask.spread.as_deref() == Some(spread)
            })
            .map(|(_, vm)| vm.host.clone())
            .collect()
    }

    fn choose(
        &self,
        machines: &BTreeMap<String, Machine>,
        need: impl Fn(&Machine) -> Need,
        labels: &BTreeSet<String>,
    ) -> (Option<String>, Vec<(String, pick::Reason)>) {
        if machines.keys().any(|h| self.labels.contains_key(h)) {
            let labelled: BTreeMap<String, Machine> = (machines.iter())
                .map(|(h, m)| (h.clone(), self.labelled(h, m).into_owned()))
                .collect();
            return pick::choose(&labelled, &self.promised, need, labels, &self.clocks);
        }
        pick::choose(machines, &self.promised, need, labels, &self.clocks)
    }

    /// The machine `host` as VMs and volumes are placed on it: with the
    /// labels an operator set over its image's.
    fn labelled<'a>(&self, host: &str, machine: &'a Machine) -> Cow<'a, Machine> {
        match self.labels.get(host) {
            None => Cow::Borrowed(machine),
            Some(set) => {
                let mut labelled = machine.clone();
                labelled.labels = overlay(&machine.labels, Some(set));
                Cow::Owned(labelled)
            }
        }
    }

    /// The labels of `host`, whose image gives it `image`.
    fn labels_of(&self, host: &str, image: BTreeSet<String>) -> MachineLabels {
        MachineLabels {
            image,
            set: self.labels.get(host).cloned().unwrap_or_default(),
        }
    }

    /// Sets labels on the machine `host` over its image's: each `Some` one
    /// as it says, each `None` one back to the image's word. What is placed
    /// there already stays; the labels count for what is placed from now on.
    fn set_labels(
        &mut self,
        host: &str,
        asked: BTreeMap<String, Option<bool>>,
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        let image = (self.machines.get(host))
            .map(|m| m.labels.clone())
            .ok_or(Refusal::NoMachine)?;
        let mut set = self.labels.get(host).cloned().unwrap_or_default();
        for (label, carries) in asked {
            match carries {
                Some(carries) => set.insert(label, carries),
                None => set.remove(&label),
            };
        }
        if set.len() > body::MAX_MACHINE_LABELS {
            return Err(Refusal::TooManyLabels);
        }
        if set.is_empty() {
            self.labels.remove(host);
        } else {
            self.labels.insert(host.to_owned(), set);
        }
        let labels = self.labels_of(host, image);
        let placed = labels.placed();
        step.out.push(Output::Labels {
            host: host.to_owned(),
            labels: Some(labels),
        });
        Ok(Outcome::Labelled { labels: placed })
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
            .promised
            .get(host)
            .map(|p| p.need.minus(freed))
            .unwrap_or_default();
        match pick::passed(&self.labelled(host, machine), promised, need, labels) {
            Some(reason) => Err(Refusal::NoRoomOn(host.to_owned(), reason)),
            None => Ok(()),
        }
    }

    fn mac_in_use(&self, candidate: [u8; 6], except: Option<&str>) -> bool {
        self.vms
            .iter()
            .filter(|(k, vm)| except != Some(k.as_str()) && vm.of_try().is_none())
            .any(|(_, vm)| vm.nics.iter().any(|(m, _)| *m == candidate))
    }

    fn check_macs(&self, ask: &VmAsk, except: Option<&str>) -> Result<(), Refusal> {
        for nic in &ask.nics {
            if let Some(text) = &nic.mac
                && let Some(parsed) = body::parse_mac(text)
                && self.mac_in_use(parsed, except)
            {
                return Err(Refusal::MacUsed(text.clone()));
            }
        }
        Ok(())
    }

    fn create(
        &mut self,
        cause: Cause,
        by: String,
        name: String,
        ask: VmAsk,
        step: &mut Step,
    ) -> Answer {
        let checked = self
            .check_macs(&ask, None)
            .and_then(|()| self.vlans(&ask, None))
            .and_then(|vlans| Ok((vlans, self.resolve(&name, &by, &ask, cause.offset)?)));
        let (vlans, (disks, fixed), cds) =
            match checked.and_then(|(v, d)| Ok((v, d, self.isos(&ask)?))) {
                Ok(c) => c,
                Err(r) => return refused(cause, Of::Vm, name, r, Vec::new()),
            };
        let used = quota::vm(&ask).plus(&quota::made(&disks));
        if let Err(r) = self.within(&by, &Used::default(), &used) {
            return refused(cause, Of::Vm, name, r, Vec::new());
        }
        let need = ask.base().plus(self.added(&disks));
        let (host, passed) = match self.place(fixed, need, &by, &ask, &disks) {
            Ok(placed) => placed,
            Err((r, passed)) => return refused(cause, Of::Vm, name, r, passed),
        };
        let mut vm = Vm {
            host: host.clone(),
            owner: by,
            made: cause.offset,
            on: ask.start,
            epoch: 0,
            vars_file: File::default(),
            disks: volume_names(&disks),
            vars: format!("v{:x}-vars", cause.offset),
            vars_written: false,
            nics: Vec::new(),
            phase: Phase::Live,
            written: None,
            leases: BTreeMap::new(),
            rare: RareVm {
                cds,
                arm: self.is_arm(&host),
                image_disks: image_disks_map(&disks),
                ..RareVm::default()
            }
            .into(),
            start: 0,
            ask,
        };
        vm.start = self.next_start();
        let next_mac = self.cards(&mut vm, &[], &vlans);
        if let Err(e) = self.spec_with(&name, &vm, &disks) {
            return refused(cause, Of::Vm, name, Refusal::Spec(e), passed);
        }
        self.next_mac = next_mac;
        self.attach(step, &name, (&vm.owner, vm.made), &host, disks);
        step.out.push(nics_out(&name, &vm));
        step.out.push(Output::Where {
            vm: name.clone(),
            at: vm.at(),
        });
        self.touch_vm(step, &name);
        self.vms.insert(name.clone(), vm);
        Answer {
            cause,
            of: Of::Vm,
            name,
            outcome: Outcome::Placed { host },
            passed,
        }
    }

    /// Makes `disks` the VM `vm`'s on `host`: new volumes made for it, its
    /// owner's and by the decision that `made` them, existing ones placed there
    /// and attached to it. One attached to a VM it was not made for loses the
    /// mark.
    fn attach(
        &mut self,
        step: &mut Step,
        vm: &str,
        (owner, made): (&str, u64),
        host: &str,
        disks: Vec<Resolved>,
    ) {
        for d in disks {
            match d {
                Resolved::New {
                    name,
                    id,
                    bytes,
                    image,
                    boxed,
                } => {
                    self.touch_vol(step, &name);
                    self.vols.insert(
                        name,
                        Vol {
                            id,
                            by: owner.to_owned(),
                            made,
                            bytes,
                            image,
                            host: boxed.is_none().then(|| host.to_owned()),
                            made_for: Some(vm.to_owned()),
                            attached: Some(vm.to_owned()),
                            owner: Some(vm.to_owned()),
                            written: None,
                            file: File::default(),
                            rare: RareVol {
                                boxed,
                                ..RareVol::default()
                            }
                            .into(),
                        },
                    );
                }
                Resolved::Existing(name) => {
                    if let Some(v) = self.vol_mut(step, &name) {
                        if v.rare.two.is_none() && v.rare.boxed.is_none() {
                            v.host.get_or_insert_with(|| host.to_owned());
                        }
                        if v.made_for.as_deref() != Some(vm) {
                            v.made_for = None;
                        }
                        v.attached = Some(vm.to_owned());
                        v.owner = Some(vm.to_owned());
                    }
                }
                Resolved::Image { .. } => {}
            }
        }
    }

    /// Gives `vm` a card for each that it asks for, on `vlans`. It had those of
    /// `had`, as they were asked for. A card is the same if it is on the same
    /// network, whatever its place, so one that is taken away leaves the others
    /// their MAC and with it their addresses. If there are as many as before, one
    /// that is on another network now is the one that had its place. Cards that
    /// explicitly ask for a `mac` (imported VMs, vm-import.md) keep that MAC.
    /// Gives the number of the next MAC.
    fn cards(&self, vm: &mut Vm, had: &[NicAsk], vlans: &[Option<u16>]) -> u32 {
        let mut old: Vec<Option<(&NicAsk, [u8; 6])>> = had
            .iter()
            .zip(&vm.nics)
            .map(|(ask, nic)| Some((ask, nic.0)))
            .collect();
        let mut macs: Vec<Option<[u8; 6]>> = vec![None; vlans.len()];
        for (ask, slot) in vm.ask.nics.iter().zip(&mut macs) {
            if let Some(explicit) = ask.mac.as_deref().and_then(body::parse_mac) {
                *slot = Some(explicit);
                if let Some(o) = old
                    .iter_mut()
                    .find(|o| o.is_some_and(|(_, m)| m == explicit))
                {
                    let _ = o.take();
                }
            }
        }
        let same: [fn(&NicAsk, &NicAsk) -> bool; 2] =
            [|was, now| was == now, |was, now| was.network == now.network];
        for same in same {
            for (ask, mac) in vm.ask.nics.iter().zip(&mut macs) {
                let is = |o: &&mut Option<(&NicAsk, _)>| o.is_some_and(|(was, _)| same(was, ask));
                if mac.is_none()
                    && let Some(o) = old.iter_mut().find(is)
                {
                    *mac = o.take().map(|(_, mac)| mac);
                }
            }
        }
        if had.len() == vlans.len() {
            for (mac, old) in macs.iter_mut().zip(&mut old) {
                *mac = mac.or_else(|| old.take().map(|(_, mac)| mac));
            }
        }
        let mut taken: BTreeSet<[u8; 6]> = macs.iter().flatten().copied().collect();
        let mut n = self.next_mac;
        let mut given = || loop {
            let new = mac(n);
            n = n.wrapping_add(1);
            if !self.mac_in_use(new, None) && taken.insert(new) {
                return new;
            }
        };
        let macs: Vec<[u8; 6]> = macs
            .into_iter()
            .map(|mac| mac.unwrap_or_else(&mut given))
            .collect();
        vm.nics = macs.into_iter().zip(vlans.iter().copied()).collect();
        n
    }

    /// A reconfigure: the whole description again. A disk it no longer
    /// names is detached, never deleted; one it names is attached; a new
    /// one is made for it. It stays on its machine.
    fn reconfigure(
        &mut self,
        cause: &Cause,
        name: &str,
        ask: VmAsk,
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        let vm = self.vms.get(name).ok_or(Refusal::NoSuchVm)?;
        self.check_macs(&ask, Some(name))?;
        let vlans = self.vlans(&ask, vm.rare.copy.as_ref().map(|c| c.name.as_str()))?;
        let (disks, fixed) = self.resolve(name, &vm.owner, &ask, cause.offset)?;
        let cds = self.isos(&ask)?;
        if let Some(h) = fixed
            && h != vm.host
        {
            return Err(Refusal::Apart(vm.host.clone(), h));
        }
        if let Some(allowed) = self.with_copies(&disks)?
            && !allowed.contains(&vm.host)
        {
            return Err(Refusal::NotWithCopies(self.lacking(&disks, &vm.host)));
        }
        // Nothing moves a VM: what it names is where it runs.
        if ask.machine.as_ref().is_some_and(|m| *m != vm.host) {
            return Err(Refusal::Moves(vm.host.clone()));
        }
        if let Some(s) = &ask.spread
            && (self.spread_on(&vm.owner, Some(s), Some(name))).contains(&vm.host)
        {
            return Err(Refusal::NoRoomHere(Reason::Spread(s.clone())));
        }
        let used = quota::vm(&ask).plus(&quota::made(&disks));
        self.within(&vm.owner, &vm.used(), &used)?;
        let base = Vm {
            ask: ask.clone(),
            ..vm.clone()
        };
        if self.any_boxed(&disks) {
            self.runs_boxes(&vm.host).map_err(Refusal::NoRoomHere)?;
        }
        if vm.rare.arm && ask.needs_pc() {
            return Err(Refusal::NoRoomHere(Reason::NoPc));
        }
        let need = base.need().plus(self.added(&disks));
        // Its own share counted once: what it has now comes off.
        if let Err(r) = self.fits_on(&vm.host, vm.need(), need, &ask.on) {
            return Err(match r {
                Refusal::NoRoomOn(_, reason) => Refusal::NoRoomHere(reason),
                other => other,
            });
        }
        let mut next = vm.clone();
        let had: BTreeSet<String> = vm.disks.iter().cloned().collect();
        next.ask = ask;
        next.rare.cds = cds;
        next.rare.image_disks = image_disks_map(&disks);
        next.disks = volume_names(&disks);
        let detached: Vec<String> = vm
            .disks
            .iter()
            .filter(|d| !next.disks.contains(d))
            .cloned()
            .collect();
        let of_try = |d: &&String| self.vols.get(*d).is_some_and(|v| v.rare.of_try.is_some());
        if detached.iter().any(|d| of_try(&d)) {
            return Err(Refusal::NotOffered("a copy without one of its disks"));
        }
        let next_mac = self.cards(&mut next, &vm.ask.nics, &vlans);
        self.spec_with(name, &next, &disks).map_err(Refusal::Spec)?;
        self.next_mac = next_mac;
        if next.nics != vm.nics || next.ask.nics != vm.ask.nics {
            step.out.push(nics_out(name, &next));
        }
        for gone in detached {
            if let Some(v) = self.vol_mut(step, &gone) {
                v.attached = None;
                v.made_for = None;
            }
        }
        // A disk of two copies that is new to it is opened for a new start,
        // since the volume's own newest may be another VM's.
        let new_two = self
            .two_of(next.disks.iter())
            .into_iter()
            .any(|d| !had.contains(d));
        if new_two {
            next.start = self.next_start();
        }
        self.attach(step, name, (&next.owner, cause.offset), &next.host, disks);
        self.touch_vm(step, name);
        self.vms.insert(name.to_owned(), next);
        Ok(Outcome::Changed)
    }

    fn volume_create(
        &mut self,
        cause: Cause,
        by: String,
        name: String,
        ask: VolumeAsk,
        step: &mut Step,
    ) -> Answer {
        if self.vols.contains_key(&name) {
            return refused(
                cause,
                Of::Volume,
                name.clone(),
                Refusal::VolumeExists(name),
                Vec::new(),
            );
        }
        if ask.copies > 1 {
            return self.two_copies(cause, by, name, ask, step);
        }
        let bytes = body::gib(ask.size_gib);
        if let Some(from) = &ask.from {
            let made = self.create_from(&cause, by, &name, from, bytes, ask.on.as_ref(), step);
            return Answer {
                cause,
                of: Of::Volume,
                name,
                outcome: made.unwrap_or_else(Outcome::Refused),
                passed: Vec::new(),
            };
        }
        let on = ask.storage.as_ref();
        let boxed = on.map(|on| self.on_box(on, ask.image.is_some(), &[]));
        let boxed = match boxed.transpose() {
            Ok(boxed) => boxed,
            Err(why) => return refused(cause, Of::Volume, name, why, Vec::new()),
        };
        let image = match self.fill(ask.image.as_deref(), bytes) {
            Ok(image) => image,
            Err(why) => return refused(cause, Of::Volume, name, why, Vec::new()),
        };
        if let Err(why) = self.within(&by, &Used::default(), &quota::volume(bytes)) {
            return refused(cause, Of::Volume, name, why, Vec::new());
        }
        // A restore is placed now, where the person says or where there is
        // room, and its file is made at once: the disk is written into it
        // before any VM has it (vm-backup.md, "Restore").
        let on_now = ask
            .backup
            .as_ref()
            .map(|_| ask.on.clone().unwrap_or_default());
        let on = ask.on.as_ref().or(on_now.as_ref());
        // Placed now only when the person says where. Its file is made with
        // the first VM that uses it, since a file always has a VM.
        let (host, passed) = match on {
            None if self.unplaced >= MAX_UNPLACED => {
                return refused(cause, Of::Volume, name, Refusal::Unplaced, Vec::new());
            }
            None => (None, Vec::new()),
            Some(on) => {
                let need = Need::volume(bytes);
                let machines: BTreeMap<String, Machine> = self
                    .machines
                    .iter()
                    .filter(|(h, _)| on.machine.as_ref().is_none_or(|m| m == *h))
                    .map(|(h, m)| (h.clone(), m.clone()))
                    .collect();
                match self.choose(&machines, |_| need, &on.labels) {
                    (Some(host), passed) => (Some(host), passed),
                    (None, passed) => {
                        return refused(cause, Of::Volume, name, Refusal::NoRoom, passed);
                    }
                }
            }
        };
        self.touch_vol(step, &name);
        self.vols.insert(
            name.clone(),
            Vol {
                id: format!("v{:x}", cause.offset),
                by,
                made: cause.offset,
                bytes,
                image,
                host: host.clone(),
                made_for: None,
                attached: None,
                owner: None,
                written: None,
                file: File::default(),
                rare: RareVol {
                    past: Past {
                        backup: ask.backup,
                        ..Past::default()
                    },
                    boxed,
                    ..RareVol::default()
                }
                .into(),
            },
        );
        Answer {
            cause,
            of: Of::Volume,
            name,
            outcome: Outcome::Made { host },
            passed,
        }
    }

    /// A volume of two copies (0022): volume-copies chooses its machines, by
    /// the labels of `on`, and nothing of it is promised here.
    fn two_copies(
        &mut self,
        cause: Cause,
        by: String,
        name: String,
        ask: VolumeAsk,
        step: &mut Step,
    ) -> Answer {
        let not = |what| {
            refused(
                cause.clone(),
                Of::Volume,
                name.clone(),
                Refusal::NotOffered(what),
                Vec::new(),
            )
        };
        if ask.from.is_some() || ask.image.is_some() || ask.backup.is_some() {
            return not("a volume of two copies from an image, a snapshot or a backup");
        }
        if ask.on.as_ref().is_some_and(|on| on.machine.is_some()) {
            return not("a volume of two copies on a machine chosen for it");
        }
        let bytes = body::gib(ask.size_gib);
        let used = quota::volume(bytes).plus(&quota::room(bytes));
        if let Err(why) = self.within(&by, &Used::default(), &used) {
            return refused(cause, Of::Volume, name, why, Vec::new());
        }
        let labels = ask.on.map(|on| on.labels).unwrap_or_default();
        self.touch_vol(step, &name);
        self.vols.insert(
            name.clone(),
            Vol {
                id: format!("v{:x}", cause.offset),
                by,
                made: cause.offset,
                bytes,
                image: None,
                host: None,
                made_for: None,
                attached: None,
                owner: None,
                written: None,
                file: File::default(),
                rare: RareVol {
                    two: Some(labels),
                    ..RareVol::default()
                }
                .into(),
            },
        );
        Answer {
            cause,
            of: Of::Volume,
            name,
            outcome: Outcome::Made { host: None },
            passed: Vec::new(),
        }
    }

    /// The machines a VM with these disks may run on, for their volumes of two
    /// copies: those with a copy of each. None if it has none of them.
    fn with_copies(&self, disks: &[Resolved]) -> Result<Option<BTreeSet<String>>, Refusal> {
        let mut allowed: Option<BTreeSet<String>> = None;
        for d in disks {
            let Resolved::Existing(name) = d else {
                continue;
            };
            let Some(v) = self.vols.get(name).filter(|v| v.rare.two.is_some()) else {
                continue;
            };
            let here = self
                .copied
                .get(&v.id)
                .map(Copied::machines)
                .filter(|m| !m.is_empty())
                .ok_or_else(|| Refusal::NotReady(name.clone()))?;
            let next: BTreeSet<String> = match &allowed {
                None => here.clone(),
                Some(a) => a.intersection(here).cloned().collect(),
            };
            if next.is_empty() {
                return Err(Refusal::NotWithCopies(name.clone()));
            }
            allowed = Some(next);
        }
        Ok(allowed)
    }

    /// The first of `disks` of two copies with no copy on `host`.
    fn lacking(&self, disks: &[Resolved], host: &str) -> String {
        let names = disks.iter().filter_map(|d| match d {
            Resolved::Existing(n) => Some(n),
            Resolved::New { .. } | Resolved::Image { .. } => None,
        });
        let lacks = |name: &&String| {
            let id = self.vols.get(*name).map(|v| v.id.as_str());
            let copied = id.and_then(|id| self.copied.get(id));
            !copied.is_some_and(|c| c.machines().contains(host))
        };
        let first = self.two_of(names).into_iter().find(lacks);
        first.cloned().unwrap_or_default()
    }

    /// The disks of two copies among `disks`, by name.
    fn two_of<'a>(&self, disks: impl Iterator<Item = &'a String>) -> Vec<&'a String> {
        disks
            .filter(|d| self.vols.get(*d).is_some_and(|v| v.rare.two.is_some()))
            .collect()
    }

    /// A start higher than any given before.
    fn next_start(&mut self) -> u64 {
        self.starts = self.starts.saturating_add(1);
        self.starts
    }

    /// vm-ha started `name` on `machine` under the start `number`, since its
    /// machine was lost. Only a VM whose every disk is fenced (two copies or
    /// on a storage box) moves, and only to a start newer than its own: one
    /// older is of a time before a placement vm-ha had not seen.
    fn moved(&mut self, step: &mut Step, name: &str, number: u64, machine: String) {
        let Some(vm) = self.vms.get(name).filter(|vm| vm.phase == Phase::Live) else {
            return;
        };
        let all_ha = vm.disks.iter().all(|d| {
            self.vols
                .get(d)
                .is_some_and(|v| v.rare.two.is_some() || v.rare.boxed.is_some())
        });
        let boxed_disks: Vec<String> = vm
            .disks
            .iter()
            .filter(|d| self.vols.get(*d).is_some_and(|v| v.rare.boxed.is_some()))
            .cloned()
            .collect();
        if number <= vm.start
            || !all_ha
            || vm.rare.copy.is_some()
            || (!boxed_disks.is_empty() && self.runs_boxes(&machine).is_err())
        {
            return;
        }
        self.starts = self.starts.max(number);
        let arm = self.is_arm(&machine);
        let Some(vm) = self.vm_mut(step, name) else {
            return;
        };
        let moved_host = vm.host != machine;
        if moved_host {
            // Its firmware settings were a file on the lost machine: a new one
            // is made on this one, and the VM is told to start once it is
            // there.
            vm.host = machine.clone();
            vm.rare.arm = arm;
            vm.vars_written = false;
            vm.vars_file = File::default();
            vm.written = None;
            vm.epoch = 0;
            vm.rare.refused = None;
            vm.rare.migration = None;
        }
        vm.start = number;
        let at = vm.at();
        step.out.push(Output::Where {
            vm: name.to_owned(),
            at,
        });
        if !boxed_disks.is_empty() {
            self.move_boxed_to(step, name, &boxed_disks, &machine);
        }
    }

    /// Planned migration (`ninelives:vm/migrate@1`) of a live VM to another
    /// eligible machine (explicit `ask.to` or automatically chosen peer).
    ///
    /// A VM can migrate only when every disk is shared/replicated (`storage-replicated`
    /// or `storage-box`), it is not pinned to a machine, and it is not part of a
    /// try-copy. Target selection enforces matching CPU architecture, required
    /// labels, live room, disk copy / storage-box reachability, and prefers
    /// keeping `spread` apart and choosing the peer with the most free memory.
    fn vm_migrate(&mut self, cause: Cause, name: &str, ask: MigrateAsk, step: &mut Step) -> Answer {
        let Some(vm) = self.vms.get(name).cloned() else {
            return refused(
                cause,
                Of::Vm,
                name.to_owned(),
                Refusal::NoSuchVm,
                Vec::new(),
            );
        };
        if let Err(why) = self.can_migrate_vm(&vm) {
            return refused(cause, Of::Vm, name.to_owned(), why, Vec::new());
        }
        let from = vm.host.clone();
        if ask.to.as_deref() == Some(from.as_str()) {
            return refused(
                cause,
                Of::Vm,
                name.to_owned(),
                Refusal::NotOffered("migrating a VM to the machine it already runs on"),
                Vec::new(),
            );
        }

        let need = vm.need();
        let spread_hosts = self.spread_on(&vm.owner, vm.ask.spread.as_deref(), Some(name));
        let has_boxed = vm
            .disks
            .iter()
            .any(|d| self.vols.get(d).is_some_and(|v| v.rare.boxed.is_some()));
        let two_ids: Vec<String> = vm
            .disks
            .iter()
            .filter_map(|d| self.vols.get(d).filter(|v| v.rare.two.is_some()))
            .map(|v| v.id.clone())
            .collect();

        let evaluate = |host: &str| -> Result<(bool, u64, u32), Reason> {
            let Some(m) = self.machines.get(host) else {
                return Err(Reason::Quiet { seconds: 0 });
            };
            if let Some(closed) = m.closed(&self.clocks) {
                return Err(closed);
            }
            if m.arm != vm.rare.arm {
                return Err(if vm.rare.arm {
                    Reason::NoLabel("aarch64".to_owned())
                } else {
                    Reason::NoPc
                });
            }
            if has_boxed {
                self.runs_boxes(host)?;
            }
            for id in &two_ids {
                let has_copy = self.copied.get(id).is_some_and(|c| c.hosts.contains(host));
                if !has_copy {
                    return Err(Reason::NoPlugin("storage-replicated"));
                }
            }
            let promised = self.promised.get(host).map(|p| p.need).unwrap_or_default();
            if let Some(reason) = pick::passed(&self.labelled(host, m), promised, need, &vm.ask.on)
            {
                return Err(reason);
            }
            let free_mem = m
                .memory_mib
                .saturating_sub(promised.memory_mib)
                .saturating_sub(need.memory_mib);
            let vm_count = self.promised.get(host).map_or(0, |p| p.vms);
            let apart = !spread_hosts.contains(host);
            Ok((apart, free_mem, vm_count))
        };

        let mut passed: Vec<(String, Reason)> = Vec::new();
        let chosen = if let Some(target) = ask.to {
            if !self.machines.contains_key(&target) {
                return refused(
                    cause,
                    Of::Vm,
                    name.to_owned(),
                    Refusal::MachineDown(target),
                    Vec::new(),
                );
            }
            match evaluate(&target) {
                Ok(_) => Some(target),
                Err(reason) => {
                    passed.push((target, reason));
                    None
                }
            }
        } else {
            let mut candidates: Vec<(bool, u64, u32, String)> = Vec::new();
            for host in self.machines.keys() {
                if *host == from {
                    continue;
                }
                match evaluate(host) {
                    Ok((apart, free_mem, vm_count)) => {
                        candidates.push((apart, free_mem, vm_count, host.clone()));
                    }
                    Err(reason) => passed.push((host.clone(), reason)),
                }
            }
            // Prefer keeping spread apart, then most free memory, then fewest VMs, then name.
            candidates.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(&b.3))
            });
            candidates.into_iter().next().map(|(_, _, _, h)| h)
        };

        let Some(to) = chosen else {
            return refused(cause, Of::Vm, name.to_owned(), Refusal::NoRoom, passed);
        };

        let number = self.next_start();
        let arm = self.is_arm(&to);
        let target_addr = self.machines.get(&to).and_then(|m| m.migrate_addr.clone());
        if let Some(vm) = self.vm_mut(step, name) {
            vm.host = to.clone();
            vm.rare.arm = arm;
            vm.start = number;
            vm.vars_written = false;
            vm.vars_file = File::default();
            vm.written = None;
            vm.epoch = 0;
            vm.rare.refused = None;
            vm.rare.migration = vm.on.then(|| Migration {
                from: from.clone(),
                to: to.clone(),
                start: number,
                target_addr,
                from_epoch: 0,
                to_epoch: 0,
            });
            let at = vm.at();
            step.out.push(Output::Where {
                vm: name.to_owned(),
                at,
            });
        }
        // Touch any storage-box disks so `settle_boxes` begins graceful close->open handoff.
        for disk in &vm.disks {
            if self.vols.get(disk).is_some_and(|v| v.rare.boxed.is_some()) {
                self.touch_vol(step, disk);
            }
        }
        Answer {
            cause,
            of: Of::Vm,
            name: name.to_owned(),
            outcome: Outcome::Migrating { from, to },
            passed,
        }
    }

    /// Handles a `vm-qemu` driver's observed migration coordination event
    /// (`vm-qemu.migrate.<vm>.<host>`).
    ///
    /// - Target reporting [`MigrationSaid::Completed`] finalizes the handover:
    ///   clears the migration coordination state and drops both peers'
    ///   `vm-qemu.migrate.*` entries.
    /// - Either peer reporting [`MigrationSaid::Failed`] before handover rolls
    ///   placement back cleanly to `from` with a higher `start` epoch so the
    ///   running source VM stays placed without restart.
    fn migrated(
        &mut self,
        step: &mut Step,
        host: &str,
        name: &str,
        start: u64,
        said: MigrationSaid,
    ) {
        let Some(mig) = self
            .vms
            .get(name)
            .filter(|vm| vm.phase == Phase::Live)
            .and_then(|vm| vm.rare.migration.clone())
        else {
            return;
        };
        if mig.start != start || (host != mig.from && host != mig.to) {
            return;
        }
        match said {
            MigrationSaid::Ready => {}
            MigrationSaid::Completed => {
                // Only the target may confirm handover completion (after QMP `cont`).
                if host != mig.to {
                    return;
                }
                if let Some(vm) = self.vm_mut(step, name) {
                    vm.rare.migration = None;
                    let at = vm.at();
                    step.out.push(Output::Where {
                        vm: name.to_owned(),
                        at,
                    });
                }
            }
            MigrationSaid::Failed(why) => {
                let rollback_start = self.next_start();
                let arm = self.is_arm(&mig.from);
                let disks = self
                    .vms
                    .get(name)
                    .map(|vm| vm.disks.clone())
                    .unwrap_or_default();
                let reason = if why.is_empty() {
                    format!("live migration to {} failed; rolled back", mig.to)
                } else {
                    format!("live migration to {} failed: {why}", mig.to)
                };
                if let Some(vm) = self.vm_mut(step, name) {
                    vm.host = mig.from.clone();
                    vm.rare.arm = arm;
                    vm.start = rollback_start;
                    vm.vars_written = false;
                    vm.vars_file = File::default();
                    vm.written = None;
                    vm.epoch = 0;
                    vm.rare.migration = None;
                    vm.rare.refused = Some(reason);
                    let at = vm.at();
                    step.out.push(Output::Where {
                        vm: name.to_owned(),
                        at,
                    });
                }
                for disk in &disks {
                    if self.vols.get(disk).is_some_and(|v| v.rare.boxed.is_some()) {
                        self.touch_vol(step, disk);
                    }
                }
            }
        }
    }

    fn can_migrate_vm(&self, vm: &Vm) -> Result<(), Refusal> {
        if vm.rare.copy.is_some() {
            return Err(Refusal::NotOffered("migrating an app copy VM"));
        }
        if vm.rare.migration.is_some() {
            return Err(Refusal::NotOffered("VM is already migrating"));
        }
        if vm.ask.machine.is_some() {
            return Err(Refusal::NotOffered("migrating a VM pinned to a machine"));
        }
        let all_shared = vm.disks.iter().all(|d| {
            self.vols
                .get(d)
                .is_some_and(|v| v.rare.two.is_some() || v.rare.boxed.is_some())
        });
        if !all_shared {
            return Err(Refusal::NotOffered("migrating a VM with a local disk"));
        }
        Ok(())
    }

    /// Classifies every live VM currently placed on `host` for `fx node drain`:
    /// returns VMs that can be live-migrated off `host` vs. VMs blocked by a
    /// local disk, machine pin, or app copy.
    pub fn drain_plan(&self, host: &str) -> DrainPlan {
        let mut migratable = Vec::new();
        let mut blocked = Vec::new();
        for (name, vm) in &self.vms {
            if vm.host != host || vm.phase != Phase::Live {
                continue;
            }
            match self.can_migrate_vm(vm) {
                Ok(()) => migratable.push(name.clone()),
                Err(why) => blocked.push((name.clone(), why.to_string())),
            }
        }
        DrainPlan {
            machine: host.to_owned(),
            migratable,
            blocked,
        }
    }

    fn volume_grow(&mut self, name: &str, gib: u32, step: &mut Step) -> Result<Outcome, Refusal> {
        let v = self
            .vols
            .get(name)
            .filter(|v| v.rare.deleting.is_none())
            .ok_or_else(|| Refusal::NoVolume(name.to_owned()))?;
        if v.rare.of_try.is_some() {
            return Err(Refusal::NotOffered("a larger volume in a copy"));
        }
        if v.rare.two.is_some() {
            return Err(Refusal::NotOffered("a larger volume of two copies"));
        }
        // The snapshot that is being taken has the length it was asked at.
        if v.busy() || v.taking_live() {
            return Err(Refusal::NotReady(name.to_owned()));
        }
        let bytes = body::gib(gib);
        if bytes <= v.bytes {
            return Err(Refusal::NotLarger);
        }
        self.within(&v.by, &v.used(), &v.used_at(bytes))?;
        if let Some(host) = v.tied() {
            let more = Need {
                pool_bytes: bytes.saturating_sub(v.bytes),
                ..Need::default()
            };
            self.fits_on(host, Need::default(), more, &BTreeSet::new())?;
        }
        if let Some(v) = self.vol_mut(step, name) {
            v.bytes = bytes;
        }
        Ok(Outcome::Changed)
    }

    fn volume_delete(
        &mut self,
        cause: &Cause,
        name: &str,
        step: &mut Step,
    ) -> Result<Outcome, Refusal> {
        let v = self
            .vol_mut(step, name)
            .ok_or_else(|| Refusal::NoVolume(name.to_owned()))?;
        if v.rare.deleting.is_some() {
            return Err(Refusal::Deleting);
        }
        if let Some(vm) = &v.attached {
            return Err(Refusal::Attached {
                volume: name.to_owned(),
                vm: vm.clone(),
            });
        }
        if v.rare.boxed.is_some() {
            if self.delete_boxed(step, name)? {
                if let Some(v) = self.vol_mut(step, name) {
                    v.rare.deleting = Some((cause.clone(), true));
                }
                return Ok(Outcome::Deleting);
            }
            self.vols.remove(name);
            return Ok(Outcome::Deleted);
        }
        // A volume that is being made from one of its snapshots needs it still.
        if let Some(copy) = v
            .rare
            .past
            .snaps
            .iter()
            .find_map(|s| s.copies.first().cloned())
        {
            return Err(Refusal::NotReady(self.name_of(&copy)));
        }
        if !v.filed() || v.rare.two.is_some() {
            // No file was ever made, or its copies are volume-copies' to
            // delete.
            self.vols.remove(name);
            return Ok(Outcome::Deleted);
        }
        v.rare.deleting = Some((cause.clone(), true));
        v.written = None;
        let key = volume_key(&v.id);
        step.out.push(Output::Desired { key, value: None });
        self.give_up_snapshots(name, step);
        Ok(Outcome::Deleting)
    }

    /// Writes what the step makes ready: the entry of each volume it touched, a
    /// VM's once all its volumes are there at their sizes and handed to it, the
    /// steps of each delete, each volume's record, and each machine's lists.
    fn settle(&mut self, step: &mut Step) {
        self.settle_snapshots(step);
        self.settle_boxes(step);
        for name in step.vols.keys() {
            let Some(v) = self.vols.get_mut(name).filter(|v| v.rare.boxed.is_none()) else {
                continue;
            };
            let told = v.told();
            if v.written.as_ref() == Some(&told) {
                continue;
            }
            if let Some(entry) = v.entry(&told) {
                step.out.push(Output::Desired {
                    key: volume_key(&v.id),
                    value: Some(entry),
                });
                v.written = Some(told);
            }
        }
        // Volumes deleted by their own request, once storage-local reports
        // them gone.
        let mut over = Vec::new();
        for name in step.vols.keys() {
            if let Some(v) = self.vols.get(name)
                && let Some((cause, true)) = &v.rare.deleting
                && v.file.gone
            {
                over.push((Of::Volume, name.clone(), cause.clone()));
                self.vols.remove(name);
            }
        }
        let names: Vec<String> = step.vms.keys().cloned().collect();
        for name in names {
            let Some(vm) = self.vms.get(&name) else {
                continue;
            };
            let Phase::Deleting {
                cause,
                volumes,
                gone,
                doomed,
                asked,
            } = &vm.phase
            else {
                self.settle_live(&name, step);
                continue;
            };
            if !*gone {
                continue;
            }
            let (cause, volumes, asked) = (cause.clone(), *volumes, *asked);
            let doomed = match doomed {
                Some(d) => d.clone(),
                None => {
                    // Its addresses are free only now: until then it may still
                    // have used them.
                    step.out.push(Output::Nics {
                        vm: name.clone(),
                        nics: None,
                        copy: None,
                    });
                    self.doom(&name, &cause, volumes, step)
                }
            };
            let doomed: Vec<Whose> = doomed
                .iter()
                .filter_map(|id| self.files.get(id).cloned())
                .collect();
            let gone = |whose: &Whose| match whose {
                Whose::Volume(name) => self.vols.get(name).is_some_and(|v| v.file.gone),
                Whose::Vars(vm) => self.vms.get(vm).is_some_and(|vm| vm.vars_file.gone),
            };
            if !doomed.iter().all(gone) {
                continue;
            }
            for whose in doomed {
                if let Whose::Volume(volume) = whose {
                    self.touch_vol(step, &volume);
                    self.vols.remove(&volume);
                }
            }
            self.vms.remove(&name);
            if asked {
                over.push((Of::Vm, name, cause));
            }
        }
        // Those that a VM's delete let go of just now.
        self.settle_boxes(step);
        for (of, name, cause) in over {
            step.out.push(Output::Answer(Answer {
                cause,
                of,
                name,
                outcome: Outcome::Deleted,
                passed: Vec::new(),
            }));
        }
        self.keep(step);
    }

    /// Brings what is kept beside the VMs and volumes up to the ones that the
    /// step touched, and writes what others read of them.
    fn keep(&mut self, step: &mut Step) {
        // The lists that may have changed, by machine, as they were.
        let mut lists: BTreeMap<String, Lists> = BTreeMap::new();
        for (name, was) in mem::take(&mut step.vols) {
            let now = self.vols.get(&name).cloned();
            // The same volume all along, or one made or gone in this step: a
            // name is free only once what had it is gone.
            if let Some(by) = now.as_ref().or(was.as_ref()).map(|v| v.by.clone()) {
                let used = |v: &Option<Vol>| v.as_ref().map(Vol::used).unwrap_or_default();
                self.count(step, &by, &used(&was), &used(&now));
            }
            let unplaced = |v: &Option<Vol>| u32::from(v.as_ref().is_some_and(Vol::unplaced));
            // A volume of two copies is volume-copies' to make and to delete.
            let two = |v: &Option<Vol>| {
                let v = v.as_ref().filter(|v| v.rare.deleting.is_none())?;
                Some((v.id.clone(), v.bytes, v.rare.two.clone()?))
            };
            let (was_two, now_two) = (two(&was), two(&now));
            if was_two != now_two {
                if let Some((id, ..)) = &was_two
                    && now_two.as_ref().map(|n| &n.0) != Some(id)
                {
                    step.out.push(Output::Copies {
                        id: id.clone(),
                        make: None,
                    });
                }
                if let Some((id, bytes, labels)) = now_two {
                    step.out.push(Output::Copies {
                        id,
                        make: Some((bytes, labels, name.clone())),
                    });
                }
            }
            // A volume on a storage box can be opened on any machine running
            // `nl-storage-box` with monotonic epoch fencing.
            let boxed_id = |v: &Option<Vol>| {
                let v = v.as_ref().filter(|v| v.rare.deleting.is_none())?;
                v.rare.boxed.as_ref()?;
                Some(v.id.clone())
            };
            let (was_boxed, now_boxed) = (boxed_id(&was), boxed_id(&now));
            if was_boxed != now_boxed {
                if let Some(id) = &was_boxed
                    && now_boxed.as_ref() != Some(id)
                {
                    step.out.push(Output::BoxVolume {
                        id: id.clone(),
                        hosts: None,
                    });
                }
                if let Some(id) = now_boxed {
                    step.out.push(Output::BoxVolume {
                        id,
                        hosts: Some(self.box_hosts()),
                    });
                }
            }
            self.unplaced = self
                .unplaced
                .saturating_add(unplaced(&now))
                .saturating_sub(unplaced(&was));
            if let Some(was) = &was {
                // Its entry is a word to delete it, and goes once it is.
                if was.rare.boxed.as_ref().is_some_and(Boxed::is_made) && now.is_none() {
                    step.out.push(Output::Desired {
                        key: boxed_key(&was.id),
                        value: None,
                    });
                }
                self.unlist(&mut lists, was.host.as_ref(), None, &was.id);
                self.promise(was.host.as_ref(), |p| {
                    p.need = p.need.minus(was.need());
                });
                self.files.remove(&was.id);
            }
            if let Some(now) = &now {
                // One with no file yet isn't listed.
                if let (Some(host), Some(_)) = (&now.host, &now.rare.boxed) {
                    let boxed = &mut self.lists_mut(&mut lists, host).boxed;
                    boxed.insert(now.id.clone());
                } else if now.filed() && !now.file.gone {
                    self.list(&mut lists, now.host.as_ref(), &now.id);
                }
                self.promise(now.host.as_ref(), |p| {
                    p.need = p.need.plus(now.need());
                });
                self.files
                    .insert(now.id.clone(), Whose::Volume(name.clone()));
            }
            let (was, now) = (was.map(|v| v.out()), now.map(|v| v.out()));
            if was != now {
                step.out.push(Output::Volume { name, volume: now });
            }
        }
        let vms = mem::take(&mut step.vms);
        let touched: Vec<String> = vms.keys().cloned().collect();
        for (name, was) in vms {
            let now = self.vms.get(&name).cloned();
            if let Some(owner) = now.as_ref().or(was.as_ref()).map(|vm| vm.owner.clone()) {
                let used = |vm: &Option<Vm>| vm.as_ref().map(Vm::used).unwrap_or_default();
                self.count(step, &owner, &used(&was), &used(&now));
            }
            self.tell_ha(&name, was.as_ref(), now.as_ref(), step);
            if now.is_none()
                && let Some(copy) = was.as_ref().and_then(|was| was.rare.copy.as_ref())
            {
                self.left_copy(&copy.name, &name, step);
            }
            fn mig_wire(vm: &Option<Vm>) -> Option<(&str, &str, u64, Option<&str>)> {
                let m = vm
                    .as_ref()
                    .filter(|v| v.phase == Phase::Live)?
                    .rare
                    .migration
                    .as_ref()?;
                Some((
                    m.from.as_str(),
                    m.to.as_str(),
                    m.start,
                    m.target_addr.as_deref(),
                ))
            }
            let (was_mig, now_mig) = (mig_wire(&was), mig_wire(&now));
            if was_mig != now_mig {
                if let Some((from, to, _, _)) = was_mig {
                    for host in [from, to] {
                        let listed = migrate_listed(&name, host);
                        self.lists_mut(&mut lists, host).migrations.remove(&listed);
                        step.out.push(Output::Desired {
                            key: migrate_key(&name, host),
                            value: None,
                        });
                    }
                }
                if let Some((from, to, start, target_addr)) = now_mig {
                    for (host, role) in [(from, "source"), (to, "target")] {
                        let listed = migrate_listed(&name, host);
                        self.lists_mut(&mut lists, host).migrations.insert(listed);
                        let mut body = json!({
                            "format": 1,
                            "vm": name,
                            "role": role,
                            "from": from,
                            "to": to,
                            "start": start,
                        });
                        if let (Some(addr), Some(map)) = (target_addr, body.as_object_mut()) {
                            map.insert("target_addr".to_owned(), json!(addr));
                        }
                        step.out.push(Output::Desired {
                            key: migrate_key(&name, host),
                            value: serde_json::to_vec(&body).ok(),
                        });
                    }
                }
            }
            if let Some(was) = &was {
                self.unlist(&mut lists, Some(&was.host), Some(&name), &was.vars);
                self.promise(Some(&was.host), |p| {
                    p.need = p.need.minus(was.need());
                    p.vms = p.vms.saturating_sub(1);
                });
                self.files.remove(&was.vars);
            }
            if let Some(now) = &now {
                if now.phase == Phase::Live && now.written.is_some() {
                    let told = self.lists_mut(&mut lists, &now.host);
                    told.vms.insert(name.clone());
                }
                if !now.vars_file.gone && now.phase != Phase::Cloning {
                    self.list(&mut lists, Some(&now.host), &now.vars);
                }
                self.promise(Some(&now.host), |p| {
                    p.need = p.need.plus(now.need());
                    p.vms = p.vms.saturating_add(1);
                });
                self.files.insert(now.vars.clone(), Whose::Vars(name));
            }
        }
        for name in touched {
            self.tell_refused(name, step);
        }
        self.tell_used(step);
        self.keep_parts(&mut lists, step);
        self.promised.retain(|_, p| *p != Promised::default());
        self.write_lists(lists, &mut step.out);
    }

    /// What vm-ha is told of the VM `name`, and the start each of its disks of
    /// two copies is to be opened for, where they changed.
    fn tell_ha(&self, name: &str, was: Option<&Vm>, now: Option<&Vm>, step: &mut Step) {
        let ha = |vm: Option<&Vm>| {
            let vm = vm.filter(|vm| vm.phase == Phase::Live)?;
            let disks = vm.disks.iter().filter_map(|d| self.vols.get(d));
            Some(HaOut {
                machine: vm.host.clone(),
                start: vm.start,
                vcpus: u32::from(vm.ask.vcpus),
                memory_mib: u64::from(vm.ask.memory_mib),
                disks: disks.map(|v| v.id.clone()).collect(),
                stays: vm.ask.machine.is_some(),
                spread: (vm.ask.spread.as_ref()).map(|s| format!("{}/{s}", vm.owner)),
                priority: vm.ask.priority,
                grace_s: vm.ask.grace_s,
            })
        };
        let (was_ha, now_ha) = (ha(was), ha(now));
        if was_ha != now_ha {
            step.out.push(Output::Ha {
                vm: name.to_owned(),
                ha: now_ha,
            });
        }
        let Some(vm) = now.filter(|vm| vm.phase == Phase::Live && vm.start > 0) else {
            return;
        };
        let same =
            was.filter(|w| w.phase == Phase::Live && w.start == vm.start && w.host == vm.host);
        for disk in self.two_of(vm.disks.iter()) {
            if same.is_some_and(|w| w.disks.contains(disk)) {
                continue;
            }
            if let Some(v) = self.vols.get(disk) {
                step.out.push(Output::Start {
                    id: v.id.clone(),
                    number: vm.start,
                    machine: vm.host.clone(),
                });
            }
        }
    }

    /// Writes the record of the VM `name` again if its machine refuses something
    /// else now, for itself or for one of its disks.
    fn tell_refused(&mut self, name: String, step: &mut Step) {
        let Some(vm) = self.vms.get(&name).filter(|vm| vm.phase == Phase::Live) else {
            return;
        };
        let disks = vm.disks.iter().filter_map(|disk| {
            let v = self.vols.get(disk)?;
            if v.rare.boxed.is_some() && v.host.as_ref() != Some(&vm.host) {
                let on = v.host.as_deref().unwrap_or_default();
                return Some(format!("its disk {disk}: {on} has yet to close it"));
            }
            let why = v.file.refused.as_ref()?;
            Some(format!("its disk {disk}: {why}"))
        });
        let vars = vm.vars_file.refused.as_ref();
        let vars = vars.map(|why| format!("its firmware settings: {why}"));
        // A VM waits for its disks before it starts.
        let says = disks.chain(vars).next().or_else(|| vm.rare.refused.clone());
        if let Some(vm) = self.vms.get_mut(&name)
            && vm.rare.says != says
        {
            vm.rare.says = says;
            step.out.push(Output::Where {
                at: vm.at(),
                vm: name,
            });
        }
    }

    fn promise(&mut self, host: Option<&String>, change: impl FnOnce(&mut Promised)) {
        if let Some(host) = host {
            change(self.promised.entry(host.clone()).or_default());
        }
    }

    /// The lists of `host`, to change them, and in `was` as they were.
    fn lists_mut(&mut self, was: &mut BTreeMap<String, Lists>, host: &str) -> &mut Lists {
        let lists = self.lists.entry(host.to_owned()).or_default();
        if !was.contains_key(host) {
            was.insert(host.to_owned(), lists.clone());
        }
        lists
    }

    fn unlist(
        &mut self,
        was: &mut BTreeMap<String, Lists>,
        host: Option<&String>,
        vm: Option<&String>,
        id: &str,
    ) {
        if let Some(host) = host {
            let lists = self.lists_mut(was, host);
            lists.volumes.remove(id);
            lists.boxed.remove(id);
            if let Some(vm) = vm {
                lists.vms.remove(vm);
            }
        }
    }

    /// Lists the file `id`. It stays listed until storage-local reports it gone
    /// after its delete was asked for: a driver that loses a volume from its
    /// list only lets go of it, so its delete must be taken first.
    fn list(&mut self, was: &mut BTreeMap<String, Lists>, host: Option<&String>, id: &str) {
        if let Some(host) = host {
            self.lists_mut(was, host).volumes.insert(id.to_owned());
        }
    }

    /// Writes each machine's list of VMs, then of volumes, where it changed.
    fn write_lists(&self, was: BTreeMap<String, Lists>, out: &mut Vec<Output>) {
        let entry = |what: &str,
                     names: &BTreeSet<String>,
                     copies: &BTreeSet<String>,
                     migrations: &BTreeSet<String>| {
            let mut entry = serde_json::Map::new();
            entry.insert("format".to_owned(), json!(1));
            entry.insert(what.to_owned(), json!(names));
            if !copies.is_empty() {
                entry.insert("copies".to_owned(), json!(copies));
            }
            if !migrations.is_empty() {
                entry.insert("migrations".to_owned(), json!(migrations));
            }
            serde_json::to_vec(&entry).ok()
        };
        let mut volumes = Vec::new();
        let empty = BTreeSet::new();
        for (host, was) in was {
            let Some(now) = self.lists.get(&host) else {
                continue;
            };
            if now.vms != was.vms || now.copies != was.copies || now.migrations != was.migrations {
                out.push(Output::Desired {
                    key: host_key(&host),
                    value: entry("vms", &now.vms, &now.copies, &now.migrations),
                });
            }
            if now.volumes != was.volumes {
                volumes.push(Output::Desired {
                    key: volumes_key(&host),
                    value: entry("volumes", &now.volumes, &empty, &empty),
                });
            }
            if now.boxed != was.boxed {
                volumes.push(Output::Desired {
                    key: boxes_key(&host),
                    value: entry("volumes", &now.boxed, &empty, &empty),
                });
            }
        }
        out.append(&mut volumes);
    }

    /// Whether every volume of the VM is there, as large as it is to be and handed
    /// to it.
    fn has_disks(&self, name: &str, vm: &Vm) -> bool {
        let there = |disk: &String| {
            let volume = self.vols.get(disk);
            if let Some((v, b)) = volume.and_then(|v| Some((v, v.rare.boxed.as_ref()?))) {
                let long = v.file.there.as_ref().is_some_and(|(l, _)| *l >= v.bytes);
                return long && v.host.as_ref() == Some(&vm.host) && b.ready_for(name).is_some();
            }
            volume.is_some_and(|v| match &v.rare.two {
                // A current copy on its machine: there is one only once both
                // are made, or once the VM opened it there.
                Some(_) => (self.copied.get(&v.id)).is_some_and(|c| c.hosts.contains(&vm.host)),
                None => {
                    v.host.as_ref() == Some(&vm.host) && v.file.ready(v.bytes, name) && !v.busy()
                }
            })
        };
        vm.vars_file.ready(vm.vars_bytes(), name) && vm.disks.iter().all(there)
    }

    /// A live VM's entry, once its volumes are ready; until then only its
    /// power changes, on the spec it has.
    fn settle_live(&mut self, name: &str, step: &mut Step) {
        let Some(vm) = self.vms.get_mut(name).filter(|v| v.phase == Phase::Live) else {
            return;
        };
        if !vm.vars_written {
            vm.vars_written = true;
            let mut value = volume_entry(&vm.host, Some(name), vm.vars_bytes(), vm.of_try());
            // vm-ha may have started it here, or may start it back on a
            // machine it was on: the file was elsewhere, and a new one does.
            let two = |d: &String| self.vols.get(d).is_some_and(|v| v.rare.two.is_some());
            if vm.disks.iter().all(two) {
                value.insert("anew".to_owned(), json!(true));
            }
            step.out.push(Output::Desired {
                key: volume_key(&vm.vars),
                value: serde_json::to_vec(&value).ok(),
            });
        }
        let Some(vm) = self.vms.get(name) else {
            return;
        };
        let entry = if self.has_disks(name, vm) {
            self.vm_entry(name, vm).ok()
        } else {
            // Its new disks are on their way. A start or stop does not wait
            // for them: it is written at once, on the spec the VM has. Only a
            // start waits for a snapshot or a roll back, which is of a volume
            // that nothing writes to.
            let busy = |disk: &String| self.vols.get(disk).is_some_and(Vol::busy);
            let waits = vm.on && vm.disks.iter().any(busy);
            let written = vm.written.as_deref().filter(|_| !waits);
            written.and_then(|w| with_power(w, vm.on, vm.rare.stop))
        };
        let Some(entry) = entry.filter(|e| vm.written.as_ref() != Some(e)) else {
            return;
        };
        if let Some(vm) = self.vms.get_mut(name) {
            vm.written = Some(entry.clone());
        }
        step.out.push(Output::Desired {
            key: vm_key(name),
            value: Some(entry.into_bytes()),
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
        step: &mut Step,
    ) -> Vec<String> {
        let Some(vm) = self.vms.get(name) else {
            return Vec::new();
        };
        let (vars, disks) = (vm.vars.clone(), vm.disks.clone());
        let mut keys = vec![volume_key(&vars)];
        let mut doomed = vec![vars];
        for d in &disks {
            let Some(v) = self.vol_mut(step, d) else {
                continue;
            };
            let made_for_it = volumes == Volumes::Delete && v.made_for.as_deref() == Some(name);
            // A clone made for a try has no room of its own to stay in.
            if made_for_it || v.rare.of_try.is_some() {
                v.rare.deleting = Some((cause.clone(), false));
                v.written = None;
                // One on a storage box has an entry that says so.
                if v.rare.boxed.is_none() {
                    keys.push(volume_key(&v.id));
                }
                doomed.push(v.id.clone());
                self.give_up_snapshots(d, step);
            } else {
                v.attached = None;
                v.made_for = None;
            }
        }
        for key in keys {
            step.out.push(Output::Desired { key, value: None });
        }
        if let Some(vm) = self.vms.get_mut(name)
            && let Phase::Deleting { doomed: d, .. } = &mut vm.phase
        {
            *d = Some(doomed.clone());
        }
        doomed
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
            .filter_map(|d| match d {
                Resolved::New { name, id, .. } => Some((name.clone(), id.clone())),
                Resolved::Existing(n) => self.ids(std::iter::once(n.as_str())).into_iter().next(),
                Resolved::Image { .. } => None,
            })
            .collect();
        spec(name, vm, &ids, &[])
    }

    /// The VM's entry, in the form vm-driver reads (`wire::vm_desired`).
    fn vm_entry(&self, name: &str, vm: &Vm) -> Result<String, String> {
        let mut offered = self.boxed_of(name, &vm.disks);
        let two = self.two_of(vm.disks.iter()).into_iter();
        offered.extend(two.filter_map(|d| {
            let two = Offered {
                provider: "storage-replicated",
                start: vm.start,
            };
            Some((self.vols.get(d)?.id.clone(), two))
        }));
        let ids = self.ids(vm.disks.iter().map(String::as_str));
        vm_entry(name, vm, &ids, &offered, &self.addressing(vm))
    }

    /// Each card's addressing in cloud-init: its lease as a static address
    /// once ipam has given one for its MAC on a network whose prefix is
    /// known, DHCP until then (guest-leases.md, "cloud-init").
    fn addressing(&self, vm: &Vm) -> Vec<Addressing> {
        vm.ask
            .nics
            .iter()
            .zip(&vm.nics)
            .enumerate()
            .map(|(i, (ask, (mac, _)))| {
                let lease = u8::try_from(i).ok().and_then(|i| vm.leases.get(&i));
                let addr = self
                    .networks
                    .get(&ask.network)
                    .and_then(|n| n.addr.as_ref());
                match (lease, addr) {
                    (Some((for_mac, address)), Some(a)) if for_mac == mac => Addressing::Static {
                        address: *address,
                        prefix: a.prefix,
                        gateway: a.gateway,
                        dns: a.dns.clone(),
                    },
                    _ => Addressing::Dhcp,
                }
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn epoch_of(&mut self, host: &str, resource: &str) -> Option<u64> {
        self.epoch_mut(host, resource).copied()
    }

    #[cfg(test)]
    pub(crate) fn length_of(&mut self, host: &str, id: &str) -> Option<u64> {
        let there = self.file_mut(host, id)?.there.as_ref()?;
        Some(there.0)
    }

    /// How many there are of machines, networks, VMs and volumes.
    pub fn counts(&self) -> [usize; 4] {
        [
            self.machines.len(),
            self.networks.len(),
            self.vms.len(),
            self.vols.len(),
        ]
    }

    /// The VM's entry as last written for its machine.
    #[cfg(test)]
    pub(crate) fn vm_entry_of(&self, vm: &str) -> Option<String> {
        self.vms.get(vm).and_then(|v| v.written.clone())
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

fn refused(
    cause: Cause,
    of: Of,
    name: String,
    r: Refusal,
    passed: Vec<(String, Reason)>,
) -> Answer {
    Answer {
        cause,
        of,
        name,
        outcome: Outcome::Refused(r),
        passed,
    }
}

/// A volume's entry, before what fills it and its snapshots.
fn volume_entry(
    host: &str,
    owner: Option<&str>,
    bytes: u64,
    of_try: Option<&str>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut entry = serde_json::Map::new();
    entry.insert("format".to_owned(), json!(1));
    entry.insert("host".to_owned(), json!(host));
    entry.insert("length".to_owned(), json!(bytes));
    for (name, value) in [("owner", owner), ("try", of_try)] {
        if let Some(value) = value {
            entry.insert(name.to_owned(), json!(value));
        }
    }
    entry
}

fn nics_out(name: &str, vm: &Vm) -> Output {
    // A copy's card on a network of others has its cable out and wants no
    // address.
    let wired = |network: &String, vlan: Option<u16>| {
        let copy = vm.rare.copy.as_ref();
        vlan.is_some() || copy.is_none_or(|copy| copy.networks.contains(network))
    };
    Output::Nics {
        vm: name.to_owned(),
        copy: vm.rare.copy.as_ref().map(|copy| copy.name.clone()),
        nics: Some(
            vm.nics
                .iter()
                .zip(&vm.ask.nics)
                .enumerate()
                .filter(|(_, ((_, vlan), ask))| wired(&ask.network, *vlan))
                .map(|(i, ((mac, _), ask))| NicOut {
                    nic: u8::try_from(i).unwrap_or(u8::MAX),
                    mac: *mac,
                    network: ask.network.clone(),
                    address: ask.address,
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
/// `addressing` is each card's, by its place; a card past its end gets DHCP.
fn spec(
    name: &str,
    vm: &Vm,
    disks: &[(String, String)],
    addressing: &[Addressing],
) -> Result<VmSpec, String> {
    let id = VmId::new(name).map_err(|e| e.to_string())?;
    let nics = vm
        .nics
        .iter()
        .zip(&vm.ask.nics)
        .map(|((mac, vlan), ask)| {
            let firewall = body::check_nic_firewall_ask(&ask.security_groups, &ask.firewall)
                .map_err(|e| e.to_string())?;
            Ok(Nic {
                mac: Mac::new(*mac).map_err(|e| e.to_string())?,
                vlan: *vlan,
                security_groups: ask.security_groups.clone(),
                firewall,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut vol_disks = disks.iter();
    let mut built_disks = Vec::with_capacity(vm.ask.disks.len().saturating_add(vm.rare.cds.len()));
    for (i, d) in vm.ask.disks.iter().enumerate() {
        let bus = match d.bus {
            body::BusAsk::Virtio => Bus::Virtio,
            body::BusAsk::Scsi => Bus::Scsi,
            body::BusAsk::Sata => Bus::Sata,
        };
        let idx = u8::try_from(i).unwrap_or(u8::MAX);
        if let Some((img_id, img_ns)) = vm.rare.image_disks.get(&idx) {
            built_disks.push(Disk {
                bus,
                source: Source::Image {
                    id: img_id.clone(),
                    namespace: img_ns.clone(),
                },
                serial: d
                    .serial
                    .clone()
                    .unwrap_or_else(|| img_id.chars().take(20).collect()),
                read_only: true,
                boot: d.boot,
            });
        } else if let Some((volume, vid)) = vol_disks.next() {
            built_disks.push(Disk {
                bus,
                source: Source::Volume(vid.clone()),
                serial: serial(d.serial.as_deref(), volume, vid),
                read_only: d.read_only,
                boot: d.boot,
            });
        }
    }
    // The CDs after the disks, `cd0` and `cd1` to the guest.
    built_disks.extend(vm.rare.cds.iter().zip(&vm.ask.cds).enumerate().map(
        |(i, ((id, namespace), cd))| Disk {
            bus: Bus::Cd,
            source: Source::Image {
                id: id.clone(),
                namespace: namespace.clone(),
            },
            serial: format!("cd{i}"),
            read_only: true,
            boot: cd.boot,
        },
    ));
    let app = vm
        .ask
        .app
        .as_ref()
        .map(|a| {
            serde_json::to_vec(a)
                .map(|description| App { description })
                .map_err(|e| e.to_string())
        })
        .transpose()?;
    let spec = VmSpec {
        id,
        vcpus: vm.ask.vcpus,
        memory_mib: vm.ask.memory_mib,
        disks: built_disks,
        nics,
        // A VM with BIOS keeps its variable store's volume all the same, so
        // a reconfigure can turn it to UEFI and back; the entry names it
        // only for UEFI.
        firmware: match vm.ask.firmware {
            body::FirmwareAsk::Uefi => Firmware::Uefi {
                vars: vm.vars.clone(),
            },
            body::FirmwareAsk::Bios => Firmware::Bios,
        },
        cloud_init: vm.ask.cloud_init.as_ref().map(|c| CloudInit {
            user: c.user.clone(),
            ssh_keys: c.ssh_keys.clone(),
            host_name: c.host_name.clone().unwrap_or_else(|| name.to_owned()),
            instance: vm
                .rare
                .copy
                .as_ref()
                .and_then(|copy| VmId::new(&copy.instance).ok()),
            networks: (0..vm.nics.len())
                .map(|i| addressing.get(i).cloned().unwrap_or(Addressing::Dhcp))
                .collect(),
        }),
        app,
    };
    spec.check().map_err(|e| e.to_string())?;
    Ok(spec)
}

/// The VM's entry, in the form vm-driver reads (`wire::vm_desired`).
fn vm_entry(
    name: &str,
    vm: &Vm,
    disks: &[(String, String)],
    offered: &BTreeMap<String, Offered>,
    addressing: &[Addressing],
) -> Result<String, String> {
    let s = spec(name, vm, disks, addressing)?;
    let disks: Vec<_> = s
        .disks
        .iter()
        .map(|d| {
            let mut disk = match &d.source {
                Source::Volume(v) => {
                    json!({"volume": v, "serial": d.serial, "read_only": d.read_only, "boot": d.boot})
                }
                Source::Image { id, namespace } => json!({
                    "image": id, "namespace": namespace, "serial": d.serial,
                    "read_only": d.read_only, "boot": d.boot
                }),
                Source::Served { by, volume, start } => json!({
                    "volume": volume, "provider": by.name(), "start": start,
                    "serial": d.serial, "read_only": d.read_only, "boot": d.boot
                }),
            };
            // Virtio is what an entry without a bus means, so a VM's entry
            // reads as it did before there was a choice.
            let bus = match d.bus {
                Bus::Virtio => None,
                Bus::Scsi => Some("scsi"),
                Bus::Sata => Some("sata"),
                Bus::Cd => Some("cd"),
            };
            // Opened through another service on the machine, for one start
            // alone (storage-replicated.md, storage-box.md).
            if let (Source::Volume(v), Some(map)) = (&d.source, disk.as_object_mut())
                && let Some(by) = offered.get(v)
            {
                map.insert("provider".to_owned(), json!(by.provider));
                map.insert("start".to_owned(), json!(by.start));
            }
            if let (Some(bus), Some(map)) = (bus, disk.as_object_mut()) {
                map.insert("bus".to_owned(), json!(bus));
            }
            disk
        })
        .collect();
    let nics: Vec<_> = s
        .nics
        .iter()
        .map(|n| {
            let mut nic = json!({"mac": n.mac.to_string(), "vlan": n.vlan});
            if let Some(map) = nic.as_object_mut() {
                if !n.security_groups.is_empty() {
                    map.insert("security_groups".to_owned(), json!(n.security_groups));
                }
                if !n.firewall.is_empty() {
                    let rules: Vec<_> = n
                        .firewall
                        .iter()
                        .map(|r| {
                            let mut rule = json!({
                                "direction": r.direction.as_str(),
                                "action": r.action.as_str(),
                                "protocol": r.protocol.as_str(),
                            });
                            if let Some(rmap) = rule.as_object_mut() {
                                if let Some(ports) = r.ports {
                                    rmap.insert("ports".to_owned(), json!(ports.to_string()));
                                }
                                if let Some(cidr) = r.cidr {
                                    rmap.insert("cidr".to_owned(), json!(cidr.to_string()));
                                }
                                if let Some(comment) = &r.comment {
                                    rmap.insert("comment".to_owned(), json!(comment));
                                }
                            }
                            rule
                        })
                        .collect();
                    map.insert("firewall".to_owned(), json!(rules));
                }
            }
            nic
        })
        .collect();
    let mut spec = json!({
        "vcpus": s.vcpus,
        "memory_mib": s.memory_mib,
        "vars": s.firmware.vars(),
        "disks": disks,
        "nics": nics,
    });
    if let (Firmware::Bios, Some(map)) = (&s.firmware, spec.as_object_mut()) {
        map.remove("vars");
        map.insert("firmware".to_owned(), json!("bios"));
    }
    if let (Some(c), Some(map)) = (&s.cloud_init, spec.as_object_mut()) {
        let networks: Vec<_> = c
            .networks
            .iter()
            .map(|a| match a {
                Addressing::Dhcp => json!({"dhcp": true}),
                Addressing::Static {
                    address,
                    prefix,
                    gateway,
                    dns,
                } => json!({"address": format!("{address}/{prefix}"), "gateway": gateway, "dns": dns}),
            })
            .collect();
        let mut told = json!({"user": c.user, "ssh_keys": c.ssh_keys,
            "host_name": c.host_name, "networks": networks});
        if let (Some(instance), Some(told)) = (&c.instance, told.as_object_mut()) {
            told.insert("instance".to_owned(), json!(instance.as_str()));
        }
        map.insert("cloud_init".to_owned(), told);
    }
    if let (Some(a), Some(map)) = (&vm.ask.app, spec.as_object_mut()) {
        let val = serde_json::to_value(a).map_err(|e| e.to_string())?;
        map.insert("app".to_owned(), val);
    }
    let mut entry = json!({"format": 1, "power": power(vm.on), "spec": spec});
    if let (true, Some(map)) = (vm.rare.restarts > 0, entry.as_object_mut()) {
        map.insert("restarts".to_owned(), vm.rare.restarts.into());
    }
    if let (Some(mig), Some(map)) = (&vm.rare.migration, entry.as_object_mut()) {
        let mut m = json!({
            "from": mig.from,
            "to": mig.to,
            "start": mig.start,
        });
        if let (Some(addr), Some(mmap)) = (&mig.target_addr, m.as_object_mut()) {
            mmap.insert("target_addr".to_owned(), json!(addr));
        }
        map.insert("migration".to_owned(), m);
    }
    set_stop(&mut entry, vm.rare.stop);
    Ok(entry.to_string())
}

/// The stop's way and time, only when it asked for one (vm-qemu's
/// reconcile): beside an off power, or beside an on one after a restart, which
/// is the one time that a VM wanted on has a stop. An ordinary stop's entry
/// stays as every driver reads it.
fn set_stop(entry: &mut serde_json::Value, stop: Option<StopAsk>) {
    let Some(map) = entry.as_object_mut() else {
        return;
    };
    match stop.filter(|s| s.told()) {
        Some(s) => {
            // Written out here: the ask is in the state too, whose snapshots
            // have no names, so serde must write each of its fields there.
            let mut stop = serde_json::Map::new();
            stop.insert("how".to_owned(), json!(s.how));
            if let Some(within) = s.within_s {
                stop.insert("within_s".to_owned(), within.into());
            }
            map.insert("stop".to_owned(), stop.into());
        }
        None => {
            map.remove("stop");
        }
    }
}

fn power(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// `entry`, a VM's entry as [`vm_entry`] wrote it, with its power and stop
/// set.
fn with_power(entry: &str, on: bool, stop: Option<StopAsk>) -> Option<String> {
    let mut entry: serde_json::Value = serde_json::from_str(entry).ok()?;
    entry
        .as_object_mut()?
        .insert("power".to_owned(), json!(power(on)));
    set_stop(&mut entry, stop);
    Some(entry.to_string())
}

#[cfg(test)]
mod tests;
