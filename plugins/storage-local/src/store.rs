//! The store: one state directory, locked by one process, holding each
//! volume's file and record.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::time::Instant;

use rustix::fs::{
    AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags, SeekFrom, copy_file_range,
    flock, fstat, fsync, ftruncate, mkdirat, openat, renameat, renameat_with, seek, unlinkat,
};
use rustix::io::Errno;

use nl_vm_images::ImageId;

use crate::id::{Key, VolumeId};
use crate::images::{ImageError, Images};
use crate::state::{MAX_SNAPSHOTS, Record, RecordError};
use crate::tries::{MAX_PIECES, No, Try};

mod copies;
pub use copies::{MAX_CLONES, Part, RATE};
mod live;
pub use live::{MAX_LIVE_PIECES, Snaps};

/// A volume's length must be a whole number of these, so QEMU can read and
/// write it with `O_DIRECT` on any disk the data partition sits on.
pub const ALIGN: u64 = 4096;

/// The largest record the store reads. One with [`crate::MAX_KEYS`] keys is
/// under 5 KiB.
const MAX_RECORD: u64 = 16 * 1024;

/// Bytes the image cache may take on disk unless the config says otherwise
/// (vm-images.md, "Fetching onto a machine").
pub const DEFAULT_IMAGE_LIMIT: u64 = 64 << 30;

/// What a step does to its volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Make the volume with this length, for the VM `owner`. Repeating it
    /// with the same length and owner is not an error; another length or
    /// owner is.
    Create { length: u64, owner: VolumeId },
    /// Make the volume a copy of a cached image, grown to this length, for
    /// the VM `owner` (vm-images.md, "A VM names an image"). The image must
    /// be in the cache for `namespace`, the image's own namespace, which the
    /// VM controller checked is the VM's or `system`. Holes stay holes, and
    /// a write to the volume never reaches the image.
    /// Repeating it as [`Action::Create`] would is not an error, and does not
    /// copy again: the VM may have written to the volume since.
    CreateFromImage {
        length: u64,
        owner: VolumeId,
        image: ImageId,
        namespace: VolumeId,
    },
    /// Make the volume a copy of another's snapshot, grown to this length
    /// (volumes-and-networks.md): for the VM `owner`, or for none yet, so that
    /// it keeps what it holds from when it was asked for. Repeating it is as
    /// repeating [`Action::Create`] is.
    CreateFromSnapshot {
        length: u64,
        owner: Option<VolumeId>,
        volume: VolumeId,
        snapshot: VolumeId,
    },
    /// Make the volume from the file a restore filled ([`Store::restore_target`]),
    /// for the VM `owner`, or for none yet: one disk of a backup (vm-backup.md, "Restore"),
    /// written and checked outside the store. Without that file at this
    /// length it is refused, and nothing is made. Repeating it as
    /// [`Action::Create`] would is not an error.
    CreateRestored {
        length: u64,
        owner: Option<VolumeId>,
    },
    /// Grow the volume to this length. Growing to its length is not an
    /// error; shrinking is, since the guest's filesystem may use the end.
    Grow { length: u64 },
    /// Delete the volume. Its record stays, so a late create on the id is
    /// refused rather than bringing it back. The driver stops the VM first,
    /// and it is refused while a QEMU still has the file: an open file keeps
    /// its blocks until it is closed, while its room is promised again at
    /// once. Its snapshots go with it.
    Delete,
    /// Copy the volume, as it is now, to a snapshot with this name (#336).
    /// A whole copy, holes kept as holes, so it costs the volume's length in
    /// room and its written bytes on disk (0021). The driver takes it with
    /// the VM stopped or its writes flushed and paused, so the copy is of
    /// one moment. Repeating it for a name already taken is not an error.
    Snapshot { name: VolumeId },
    /// Make the volume what the snapshot holds, and its length the length
    /// it had then. The driver stops the VM first, and it is refused while a
    /// QEMU still has the file: it would keep writing the old one through its
    /// fd, which the roll back replaces. It needs room
    /// for one more copy while it runs, and fails cleanly without it. One
    /// interrupted while it replaced the file leaves a volume that takes only
    /// a roll back or a delete, and is not opened, until one of them is done.
    /// `number` is higher for each that a person asks for, and one no higher
    /// than the last that was finished is already done.
    RollBack { name: VolumeId, number: u64 },
    /// Remove a snapshot. Removing one that is not there is not an error.
    DeleteSnapshot { name: VolumeId },
    /// Make the volume `owner`'s, the VM it is now attached to (0032): from
    /// then on it is handed only for that VM (L2). Refused while a QEMU still
    /// has the file, so the old owner's VM never writes beside the new one's.
    /// The attach fence starts again at 0, since another VM's claim counts
    /// its own epochs and the old owner is refused outright. Handing it to
    /// its owner is not an error.
    Hand { owner: VolumeId },
    /// Make a try's volume an ordinary one, which is promised its whole length
    /// from then on (0035): it needs that much room, and is no longer ended for
    /// it. One that has ended can't be kept. Keeping an ordinary one is not an
    /// error.
    Keep,
}

/// What a new volume is filled with.
#[derive(Debug, Clone, Copy)]
enum Of<'a> {
    Nothing,
    /// The image, cached for this namespace.
    Image(&'a ImageId, &'a VolumeId),
    /// The volume's snapshot of this name.
    Snapshot(&'a VolumeId, &'a VolumeId),
    /// The file a restore wrote.
    Restored,
}

/// One driver step (0013): the volume, the fence epoch the driver's lease
/// gave it, the idempotency key and the action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub volume: VolumeId,
    pub epoch: u64,
    pub key: Key,
    pub action: Action,
}

/// How a step ended, when it did not fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The store acted, or found the volume already as the step asks, and
    /// recorded the step.
    Applied,
    /// The key was seen before: the step had already been applied.
    Replayed,
}

/// Why a step was refused or failed.
#[derive(Debug)]
pub enum StepError {
    /// The step's epoch is older than one the volume has seen (0013, "Fence
    /// before acting"): a later holder of the lease has acted.
    Fenced { held: u64 },
    /// Not a positive multiple of [`ALIGN`], or larger than the capacity.
    BadLength,
    /// Room the volume needs that the capacity does not have left.
    NoRoom { need: u64, free: u64 },
    /// A create for a volume that exists with another length.
    Exists { length: u64 },
    /// A create for a volume another VM owns, or an attach for a VM that
    /// does not own the volume.
    Owner,
    /// Something still holds the volume's file open, as handed to a QEMU: an
    /// attach, a detach, a roll back or a delete waits for it to end.
    InUse,
    /// A grow to less than the volume's length.
    Shrink { length: u64 },
    /// A grow on a volume that was never made.
    Missing,
    /// A create for a volume that has a file here and no record. The record was
    /// lost, so the file may be somebody's disk: nothing empties it, and only a
    /// delete of the volume removes it.
    Unrecorded,
    /// A create or grow on a volume that was deleted.
    Deleted,
    /// A roll back to a snapshot the volume does not have.
    NoSnapshot,
    /// A snapshot past [`MAX_SNAPSHOTS`].
    TooManySnapshots,
    /// A snapshot or a grow of a volume of a try, which is promised no room
    /// (0035).
    OfTry,
    /// The volume is not of a try, so it is never ended for room.
    NotOfTry,
    /// Too little is free for a try, or a volume is in too many pieces.
    Try(No),
    /// Nobody has looked at the room lately ([`tries::STALE`]), so nothing
    /// would end a try in time (0035).
    Unwatched,
    /// The file system can't clone a file.
    NoClones,
    /// A volume in more pieces than a snapshot while its VM runs may be
    /// ([`MAX_LIVE_PIECES`]): its VM would stand still too long.
    Pieces { volume: VolumeId, pieces: u64 },
    /// The try the volume was of has ended: only a delete is left.
    Ended,
    /// A roll back to this snapshot did not finish, so the volume's file may
    /// be either one. Repeat it, or delete the volume.
    RollingBack(VolumeId),
    /// The volume's file is not what its record says: a pending grow, a
    /// missing file, or something other than a regular file.
    Mismatch(String),
    /// The image cache refused or failed: an image it does not hold for the
    /// namespace, one longer than the volume, or its own room.
    Image(ImageError),
    /// A record that did not parse.
    Record(RecordError),
    /// A system call failed.
    Io(io::Error),
}

impl fmt::Display for StepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fenced { held } => write!(f, "fenced: the volume has seen epoch {held}"),
            Self::BadLength => write!(
                f,
                "length is not a positive multiple of {ALIGN} within the capacity"
            ),
            Self::NoRoom { need, free } => write!(f, "no room: needs {need} bytes, {free} left"),
            Self::Exists { length } => write!(f, "exists with length {length}"),
            Self::Owner => f.write_str("the volume belongs to another VM"),
            Self::InUse => f.write_str("the volume's file is still open"),
            Self::Shrink { length } => write!(f, "would shrink the volume from {length}"),
            Self::Missing => f.write_str("no such volume"),
            Self::Unrecorded => f.write_str("the volume's file is here and its record is not"),
            Self::Deleted => f.write_str("the volume was deleted"),
            Self::NoSnapshot => f.write_str("no such snapshot"),
            Self::TooManySnapshots => write!(f, "the volume has {MAX_SNAPSHOTS} snapshots"),
            Self::OfTry => f.write_str("the volume is of a try, which is promised no room"),
            Self::NotOfTry => f.write_str("the volume is not of a try"),
            Self::Try(no) => no.fmt(f),
            Self::Unwatched => f.write_str("nobody looks at the room that copies take"),
            Self::NoClones => f.write_str("the file system can't clone a file"),
            Self::Pieces { volume, pieces } => write!(
                f,
                "{volume} is in {pieces} pieces, and a snapshot while its VM runs can have \
                 {MAX_LIVE_PIECES}: stop the VM for it"
            ),
            Self::Ended => f.write_str("the try has ended"),
            Self::RollingBack(name) => write!(f, "a roll back to {name} did not finish"),
            Self::Mismatch(what) => write!(f, "volume file: {what}"),
            Self::Image(e) => e.fmt(f),
            Self::Record(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for StepError {}

impl From<io::Error> for StepError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Errno> for StepError {
    fn from(e: Errno) -> Self {
        Self::Io(e.into())
    }
}

impl From<ImageError> for StepError {
    fn from(e: ImageError) -> Self {
        Self::Image(e)
    }
}

impl From<RecordError> for StepError {
    fn from(e: RecordError) -> Self {
        Self::Record(e)
    }
}

/// What the store reports as node facts (`facts.plg.storage-local.pool`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    /// Bytes the store may promise to volumes.
    pub capacity: u64,
    /// Bytes promised: the sum of live volumes' and their snapshots'
    /// lengths, and of those a restore is writing. A try's volumes are promised
    /// none (0035).
    pub allocated: u64,
    /// Bytes the volumes' files take on disk, which thin volumes keep below
    /// `allocated`.
    pub written: u64,
    /// Live volumes.
    pub volumes: u64,
    /// Their snapshots.
    pub snapshots: u64,
}

/// One volume as the probe finds it, for the driver to compare with
/// desired state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    pub volume: VolumeId,
    /// The record, if there is one.
    pub record: Option<Record>,
    /// The file's length, if there is a file.
    pub file_length: Option<u64>,
}

/// How a store that shares its partition with another service's promises
/// learns of them: called with the bytes this store has promised, or would
/// have, in all, it tells the other so and answers what the other has
/// promised, or `None` while that isn't known.
pub struct Beside(Box<dyn Fn(u64) -> io::Result<Option<u64>> + Send>);

impl Beside {
    pub fn new(says: impl Fn(u64) -> io::Result<Option<u64>> + Send + 'static) -> Self {
        Self(Box::new(says))
    }
}

impl std::fmt::Debug for Beside {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Beside")
    }
}

/// The volume store over one state directory.
#[derive(Debug)]
pub struct Store {
    /// The state directory, held with an exclusive `flock` for the store's
    /// life, so a second process cannot run steps beside this one.
    _lock: OwnedFd,
    volumes: OwnedFd,
    snapshots: OwnedFd,
    state: OwnedFd,
    images: Images,
    capacity: u64,
    /// The other service that promises from this partition, if there is one.
    beside: Option<Beside>,
    /// The copies that the last look wants to stand still.
    low: Vec<VolumeId>,
    /// Whether there may be a try. The look that finds none clears it.
    any_try: bool,
    /// When the last look was that failed in nothing.
    looked: Option<Instant>,
    /// The volumes a restore is writing, with their lengths: promised as a
    /// volume's is, since the restore takes the blocks before there is one.
    restoring: BTreeMap<VolumeId, u64>,
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const PRIVATE: Mode = Mode::RUSR.union(Mode::WUSR);
const PRIVATE_DIR: Mode = Mode::RWXU;

fn file_name(id: &VolumeId) -> String {
    format!("{id}.raw")
}

fn temp_name(id: &VolumeId) -> String {
    format!(".{id}.tmp")
}

/// A volume's file while a create fills it, before its record.
fn new_name(id: &VolumeId) -> String {
    format!(".{id}.new")
}

/// A file a restore is writing, before it is a volume: outside the store's
/// sight, and gone at the next start if it was never made one.
fn restore_name(id: &VolumeId) -> String {
    format!(".{id}.restore")
}

/// `<volume>@<snapshot>.raw`: `@` is in no id, so the name splits one way.
fn snapshot_file(id: &VolumeId, name: &VolumeId) -> String {
    format!("{id}@{name}.raw")
}

fn snapshot_temp(id: &VolumeId, name: &VolumeId) -> String {
    format!(".{id}@{name}.tmp")
}

/// Copies `length` bytes from `src` to `dst`, which it truncates first, and
/// leaves every hole in `src` a hole in `dst`: only the extents
/// `SEEK_DATA` finds are copied, in the kernel.
fn copy_sparse(src: impl AsFd, dst: impl AsFd, length: u64) -> Result<(), StepError> {
    ftruncate(&dst, 0)?;
    ftruncate(&dst, length)?;
    let mut at = 0u64;
    while at < length {
        let data = match seek(&src, SeekFrom::Data(at)) {
            Ok(data) => data,
            Err(Errno::NXIO) => break,
            Err(e) => return Err(e.into()),
        };
        if data >= length {
            break;
        }
        let hole = seek(&src, SeekFrom::Hole(data))?.min(length);
        let (mut from, mut to) = (data, data);
        while from < hole {
            let chunk = usize::try_from(hole.saturating_sub(from))
                .unwrap_or(usize::MAX)
                .min(1 << 30);
            if copy_file_range(&src, Some(&mut from), &dst, Some(&mut to), chunk)? == 0 {
                return Err(StepError::Mismatch("source shorter than its length".into()));
            }
        }
        at = hole;
    }
    Ok(())
}

fn open_dir(parent: impl AsFd, name: &str) -> io::Result<OwnedFd> {
    match mkdirat(&parent, name, PRIVATE_DIR) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(openat(&parent, name, DIR_FLAGS, Mode::empty())?)
}

fn regular_length(fd: impl AsFd) -> io::Result<u64> {
    let st = fstat(fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::other("not a regular file"));
    }
    u64::try_from(st.st_size).map_err(|_| io::Error::other("negative size"))
}

impl Store {
    /// Opens the store at `root`, which must exist and be a directory that
    /// is not a symlink, and locks it. `capacity` is what the store may
    /// promise to volumes: the init's project quota on the directory less
    /// a margin for the records.
    pub fn open(root: &Path, capacity: u64) -> Result<Self, StepError> {
        Self::open_with_images(root, capacity, DEFAULT_IMAGE_LIMIT)
    }

    /// As [`Self::open`], with the image cache's limit from the config. The
    /// cache shares the directory's quota, so `capacity` leaves it out.
    pub fn open_with_images(
        root: &Path,
        capacity: u64,
        image_limit: u64,
    ) -> Result<Self, StepError> {
        let root = rustix::fs::open(root, DIR_FLAGS, Mode::empty())?;
        match flock(&root, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => {
                return Err(StepError::Io(io::Error::other(
                    "another process holds the store",
                )));
            }
            Err(e) => return Err(e.into()),
        }
        let volumes = open_dir(&root, "volumes")?;
        let snapshots = open_dir(&root, "snapshots")?;
        let state = open_dir(&root, "state")?;
        let images = Images::open_dir(&root, image_limit)?;
        fsync(&root)?;
        let mut store = Self {
            _lock: root,
            volumes,
            snapshots,
            state,
            images,
            capacity,
            beside: None,
            low: Vec::new(),
            any_try: true,
            restoring: BTreeMap::new(),
            looked: None,
        };
        store.finish_creates()?;
        Ok(store)
    }

    /// Finishes what a crash left of creates. A filled file whose record was
    /// written gets its name; one without a record was promised to nobody and
    /// goes. One volume that can't be finished doesn't hold up the others: it
    /// stays without a file, and is reported so.
    fn finish_creates(&mut self) -> Result<(), StepError> {
        for name in Self::names(&self.volumes)? {
            // A restore that stopped with this program: begun again whole.
            if let Some(id) = name
                .strip_prefix('.')
                .and_then(|n| n.strip_suffix(".restore"))
                .and_then(|n| VolumeId::new(n).ok())
            {
                let _ = self.abandon_restore(&id);
                continue;
            }
            let Some(id) = name
                .strip_prefix('.')
                .and_then(|n| n.strip_suffix(".new"))
                .and_then(|n| VolumeId::new(n).ok())
            else {
                continue;
            };
            let _ = match self.read_record(&id) {
                Ok(Some(r)) if !r.deleted => self.name_new(&id),
                Ok(_) => self.remove_new(&id),
                Err(_) => Ok(()),
            };
        }
        Ok(())
    }

    /// Gives the file a create has filled its volume's name, if there is one
    /// waiting, and never takes the place of another file.
    fn name_new(&self, id: &VolumeId) -> Result<(), StepError> {
        match renameat_with(
            &self.volumes,
            new_name(id),
            &self.volumes,
            file_name(id),
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => fsync(&self.volumes)?,
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    fn remove_new(&self, id: &VolumeId) -> Result<(), StepError> {
        match unlinkat(&self.volumes, new_name(id), AtFlags::empty()) {
            Ok(()) => fsync(&self.volumes)?,
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// The machine's image cache.
    pub fn images(&self) -> &Images {
        &self.images
    }

    pub fn images_mut(&mut self) -> &mut Images {
        &mut self.images
    }

    /// Runs one step: checks the fence, raises it, acts and records the step.
    /// A higher epoch is kept even when the step is then replayed or refused
    /// (0013, "The fencing token"), so a holder that was replaced cannot act
    /// after the new one was answered.
    pub fn step(&mut self, step: &Step) -> Result<Outcome, StepError> {
        let id = &step.volume;
        let mut record = self.read_record(id)?;
        if let Some(r) = &mut record {
            if step.epoch < r.epoch {
                return Err(StepError::Fenced { held: r.epoch });
            }
            if step.epoch > r.epoch {
                r.epoch = step.epoch;
                self.write_record(id, r)?;
            }
            // A create that was recorded and not finished.
            if !r.deleted {
                self.name_new(id)?;
            }
            if r.keys.contains(&step.key) {
                // A delete that was recorded and then interrupted before its
                // files went: finish it.
                if r.deleted {
                    self.remove_file(id)?;
                }
                self.remove_unlisted_snapshots(id, r)?;
                return Ok(Outcome::Replayed);
            }
        }
        match &step.action {
            Action::Create { length, owner } => {
                self.create(step, record, *length, Some(owner), Of::Nothing)
            }
            Action::CreateFromImage {
                length,
                owner,
                image,
                namespace,
            } => {
                let of = Of::Image(image, namespace);
                self.create(step, record, *length, Some(owner), of)
            }
            Action::CreateFromSnapshot {
                length,
                owner,
                volume,
                snapshot,
            } => {
                let of = Of::Snapshot(volume, snapshot);
                self.create(step, record, *length, owner.as_ref(), of)
            }
            Action::CreateRestored { length, owner } => {
                self.create(step, record, *length, owner.as_ref(), Of::Restored)
            }
            Action::Grow { length } => self.grow(step, record, *length),
            Action::Delete => self.delete(step, record),
            Action::Snapshot { name } => self.snapshot(step, record, name),
            Action::RollBack { name, number } => self.roll_back(step, record, name, *number),
            Action::DeleteSnapshot { name } => self.delete_snapshot(step, record, name),
            Action::Hand { owner } => self.hand(step, record, owner),
            Action::Keep => self.keep(step, record),
        }
    }

    fn check_length(&self, length: u64) -> Result<(), StepError> {
        if length == 0 || !length.is_multiple_of(ALIGN) || length > self.capacity {
            return Err(StepError::BadLength);
        }
        Ok(())
    }

    fn check_room(&self, need: u64) -> Result<(), StepError> {
        let allocated = self.facts()?.allocated;
        // Said before the other's is read, so that two that promise at once
        // see one another.
        let capacity = self.left_by_beside(allocated.saturating_add(need))?;
        let free = capacity.saturating_sub(allocated);
        if need > free {
            self.left_by_beside(allocated)?;
            return Err(StepError::NoRoom { need, free });
        }
        Ok(())
    }

    fn create(
        &mut self,
        step: &Step,
        record: Option<Record>,
        length: u64,
        owner: Option<&VolumeId>,
        of: Of<'_>,
    ) -> Result<Outcome, StepError> {
        self.check_length(length)?;
        if let Some(r) = record {
            if r.deleted {
                return Err(StepError::Deleted);
            }
            Self::settled(&r)?;
            if r.owner.as_ref() != owner {
                return Err(StepError::Owner);
            }
            if r.length != length {
                return Err(StepError::Exists { length: r.length });
            }
            // Already as asked, if its file is still there: record the step.
            if self.file_length(&step.volume)?.is_none() {
                return Err(StepError::Mismatch(format!("{}: no file", step.volume)));
            }
            return self.commit(step, Some(r), length, false);
        }
        if self.file_length(&step.volume)?.is_some() {
            return Err(StepError::Unrecorded);
        }
        // A restore was promised its room when it began.
        let promised = match of {
            Of::Restored => self.restoring.get(&step.volume).copied().unwrap_or(0),
            _ => 0,
        };
        self.check_room(length.saturating_sub(promised))?;
        // Its source first, so a create that is refused for it leaves no file.
        let source = match of {
            Of::Nothing | Of::Restored => None,
            Of::Image(id, namespace) => Some(self.images.open(namespace, id)?),
            Of::Snapshot(volume, name) => {
                let of = self.read_record(volume)?;
                let of = of.ok_or(StepError::NoSnapshot)?;
                Some(self.open_snapshot_file(volume, &of, name)?)
            }
        };
        if source.as_ref().is_some_and(|(_, has)| *has > length) {
            return Err(StepError::BadLength);
        }
        // Filled under a name of its own. The record comes before the volume's
        // own name, so a file under that name always had a record, and one that
        // has none now is never taken for a create's leftover.
        self.remove_new(&step.volume)?;
        let filled = if matches!(of, Of::Restored) {
            self.take_restored(&step.volume, length)
        } else {
            self.fill(&step.volume, source, length)
        };
        if let Err(e) = filled {
            // A copy that stops, on a full disk say, gives its room back.
            self.remove_new(&step.volume)?;
            return Err(e);
        }
        let fresh = Record {
            epoch: step.epoch,
            length,
            deleted: false,
            owner: owner.cloned(),
            of_try: None,
            attach: 0,
            version: 0,
            attached: false,
            snapshots: Vec::new(),
            rolling: None,
            rolled: 0,
            keys: Default::default(),
        };
        let outcome = self.commit(step, Some(fresh), length, false)?;
        self.name_new(&step.volume)?;
        Ok(outcome)
    }

    /// A new file for a restore to write one disk of a backup into, `length`
    /// long and empty, in place of one an earlier try left. The volume must
    /// not exist, and there must be room for it now; the step that makes it
    /// ([`Action::CreateRestored`]) looks again. The store is not needed while
    /// the restore writes.
    pub fn restore_target(&mut self, id: &VolumeId, length: u64) -> Result<OwnedFd, StepError> {
        self.check_length(length)?;
        if let Some(r) = self.read_record(id)? {
            return Err(if r.deleted {
                StepError::Deleted
            } else {
                StepError::Exists { length: r.length }
            });
        }
        if self.file_length(id)?.is_some() {
            return Err(StepError::Unrecorded);
        }
        self.abandon_restore(id)?;
        self.check_room(length)?;
        let fd = openat(
            &self.volumes,
            restore_name(id),
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE,
        )?;
        self.restoring.insert(id.clone(), length);
        ftruncate(&fd, length)?;
        Ok(fd)
    }

    /// Removes what a restore left that never became a volume.
    pub fn abandon_restore(&mut self, id: &VolumeId) -> Result<(), StepError> {
        match unlinkat(&self.volumes, restore_name(id), AtFlags::empty()) {
            Ok(()) => fsync(&self.volumes)?,
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        self.restoring.remove(id);
        Ok(())
    }

    /// Moves a restore's file, flushed and `length` long, to where a create
    /// fills its file.
    fn take_restored(&mut self, id: &VolumeId, length: u64) -> Result<(), StepError> {
        let fd = match openat(
            &self.volumes,
            restore_name(id),
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                return Err(StepError::Mismatch(format!("{id}: no restored file")));
            }
            Err(e) => return Err(e.into()),
        };
        let have = regular_length(&fd).map_err(|e| StepError::Mismatch(e.to_string()))?;
        if have != length {
            return Err(StepError::Mismatch(format!(
                "{id}: restored file is {have} bytes, not {length}"
            )));
        }
        fsync(&fd)?;
        renameat_with(
            &self.volumes,
            restore_name(id),
            &self.volumes,
            new_name(id),
            RenameFlags::NOREPLACE,
        )?;
        self.restoring.remove(id);
        fsync(&self.volumes)?;
        Ok(())
    }

    /// A create's file, `length` long: empty, or a copy of an image's or a
    /// snapshot's.
    fn fill(
        &self,
        id: &VolumeId,
        source: Option<(OwnedFd, u64)>,
        length: u64,
    ) -> Result<(), StepError> {
        let fd = openat(
            &self.volumes,
            new_name(id),
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE,
        )?;
        if let Some((of, has)) = source {
            copy_sparse(&of, &fd, has)?;
        }
        ftruncate(&fd, length)?;
        fsync(&fd)?;
        fsync(&self.volumes)?;
        Ok(())
    }

    fn grow(
        &mut self,
        step: &Step,
        record: Option<Record>,
        length: u64,
    ) -> Result<Outcome, StepError> {
        self.check_length(length)?;
        let r = record.ok_or(StepError::Missing)?;
        if r.deleted {
            return Err(StepError::Deleted);
        }
        Self::settled(&r)?;
        if r.of_try.is_some() {
            return Err(StepError::OfTry);
        }
        if length < r.length {
            return Err(StepError::Shrink { length: r.length });
        }
        self.check_room(length.saturating_sub(r.length))?;
        let fd = match openat(
            &self.volumes,
            file_name(&step.volume),
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                return Err(StepError::Mismatch(format!("{}: no file", step.volume)));
            }
            Err(e) => return Err(e.into()),
        };
        let have = regular_length(&fd).map_err(|e| StepError::Mismatch(e.to_string()))?;
        // A short file has lost data, which growing it would hide.
        if have < r.length {
            return Err(StepError::Mismatch(format!(
                "{}: file is {have} bytes, record {}",
                step.volume, r.length
            )));
        }
        // A longer one is from a grow that stopped before its record, or was
        // written past its end. No guest was promised that part, so the file
        // is cut to the length asked for, the record's own included.
        if have != length {
            ftruncate(&fd, length)?;
            fsync(&fd)?;
        }
        self.commit(step, Some(r), length, false)
    }

    fn delete(&mut self, step: &Step, record: Option<Record>) -> Result<Outcome, StepError> {
        self.unused(&step.volume)?;
        // Record first, then remove: a crash in between leaves a deleted
        // record and files, which a replay of the step or a sweep removes.
        // The files go whatever the record lists, since a volume whose record was
        // lost can be deleted too.
        let outcome = self.commit(step, record, 0, true)?;
        self.remove_new(&step.volume)?;
        self.remove_file(&step.volume)?;
        for (id, name) in self.snapshot_files()? {
            if id == step.volume {
                self.remove_snapshot_file(&id, &name)?;
            }
        }
        // The room is back. If this can't be said now, the next look at the
        // capacity says it.
        let _ = self.capacity();
        Ok(outcome)
    }

    fn hand(
        &mut self,
        step: &Step,
        record: Option<Record>,
        owner: &VolumeId,
    ) -> Result<Outcome, StepError> {
        let mut r = Self::live(record)?;
        Self::settled(&r)?;
        if r.owner.as_ref() != Some(owner) {
            self.unused(&step.volume)?;
            r.owner = Some(owner.clone());
            r.attach = 0;
            r.version = 0;
            r.attached = false;
        }
        let length = r.length;
        self.commit(step, Some(r), length, false)
    }

    fn keep(&mut self, step: &Step, record: Option<Record>) -> Result<Outcome, StepError> {
        let mut r = Self::live(record)?;
        if let Some(of) = &r.of_try {
            if of.ended {
                return Err(StepError::Ended);
            }
            // One whose clone was never made is no disk.
            self.open_volume_file(&step.volume, r.length)?;
            self.check_room(r.length)?;
            r.of_try = None;
        }
        let length = r.length;
        self.commit(step, Some(r), length, false)
    }

    fn live(record: Option<Record>) -> Result<Record, StepError> {
        let r = record.ok_or(StepError::Missing)?;
        if r.deleted {
            return Err(StepError::Deleted);
        }
        Ok(r)
    }

    /// Refuses a volume whose roll back was interrupted.
    fn settled(r: &Record) -> Result<(), StepError> {
        match &r.rolling {
            Some(name) => Err(StepError::RollingBack(name.clone())),
            None => Ok(()),
        }
    }

    fn open_volume_file(&self, id: &VolumeId, length: u64) -> Result<OwnedFd, StepError> {
        let fd = match openat(
            &self.volumes,
            file_name(id),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Err(StepError::Mismatch(format!("{id}: no file"))),
            Err(e) => return Err(e.into()),
        };
        let have = regular_length(&fd).map_err(|e| StepError::Mismatch(format!("{id}: {e}")))?;
        if have != length {
            return Err(StepError::Mismatch(format!(
                "{id}: file is {have} bytes, record {length}"
            )));
        }
        Ok(fd)
    }

    /// Copies `src` into a new file `temp` in `dir`, runs `ready` once the
    /// copy is on disk, and renames it to `name`. The temporary file is
    /// removed if anything fails, so a failed copy leaves nothing behind and
    /// a finished one appears whole.
    fn copy_into(
        dir: &OwnedFd,
        src: &OwnedFd,
        length: u64,
        temp: &str,
        name: &str,
        ready: impl FnOnce() -> Result<(), StepError>,
    ) -> Result<(), StepError> {
        let copied = (|| -> Result<(), StepError> {
            let fd = openat(
                dir,
                temp,
                OFlags::RDWR | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                PRIVATE,
            )?;
            regular_length(&fd).map_err(|e| StepError::Mismatch(e.to_string()))?;
            copy_sparse(src, &fd, length)?;
            fsync(&fd)?;
            ready()?;
            renameat(dir, temp, dir, name)?;
            fsync(dir)?;
            Ok(())
        })();
        if copied.is_err() {
            let _ = unlinkat(dir, temp, AtFlags::empty());
        }
        copied
    }

    fn snapshot(
        &mut self,
        step: &Step,
        record: Option<Record>,
        name: &VolumeId,
    ) -> Result<Outcome, StepError> {
        let mut r = Self::live(record)?;
        Self::settled(&r)?;
        if r.snapshots.iter().any(|(n, _)| n == name) {
            let length = r.length;
            return self.commit(step, Some(r), length, false);
        }
        if r.of_try.is_some() {
            return Err(StepError::OfTry);
        }
        if r.snapshots.len() >= MAX_SNAPSHOTS {
            return Err(StepError::TooManySnapshots);
        }
        self.check_room(r.length)?;
        let id = &step.volume;
        let src = self.open_volume_file(id, r.length)?;
        Self::copy_into(
            &self.snapshots,
            &src,
            r.length,
            &snapshot_temp(id, name),
            &snapshot_file(id, name),
            || Ok(()),
        )?;
        r.snapshots.push((name.clone(), r.length));
        let length = r.length;
        self.commit(step, Some(r), length, false)
    }

    /// The snapshot `name` of the volume `id`, whose record is `r`, and its
    /// length: only as long as the record has it.
    fn open_snapshot_file(
        &self,
        id: &VolumeId,
        r: &Record,
        name: &VolumeId,
    ) -> Result<(OwnedFd, u64), StepError> {
        let Some(&(_, length)) = r.snapshots.iter().find(|(n, _)| n == name) else {
            return Err(StepError::NoSnapshot);
        };
        let src = match openat(
            &self.snapshots,
            snapshot_file(id, name),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                return Err(StepError::Mismatch(format!("{id}@{name}: no file")));
            }
            Err(e) => return Err(e.into()),
        };
        let have =
            regular_length(&src).map_err(|e| StepError::Mismatch(format!("{id}@{name}: {e}")))?;
        if have != length {
            return Err(StepError::Mismatch(format!(
                "{id}@{name}: file is {have} bytes, record {length}"
            )));
        }
        Ok((src, length))
    }

    fn roll_back(
        &mut self,
        step: &Step,
        record: Option<Record>,
        name: &VolumeId,
        number: u64,
    ) -> Result<Outcome, StepError> {
        let mut r = Self::live(record)?;
        if r.rolling.is_none() && r.rolled >= number {
            let length = r.length;
            return self.commit(step, Some(r), length, false);
        }
        let id = &step.volume;
        let (src, length) = self.open_snapshot_file(id, &r, name)?;
        self.check_room(length.saturating_sub(r.length))?;
        self.unused(id)?;
        // The record says so before the file changes, because the file alone
        // cannot: one of the same length looks like the old one, and a longer
        // one like a grow to finish.
        r.rolling = Some(name.clone());
        Self::copy_into(
            &self.volumes,
            &src,
            length,
            &temp_name(id),
            &file_name(id),
            || self.write_record(id, &r),
        )?;
        r.rolling = None;
        r.rolled = r.rolled.max(number);
        self.commit(step, Some(r), length, false)
    }

    fn delete_snapshot(
        &mut self,
        step: &Step,
        record: Option<Record>,
        name: &VolumeId,
    ) -> Result<Outcome, StepError> {
        let mut r = Self::live(record)?;
        Self::settled(&r)?;
        r.snapshots.retain(|(n, _)| n != name);
        let length = r.length;
        let outcome = self.commit(step, Some(r), length, false)?;
        self.remove_snapshot_file(&step.volume, name)?;
        Ok(outcome)
    }

    fn remove_snapshot_file(&self, id: &VolumeId, name: &VolumeId) -> Result<(), StepError> {
        match unlinkat(&self.snapshots, snapshot_file(id, name), AtFlags::empty()) {
            Ok(()) => fsync(&self.snapshots)?,
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// The snapshot files on disk, as (volume, snapshot) pairs.
    fn snapshot_files(&self) -> Result<Vec<(VolumeId, VolumeId)>, StepError> {
        let mut out = Vec::new();
        for file in Self::names(&self.snapshots)? {
            let Some((id, name)) = file.strip_suffix(".raw").and_then(|s| s.split_once('@')) else {
                continue;
            };
            if let (Ok(id), Ok(name)) = (VolumeId::new(id), VolumeId::new(name)) {
                out.push((id, name));
            }
        }
        Ok(out)
    }

    fn remove_unlisted_snapshots(&self, id: &VolumeId, r: &Record) -> Result<(), StepError> {
        for (vol, name) in self.snapshot_files()? {
            if vol == *id && !r.snapshots.iter().any(|(n, _)| *n == name) {
                self.remove_snapshot_file(id, &name)?;
            }
        }
        Ok(())
    }

    fn commit(
        &mut self,
        step: &Step,
        record: Option<Record>,
        length: u64,
        deleted: bool,
    ) -> Result<Outcome, StepError> {
        let mut r = record.unwrap_or(Record {
            epoch: step.epoch,
            length,
            deleted,
            owner: None,
            of_try: None,
            attach: 0,
            version: 0,
            attached: false,
            snapshots: Vec::new(),
            rolling: None,
            rolled: 0,
            keys: Default::default(),
        });
        r.length = length;
        r.deleted = deleted;
        if deleted {
            r.snapshots.clear();
            r.rolling = None;
            r.attached = false;
        }
        r.remember(step.key.clone());
        self.write_record(&step.volume, &r)?;
        Ok(Outcome::Applied)
    }

    fn remove_file(&self, id: &VolumeId) -> Result<(), StepError> {
        match unlinkat(&self.volumes, file_name(id), AtFlags::empty()) {
            Ok(()) => fsync(&self.volumes)?,
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    fn read_record(&self, id: &VolumeId) -> Result<Option<Record>, StepError> {
        let fd = match openat(
            &self.state,
            id.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        regular_length(&fd).map_err(|e| StepError::Mismatch(format!("record {id}: {e}")))?;
        let mut text = String::new();
        File::from(fd).take(MAX_RECORD).read_to_string(&mut text)?;
        Ok(Some(Record::decode(&text)?))
    }

    fn write_record(&self, id: &VolumeId, r: &Record) -> Result<(), StepError> {
        let temp = temp_name(id);
        let fd = openat(
            &self.state,
            &temp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE,
        )?;
        let mut file = File::from(fd);
        file.write_all(r.encode().as_bytes())?;
        fsync(&file)?;
        renameat(&self.state, &temp, &self.state, id.as_str())?;
        fsync(&self.state)?;
        Ok(())
    }

    /// Opens a volume's file, which is locked until its last descriptor is
    /// closed. Its length must be the record's: after a grow that was
    /// interrupted before its record, a grow to the length wanted, the
    /// record's own included, comes first, so a guest never sees a disk larger
    /// than was promised.
    fn open_file(
        &self,
        id: &VolumeId,
        r: &Record,
        read_only: bool,
        direct: bool,
    ) -> Result<OwnedFd, StepError> {
        Self::settled(r)?;
        if r.of_try.as_ref().is_some_and(|t| t.ended) {
            return Err(StepError::Ended);
        }
        let mut flags = OFlags::NOFOLLOW | OFlags::CLOEXEC;
        flags |= if read_only {
            OFlags::RDONLY
        } else {
            OFlags::RDWR
        };
        if direct {
            flags |= OFlags::DIRECT;
        }
        let fd = match openat(&self.volumes, file_name(id), flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Err(StepError::Mismatch(format!("{id}: no file"))),
            Err(e) => return Err(e.into()),
        };
        let length = regular_length(&fd).map_err(|e| StepError::Mismatch(format!("{id}: {e}")))?;
        if length != r.length {
            return Err(StepError::Mismatch(format!(
                "{id}: file is {length} bytes, record {}",
                r.length
            )));
        }
        // The lock belongs to this open file, wherever its descriptor goes
        // and however often it is copied, and ends with the last copy. So
        // while a QEMU has the file nothing else gets it to write, whatever a
        // driver believes of that QEMU.
        let lock = if read_only {
            FlockOperation::NonBlockingLockShared
        } else {
            FlockOperation::NonBlockingLockExclusive
        };
        match flock(&fd, lock) {
            Ok(()) => Ok(fd),
            Err(Errno::WOULDBLOCK) => Err(StepError::InUse),
            Err(e) => Err(e.into()),
        }
    }

    /// Refuses a volume whose file something still has from [`Self::attach`].
    /// Only this process opens volumes, so what it says holds until the next
    /// attach.
    fn unused(&self, id: &VolumeId) -> Result<(), StepError> {
        let fd = match openat(
            &self.volumes,
            file_name(id),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(()),
            Err(Errno::WOULDBLOCK) => Err(StepError::InUse),
            Err(e) => Err(e.into()),
        }
    }

    /// Opens a volume for `vm`'s QEMU at the claim's `epoch`, for the VM's
    /// desired `version` (storage-local.md, "The attach socket"): only for
    /// the VM that owns it (L2), never below the highest epoch an attach or
    /// detach carried (L3), only at its record's length and not while rolling
    /// back (L4), read-only when the disk is (L5), and not to write while an
    /// earlier attach's file is still open anywhere (L6). `direct` asks for
    /// `O_DIRECT`, which QEMU's `cache=none` uses; a filesystem without it
    /// refuses. The epoch is recorded before anything else is checked, so a
    /// newer holder fences the older ones even when it is refused. Returns
    /// the file and its length.
    pub fn attach(
        &mut self,
        id: &VolumeId,
        vm: &VolumeId,
        epoch: u64,
        version: u64,
        read_only: bool,
        direct: bool,
    ) -> Result<(OwnedFd, u64), StepError> {
        let mut r = self.read_record(id)?.ok_or(StepError::Missing)?;
        if r.deleted {
            return Err(StepError::Deleted);
        }
        if r.owner.as_ref() != Some(vm) {
            return Err(StepError::Owner);
        }
        if epoch < r.attach {
            return Err(StepError::Fenced { held: r.attach });
        }
        if epoch > r.attach {
            r.attach = epoch;
            self.write_record(id, &r)?;
        }
        let fd = self.open_file(id, &r, read_only, direct)?;
        // Before the file leaves: an attach nobody recorded would be missed
        // by whoever asks what is attached.
        if !r.attached || r.version != version {
            r.attached = true;
            r.version = version;
            self.write_record(id, &r)?;
        }
        Ok((fd, r.length))
    }

    /// Records `vm`'s volumes as no longer attached at the claim's `epoch`,
    /// which fences lower ones from then on. It closes nothing: QEMU holds
    /// the only descriptors, so it is refused while one is still open
    /// ([`StepError::InUse`]). It is refused too when a volume of the VM has
    /// seen a higher epoch. Nothing is recorded then. Returns how many were
    /// attached.
    pub fn detach(&mut self, vm: &VolumeId, epoch: u64) -> Result<usize, StepError> {
        let mut owned = Vec::new();
        for name in Self::names(&self.state)? {
            let Ok(id) = VolumeId::new(&name) else {
                continue;
            };
            let Some(r) = self.read_record(&id)? else {
                continue;
            };
            if r.owner.as_ref() == Some(vm) && !r.deleted {
                owned.push((id, r));
            }
        }
        if let Some(held) = owned.iter().map(|(_, r)| r.attach).max()
            && epoch < held
        {
            return Err(StepError::Fenced { held });
        }
        for (id, _) in &owned {
            self.unused(id)?;
        }
        let mut changed = 0usize;
        for (id, mut r) in owned {
            if r.attached {
                changed = changed.saturating_add(1);
            } else if r.attach == epoch {
                continue;
            }
            r.attached = false;
            r.attach = epoch;
            self.write_record(&id, &r)?;
        }
        Ok(changed)
    }

    /// The tries there are, each with its volumes, for [`crate::tries::look`].
    /// `pieces` counts the pieces of a volume's file. An ended volume is not in
    /// it once its file is empty. Until then, and while another volume of its
    /// copy hasn't ended, the copy is there with its time over: the end was
    /// interrupted, or a VM that isn't paused has written to the file since.
    /// One volume that can't be read doesn't hide the others: a record that
    /// doesn't parse has no mark, and a file whose pieces can't be counted has
    /// as many as a try may have.
    pub fn tries(
        &self,
        mut pieces: impl FnMut(&VolumeId, OwnedFd) -> io::Result<u64>,
    ) -> Result<Vec<Try>, StepError> {
        let mut out: Vec<Try> = Vec::new();
        for name in Self::names(&self.state)? {
            let Ok(id) = VolumeId::new(&name) else {
                continue;
            };
            let Ok(Some(r)) = self.read_record(&id) else {
                continue;
            };
            let Some(of) = r.of_try.filter(|_| !r.deleted) else {
                continue;
            };
            let ends = if of.ended { 0 } else { of.ends };
            let volume = match self.file_length(&id) {
                Ok(None) => None,
                Ok(Some((0, 0))) if of.ended => None,
                _ => {
                    let count = openat(
                        &self.volumes,
                        file_name(&id),
                        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                        Mode::empty(),
                    )
                    .map_err(io::Error::from)
                    .and_then(|fd| pieces(&id, fd))
                    .unwrap_or(MAX_PIECES);
                    Some((id.clone(), count))
                }
            };
            let at = match out.iter().position(|t| t.copy == of.copy) {
                Some(at) => at,
                None => {
                    out.push(Try {
                        copy: of.copy,
                        ends,
                        volumes: Vec::new(),
                    });
                    out.len().saturating_sub(1)
                }
            };
            if let Some(t) = out.get_mut(at) {
                t.ends = t.ends.min(ends);
                t.volumes.extend(volume);
            }
        }
        out.retain(|t| !t.volumes.is_empty());
        Ok(out)
    }

    /// Ends one volume of a try and gives its room back, while a QEMU may
    /// still have the file. This is the one place where the store takes data
    /// away with no step that asks for it, and it takes only a volume whose
    /// record has the mark (0035).
    ///
    /// The file is emptied and not removed. Removing it would give nothing
    /// back while it is open, and what a VM that isn't paused then writes
    /// would be in a file with no name, where no later look finds it. So the
    /// driver stops the VM and deletes the volume as it always does. The
    /// record says so first: an emptied file is never opened as a disk. On a
    /// disk that is full already there is no room to write the record, so
    /// there the file is emptied before it. Repeating it empties the file
    /// again.
    pub fn end_try(&mut self, id: &VolumeId) -> Result<(), StepError> {
        let mut r = Self::live(self.read_record(id)?)?;
        let Some(of) = &mut r.of_try else {
            return Err(StepError::NotOfTry);
        };
        let written = if of.ended {
            Ok(())
        } else {
            of.ended = true;
            self.write_record(id, &r)
        };
        let full =
            matches!(&written, Err(StepError::Io(e)) if e.kind() == io::ErrorKind::StorageFull);
        if !full {
            written?;
        }
        self.empty(id)?;
        if full {
            self.write_record(id, &r)?;
        }
        Ok(())
    }

    /// Gives back all the room of a volume's file, if it has one.
    fn empty(&self, id: &VolumeId) -> Result<(), StepError> {
        let fd = match openat(
            &self.volumes,
            file_name(id),
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        regular_length(&fd).map_err(|e| StepError::Mismatch(format!("{id}: {e}")))?;
        ftruncate(&fd, 0)?;
        fsync(&fd)?;
        Ok(())
    }

    fn names(dir: impl AsFd) -> Result<Vec<String>, StepError> {
        let mut out = Vec::new();
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if name != "." && name != ".." {
                out.push(name.to_owned());
            }
        }
        out.sort();
        Ok(out)
    }

    fn file_length(&self, id: &VolumeId) -> Result<Option<(u64, u64)>, StepError> {
        let fd = match openat(
            &self.volumes,
            file_name(id),
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let st = fstat(&fd)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(StepError::Mismatch(format!("{id}: not a regular file")));
        }
        let length = u64::try_from(st.st_size).unwrap_or(0);
        let blocks = u64::try_from(st.st_blocks).unwrap_or(0).saturating_mul(512);
        Ok(Some((length, blocks)))
    }

    /// Every volume with a record or a file, by id.
    pub fn probe(&self) -> Result<Vec<Observed>, StepError> {
        let mut ids = std::collections::BTreeSet::new();
        for name in Self::names(&self.state)? {
            if let Ok(id) = VolumeId::new(&name) {
                ids.insert(id);
            }
        }
        for name in Self::names(&self.volumes)? {
            if let Some(id) = name
                .strip_suffix(".raw")
                .and_then(|s| VolumeId::new(s).ok())
            {
                ids.insert(id);
            }
        }
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            // One that can't be read doesn't hide the others: nothing is known
            // of it, and [`Self::see`] gives its error to who asks for it.
            match self.see(&id) {
                Ok(seen) => out.push(seen),
                Err(StepError::Record(_) | StepError::Mismatch(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// Opens snapshot `name` of volume `id` to read, with its length: what a
    /// backup reads, through `nl-backup` (vm-backup.md, B6). The file is the
    /// one the record names, at the length the record has for it.
    pub fn open_snapshot(
        &self,
        id: &VolumeId,
        name: &VolumeId,
    ) -> Result<(OwnedFd, u64), StepError> {
        let r = Self::live(self.read_record(id)?)?;
        let Some(&(_, length)) = r.snapshots.iter().find(|(n, _)| n == name) else {
            return Err(StepError::NoSnapshot);
        };
        let fd = match openat(
            &self.snapshots,
            snapshot_file(id, name),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                return Err(StepError::Mismatch(format!("{id}@{name}: no file")));
            }
            Err(e) => return Err(e.into()),
        };
        let have =
            regular_length(&fd).map_err(|e| StepError::Mismatch(format!("{id}@{name}: {e}")))?;
        if have != length {
            return Err(StepError::Mismatch(format!(
                "{id}@{name}: file is {have} bytes, record {length}"
            )));
        }
        Ok((fd, length))
    }

    /// One volume's record and file.
    pub fn see(&self, id: &VolumeId) -> Result<Observed, StepError> {
        Ok(Observed {
            volume: id.clone(),
            record: self.read_record(id)?,
            file_length: self.file_length(id)?.map(|(length, _)| length),
        })
    }

    /// Whether a VM has the volume's disk open now. `attached` says no such
    /// thing: a VM that stopped keeps its volumes until it is let go of. Only
    /// this store opens the file, so while it is held nobody can begin to.
    pub fn in_use(&self, id: &VolumeId) -> Result<bool, StepError> {
        let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match openat(&self.volumes, file_name(id), flags, Mode::empty()) {
            Ok(fd) => Ok(crate::sys::others_write(fd)?),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// The bytes that the store may promise to volumes: what the other
    /// service on the partition has promised is not among them, and while
    /// that isn't known there is no more than what is promised already.
    pub fn capacity(&self) -> Result<u64, StepError> {
        self.left_by_beside(self.facts()?.allocated)
    }

    /// Shares the partition's room with another service from now on.
    pub fn share(&mut self, beside: Beside) -> Result<(), StepError> {
        self.beside = Some(beside);
        self.capacity().map(drop)
    }

    /// The capacity less what the other service has promised, once it is
    /// told that this store has promised `promised` in all.
    fn left_by_beside(&self, promised: u64) -> Result<u64, StepError> {
        let Some(Beside(says)) = &self.beside else {
            return Ok(self.capacity);
        };
        Ok(match says(promised)? {
            Some(others) => self.capacity.saturating_sub(others),
            None => self.facts()?.allocated.min(self.capacity),
        })
    }

    /// The pool's facts, from the records and the files.
    pub fn facts(&self) -> Result<Facts, StepError> {
        let mut facts = Facts {
            capacity: self.capacity,
            allocated: 0,
            written: 0,
            volumes: 0,
            snapshots: 0,
        };
        for name in Self::names(&self.state)? {
            let Ok(id) = VolumeId::new(&name) else {
                continue;
            };
            let r = match self.read_record(&id) {
                Ok(Some(r)) => r,
                Ok(None) => continue,
                // What was promised isn't known. The file says how long the
                // volume was, so its room isn't given to another.
                Err(StepError::Record(_) | StepError::Mismatch(_)) => {
                    if let Ok(Some((length, blocks))) = self.file_length(&id) {
                        facts.allocated = facts.allocated.saturating_add(length);
                        facts.written = facts.written.saturating_add(blocks);
                    }
                    facts.volumes = facts.volumes.saturating_add(1);
                    continue;
                }
                Err(e) => return Err(e),
            };
            if r.deleted {
                continue;
            }
            if r.of_try.is_none() {
                facts.allocated = facts.allocated.saturating_add(r.length);
            }
            facts.volumes = facts.volumes.saturating_add(1);
            if let Some((_, blocks)) = self.file_length(&id)? {
                facts.written = facts.written.saturating_add(blocks);
            }
            for (name, length) in &r.snapshots {
                facts.allocated = facts.allocated.saturating_add(*length);
                facts.snapshots = facts.snapshots.saturating_add(1);
                if let Ok(fd) = openat(
                    &self.snapshots,
                    snapshot_file(&id, name),
                    OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    let blocks = u64::try_from(fstat(&fd)?.st_blocks).unwrap_or(0);
                    facts.written = facts.written.saturating_add(blocks.saturating_mul(512));
                }
            }
        }
        for length in self.restoring.values() {
            facts.allocated = facts.allocated.saturating_add(*length);
        }
        Ok(facts)
    }

    /// Removes what a record says is gone: files of deleted volumes that a
    /// crash kept, snapshots that a volume's record doesn't list, and temporary
    /// files. Returns how many it removed. A file with no record, or with one
    /// that can't be read, stays: its record may have been lost, and then it is
    /// the only thing left of somebody's disk. Safe at any time, since this
    /// process runs no step while it sweeps.
    pub fn sweep(&mut self) -> Result<usize, StepError> {
        let mut removed = 0usize;
        for seen in self.probe()? {
            if seen.file_length.is_some() && seen.record.is_some_and(|r| r.deleted) {
                self.remove_file(&seen.volume)?;
                removed = removed.saturating_add(1);
            }
        }
        for (id, name) in self.snapshot_files()? {
            let kept = match self.read_record(&id) {
                Ok(Some(r)) => !r.deleted && r.snapshots.iter().any(|(n, _)| *n == name),
                Ok(None) | Err(_) => true,
            };
            if !kept {
                self.remove_snapshot_file(&id, &name)?;
                removed = removed.saturating_add(1);
            }
        }
        for dir in [&self.state, &self.volumes, &self.snapshots] {
            for name in Self::names(dir)? {
                if name.starts_with('.') && name.ends_with(".tmp") {
                    match unlinkat(dir, name.as_str(), AtFlags::empty()) {
                        Ok(()) => removed = removed.saturating_add(1),
                        Err(Errno::NOENT) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
            }
            fsync(dir)?;
        }
        Ok(removed)
    }
}
