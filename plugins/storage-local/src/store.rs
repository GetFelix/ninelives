//! The store: one state directory, locked by one process, holding each
//! volume's file and record.

use std::fmt;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{
    AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, flock, fstat, fsync, ftruncate, mkdirat,
    openat, renameat, unlinkat,
};
use rustix::io::Errno;

use crate::id::{Key, VolumeId};
use crate::state::{Record, RecordError};

/// A volume's length must be a whole number of these, so QEMU can read and
/// write it with `O_DIRECT` on any disk the data partition sits on.
pub const ALIGN: u64 = 4096;

/// The largest record the store reads. One with [`crate::MAX_KEYS`] keys is
/// under 5 KiB.
const MAX_RECORD: u64 = 16 * 1024;

/// What a step does to its volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Make the volume with this length. Repeating it with the same length
    /// is not an error; another length is.
    Create { length: u64 },
    /// Grow the volume to this length. Growing to its length is not an
    /// error; shrinking is, since the guest's filesystem may use the end.
    Grow { length: u64 },
    /// Delete the volume. Its record stays, so a late create on the id is
    /// refused rather than bringing it back. The driver stops the VM first:
    /// a file that is still open keeps its blocks until it is closed, while
    /// its room is promised again at once.
    Delete,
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
    /// A grow to less than the volume's length.
    Shrink { length: u64 },
    /// A grow on a volume that was never made.
    Missing,
    /// A create or grow on a volume that was deleted.
    Deleted,
    /// The volume's file is not what its record says: a pending grow, a
    /// missing file, or something other than a regular file.
    Mismatch(String),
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
            Self::Shrink { length } => write!(f, "would shrink the volume from {length}"),
            Self::Missing => f.write_str("no such volume"),
            Self::Deleted => f.write_str("the volume was deleted"),
            Self::Mismatch(what) => write!(f, "volume file: {what}"),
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
    /// Bytes promised: the sum of live volumes' lengths.
    pub allocated: u64,
    /// Bytes the volumes' files take on disk, which thin volumes keep below
    /// `allocated`.
    pub written: u64,
    /// Live volumes.
    pub volumes: u64,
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

/// The volume store over one state directory.
#[derive(Debug)]
pub struct Store {
    /// The state directory, held with an exclusive `flock` for the store's
    /// life, so a second process cannot run steps beside this one.
    _lock: OwnedFd,
    volumes: OwnedFd,
    state: OwnedFd,
    capacity: u64,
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
        let state = open_dir(&root, "state")?;
        fsync(&root)?;
        Ok(Self {
            _lock: root,
            volumes,
            state,
            capacity,
        })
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
            if r.keys.contains(&step.key) {
                // A delete that was recorded and then interrupted before the
                // file went: finish it.
                if r.deleted {
                    self.remove_file(id)?;
                }
                return Ok(Outcome::Replayed);
            }
        }
        match step.action {
            Action::Create { length } => self.create(step, record, length),
            Action::Grow { length } => self.grow(step, record, length),
            Action::Delete => self.delete(step, record),
        }
    }

    fn check_length(&self, length: u64) -> Result<(), StepError> {
        if length == 0 || !length.is_multiple_of(ALIGN) || length > self.capacity {
            return Err(StepError::BadLength);
        }
        Ok(())
    }

    fn check_room(&self, need: u64) -> Result<(), StepError> {
        let free = self.capacity.saturating_sub(self.facts()?.allocated);
        if need > free {
            return Err(StepError::NoRoom { need, free });
        }
        Ok(())
    }

    fn create(
        &mut self,
        step: &Step,
        record: Option<Record>,
        length: u64,
    ) -> Result<Outcome, StepError> {
        self.check_length(length)?;
        if let Some(r) = record {
            if r.deleted {
                return Err(StepError::Deleted);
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
        self.check_room(length)?;
        // No record, so any file here is from a create that failed before
        // its record was written: it was never promised to anyone. Its
        // bytes are dropped all the same, so a volume starts empty.
        let fd = openat(
            &self.volumes,
            file_name(&step.volume),
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE,
        )?;
        regular_length(&fd).map_err(|e| StepError::Mismatch(e.to_string()))?;
        ftruncate(&fd, 0)?;
        ftruncate(&fd, length)?;
        fsync(&fd)?;
        fsync(&self.volumes)?;
        self.commit(step, None, length, false)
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
        // Record first, then remove: a crash in between leaves a deleted
        // record and a file, which a replay of the step or a sweep removes.
        let outcome = self.commit(step, record, 0, true)?;
        self.remove_file(&step.volume)?;
        Ok(outcome)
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
            keys: Default::default(),
        });
        r.length = length;
        r.deleted = deleted;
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

    /// Opens a live volume for its VM's QEMU, which gets the file
    /// descriptor and opens no path itself. `direct` asks for `O_DIRECT`,
    /// which QEMU's `cache=none` uses; a filesystem without it refuses.
    /// The file's length must be the record's: after a grow that was
    /// interrupted before its record, a grow to the length wanted, the
    /// record's own included, comes first, so a guest never sees a disk larger
    /// than was promised.
    pub fn open_volume(&self, id: &VolumeId, direct: bool) -> Result<OwnedFd, StepError> {
        let r = self.read_record(id)?.ok_or(StepError::Missing)?;
        if r.deleted {
            return Err(StepError::Deleted);
        }
        let mut flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC;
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
        Ok(fd)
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
            let record = self.read_record(&id)?;
            let file_length = self.file_length(&id)?.map(|(length, _)| length);
            out.push(Observed {
                volume: id,
                record,
                file_length,
            });
        }
        Ok(out)
    }

    /// The pool's facts, from the records and the files.
    pub fn facts(&self) -> Result<Facts, StepError> {
        let mut facts = Facts {
            capacity: self.capacity,
            allocated: 0,
            written: 0,
            volumes: 0,
        };
        for name in Self::names(&self.state)? {
            let Ok(id) = VolumeId::new(&name) else {
                continue;
            };
            let Some(r) = self.read_record(&id)? else {
                continue;
            };
            if r.deleted {
                continue;
            }
            facts.allocated = facts.allocated.saturating_add(r.length);
            facts.volumes = facts.volumes.saturating_add(1);
            if let Some((_, blocks)) = self.file_length(&id)? {
                facts.written = facts.written.saturating_add(blocks);
            }
        }
        Ok(facts)
    }

    /// Removes what no record keeps: files of deleted volumes, files a
    /// create left before its record, and temporary records. Returns how
    /// many it removed. Safe at any time, since this process runs no step
    /// while it sweeps.
    pub fn sweep(&mut self) -> Result<usize, StepError> {
        let mut removed = 0usize;
        for seen in self.probe()? {
            let keep = seen.record.as_ref().is_some_and(|r| !r.deleted);
            if seen.file_length.is_some() && !keep {
                self.remove_file(&seen.volume)?;
                removed = removed.saturating_add(1);
            }
        }
        for name in Self::names(&self.state)? {
            if name.starts_with('.') && name.ends_with(".tmp") {
                match unlinkat(&self.state, name.as_str(), AtFlags::empty()) {
                    Ok(()) => removed = removed.saturating_add(1),
                    Err(Errno::NOENT) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        fsync(&self.state)?;
        Ok(removed)
    }
}
