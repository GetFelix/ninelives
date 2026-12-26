//! Copies of volumes made for a try (0035, copies-and-undo.md, "One moment"):
//! a clone shares its volume's blocks, so it is there at once.
//!
//! All that takes long is done before any VM is paused: [`Store::ready`] checks
//! the volumes and the room, writes the clones' records and an empty file for
//! each, and brings the volumes' own data to the disk. While the VMs stand
//! still, [`Store::clone_ready`] does one call for each volume.
//!
//! An empty file says that a clone was never made. Nobody opens it, since it
//! isn't as long as its record. So a machine that dies in between leaves no disk
//! that looks like one. A clone is made from its start to its end, each step in
//! the file system's own log after the data is on the disk: one that a crash cut
//! short isn't as long as its record either. It needs no sync while a guest
//! waits.

use rustix::fs::{fdatasync, fstatvfs, ioctl_ficlone};

use super::*;
use crate::OfTry;
use crate::tries::{self, No, Verdict};

/// What the fastest disk these machines have can write in a second, for the
/// line under which a try ends (0035). A slower disk only has the line higher
/// than it needs.
pub const RATE: u64 = 3_000_000_000;

/// The most volumes one VM's part of a copy has: its eight disks, one of which
/// may be the seed, and its firmware's variables.
pub const MAX_CLONES: usize = 9;

/// One VM's part of a copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// The VM whose volumes are cloned, and the epoch it has them open at. 0
    /// is a VM that doesn't run and has none open, so nobody holds them.
    pub vm: VolumeId,
    pub epoch: u64,
    /// The VM that the clones are for.
    pub owner: VolumeId,
    /// The copy they are of, and when it ends.
    pub copy: VolumeId,
    pub ends: u64,
    /// Each volume, and what its clone is called.
    pub volumes: Vec<(VolumeId, VolumeId)>,
}

impl From<No> for StepError {
    fn from(no: No) -> Self {
        Self::Try(no)
    }
}

impl Store {
    /// Prepares `part`, with its VM still running. Repeating it before the
    /// clones are made is not an error.
    pub fn ready(&mut self, part: &Part) -> Result<(), StepError> {
        if part.volumes.is_empty() || part.volumes.len() > MAX_CLONES {
            return Err(StepError::BadLength);
        }
        let mut new = Try {
            copy: part.copy.clone(),
            ends: part.ends,
            volumes: Vec::with_capacity(part.volumes.len()),
        };
        if self.looked.is_none_or(|at| at.elapsed() >= tries::STALE) {
            return Err(StepError::Unwatched);
        }
        let mut lengths = Vec::with_capacity(part.volumes.len());
        for (from, to) in &part.volumes {
            let (r, fd) = self.source(part, from)?;
            if let Some(had) = self.read_record(to)?
                && !self.is_empty_clone(part, to, &had, r.length)?
            {
                return Err(StepError::Exists { length: had.length });
            }
            // What the guest wrote before counts little then in its pause.
            fdatasync(&fd)?;
            new.volumes.push((to.clone(), self.pieces(&fd)?));
            lengths.push(r.length);
        }
        self.may_try(new)?;
        self.any_try = true;
        for ((_, to), length) in part.volumes.iter().zip(lengths) {
            let fd = self.new_file(to)?;
            ftruncate(&fd, 0)?;
            fsync(&fd)?;
            let record = Record {
                epoch: 0,
                length,
                deleted: false,
                owner: Some(part.owner.clone()),
                of_try: Some(OfTry {
                    copy: part.copy.clone(),
                    ends: part.ends,
                    ended: false,
                }),
                attach: 0,
                version: 0,
                attached: false,
                snapshots: Vec::new(),
                rolling: None,
                rolled: 0,
                keys: Default::default(),
            };
            self.write_record(to, &record)?;
        }
        fsync(&self.volumes)?;
        // No look can be made meanwhile, however long the disk took.
        self.looked = Some(Instant::now());
        Ok(())
    }

    /// Makes the clones that [`Self::ready`] prepared, with the VM standing
    /// still. A clone that is made already is an error: it is of another moment.
    pub fn clone_ready(&mut self, part: &Part) -> Result<(), StepError> {
        for (from, to) in &part.volumes {
            let (r, source) = self.source(part, from)?;
            let clone = Self::live(self.read_record(to)?)?;
            if !self.is_empty_clone(part, to, &clone, r.length)? {
                return Err(StepError::Exists {
                    length: clone.length,
                });
            }
            let fd = self.new_file(to)?;
            match ioctl_ficlone(&fd, &source) {
                Ok(()) => {}
                Err(Errno::OPNOTSUPP | Errno::XDEV | Errno::INVAL) => {
                    return Err(StepError::NoClones);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// One look at the tries on this machine at `now`, in seconds since 1970:
    /// ends those that have to end, and says what is left to do. If one ended,
    /// look again at once.
    pub fn look(&mut self, now: u64) -> Result<Verdict, StepError> {
        if !self.any_try {
            self.looked = Some(Instant::now());
            return Ok(Verdict::default());
        }
        let there = self.tries(|_, fd| crate::sys::pieces(&fd))?;
        self.any_try = !there.is_empty();
        let free = self.free()?;
        let verdict = tries::look(&there, free, now, RATE);
        let mut failed = None;
        for (copy, _) in &verdict.end {
            let volumes = there.iter().filter(|t| t.copy == *copy);
            for (id, _) in volumes.flat_map(|t| &t.volumes) {
                // One that fails is found again by the next look, and keeps no
                // other from giving its room back now.
                if let Err(e) = self.end_try(id) {
                    failed.get_or_insert(e);
                }
            }
        }
        // One that stands still goes on only once there is as much as a new one
        // needs, or it would stop again a moment later.
        let mut low = verdict.pause.clone();
        if free < tries::needed(&there, RATE) {
            let ended = |copy: &VolumeId| verdict.end.iter().any(|(gone, _)| gone == copy);
            let still = self.low.iter().filter(|copy| {
                there.iter().any(|t| t.copy == **copy) && !ended(copy) && !low.contains(copy)
            });
            let still: Vec<VolumeId> = still.cloned().collect();
            low.extend(still);
        }
        self.low = low;
        if failed.is_none() {
            self.looked = Some(Instant::now());
        }
        failed.map_or(Ok(verdict), Err)
    }

    /// The copies that the last [`Self::look`] wants to stand still.
    pub fn low(&self) -> &[VolumeId] {
        &self.low
    }

    /// The VMs that have those copies' volumes, in order.
    pub fn standing(&self) -> Result<Vec<VolumeId>, StepError> {
        let mut vms = Vec::new();
        if self.low.is_empty() {
            return Ok(vms);
        }
        for name in Self::names(&self.state)? {
            let Ok(id) = VolumeId::new(&name) else {
                continue;
            };
            let Ok(Some(r)) = self.read_record(&id) else {
                continue;
            };
            let low = r.of_try.is_some_and(|of| self.low.contains(&of.copy));
            if let Some(vm) = r.owner.filter(|_| low && !r.deleted) {
                vms.push(vm);
            }
        }
        vms.sort();
        vms.dedup();
        Ok(vms)
    }

    /// A volume that `part` may clone, and its file.
    fn source(&self, part: &Part, id: &VolumeId) -> Result<(Record, OwnedFd), StepError> {
        let r = Self::live(self.read_record(id)?)?;
        Self::settled(&r)?;
        if r.owner.as_ref() != Some(&part.vm) {
            return Err(StepError::Owner);
        }
        match part.epoch {
            0 if r.attached => return Err(StepError::InUse),
            0 => {}
            epoch if epoch < r.attach => return Err(StepError::Fenced { held: r.attach }),
            _ => {}
        }
        if r.of_try.is_some() {
            return Err(StepError::OfTry);
        }
        let fd = self.open_volume_file(id, r.length)?;
        Ok((r, fd))
    }

    /// Whether `had` is a clone of this copy that was prepared and not made.
    fn is_empty_clone(
        &self,
        part: &Part,
        id: &VolumeId,
        had: &Record,
        length: u64,
    ) -> Result<bool, StepError> {
        let of = had.of_try.as_ref();
        Ok(!had.deleted
            && had.owner.as_ref() == Some(&part.owner)
            && had.length == length
            && of.is_some_and(|of| of.copy == part.copy && !of.ended)
            && self.file_length(id)?.is_none_or(|(have, _)| have == 0))
    }

    fn new_file(&self, id: &VolumeId) -> Result<OwnedFd, StepError> {
        let fd = openat(
            &self.volumes,
            file_name(id),
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE,
        )?;
        regular_length(&fd).map_err(|e| StepError::Mismatch(format!("{id}: {e}")))?;
        Ok(fd)
    }

    fn pieces(&self, fd: &OwnedFd) -> Result<u64, StepError> {
        Ok(crate::sys::pieces(fd)?)
    }

    /// Whether `new` may be made beside the tries there are. What is there of
    /// its own copy, from another VM of the app, counts with it.
    fn may_try(&self, mut new: Try) -> Result<(), StepError> {
        let there = self.tries(|_, fd| crate::sys::pieces(&fd))?;
        for t in there.iter().filter(|t| t.copy == new.copy) {
            for (id, pieces) in &t.volumes {
                if !new.volumes.iter().any(|(had, _)| had == id) {
                    new.volumes.push((id.clone(), *pieces));
                }
            }
        }
        Ok(tries::may_run(&there, &new, self.free()?, RATE)?)
    }

    /// The bytes free on the disk, whoever they were promised to.
    fn free(&self) -> Result<u64, StepError> {
        let s = fstatvfs(&self.volumes)?;
        Ok(s.f_bavail.saturating_mul(s.f_frsize))
    }
}
