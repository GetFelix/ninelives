//! Snapshots of a running VM's volumes (0033, "A snapshot can be taken while
//! the VM runs"), behind vm-placement's switch until they are measured on real
//! disks (docs/experiments/live-snapshots). The VM driver pauses the VM, asks
//! for [`Store::snapshot_running`], and lets it go on: every volume's snapshot
//! is of one moment. Each is one `FICLONE` of the open file, so the pause is
//! as short as the file is in few pieces, and a file in more than
//! [`MAX_LIVE_PIECES`] is refused before anything is cloned, for a snapshot of
//! the stopped VM instead.

use std::collections::BTreeSet;

use rustix::fs::ioctl_ficlone;

use super::*;

/// The most pieces a volume's file may be in for a snapshot while its VM
/// runs: about a second's pause at the 25 us a piece measured in a sandbox
/// (docs/experiments/instant-snapshots). To be set again from a real disk.
pub const MAX_LIVE_PIECES: u64 = 40_000;

/// One running VM's volumes to snapshot at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snaps {
    /// The VM, and the epoch it has its volumes open at.
    pub vm: VolumeId,
    pub epoch: u64,
    /// Each volume, and its snapshot's id.
    pub volumes: Vec<(VolumeId, VolumeId)>,
}

impl Store {
    /// Takes the snapshots `snaps` names, with the VM standing still. Every
    /// volume is checked before any is cloned; one that has its snapshot
    /// already is passed over, so a driver that asks again after a restart
    /// gets the same snapshots.
    pub fn snapshot_running(&mut self, snaps: &Snaps) -> Result<(), StepError> {
        // A volume once: its record is written once, from what is read here.
        let ids: BTreeSet<_> = snaps.volumes.iter().map(|(id, _)| id.as_str()).collect();
        if ids.is_empty() || ids.len() != snaps.volumes.len() || snaps.volumes.len() > MAX_CLONES {
            return Err(StepError::BadLength);
        }
        let mut todo = Vec::with_capacity(snaps.volumes.len());
        let mut need = 0u64;
        for (id, name) in &snaps.volumes {
            let r = Self::live(self.read_record(id)?)?;
            Self::settled(&r)?;
            if r.owner.as_ref() != Some(&snaps.vm) {
                return Err(StepError::Owner);
            }
            if snaps.epoch < r.attach {
                return Err(StepError::Fenced { held: r.attach });
            }
            if r.of_try.is_some() {
                return Err(StepError::OfTry);
            }
            if r.snapshots.iter().any(|(n, _)| n == name) {
                continue;
            }
            if r.snapshots.len() >= MAX_SNAPSHOTS {
                return Err(StepError::TooManySnapshots);
            }
            let fd = self.open_volume_file(id, r.length)?;
            let pieces = crate::sys::pieces(&fd)?;
            if pieces > MAX_LIVE_PIECES {
                return Err(StepError::Pieces {
                    volume: id.clone(),
                    pieces,
                });
            }
            need = need.saturating_add(r.length);
            todo.push((id, name, r, fd));
        }
        self.check_room(need)?;
        for (id, name, mut r, source) in todo {
            let temp = snapshot_temp(id, name);
            let made = (|| -> Result<(), StepError> {
                let fd = openat(
                    &self.snapshots,
                    temp.as_str(),
                    OFlags::RDWR
                        | OFlags::CREATE
                        | OFlags::TRUNC
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    PRIVATE,
                )?;
                match ioctl_ficlone(&fd, &source) {
                    Ok(()) => {}
                    Err(Errno::OPNOTSUPP | Errno::XDEV | Errno::INVAL) => {
                        return Err(StepError::NoClones);
                    }
                    Err(e) => return Err(e.into()),
                }
                fsync(&fd)?;
                renameat(
                    &self.snapshots,
                    temp.as_str(),
                    &self.snapshots,
                    snapshot_file(id, name),
                )?;
                fsync(&self.snapshots)?;
                Ok(())
            })();
            if made.is_err() {
                let _ = unlinkat(&self.snapshots, temp.as_str(), AtFlags::empty());
            }
            made?;
            r.snapshots.push((name.clone(), r.length));
            self.write_record(id, &r)?;
        }
        Ok(())
    }
}
