//! The volume as QEMU's NBD client sees it: each guest request goes to the
//! holder's write path, and one that can't be answered yet waits there,
//! with the service asking the record what it needs. The guest gets an
//! error only when the volume is over here; until then a request takes as
//! long as it takes, and the wait stays under the guest's own timeout
//! because the record answers a `drop` in about 3 s plus its round trip.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::frame::{Frame, MAX_WRITE};
use crate::nbd::{self, Disk};
use crate::volume::{Outcome, Volume};

/// The record's answers the write path waits on, given by the service.
pub trait Record<S> {
    /// Asks the record to drop the peer's copy, and waits for its answer.
    fn drop_peer(&mut self) -> Answer;
    /// Called while a request waits (the volume catches up, or holds for
    /// an `add`), without the volume's lock: returns when something may
    /// have changed. Whatever moves the volume on takes the lock itself.
    fn wait(&mut self, volume: &Mutex<Volume<S>>);
}

/// The record's answer to a `drop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Dropped,
    /// Another holder, or a higher epoch: this one is over.
    Replaced,
}

/// A volume shared by the guest's requests and whatever catches it up and
/// closes it: each takes the lock for one step.
pub type Shared<S> = Arc<Mutex<Volume<S>>>;

/// Takes a volume's lock. A panic under it leaves a volume whose next step
/// still checks its own state.
pub fn lock<S>(volume: &Mutex<Volume<S>>) -> MutexGuard<'_, Volume<S>> {
    volume.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct VolumeDisk<S, R> {
    pub volume: Shared<S>,
    pub record: R,
}

impl<S: Read + Write, R: Record<S>> VolumeDisk<S, R> {
    pub fn new(volume: Volume<S>, record: R) -> Self {
        VolumeDisk {
            volume: Arc::new(Mutex::new(volume)),
            record,
        }
    }

    fn until_answered(
        &mut self,
        mut attempt: impl FnMut(&mut Volume<S>) -> Outcome,
    ) -> Result<(), u32> {
        loop {
            let outcome = attempt(&mut lock(&self.volume));
            match outcome {
                Outcome::Answered => return Ok(()),
                Outcome::Over => return Err(nbd::ESHUTDOWN),
                Outcome::Failed => return Err(nbd::EIO),
                Outcome::AskDrop => {
                    // Asked without the lock: the record's answer takes
                    // seconds.
                    let answer = self.record.drop_peer();
                    let mut volume = lock(&self.volume);
                    match answer {
                        Answer::Dropped => volume.dropped(),
                        Answer::Replaced => volume.replaced(),
                    }
                }
                Outcome::Wait => self.record.wait(&self.volume),
            }
        }
    }
}

impl<S: Read + Write, R: Record<S>> Disk for VolumeDisk<S, R> {
    fn length(&self) -> u64 {
        lock(&self.volume).length()
    }

    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), u32> {
        match lock(&self.volume).read(offset, data) {
            Outcome::Answered => Ok(()),
            _ => Err(nbd::EIO),
        }
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), u32> {
        let data = data.to_vec();
        self.until_answered(|v| {
            v.write(Frame::Write {
                offset,
                data: data.clone(),
            })
        })
    }

    /// A guest zeroes up to 4 GiB in one request, and the copies write the
    /// zeros out. The peer has 3 s to answer a frame, so a long one goes in
    /// steps; in one frame it would cost the volume its peer.
    fn zero(&mut self, offset: u64, length: u64) -> Result<(), u32> {
        let mut done = 0u64;
        while done < length {
            let at = offset.saturating_add(done);
            let n = length.saturating_sub(done).min(u64::from(MAX_WRITE));
            self.until_answered(|v| {
                v.write(Frame::Zero {
                    offset: at,
                    length: n,
                })
            })?;
            done = done.saturating_add(n);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), u32> {
        self.until_answered(Volume::flush)
    }
}

/// Phase of a [`StandbyDisk`] on a live-migration target machine
/// (`docs/components/storage-replicated.md`, "Live migration (#337)"):
/// - `Standby`: reads come from the local copy; writes, zeroes, and flushes
///   park until switchover promotes the disk or migration is cancelled.
/// - `Active`: promoted to the live replicated disk after the source flushed
///   and closed during QEMU's `pause-before-switchover`.
/// - `Cancelled`: migration aborted before switchover; parked and later I/O
///   return `ESHUTDOWN`.
enum Phase<A> {
    Standby,
    Active(A),
    Cancelled,
}

struct StandbyInner<A> {
    state: Mutex<Phase<A>>,
    changed: std::sync::Condvar,
}

/// Control handle for promoting or cancelling a [`StandbyDisk`] from another
/// thread during QEMU's `pause-before-switchover`.
pub struct StandbyControl<A>(Arc<StandbyInner<A>>);

impl<A> Clone for StandbyControl<A> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<A> StandbyControl<A> {
    /// Promotes the standby disk to the newly opened active holder `active`,
    /// immediately unblocking any parked writes or flushes.
    pub fn promote(&self, active: A) {
        let mut guard = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Phase::Active(active);
        self.0.changed.notify_all();
    }

    /// Cancels standby mode on migration rollback, returning `ESHUTDOWN` to any
    /// parked or subsequent operations.
    pub fn cancel(&self) {
        let mut guard = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Phase::Cancelled;
        self.0.changed.notify_all();
    }
}

/// An NBD disk offered in standby on a live-migration destination: reads from
/// the local copy `L` while waiting for switchover, and switches atomically to
/// the active replicated disk `A` on [`StandbyControl::promote`].
pub struct StandbyDisk<L, A> {
    local: L,
    inner: Arc<StandbyInner<A>>,
}

impl<L: Disk, A: Disk> StandbyDisk<L, A> {
    pub fn new(local: L) -> (Self, StandbyControl<A>) {
        let inner = Arc::new(StandbyInner {
            state: Mutex::new(Phase::Standby),
            changed: std::sync::Condvar::new(),
        });
        (
            Self {
                local,
                inner: inner.clone(),
            },
            StandbyControl(inner),
        )
    }

    fn on_active(&mut self, act: impl FnOnce(&mut A) -> Result<(), u32>) -> Result<(), u32> {
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            match &mut *guard {
                Phase::Standby => {
                    guard = self
                        .inner
                        .changed
                        .wait(guard)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                Phase::Active(active) => return act(active),
                Phase::Cancelled => return Err(nbd::ESHUTDOWN),
            }
        }
    }
}

impl<L: Disk, A: Disk> Disk for StandbyDisk<L, A> {
    fn length(&self) -> u64 {
        self.local.length()
    }

    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), u32> {
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match &mut *guard {
            Phase::Standby => {
                drop(guard);
                self.local.read(offset, data)
            }
            Phase::Active(active) => active.read(offset, data),
            Phase::Cancelled => Err(nbd::ESHUTDOWN),
        }
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), u32> {
        self.on_active(|a| a.write(offset, data))
    }

    fn zero(&mut self, offset: u64, length: u64) -> Result<(), u32> {
        self.on_active(|a| a.zero(offset, length))
    }

    fn flush(&mut self) -> Result<(), u32> {
        self.on_active(Disk::flush)
    }
}

#[cfg(test)]
mod tests;
