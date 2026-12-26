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

#[cfg(test)]
mod tests;
