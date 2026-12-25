//! The volume as QEMU's NBD client sees it: each guest request goes to the
//! holder's write path, and one that can't be answered yet waits there,
//! with the service asking the record what it needs. The guest gets an
//! error only when the volume is over here; until then a request takes as
//! long as it takes, and the wait stays under the guest's own timeout
//! because the record answers a `drop` in about 3 s plus its round trip.

use std::io::{Read, Write};

use crate::frame::{Frame, MAX_WRITE};
use crate::nbd::{self, Disk};
use crate::volume::{Outcome, Volume};

/// The record's answers the write path waits on, given by the service.
pub trait Record<S> {
    /// Asks the record to drop the peer's copy, and waits for its answer.
    fn drop_peer(&mut self) -> Answer;
    /// Called while writes are held for an `add`: moves the volume on (asks
    /// the record to add the peer, and tells the volume its answer), and
    /// returns when something may have changed.
    fn wait(&mut self, volume: &mut Volume<S>);
}

/// The record's answer to a `drop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Dropped,
    /// Another holder, or a higher epoch: this one is over.
    Replaced,
}

pub struct VolumeDisk<S, R> {
    pub volume: Volume<S>,
    pub record: R,
}

impl<S: Read + Write, R: Record<S>> VolumeDisk<S, R> {
    fn until_answered(
        &mut self,
        mut attempt: impl FnMut(&mut Volume<S>) -> Outcome,
    ) -> Result<(), u32> {
        loop {
            match attempt(&mut self.volume) {
                Outcome::Answered => return Ok(()),
                Outcome::Over => return Err(nbd::ESHUTDOWN),
                Outcome::Failed => return Err(nbd::EIO),
                Outcome::AskDrop => match self.record.drop_peer() {
                    Answer::Dropped => self.volume.dropped(),
                    Answer::Replaced => self.volume.replaced(),
                },
                Outcome::Wait => self.record.wait(&mut self.volume),
            }
        }
    }
}

impl<S: Read + Write, R: Record<S>> Disk for VolumeDisk<S, R> {
    fn length(&self) -> u64 {
        self.volume.length()
    }

    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), u32> {
        match self.volume.read(offset, data) {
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
