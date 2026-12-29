//! A VM's disk on a box, for as long as the VM has it. A box that goes away
//! makes the VM wait, and nothing it was told was written is lost: what the
//! box answered and hasn't flushed yet is kept here, and written again to a
//! box that restarted or to a new connection.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use nl_storage_replicated::nbd::{self, Disk};

use crate::{Fail, Remote};

/// The most bytes kept of writes that aren't flushed. One more flushes first.
pub const MOST_KEPT: usize = 32 << 20;
/// How long after a box was away it is asked again: at first, and at most.
pub const AGAIN: (Duration, Duration) = (Duration::from_millis(200), Duration::from_secs(10));
/// How often a wait looks whether the disk is to be let go.
const LOOK: Duration = Duration::from_millis(100);

/// Connects to the box and opens the volume there.
pub trait Connect: Send {
    type Remote: Remote;
    fn connect(&mut self) -> Result<Self::Remote, Fail>;
}

/// What a page says of the disk, and the way to let it go.
#[derive(Debug, Default)]
pub struct Watch {
    /// Why the disk waits, while it does.
    waits: Mutex<Option<String>>,
    stop: AtomicBool,
    fenced: AtomicBool,
}

impl Watch {
    pub fn waits(&self) -> Option<String> {
        self.lock().clone()
    }

    /// Ends every wait, and nothing more is written: the VM is gone, or
    /// another machine has the volume.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Whether the storage box fenced this handle because a newer epoch took
    /// over.
    pub fn fenced(&self) -> bool {
        self.fenced.load(Ordering::Acquire)
    }

    fn fence(&self) {
        self.fenced.store(true, Ordering::Release);
        self.stop();
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.waits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn say(&self, why: Option<String>) {
        *self.lock() = why;
    }
}

/// A write that isn't flushed.
struct Kept {
    offset: u64,
    data: Vec<u8>,
}

/// The disk.
pub struct Held<C: Connect> {
    box_: C,
    remote: Option<C::Remote>,
    length: u64,
    /// In the order they were written.
    kept: VecDeque<Kept>,
    bytes: usize,
    /// Nothing was flushed yet: a run of the service before this one, which
    /// ended without a word, may have written what the guest flushes now.
    fresh: bool,
    watch: Arc<Watch>,
    again: (Duration, Duration),
}

impl<C: Connect> Held<C> {
    /// Opens the volume, or says why not without waiting.
    pub fn open(mut box_: C, length: u64) -> Result<Self, Fail> {
        let remote = box_.connect()?;
        Ok(Self {
            box_,
            remote: Some(remote),
            length,
            kept: VecDeque::new(),
            bytes: 0,
            fresh: true,
            watch: Arc::default(),
            again: AGAIN,
        })
    }

    pub fn watch(&self) -> Arc<Watch> {
        self.watch.clone()
    }

    /// Does `act` on the box, for as long as it takes: until it is done, the
    /// box says no, or the disk is let go.
    fn until_done(
        &mut self,
        mut act: impl FnMut(&mut C::Remote) -> Result<(), Fail>,
    ) -> Result<(), u32> {
        let (mut wait, most) = self.again;
        loop {
            // Let go of, nothing more goes to the box, the kept writes
            // neither: another machine may write the volume by now.
            if self.watch.stopped() {
                return Err(nbd::ESHUTDOWN);
            }
            let fail = match self.connected().and_then(&mut act) {
                Ok(()) => {
                    self.watch.say(None);
                    return Ok(());
                }
                Err(fail) => fail,
            };
            match &fail {
                // The same connection, which first gets what may be lost.
                Fail::Forgot => match self.write_kept() {
                    Ok(()) => continue,
                    Err(Fail::Fenced(why)) => {
                        self.remote = None;
                        self.watch.fence();
                        self.watch.say(Some(Fail::Fenced(why).to_string()));
                        return Err(nbd::ESHUTDOWN);
                    }
                    Err(_) => self.remote = None,
                },
                Fail::Away(_) | Fail::SignIn(_) => self.remote = None,
                // Answers may still be on their way on this connection.
                Fail::Full => {
                    self.remote = None;
                    return Err(nbd::ENOSPC);
                }
                Fail::Refused(_) => {
                    self.remote = None;
                    self.watch.say(Some(fail.to_string()));
                    return Err(nbd::EIO);
                }
                Fail::Fenced(_) => {
                    self.remote = None;
                    self.watch.fence();
                    self.watch.say(Some(fail.to_string()));
                    return Err(nbd::ESHUTDOWN);
                }
            }
            self.watch.say(Some(fail.to_string()));
            if !self.rest(wait) {
                return Err(nbd::ESHUTDOWN);
            }
            wait = wait.saturating_mul(2).min(most);
        }
    }

    /// Waits, and says whether the disk is still wanted.
    fn rest(&self, wait: Duration) -> bool {
        let start = Instant::now();
        while !self.watch.stopped() {
            let left = wait.saturating_sub(start.elapsed());
            if left.is_zero() {
                return true;
            }
            std::thread::sleep(left.min(LOOK));
        }
        false
    }

    /// The connection, made anew if it is gone. A new one gets every write
    /// that wasn't flushed again, since the box may have lost it with the old.
    fn connected(&mut self) -> Result<&mut C::Remote, Fail> {
        if self.remote.is_none() {
            self.remote = Some(self.box_.connect()?);
            self.write_kept()?;
        }
        (self.remote.as_mut()).ok_or_else(|| Fail::Away("no connection".to_owned()))
    }

    fn write_kept(&mut self) -> Result<(), Fail> {
        let Some(remote) = self.remote.as_mut() else {
            return Err(Fail::Away("no connection".to_owned()));
        };
        let mut tries = 0u32;
        let mut again = true;
        while again {
            again = false;
            for k in &self.kept {
                if self.watch.stopped() {
                    return Err(Fail::Away("the disk is let go of".to_owned()));
                }
                match remote.write(k.offset, &k.data) {
                    Ok(()) => {}
                    // It restarted once more: from the first one again.
                    Err(Fail::Forgot) if tries < 8 => {
                        tries = tries.saturating_add(1);
                        again = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    fn keep(&mut self, offset: u64, data: &[u8]) {
        self.bytes = self.bytes.saturating_add(data.len());
        self.kept.push_back(Kept {
            offset,
            data: data.to_vec(),
        });
    }
}

impl<C: Connect> Disk for Held<C> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), u32> {
        self.until_done(|r| r.read(offset, data))
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), u32> {
        if self.bytes.saturating_add(data.len()) > MOST_KEPT {
            self.flush()?;
        }
        // Kept first: a box that restarts under this write gets it again with
        // those before it, in their order.
        self.keep(offset, data);
        let done = self.until_done(|r| r.write(offset, data));
        if done.is_err()
            && let Some(k) = self.kept.pop_back()
        {
            self.bytes = self.bytes.saturating_sub(k.data.len());
        }
        done
    }

    fn zero(&mut self, offset: u64, length: u64) -> Result<(), u32> {
        let zeros = vec![0u8; 1 << 20];
        let (mut at, mut left) = (offset, length);
        while left > 0 {
            let n = usize::try_from(left).unwrap_or(usize::MAX).min(zeros.len());
            self.write(at, zeros.get(..n).unwrap_or_default())?;
            let n = u64::try_from(n).unwrap_or(left);
            (at, left) = (at.saturating_add(n), left.saturating_sub(n));
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), u32> {
        if self.kept.is_empty() && !self.fresh {
            return Ok(());
        }
        self.until_done(Remote::flush)?;
        self.fresh = false;
        self.kept.clear();
        self.bytes = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
