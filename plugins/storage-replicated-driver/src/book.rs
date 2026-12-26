//! What each volume's loop last read of its entry: the record, and where
//! the keepers of its copies take sessions. The keeper takes a session only
//! from the holder this names, and the holder's side waits here for the
//! record's answer to an `open` or a `drop`.

use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nl_storage_replicated::gate::Ticket;
use nl_storage_replicated::keeper::Caller;
use nl_volume_copies::Record;

/// A volume's entry, as its loop read it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Read {
    pub record: Record,
    /// Each machine with a copy, and where its keeper takes sessions.
    pub peers: BTreeMap<String, String>,
}

impl Read {
    /// The volume's holder at its epoch, if it is open.
    pub fn holder(&self) -> Option<(&str, u64)> {
        Some((self.record.holder.as_deref()?, self.record.epoch))
    }
}

#[derive(Debug, Default)]
pub struct Book {
    read: Mutex<BTreeMap<String, Read>>,
    changed: Condvar,
}

impl Book {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Read>> {
        self.read.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What `volume`'s loop read; `None` for a deleted volume.
    pub fn read(&self, volume: &str, read: Option<Read>) {
        let mut map = self.lock();
        match read {
            Some(r) => {
                if map.get(volume) == Some(&r) {
                    return;
                }
                map.insert(volume.to_owned(), r);
            }
            None => {
                if map.remove(volume).is_none() {
                    return;
                }
            }
        }
        self.changed.notify_all();
    }

    pub fn get(&self, volume: &str) -> Option<Read> {
        self.lock().get(volume).cloned()
    }

    /// Whether `caller` is the volume's holder at the ticket's epoch.
    pub fn authorize(&self, volume: &str, ticket: Ticket, caller: &dyn Caller) -> bool {
        self.lock()
            .get(volume)
            .and_then(Read::holder)
            .is_some_and(|(holder, epoch)| epoch == ticket.epoch && caller.is(holder))
    }

    /// Waits up to `within` for `answer` to say something of what the loop
    /// reads of `volume`, asking it again at every new read.
    pub fn wait_for<T>(
        &self,
        volume: &str,
        within: Duration,
        mut answer: impl FnMut(Option<&Read>) -> Option<T>,
    ) -> Option<T> {
        let until = Instant::now().checked_add(within)?;
        let mut map = self.lock();
        loop {
            if let Some(t) = answer(map.get(volume)) {
                return Some(t);
            }
            let left = until.checked_duration_since(Instant::now())?;
            if left.is_zero() {
                return None;
            }
            map = self
                .changed
                .wait_timeout(map, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}
