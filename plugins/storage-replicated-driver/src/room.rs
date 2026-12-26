//! How much copies may take on this machine: what the image's config gives
//! them, or what is left of the volumes partition beside what storage-local
//! promised (storage-replicated.md, "Room").

use anyhow::{Result, bail};
use nl_driver_host::room::Room as Shared;

#[derive(Debug, Clone)]
pub enum Room {
    /// So many bytes, whatever else is on the partition.
    Given(u64),
    /// The partition's `total` bytes, less what the others say they have
    /// promised.
    Shared { shared: Shared, total: u64 },
}

/// A partition's bytes that may be promised: 1% is left for the records, as
/// storage-local leaves it.
#[must_use]
pub fn of_partition(size: u64) -> u64 {
    size.saturating_sub(size.div_ceil(100))
}

impl Room {
    /// The bytes that copies may take in all, with `promised` of them taken
    /// now. While storage-local hasn't said what it promised, no more than
    /// that.
    pub fn now(&self, promised: u64) -> Result<u64> {
        Ok(match self {
            Room::Given(bytes) => *bytes,
            Room::Shared { shared, total } => match shared.say(promised)? {
                Some(others) => total.saturating_sub(others),
                None => promised.min(*total),
            },
        })
    }

    /// Promises `more` bytes beside `promised`, or refuses.
    pub fn take(&self, promised: u64, more: u64) -> Result<()> {
        let all = promised.saturating_add(more);
        let room = match self {
            // The controller holds a machine to what it was given.
            Room::Given(_) => return Ok(()),
            // Said before the other's is read, so that two that promise at
            // once see one another.
            Room::Shared { shared, total } => {
                shared.say(all)?.map(|others| total.saturating_sub(others))
            }
        };
        if room.is_some_and(|room| all <= room) {
            return Ok(());
        }
        self.now(promised)?;
        match room {
            Some(room) => bail!(
                "no room for a copy of {more} bytes: {promised} of {room} are promised already"
            ),
            None => bail!("storage-local hasn't said yet what it promised of the partition"),
        }
    }
}

#[cfg(test)]
mod tests;
