//! What the service knows of each volume: its entry as its loop read it last,
//! whether this machine holds its claim, and what was found on the box. The
//! loops write it, and the VM driver's requests are held against it.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::wire::Wanted;

/// What is on the box, as far as this run of the service knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Found {
    #[default]
    Unknown,
    /// It is there, this long.
    There(u64),
    /// It was there once and isn't now. No other is made in its place.
    Lost,
    /// It was deleted.
    Gone,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Known {
    pub wanted: Option<Wanted>,
    /// Whether this machine holds the volume's claim. Without it, another may.
    pub held: bool,
    pub found: Found,
}

#[derive(Debug, Default)]
pub struct Book(Mutex<BTreeMap<String, Known>>);

impl Book {
    fn all(&self) -> MutexGuard<'_, BTreeMap<String, Known>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn of(&self, volume: &str) -> Known {
        self.all().get(volume).cloned().unwrap_or_default()
    }

    pub fn change(&self, volume: &str, change: impl FnOnce(&mut Known)) {
        change(self.all().entry(volume.to_owned()).or_default());
    }

    pub fn forget(&self, volume: &str) {
        self.all().remove(volume);
    }
}
