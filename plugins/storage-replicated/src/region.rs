//! The regions written since the two copies were last equal, in 64 KiB
//! regions, kept in memory only (V7).
//!
//! A copy is trusted to differ only where noted if the process that notes
//! has run without a break since the two were last equal. A new map, as
//! after a restart, is not unbroken: the copies must be compared whole.

use std::collections::BTreeSet;

use crate::frame::REGION;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Regions {
    noted: BTreeSet<u64>,
    unbroken: bool,
}

impl Regions {
    /// A map that knows nothing: until `equal` is called, every region
    /// counts as possibly different.
    pub fn new() -> Regions {
        Regions::default()
    }

    /// The copies were found or made equal: from here the map is trusted.
    pub fn equal(&mut self) {
        self.noted.clear();
        self.unbroken = true;
    }

    /// Notes `length` bytes written at `offset`.
    pub fn note(&mut self, offset: u64, length: u64) {
        if length == 0 {
            return;
        }
        let first = offset / REGION;
        let last = offset.saturating_add(length.saturating_sub(1)) / REGION;
        let mut region = first;
        while region <= last {
            self.noted.insert(region);
            match region.checked_add(1) {
                Some(next) => region = next,
                None => break,
            }
        }
    }

    /// Whether the map alone says where the copies may differ. If not, they
    /// are compared by hashes.
    pub fn trusted(&self) -> bool {
        self.unbroken
    }

    /// The regions that may differ, if the map is trusted.
    pub fn noted(&self) -> Option<&BTreeSet<u64>> {
        self.unbroken.then_some(&self.noted)
    }

    /// The regions written since the copies were last equal, trusted or not.
    /// While the copies are compared, these are the ones written meanwhile.
    pub fn written(&self) -> &BTreeSet<u64> {
        &self.noted
    }

    /// One region sent: it is equal again, until written.
    pub fn sent(&mut self, region: u64) {
        self.noted.remove(&region);
    }
}

#[cfg(test)]
mod tests;
