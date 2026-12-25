//! What the peer lacks, in 64 KiB regions, kept in memory only (V7).
//!
//! Two sets. `noted`: regions written here and not yet answered by the
//! peer. `unflushed`: regions the peer has answered and not yet flushed, so
//! a power cut there may still take them. A peer flush clears `unflushed`;
//! a peer failure moves it back into `noted`, since the peer may come back
//! without those writes.
//!
//! A copy is trusted to differ only where noted if the process that notes
//! has run without a break since the two were last equal. A new map, as
//! after a restart, is not unbroken: the copies must be compared whole.

use std::collections::BTreeSet;

use crate::frame::REGION;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Regions {
    noted: BTreeSet<u64>,
    unflushed: BTreeSet<u64>,
    unbroken: bool,
}

fn regions(offset: u64, length: u64) -> impl Iterator<Item = u64> {
    let first = offset / REGION;
    let last = offset.saturating_add(length.saturating_sub(1)) / REGION;
    let (first, last) = if length == 0 { (1, 0) } else { (first, last) };
    first..=last
}

impl Regions {
    /// A map that knows nothing: until `equal` is called, every region
    /// counts as possibly different.
    pub fn new() -> Regions {
        Regions::default()
    }

    /// The copies were found or made equal, both flushed: from here the
    /// map is trusted.
    pub fn equal(&mut self) {
        self.noted.clear();
        self.unflushed.clear();
        self.unbroken = true;
    }

    /// Bytes written here that the peer doesn't have.
    pub fn note(&mut self, offset: u64, length: u64) {
        self.noted.extend(regions(offset, length));
    }

    /// Bytes the peer answered for, not yet flushed there.
    pub fn answered(&mut self, offset: u64, length: u64) {
        self.unflushed.extend(regions(offset, length));
    }

    /// One region sent to the peer and answered: no longer noted, but not
    /// safe there until its flush.
    pub fn sent(&mut self, region: u64) {
        self.noted.remove(&region);
        self.unflushed.insert(region);
    }

    /// The peer flushed: what it answered is on its disk.
    pub fn flushed(&mut self) {
        self.unflushed.clear();
    }

    /// The peer failed: what it answered and didn't flush may be gone.
    pub fn peer_failed(&mut self) {
        let unflushed = std::mem::take(&mut self.unflushed);
        self.noted.extend(unflushed);
    }

    /// Whether the map alone says where the copies may differ. If not, they
    /// are compared by hashes.
    pub fn trusted(&self) -> bool {
        self.unbroken
    }

    /// The regions the peer lacks, if the map is trusted.
    pub fn noted(&self) -> Option<&BTreeSet<u64>> {
        self.unbroken.then_some(&self.noted)
    }

    /// The regions written here and not answered by the peer, trusted or
    /// not. While the copies are compared, these are the ones written
    /// meanwhile.
    pub fn written(&self) -> &BTreeSet<u64> {
        &self.noted
    }

    /// Whether every region from `offset` for `length` bytes is unwritten
    /// since the peer had it.
    pub fn clear_of(&self, offset: u64, length: u64) -> bool {
        regions(offset, length).all(|r| !self.noted.contains(&r))
    }
}

#[cfg(test)]
mod tests;
