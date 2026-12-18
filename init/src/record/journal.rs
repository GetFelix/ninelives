//! The records on their way to `$DATA/init/records.jsonl` (init.md, "State
//! reports"): every record the console sink is given also waits here, in a
//! ring of 1024, until the loop hands it to the worker thread to write.
//!
//! Before `$DATA` is mounted, and while the disk is slow, records wait in
//! the ring; when it is full the oldest is dropped and counted (I16), and
//! the next record written says how many. Records are kept as they were
//! given and encoded only when they leave, so a record from before
//! `/proc` was mounted still carries the boot id in the file.

use std::collections::VecDeque;
use std::time::Duration;

use super::{Header, Record, encode_json};

/// How many records wait at most.
pub(crate) const RING: usize = 1024;

/// The file the records go to, in `$DATA/init`.
pub(crate) const FILE: &str = "records.jsonl";

/// The file before it, which a rotation renames `FILE` to.
pub(crate) const OLDER: &str = "records.jsonl.1";

/// The most of each file read at boot for the launcher-loss count: more
/// than a file holds, which rotates at `FILE_MAX` plus at most one batch.
pub(crate) const READ_MAX: u64 = 8 << 20;

/// A records file is renamed to `records.jsonl.1` before it would pass
/// this. Two files stay under the init's 8 MiB quota (I15) with room for
/// the directory's and the files' own blocks, so a write is never refused
/// for the last few bytes.
pub(crate) const FILE_MAX: u64 = (4 << 20) - (64 << 10);

struct Entry {
    mono: Duration,
    wall: Option<Duration>,
    record: Record,
}

pub(crate) struct Journal {
    ring: VecDeque<Entry>,
    /// Records dropped since the last one that left: lost from the ring,
    /// or in a write that failed.
    dropped: u64,
}

/// Encoded records for the worker to append, and how many lines they are.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Batch {
    pub(crate) bytes: Vec<u8>,
    pub(crate) count: u64,
}

impl Journal {
    pub(crate) fn new() -> Journal {
        Journal {
            ring: VecDeque::with_capacity(RING),
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, mono: Duration, wall: Option<Duration>, record: &Record) {
        if self.ring.len() >= RING {
            self.ring.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.ring.push_back(Entry {
            mono,
            wall,
            record: *record,
        });
    }

    /// Counts records that left and were not written.
    pub(crate) fn lost(&mut self, count: u64) {
        self.dropped = self.dropped.saturating_add(count);
    }

    /// The oldest records, encoded, in at most `room` bytes; `None` when
    /// nothing waits or the oldest does not fit. The first line carries
    /// the drop count, which then starts again from 0.
    pub(crate) fn take(&mut self, boot: Option<&str>, room: usize) -> Option<Batch> {
        let mut bytes = Vec::new();
        let mut line = Vec::with_capacity(512);
        let mut count = 0u64;
        while let Some(entry) = self.ring.front() {
            line.clear();
            let header = Header {
                boot,
                mono: entry.mono,
                wall: entry.wall,
                dropped: self.dropped,
            };
            encode_json(&mut line, &header, &entry.record);
            if bytes.len().saturating_add(line.len()) > room {
                break;
            }
            bytes.extend_from_slice(&line);
            count = count.saturating_add(1);
            self.dropped = 0;
            self.ring.pop_front();
        }
        (count > 0).then_some(Batch { bytes, count })
    }

    #[cfg(any(test, feature = "test-image"))]
    pub(crate) fn len(&self) -> usize {
        self.ring.len()
    }
}

#[cfg(test)]
mod tests;
