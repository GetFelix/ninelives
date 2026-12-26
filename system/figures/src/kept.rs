//! When a view is taken out of the cache.
//!
//! The cache has no end for a key that a workload writes, so the workload
//! deletes it: the minutes of an hour a day after they are over, the hours of a
//! day after 35 days, and the days of a month after two years.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::fold::{self, Length, Written};

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
/// How long after its last report the figures of now are kept. A machine that
/// is off is still shown with the time of its last report.
const NOW: u64 = DAY;

/// How long a view is kept after its end.
fn keep_ms(length: Length) -> u64 {
    match length {
        Length::Hour => DAY,
        Length::Day => 35 * DAY,
        Length::Month => 731 * DAY,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct Of {
    /// When the key `…/now` goes, if it is there.
    now: Option<u64>,
    /// When each view goes: the time, and which.
    views: BTreeSet<(u64, Length, u64)>,
}

/// The keys that are in the cache.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Kept {
    of: BTreeMap<String, Of>,
    /// The hour of the last look.
    hour: u64,
    /// The last look had enough to delete before it was through.
    more: bool,
}

impl Kept {
    /// How many keys there are.
    pub(crate) fn len(&self) -> usize {
        let keys = |of: &Of| of.views.len().saturating_add(of.now.is_some().into());
        self.of.values().map(keys).sum()
    }

    /// `…/now` was written.
    pub fn now(&mut self, of: &str, now_ms: u64) {
        // Most reports find it there.
        let until = Some(now_ms.saturating_add(NOW));
        match self.of.get_mut(of) {
            Some(of) => of.now = until,
            None => {
                let new = Of {
                    now: until,
                    ..Of::default()
                };
                self.of.insert(of.to_owned(), new);
            }
        }
    }

    /// A view was written.
    pub fn view(&mut self, written: &Written) {
        let until = written.end_ms.saturating_add(keep_ms(written.length));
        let of = self.of.entry(written.of.clone()).or_default();
        of.views.insert((until, written.length, written.start_ms));
    }

    /// What `of` starts is no more: the key of its `…/now`, if it is there.
    /// Its views stay for as long as they are kept.
    pub fn gone(&mut self, of: &str) -> Option<String> {
        self.of.get_mut(of)?.now.take()?;
        Some(now_key(of))
    }

    /// The keys to delete at `now_ms`, at most about `most` at a time. It looks
    /// once an hour, and again at the next call if there was more.
    pub fn pass(&mut self, now_ms: u64, most: usize) -> Vec<String> {
        let mut out = Vec::new();
        let hour = now_ms / HOUR;
        if hour <= self.hour && !self.more {
            return out;
        }
        self.hour = self.hour.max(hour);
        self.more = false;
        self.of.retain(|name, of| {
            if out.len() >= most {
                self.more = true;
                return true;
            }
            if of.now.is_some_and(|until| until <= now_ms) {
                of.now = None;
                out.push(now_key(name));
            }
            while let Some((until, length, start)) = of.views.first().copied()
                && until <= now_ms
            {
                of.views.pop_first();
                out.push(fold::key(name, length, start));
            }
            of.now.is_some() || !of.views.is_empty()
        });
        out
    }
}

/// The key of the last report's figures.
pub fn now_key(of: &str) -> String {
    format!("{of}/now")
}
