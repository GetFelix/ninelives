//! The reports that aren't on the log yet.

use std::collections::VecDeque;
use std::time::Instant;

use nl_figures::report::{MAX_AGO_MS, Refused, Report};

/// A minute of reports. After that they are too old to count.
const MOST: usize = 6;

#[derive(Debug, Default)]
pub struct Waiting {
    /// Each with a number of its own and the moment its span ended.
    reports: VecDeque<(u64, Instant, Report)>,
    next: u64,
}

impl Waiting {
    /// Takes the newest report. The oldest makes room for it.
    pub fn push(&mut self, ended: Instant, report: Report) {
        self.reports.push_back((self.next, ended, report));
        self.next = self.next.wrapping_add(1);
        while self.reports.len() > MOST {
            self.reports.pop_front();
        }
    }

    /// The oldest report that still counts at `now`, with its number. What
    /// can't be written is gone after this, and `refused` hears of it.
    pub fn first(
        &mut self,
        now: Instant,
        mut refused: impl FnMut(Refused),
    ) -> Option<(u64, Vec<u8>)> {
        while let Some((number, ended, report)) = self.reports.front_mut() {
            let ago = now.saturating_duration_since(*ended).as_millis();
            report.ago_ms = u64::try_from(ago).unwrap_or(u64::MAX);
            if report.ago_ms <= MAX_AGO_MS {
                match report.write() {
                    Ok(raw) => return Some((*number, raw)),
                    Err(why) => refused(why),
                }
            }
            self.reports.pop_front();
        }
        None
    }

    /// The report with this number is on the log.
    pub fn sent(&mut self, number: u64) {
        self.reports.retain(|(n, _, _)| *n != number);
    }

    pub fn len(&self) -> usize {
        self.reports.len()
    }

    pub fn is_empty(&self) -> bool {
        self.reports.is_empty()
    }
}

#[cfg(test)]
mod tests;
