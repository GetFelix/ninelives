//! When a container that ended starts again (app-runner.md, "In the
//! guest", step 5): after 1 s, then twice as long for each end in the last
//! 10 minutes, up to a minute. The fifth end in 10 minutes makes it `failed`,
//! and it stays down.

#[cfg(test)]
mod tests;

use std::collections::VecDeque;

pub const FIRST_MS: u64 = 1_000;
pub const MOST_MS: u64 = 60_000;
pub const WINDOW_MS: u64 = 10 * 60_000;
pub const ENDS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Start it again this many milliseconds from now.
    StartIn(u64),
    /// It stays down.
    Failed,
}

/// One container's ends, by the guest's monotonic clock in milliseconds.
#[derive(Debug, Default, Clone)]
pub struct Restarts {
    ends: VecDeque<u64>,
    failed: bool,
}

impl Restarts {
    pub fn new() -> Self {
        Self::default()
    }

    /// The container ended at `now`.
    pub fn ended(&mut self, now: u64) -> Next {
        if self.failed {
            return Next::Failed;
        }
        while self
            .ends
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= WINDOW_MS)
        {
            self.ends.pop_front();
        }
        self.ends.push_back(now);
        if self.ends.len() >= ENDS {
            self.failed = true;
            return Next::Failed;
        }
        let shift = u32::try_from(self.ends.len().saturating_sub(1)).unwrap_or(u32::MAX);
        let delay = FIRST_MS.checked_shl(shift).unwrap_or(MOST_MS).min(MOST_MS);
        Next::StartIn(delay)
    }

    pub fn failed(&self) -> bool {
        self.failed
    }
}
