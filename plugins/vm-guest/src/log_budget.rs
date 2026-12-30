//! Per-VM log rate limiter (`app-runner.md`, R7): caps emitted log bytes at
//! 1 MiB per 60-second window per VM and tracks dropped bytes so operators see
//! exactly how much output was suppressed.

use std::collections::VecDeque;

/// Maximum log bytes published per VM in one 60-second window: 1 MiB.
pub const MAX_BYTES_PER_MIN: usize = 1 << 20;

/// Sliding window duration in milliseconds: 60 seconds.
pub const WINDOW_MS: u64 = 60_000;

/// Sliding-window byte budget for one VM's log stream.
#[derive(Debug, Default)]
pub struct LogBudget {
    /// `(timestamp_ms, bytes_emitted)` entries within the current 60 s window.
    window: VecDeque<(u64, usize)>,
    used: usize,
    dropped: u64,
    limit: usize,
}

/// Decision for one incoming log chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Publish `keep` bytes of the chunk along with `dropped` bytes suppressed
    /// prior to this record.
    Emit { keep: usize, dropped: u64 },
    /// Budget exhausted; drop the entire chunk and accumulate its length.
    Drop,
}

impl LogBudget {
    pub fn new() -> Self {
        Self::with_limit(MAX_BYTES_PER_MIN)
    }

    pub fn with_limit(limit: usize) -> Self {
        Self {
            window: VecDeque::new(),
            used: 0,
            dropped: 0,
            limit,
        }
    }

    /// Evaluates an incoming log chunk of `len` bytes arriving at `now_ms`,
    /// folding in `guest_dropped` reported by `nl-runner`.
    pub fn admit(&mut self, now_ms: u64, len: usize, guest_dropped: u64) -> Verdict {
        self.evict(now_ms);
        self.dropped = self.dropped.saturating_add(guest_dropped);
        if len == 0 {
            return Verdict::Drop;
        }
        let room = self.limit.saturating_sub(self.used);
        if room == 0 {
            self.dropped = self
                .dropped
                .saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
            return Verdict::Drop;
        }
        let keep = len.min(room);
        let suppressed = len.saturating_sub(keep);
        let dropped_before = self.dropped;
        self.dropped = u64::try_from(suppressed).unwrap_or(u64::MAX);
        self.used = self.used.saturating_add(keep);
        self.window.push_back((now_ms, keep));
        Verdict::Emit {
            keep,
            dropped: dropped_before,
        }
    }

    pub fn pending_dropped(&self) -> u64 {
        self.dropped
    }

    fn evict(&mut self, now_ms: u64) {
        while let Some(&(ts, bytes)) = self.window.front() {
            if now_ms.saturating_sub(ts) >= WINDOW_MS {
                self.window.pop_front();
                self.used = self.used.saturating_sub(bytes);
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_one_mib_per_minute_and_counts_dropped_bytes() {
        let mut b = LogBudget::with_limit(100);
        assert_eq!(
            b.admit(0, 60, 0),
            Verdict::Emit {
                keep: 60,
                dropped: 0
            }
        );
        assert_eq!(
            b.admit(1_000, 60, 0),
            Verdict::Emit {
                keep: 40,
                dropped: 0
            }
        );
        assert_eq!(b.pending_dropped(), 20);
        assert_eq!(b.admit(2_000, 50, 5), Verdict::Drop);
        assert_eq!(b.pending_dropped(), 75);
        // After 60 seconds the first 60-byte entry expires, freeing 60 bytes and
        // reporting all 75 dropped bytes on the next emitted record.
        assert_eq!(
            b.admit(60_000, 30, 0),
            Verdict::Emit {
                keep: 30,
                dropped: 75
            }
        );
        assert_eq!(b.pending_dropped(), 0);
    }
}
