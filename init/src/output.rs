//! A service's stdout and stderr (init.md, "Records and output"): one pipe
//! per service, made by PID 1 before it forks the launcher. The launcher
//! holds the write end as its fds 1 and 2, so every instance inherits it;
//! PID 1 holds the read end, non-blocking, and keeps reading it, so a
//! service never blocks on a log line however slow the sinks are.
//!
//! Pure: what PID 1 keeps of what it reads. Until `$DATA/init/output`
//! exists the bytes are held, up to [`HELD_MAX`] per service, and what does
//! not fit is dropped and counted. The bytes are opaque: never parsed,
//! never acted on, never written to the console. `linux` reads the pipe.

/// What PID 1 holds of one service's output before it has somewhere to
/// write it.
pub(crate) const HELD_MAX: usize = 64 * 1024;

/// The most one read takes. PID 1 reads into a buffer of this size on its
/// own stack.
pub(crate) const READ_BYTES: usize = 16 * 1024;

/// The most reads of one pipe per wakeup, so a service that writes without
/// pause cannot keep the loop from the rest. Its pipe stays readable, so
/// the next wakeup comes at once.
pub(crate) const MAX_READS: usize = 4;

/// One service's held output.
#[derive(Debug, Default)]
pub(crate) struct Held {
    bytes: Vec<u8>,
    /// Bytes read and not kept since the service started.
    dropped: u64,
}

impl Held {
    /// Keeps what fits of `read` and counts the rest. True the first time
    /// anything is dropped, so the loss is recorded once, not per read.
    pub(crate) fn keep(&mut self, read: &[u8]) -> bool {
        let room = HELD_MAX.saturating_sub(self.bytes.len());
        let (kept, lost) = read.split_at(room.min(read.len()));
        self.bytes.extend_from_slice(kept);
        let first = self.dropped == 0 && !lost.is_empty();
        let lost = u64::try_from(lost.len()).unwrap_or(u64::MAX);
        self.dropped = self.dropped.saturating_add(lost);
        first
    }

    // Read by the sink on `$DATA/init/output`, the next slice (#48).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
