//! A service's stdout and stderr (init.md, "Records and output"): one pipe
//! per service, made by PID 1 before it forks the launcher. The launcher
//! holds the write end as its fds 1 and 2, so every instance inherits it;
//! PID 1 holds the read end, non-blocking, and keeps reading it, so a
//! service never blocks on a log line however slow the sinks are.
//!
//! Pure: what PID 1 keeps of what it reads, and when a file rotates. The
//! bytes are held, up to [`HELD_MAX`] per service, until the worker can take
//! them for `$DATA/init/output/<service>`; what does not fit is dropped and
//! counted, and the count goes into the file before the next bytes. Without
//! the data partition they stay held. The bytes are opaque: never parsed,
//! never acted on, never written to the console. `linux` reads the pipe and
//! writes the files.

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

/// One file's size before it is rotated: `<service>` becomes
/// `<service>.1`, replacing the one before, so a service has at most two.
pub(crate) const FILE_MAX: u64 = 16 << 20;

/// The most output bytes handed to the worker and not yet written, across
/// every service. When the disk is slow or a sync holds the worker, output
/// waits in each service's [`Held`] and then is dropped, never queued
/// without bound.
pub(crate) const PENDING_MAX: usize = 1 << 20;

/// One service's held output.
#[derive(Debug, Default)]
pub(crate) struct Held {
    bytes: Vec<u8>,
    /// Bytes read and not kept since the service started.
    dropped: u64,
    /// Of those, the ones no file has been told of yet.
    untold: u64,
}

/// What the worker writes for one service: the loss since the last chunk,
/// then the bytes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Chunk {
    pub(crate) dropped: u64,
    pub(crate) bytes: Vec<u8>,
}

impl Chunk {
    /// The bytes as they go into the file: a line of the init's own first
    /// when output was lost, so the gap shows where it happened.
    pub(crate) fn file_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.bytes.len().saturating_add(64));
        if self.dropped > 0 {
            out.extend_from_slice(
                format!(
                    "\nninelives-init: dropped {} bytes of output\n",
                    self.dropped
                )
                .as_bytes(),
            );
        }
        out.extend_from_slice(&self.bytes);
        out
    }
}

/// Whether a file of `size` bytes is rotated before `adding` more, given
/// its bound `max` (`FILE_MAX` for output). A chunk is never split, and an
/// empty file is never rotated, so a file holds at most `max` plus one
/// chunk, and at most `max` when no chunk is larger.
pub(crate) fn rotate(size: u64, adding: usize, max: u64) -> bool {
    let adding = u64::try_from(adding).unwrap_or(u64::MAX);
    size > 0 && size.saturating_add(adding) > max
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
        self.untold = self.untold.saturating_add(lost);
        first
    }

    /// Hands over what is held, if anything is, and with it the loss since
    /// the last chunk; `room` is what the worker can still take.
    pub(crate) fn take(&mut self, room: usize) -> Option<Chunk> {
        if self.bytes.is_empty() && self.untold == 0 {
            return None;
        }
        if self.bytes.len() > room {
            return None;
        }
        let chunk = Chunk {
            dropped: self.untold,
            bytes: std::mem::take(&mut self.bytes),
        };
        self.untold = 0;
        Some(chunk)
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

/// The kernel log's file in `$DATA/init/output`, a name no service may
/// take (`config`'s reserved names).
pub(crate) const KERNEL: &str = "kernel";

/// The most one `/dev/kmsg` record can be: each read returns one whole
/// record, and one larger than the buffer is refused, not cut.
pub(crate) const KERNEL_RECORD_BYTES: usize = 8 * 1024;

/// The most kernel log records read per wakeup, the kernel log's
/// `MAX_READS`. A record is a line or a few, so this is about as many bytes
/// as one service's reads.
pub(crate) const KERNEL_MAX_READS: usize = 64;

/// The line kept in place of records the kernel overwrote before PID 1
/// read them, so the gap shows where it happened.
pub(crate) const KERNEL_OVERWRITTEN: &[u8] =
    b"ninelives-init: kernel log records were overwritten before they were read\n";

#[cfg(target_os = "linux")]
pub(crate) mod files;
#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
