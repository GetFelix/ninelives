//! What the console has no room for yet: the terminal is written without
//! blocking (I14), so records it cannot take now wait here, in order, and
//! the main loop sends them as it drains. Only what does not fit is dropped
//! and counted (I16). A round of the loop also spends at most
//! [`ROUND_WRITES`] writing, in writes of at most [`CHUNK`] bytes, so a
//! console that is slow to take bytes cannot hold up the loop's reaping
//! (I2, I14); see [`Pace`]. Pure, so it is tested without a terminal.

use std::time::Duration;

/// The most the console holds back while the terminal is busy. A serial
/// console at 115200 baud takes about 11 KiB a second, and a boot makes
/// records faster than that for a moment (the launchers, PID 1's drop, the
/// test image's fault hooks), more than the terminal's own buffer takes.
/// Held bytes go out as the terminal drains, from the main loop; only what
/// does not fit here is dropped (I14, I16).
pub(crate) const BACKLOG_MAX: usize = 64 * 1024;

/// The most one round of the main loop spends writing to the console. A
/// serial console under qemu with KVM took about 20 µs a byte in CI, which
/// a write pays before it returns although the console is non-blocking:
/// one record cost PID 1 about 4.4 ms, and when every test service started
/// and exited at once, 29 records in one round held up its reaping for
/// 126 ms, past I2's 100 ms. With this bound a round writes what fits in
/// 20 ms, the rest waits in the backlog, and the loop goes back to its
/// wait and reaps.
pub(crate) const ROUND_WRITES: Duration = Duration::from_millis(20);

/// The most one write sends to a terminal, so a round overshoots
/// [`ROUND_WRITES`] by at most one write's cost (about 5 ms at the rate
/// above). `/dev/kmsg` takes each write as one message, so it is written
/// whole.
pub(crate) const CHUNK: usize = 256;

/// The most writes one flush makes: enough to send a full backlog in
/// chunks, when the console takes it as fast as it is written. The round's
/// time, or a full console, ends a flush long before that.
const FLUSH_WRITES: usize = BACKLOG_MAX / CHUNK + 1;

/// One round's console writes: until when they may run, and whether each
/// is cut to [`CHUNK`] bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pace {
    end: Duration,
    chunked: bool,
}

impl Pace {
    /// No bound: before the loop's first round, where nothing waits to be
    /// reaped yet, writes go out as they did.
    pub(crate) fn unbounded(chunked: bool) -> Pace {
        Pace {
            end: Duration::MAX,
            chunked,
        }
    }

    /// One round of the loop that starts at `start`: a terminal may be
    /// written for [`ROUND_WRITES`]. `/dev/kmsg` has no bound, since
    /// nothing may wait for it: what waits goes out in one write, which it
    /// takes as one message and refuses over 1 KiB, and its poll never
    /// reports room. It is the console only on a machine with no console
    /// device, where no slow one is behind it.
    pub(crate) fn round(start: Duration, chunked: bool) -> Pace {
        if chunked {
            Pace::until(start.saturating_add(ROUND_WRITES), chunked)
        } else {
            Pace::unbounded(chunked)
        }
    }

    /// Writes until `end`.
    pub(crate) fn until(end: Duration, chunked: bool) -> Pace {
        Pace { end, chunked }
    }

    pub(crate) fn chunked(&self) -> bool {
        self.chunked
    }

    /// One write at `now`: none once the round's time is spent, which the
    /// backlog takes as a full console, so what is left waits. Otherwise at
    /// most [`CHUNK`] bytes on a terminal.
    pub(crate) fn write(
        &self,
        now: Duration,
        bytes: &[u8],
        write: impl FnOnce(&[u8]) -> Option<usize>,
    ) -> Option<usize> {
        if now >= self.end {
            return Some(0);
        }
        let n = if self.chunked {
            bytes.len().min(CHUNK)
        } else {
            bytes.len()
        };
        write(bytes.get(..n).unwrap_or(bytes))
    }
}

/// Bytes, whole records but for the first, that wait for room on the
/// console. Pure: the write is a closure that returns how much it wrote,
/// `Some(0)` when the console is full, or `None` on any other error.
#[derive(Debug, Default)]
pub(crate) struct Backlog {
    bytes: Vec<u8>,
}

impl Backlog {
    pub(crate) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Writes what waits, until the console is full or takes nothing more
    /// (a [`Pace`] whose time is spent), in at most [`FLUSH_WRITES`]
    /// writes. `Err` with the number of lines lost when a write fails other
    /// than for room: they are cleared, so a broken console does not hold
    /// them, or the loop, forever.
    pub(crate) fn flush(
        &mut self,
        write: &mut impl FnMut(&[u8]) -> Option<usize>,
    ) -> Result<(), u64> {
        for _ in 0..FLUSH_WRITES {
            if self.bytes.is_empty() {
                return Ok(());
            }
            match write(&self.bytes) {
                Some(0) => return Ok(()),
                Some(n) => {
                    let n = n.min(self.bytes.len());
                    self.bytes.drain(..n);
                }
                None => {
                    let lost = self.bytes.iter().filter(|b| **b == b'\n').count();
                    self.bytes.clear();
                    return Err(u64::try_from(lost).unwrap_or(u64::MAX).max(1));
                }
            }
        }
        Ok(())
    }

    /// Sends `bytes` after whatever waits. Returns how much of `bytes` the
    /// console took or now holds, which is all of it unless the backlog is
    /// full (then what went out, maybe none) or the write failed (`None`),
    /// and the lines a failed flush lost.
    pub(crate) fn send(
        &mut self,
        bytes: &[u8],
        mut write: impl FnMut(&[u8]) -> Option<usize>,
    ) -> (Option<usize>, u64) {
        let lost = self.flush(&mut write).err().unwrap_or(0);
        // Chunk by chunk, while the console takes all of each.
        let mut wrote = 0;
        while self.bytes.is_empty() && wrote < bytes.len() {
            let rest = bytes.get(wrote..).unwrap_or_default();
            match write(rest) {
                Some(0) => break,
                Some(n) => {
                    let n = n.min(rest.len());
                    wrote = wrote.saturating_add(n);
                }
                None if wrote == 0 => return (None, lost),
                // Part went out before a failure: the rest is lost with it,
                // and the caller counts the record as cut.
                None => return (Some(wrote), lost),
            }
        }
        let rest = bytes.get(wrote..).unwrap_or_default();
        if rest.is_empty() {
            return (Some(wrote), lost);
        }
        if self.bytes.len().saturating_add(rest.len()) <= BACKLOG_MAX {
            self.bytes.extend_from_slice(rest);
            return (Some(bytes.len()), lost);
        }
        (Some(wrote), lost)
    }
}

#[cfg(test)]
mod tests;
