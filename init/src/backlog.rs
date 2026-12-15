//! What the console has no room for yet: the terminal is written without
//! blocking (I14), so records it cannot take now wait here, in order, and
//! the main loop sends them as it drains. Only what does not fit is dropped
//! and counted (I16). Pure, so it is tested without a terminal.

/// The most the console holds back while the terminal is busy. A serial
/// console at 115200 baud takes about 11 KiB a second, and a boot makes
/// records faster than that for a moment (the launchers, PID 1's drop, the
/// test image's fault hooks), more than the terminal's own buffer takes.
/// Held bytes go out as the terminal drains, from the main loop; only what
/// does not fit here is dropped (I14, I16).
pub(crate) const BACKLOG_MAX: usize = 64 * 1024;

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

    /// Writes what waits, in at most four writes. `Err` with the number of
    /// lines lost when a write fails other than for room: they are cleared,
    /// so a broken console does not hold them, or the loop, forever.
    pub(crate) fn flush(
        &mut self,
        write: &mut impl FnMut(&[u8]) -> Option<usize>,
    ) -> Result<(), u64> {
        for _ in 0..4 {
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
        let wrote = if self.bytes.is_empty() {
            match write(bytes) {
                Some(n) => n.min(bytes.len()),
                None => return (None, lost),
            }
        } else {
            0
        };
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
