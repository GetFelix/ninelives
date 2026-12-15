//! Reading and zeroing the config partition through the one descriptor the
//! init hands the join (docs/components/join.md, "Reading it without root").
//!
//! The join may only `pread64`, `pwrite64` and `fdatasync` on it: no `ioctl`,
//! so no size query. The size is checked by reading: exactly
//! [`PARTITION_SIZE`] bytes, then end of file. A device of another size is
//! refused, so the zeroing can never reach past the partition the init
//! checked.

use std::fmt;
use std::io;

use zeroize::Zeroizing;

use crate::config::PARTITION_SIZE;

/// Writes go in pieces of this size, so zeroing needs no 1 MiB buffer.
const CHUNK: usize = 64 * 1024;

/// What the join needs from the descriptor. [`crate`]'s `sys` module gives
/// the real one on fd 3; tests give a file or a fake.
pub trait Device {
    /// `pread64`: reads at `offset` without moving a file position.
    ///
    /// # Errors
    ///
    /// The system call's error.
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;

    /// `pwrite64`.
    ///
    /// # Errors
    ///
    /// The system call's error.
    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize>;

    /// `fdatasync`.
    ///
    /// # Errors
    ///
    /// The system call's error.
    fn sync_data(&self) -> io::Result<()>;
}

/// Why the partition could not be read or zeroed.
#[derive(Debug)]
pub enum PartitionError {
    /// End of file before [`PARTITION_SIZE`] bytes.
    TooSmall(usize),
    /// Bytes past [`PARTITION_SIZE`].
    TooLarge,
    /// A write made no progress.
    WriteStalled(u64),
    /// After zeroing, a byte read back is not zero.
    NotZeroed(u64),
    /// A system call failed.
    Io(io::Error),
}

impl fmt::Display for PartitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall(n) => write!(
                f,
                "the config partition ends after {n} bytes, not {PARTITION_SIZE}"
            ),
            Self::TooLarge => write!(
                f,
                "the config partition is larger than {PARTITION_SIZE} bytes"
            ),
            Self::WriteStalled(at) => write!(
                f,
                "a write to the config partition made no progress at byte {at}"
            ),
            Self::NotZeroed(at) => write!(
                f,
                "the config partition reads back non-zero at byte {at} after zeroing"
            ),
            Self::Io(e) => write!(f, "the config partition: {e}"),
        }
    }
}

impl std::error::Error for PartitionError {}

impl From<io::Error> for PartitionError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Reads the whole partition. The bytes hold the token secret, so they are
/// zeroed when the result is dropped.
///
/// # Errors
///
/// A device of any size but [`PARTITION_SIZE`], or a failed read.
pub fn read(device: &impl Device) -> Result<Zeroizing<Vec<u8>>, PartitionError> {
    let mut buf = Zeroizing::new(vec![0u8; PARTITION_SIZE]);
    let mut filled = 0usize;
    while let Some(rest) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
        let n = retry(|| device.read_at(rest, offset(filled)))?;
        if n == 0 {
            return Err(PartitionError::TooSmall(filled));
        }
        filled = filled.saturating_add(n);
    }
    let mut probe = [0u8; 1];
    if retry(|| device.read_at(&mut probe, offset(PARTITION_SIZE)))? != 0 {
        return Err(PartitionError::TooLarge);
    }
    Ok(buf)
}

/// Zeroes the partition, syncs it, and reads it back to check (join.md, step
/// 11). Run only after the credentials are on disk.
///
/// # Errors
///
/// A failed or stalled write, a failed sync, or a byte that reads back
/// non-zero.
pub fn wipe(device: &impl Device) -> Result<(), PartitionError> {
    let zeros = [0u8; CHUNK];
    let mut done = 0usize;
    while done < PARTITION_SIZE {
        let want = PARTITION_SIZE.saturating_sub(done).min(CHUNK);
        let piece = zeros.get(..want).unwrap_or(&zeros);
        let n = retry(|| device.write_at(piece, offset(done)))?;
        if n == 0 {
            return Err(PartitionError::WriteStalled(offset(done)));
        }
        done = done.saturating_add(n);
    }
    retry(|| device.sync_data())?;

    let mut check = [0u8; CHUNK];
    let mut at = 0usize;
    while at < PARTITION_SIZE {
        let want = PARTITION_SIZE.saturating_sub(at).min(CHUNK);
        let piece = check.get_mut(..want).unwrap_or(&mut []);
        let n = retry(|| device.read_at(piece, offset(at)))?;
        if n == 0 {
            return Err(PartitionError::TooSmall(at));
        }
        if let Some(i) = piece.get(..n).and_then(|p| p.iter().position(|&b| b != 0)) {
            return Err(PartitionError::NotZeroed(offset(at.saturating_add(i))));
        }
        at = at.saturating_add(n);
    }
    Ok(())
}

fn offset(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Retries a call that a signal interrupted.
fn retry<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests;
