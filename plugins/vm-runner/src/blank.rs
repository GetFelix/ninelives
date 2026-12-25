//! R3: `nl-runner` makes a file system only on a volume whose first and
//! last MiB are all zeros. Anything else it can't mount is an error a person
//! looks at, never a disk it formats.

#[cfg(test)]
mod tests;

use std::io;
use std::os::unix::fs::FileExt;

/// The span read at each end.
pub const SPAN: u64 = 1 << 20;

/// Whether the first and the last [`SPAN`] of a volume of `length` bytes
/// are all zeros; a volume shorter than two spans is read whole. A short
/// read is an error, never a blank.
pub fn is_blank(volume: &impl FileExt, length: u64) -> io::Result<bool> {
    let first = SPAN.min(length);
    if !zeros(volume, 0, first)? {
        return Ok(false);
    }
    let last_from = length.saturating_sub(SPAN).max(first);
    zeros(volume, last_from, length.saturating_sub(last_from))
}

fn zeros(volume: &impl FileExt, from: u64, len: u64) -> io::Result<bool> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut at = from;
    let end = from.saturating_add(len);
    while at < end {
        let want =
            usize::try_from((end.saturating_sub(at)).min(buf.len() as u64)).unwrap_or(buf.len());
        let piece = buf
            .get_mut(..want)
            .ok_or_else(|| io::Error::other("buffer"))?;
        volume.read_exact_at(piece, at)?;
        if piece.iter().any(|b| *b != 0) {
            return Ok(false);
        }
        at = at.saturating_add(want as u64);
    }
    Ok(true)
}
