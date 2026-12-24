//! Reading a snapshot's stored chunks and writing them back, through
//! descriptors `storage-local` passes (vm-backup.md, B6).

use std::os::fd::AsFd;

use rustix::fs::{SeekFrom, seek};
use rustix::io::{Errno, pread, pwrite};

use crate::format::CHUNK;

fn read_full(fd: impl AsFd, mut at: u64, buf: &mut [u8]) -> Result<(), Errno> {
    let mut done = 0usize;
    while let Some(rest) = buf.get_mut(done..).filter(|r| !r.is_empty()) {
        let n = pread(&fd, rest, at)?;
        if n == 0 {
            return Err(Errno::IO);
        }
        done = done.saturating_add(n);
        at = at.saturating_add(n as u64);
    }
    Ok(())
}

/// Calls `each` with every chunk of the first `length` bytes of `fd` that
/// holds data, by offset, increasing. Chunks wholly in holes are not read;
/// chunks that read as all zeros are skipped. A restore leaves both as
/// holes, which read as zeros.
pub fn stored_chunks<F>(fd: impl AsFd, length: u64, mut each: F) -> Result<(), Errno>
where
    F: FnMut(u64, &[u8]) -> Result<(), Errno>,
{
    let mut buf = Vec::new();
    let mut at = 0u64;
    while at < length {
        let data = match seek(&fd, SeekFrom::Data(at)) {
            Ok(d) => d,
            Err(Errno::NXIO) => break,
            Err(e) => return Err(e),
        };
        if data >= length {
            break;
        }
        let offset = data.saturating_sub(data % CHUNK);
        let size = usize::try_from(CHUNK.min(length.saturating_sub(offset))).unwrap_or(0);
        buf.resize(size, 0);
        read_full(&fd, offset, &mut buf)?;
        if buf.iter().any(|&b| b != 0) {
            each(offset, &buf)?;
        }
        at = offset.saturating_add(CHUNK);
    }
    Ok(())
}

/// Writes one chunk at `offset` of a new volume's file.
pub fn write_chunk(fd: impl AsFd, mut offset: u64, mut bytes: &[u8]) -> Result<(), Errno> {
    while !bytes.is_empty() {
        let n = pwrite(&fd, bytes, offset)?;
        if n == 0 {
            return Err(Errno::IO);
        }
        bytes = bytes.get(n..).unwrap_or_default();
        offset = offset.saturating_add(n as u64);
    }
    Ok(())
}
