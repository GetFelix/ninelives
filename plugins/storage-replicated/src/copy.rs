//! A copy's file, `volumes/<id>.raw`: written at offsets, zeroed, flushed,
//! and hashed by region. Its length is fixed when it is made.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::frame::{DIGEST, REGION};

#[derive(Debug)]
pub struct CopyFile {
    file: File,
    length: u64,
}

static ZEROS: [u8; 64 << 10] = [0; 64 << 10];

fn past_end() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "past the copy's length")
}

impl CopyFile {
    /// Makes a new file of `length` zero bytes; it must not exist.
    pub fn create(path: &Path, length: u64) -> io::Result<CopyFile> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        file.set_len(length)?;
        file.sync_all()?;
        // And its directory, so a power cut after the record hears `made`
        // can't leave a record of a file that isn't there.
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no directory"))?;
        File::open(dir)?.sync_all()?;
        Ok(CopyFile { file, length })
    }

    /// Opens an existing file, whose length must be `length`.
    pub fn open(path: &Path, length: u64) -> io::Result<CopyFile> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        if file.metadata()?.len() != length {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the copy's length is not the volume's",
            ));
        }
        Ok(CopyFile { file, length })
    }

    pub fn length(&self) -> u64 {
        self.length
    }

    fn check(&self, offset: u64, n: u64) -> io::Result<()> {
        match offset.checked_add(n) {
            Some(end) if end <= self.length => Ok(()),
            _ => Err(past_end()),
        }
    }

    pub fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.check(offset, data.len() as u64)?;
        self.file.write_all_at(data, offset)
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) -> io::Result<()> {
        self.check(offset, data.len() as u64)?;
        self.file.read_exact_at(data, offset)
    }

    /// Writes zeros. The service holds no capability and makes no special
    /// calls (V9), so zeros are written as bytes.
    pub fn zero(&self, offset: u64, length: u64) -> io::Result<()> {
        self.check(offset, length)?;
        let mut at = offset;
        let end = offset.saturating_add(length);
        while at < end {
            let n = (end.saturating_sub(at)).min(ZEROS.len() as u64);
            let chunk = ZEROS
                .get(..usize::try_from(n).map_err(|_| past_end())?)
                .ok_or_else(past_end)?;
            self.file.write_all_at(chunk, at)?;
            at = at.saturating_add(n);
        }
        Ok(())
    }

    /// Makes every write so far durable. A failure is reported once by
    /// Linux; the caller must not use the copy again (V11).
    pub fn flush(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    /// The SHA-256 of each region from `first`, `count` of them, stopping at
    /// the end of the file; the last region may be short.
    pub fn digests(&self, first: u64, count: u32) -> io::Result<Vec<[u8; DIGEST]>> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; ZEROS.len()];
        for i in 0..u64::from(count) {
            let Some(offset) = first.checked_add(i).and_then(|r| r.checked_mul(REGION)) else {
                break;
            };
            if offset >= self.length {
                break;
            }
            let n = self.length.saturating_sub(offset).min(REGION);
            let part = buf
                .get_mut(..usize::try_from(n).map_err(|_| past_end())?)
                .ok_or_else(past_end)?;
            self.file.read_exact_at(part, offset)?;
            out.push(Sha256::digest(&*part).into());
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests;
