//! One copy: a sparse raw file. With `volatile`, writes sit in memory until a
//! flush, except a random quarter that go straight through, so `kill -9` loses
//! what a power cut may lose.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Result};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub const BLOCK: usize = 4096;
type Cache = HashMap<u64, Box<[u8; BLOCK]>>;

pub struct Store {
    file: File,
    pub len: u64,
    cache: Option<RwLock<Cache>>,
    rng: AtomicU64,
}

impl Store {
    pub fn open(path: &Path, volatile: bool) -> Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            file,
            len,
            cache: volatile.then(RwLock::default),
            rng: AtomicU64::new(crate::random() | 1),
        })
    }

    fn check(&self, off: u64, len: usize) -> Result<()> {
        let bad = !off.is_multiple_of(BLOCK as u64)
            || !len.is_multiple_of(BLOCK)
            || off.checked_add(len as u64).is_none_or(|e| e > self.len);
        if bad {
            Err(Error::from(ErrorKind::InvalidInput))
        } else {
            Ok(())
        }
    }

    pub fn read(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        self.check(off, buf.len())?;
        let guard = self.cache.as_ref().map(|c| c.read().unwrap());
        self.file.read_exact_at(buf, off)?;
        if let Some(c) = guard {
            for (i, b) in buf.chunks_exact_mut(BLOCK).enumerate() {
                if let Some(d) = c.get(&(off / BLOCK as u64 + i as u64)) {
                    b.copy_from_slice(&d[..]);
                }
            }
        }
        Ok(())
    }

    pub fn write(&self, off: u64, buf: &[u8]) -> Result<()> {
        self.check(off, buf.len())?;
        let Some(cache) = &self.cache else {
            return self.file.write_all_at(buf, off);
        };
        let mut c = cache.write().unwrap();
        for (i, b) in buf.chunks_exact(BLOCK).enumerate() {
            let n = off / BLOCK as u64 + i as u64;
            let mut x = self.rng.load(Relaxed);
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.rng.store(x, Relaxed);
            if x >> 62 == 0 {
                c.remove(&n);
                self.file.write_all_at(b, n * BLOCK as u64)?;
            } else {
                c.insert(n, Box::new(b.try_into().unwrap()));
            }
        }
        Ok(())
    }

    pub fn zero(&self, off: u64, len: usize) -> Result<()> {
        if self.cache.is_some() {
            return self.write(off, &vec![0; len]);
        }
        self.check(off, len)?;
        // SAFETY: a plain system call on a descriptor this struct owns.
        let r = unsafe {
            libc::fallocate(
                self.file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                off as i64,
                len as i64,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(Error::last_os_error())
        }
    }

    pub fn flush(&self) -> Result<()> {
        if let Some(cache) = &self.cache {
            let mut c = cache.write().unwrap();
            for (n, b) in c.drain() {
                self.file.write_all_at(&b[..], n * BLOCK as u64)?;
            }
            return Ok(()); // the page cache is this mode's disk
        }
        self.file.sync_data()
    }

    /// True when nothing was ever written there, so it need not be read.
    pub fn hole(&self, off: u64, len: usize) -> bool {
        if self.cache.is_some() {
            return false;
        }
        // SAFETY: as above.
        let d = unsafe { libc::lseek(self.file.as_raw_fd(), off as i64, libc::SEEK_DATA) };
        d < 0 || d as u64 >= off + len as u64
    }
}
