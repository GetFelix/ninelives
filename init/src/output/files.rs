//! The files the worker writes on `$DATA`: each service's output in
//! `init/output`, and the init's records in `init`. Built in tests too: it
//! needs no privilege, only a directory.

use std::collections::HashMap;
use std::os::fd::OwnedFd;

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, fsync, openat2, renameat};
use rustix::io::{Errno, pread, write};

use super::{Chunk, FILE_MAX, rotate};

/// A directory of the init's own (init.md, step 5), and the files open in
/// it. The worker owns it: every call here can wait on the disk.
pub(crate) struct Files {
    dir: OwnedFd,
    /// A file's bound before it is rotated.
    max: u64,
    open: HashMap<&'static str, Open>,
}

struct Open {
    fd: OwnedFd,
    size: u64,
}

impl Files {
    /// `$DATA/init/output`, where each service's output goes.
    pub(crate) fn output(data: &OwnedFd) -> Result<Files, Errno> {
        Files::open(data, "init/output", FILE_MAX)
    }

    /// Opens `path` beneath `$DATA`, refusing links, `..` and mount
    /// crossings; its files rotate at `max`.
    pub(crate) fn open(data: &OwnedFd, path: &str, max: u64) -> Result<Files, Errno> {
        let dir = openat2(
            data,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
        )?;
        Ok(Files {
            dir,
            max,
            open: HashMap::new(),
        })
    }

    /// Appends `chunk` to `service`'s file; see [`Files::append`].
    pub(crate) fn write(&mut self, service: &'static str, chunk: &Chunk) -> Result<(), Errno> {
        self.append(service, &chunk.file_bytes())
    }

    /// Appends `bytes` to the file `name`, rotating it to `<name>.1` first
    /// when it would pass its bound. A failed write drops the bytes and
    /// closes the file, so the next write opens it afresh.
    pub(crate) fn append(&mut self, name: &'static str, bytes: &[u8]) -> Result<(), Errno> {
        let result = self.append_open(name, bytes);
        if result.is_err() {
            self.open.remove(name);
        }
        result
    }

    fn append_open(&mut self, service: &'static str, bytes: &[u8]) -> Result<(), Errno> {
        let size = match self.open.get(service) {
            Some(open) => open.size,
            None => {
                let fd = self.file(service, OFlags::empty())?;
                let size = u64::try_from(fstat(&fd)?.st_size).unwrap_or(0);
                self.open.insert(service, Open { fd, size });
                size
            }
        };
        if rotate(size, bytes.len(), self.max) {
            self.open.remove(service);
            renameat(&self.dir, service, &self.dir, format!("{service}.1"))?;
            let fd = self.file(service, OFlags::TRUNC)?;
            self.open.insert(service, Open { fd, size: 0 });
        }
        let open = self.open.get_mut(service).ok_or(Errno::BADF)?;
        let mut rest = bytes;
        while !rest.is_empty() {
            match write(&open.fd, rest) {
                Ok(0) => return Err(Errno::IO),
                Ok(n) => {
                    rest = rest.get(n..).unwrap_or_default();
                    open.size = open.size.saturating_add(u64::try_from(n).unwrap_or(0));
                }
                Err(Errno::INTR) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// The last `max` bytes of the file `name`, and whether they start at
    /// its first byte; `None` if there is no such file. Read before the
    /// file is written to, so a later append cannot change it.
    pub(crate) fn tail(&self, name: &str, max: u64) -> Result<Option<(Vec<u8>, bool)>, Errno> {
        let fd = match openat2(
            &self.dir,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e),
        };
        let stat = fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(Errno::INVAL);
        }
        let size = u64::try_from(stat.st_size).unwrap_or(0);
        let start = size.saturating_sub(max);
        let mut bytes = vec![0u8; usize::try_from(size.saturating_sub(start)).unwrap_or(0)];
        let mut got = 0usize;
        while let Some(rest) = bytes.get_mut(got..).filter(|r| !r.is_empty()) {
            let at = start.saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
            match pread(&fd, rest, at) {
                Ok(0) => break,
                Ok(n) => got = got.saturating_add(n),
                Err(Errno::INTR) => {}
                Err(e) => return Err(e),
            }
        }
        bytes.truncate(got);
        Ok(Some((bytes, start == 0)))
    }

    /// `fsync` on the file `name`, if it is open: what was appended to it
    /// is on the device when this returns 0.
    pub(crate) fn sync(&self, name: &str) -> Result<(), Errno> {
        match self.open.get(name) {
            Some(open) => fsync(&open.fd),
            None => Ok(()),
        }
    }

    /// `fsync` on the file `name` and then on the directory, so a rename
    /// from a rotation is on the device too. An error if the file is not
    /// open: nothing was appended to it since it last failed.
    pub(crate) fn sync_durable(&self, name: &str) -> Result<(), Errno> {
        let open = self.open.get(name).ok_or(Errno::BADF)?;
        fsync(&open.fd)?;
        fsync(&self.dir)
    }

    /// The file, made if missing, never through a link. Only the init can
    /// read it: a service's output may hold what other services must not
    /// see, and the records are the init's.
    fn file(&self, service: &str, extra: OFlags) -> Result<OwnedFd, Errno> {
        openat2(
            &self.dir,
            service,
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::APPEND
                | OFlags::CLOEXEC
                | OFlags::NOFOLLOW
                | extra,
            Mode::from_raw_mode(0o600),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
        )
    }
}
