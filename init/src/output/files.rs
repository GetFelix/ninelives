//! The files the worker writes on `$DATA`: each service's output in
//! `init/output`, and the init's records in `init`. Built in tests too: it
//! needs no privilege, only a directory.

use std::collections::HashMap;
use std::os::fd::OwnedFd;

use rustix::fs::{Mode, OFlags, ResolveFlags, fstat, openat2, renameat};
use rustix::io::{Errno, write};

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
