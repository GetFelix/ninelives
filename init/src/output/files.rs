//! The files on `$DATA/init/output`, which the worker writes. Built in
//! tests too: it needs no privilege, only a directory.

use std::collections::HashMap;
use std::os::fd::OwnedFd;

use rustix::fs::{Mode, OFlags, ResolveFlags, fstat, openat2, renameat};
use rustix::io::{Errno, write};

use super::{Chunk, rotate};

/// The directory `$DATA/init/output`, the init's own (init.md, step 5),
/// and the file each service writes to. The worker owns it: every call
/// here can wait on the disk.
pub(crate) struct Files {
    dir: OwnedFd,
    open: HashMap<&'static str, Open>,
}

struct Open {
    fd: OwnedFd,
    size: u64,
}

impl Files {
    /// Opens the directory beneath `$DATA`, refusing links, `..` and
    /// mount crossings.
    pub(crate) fn open(data: &OwnedFd) -> Result<Files, Errno> {
        let dir = openat2(
            data,
            "init/output",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
        )?;
        Ok(Files {
            dir,
            open: HashMap::new(),
        })
    }

    /// Appends `chunk` to `service`'s file, rotating it first when it would
    /// pass `FILE_MAX`. A failed write drops the chunk and closes the file,
    /// so the next chunk opens it afresh.
    pub(crate) fn write(&mut self, service: &'static str, chunk: &Chunk) -> Result<(), Errno> {
        let bytes = chunk.file_bytes();
        let result = self.append(service, &bytes);
        if result.is_err() {
            self.open.remove(service);
        }
        result
    }

    fn append(&mut self, service: &'static str, bytes: &[u8]) -> Result<(), Errno> {
        let size = match self.open.get(service) {
            Some(open) => open.size,
            None => {
                let fd = self.file(service, OFlags::empty())?;
                let size = u64::try_from(fstat(&fd)?.st_size).unwrap_or(0);
                self.open.insert(service, Open { fd, size });
                size
            }
        };
        if rotate(size, bytes.len()) {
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

    /// The service's file, made if missing, never through a link. Only the
    /// init can read it: a service's output may hold what other services
    /// must not see.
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
