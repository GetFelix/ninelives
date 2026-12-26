//! `$DATA` itself: the [`Data`] the join runs against on a machine.
//!
//! Every path is resolved beneath the `$DATA` descriptor with
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV |
//! RESOLVE_NO_MAGICLINKS)` (join.md, "Files the join writes"), so a link or a
//! mount anywhere on the way is refused, never followed. Changes then go
//! through the parent directory's descriptor by bare name. No `unsafe`.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags};
use zeroize::Zeroizing;

use crate::state::{self, Data, LIST_MAX};

const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV)
    .union(ResolveFlags::NO_MAGICLINKS);

/// `$DATA`, held as a path only (`O_PATH`). A service's Landlock rules
/// (init.toml) let it into its own directories and never into `$DATA`
/// itself, so opening that one to read is refused, while an `O_PATH`
/// descriptor is enough to resolve every path beneath it.
#[derive(Debug)]
pub struct DataDir {
    root: OwnedFd,
    /// The directory opened last, for [`Data::sync`]: `syncfs` takes no
    /// `O_PATH` descriptor, and this one the caller may open.
    /// `RESOLVE_NO_XDEV` keeps it on `$DATA`'s own file system.
    last: Mutex<String>,
}

impl DataDir {
    /// Opens `$DATA`. The path itself is the image's fixed mount point, so
    /// only its last component is refused if it is a link.
    ///
    /// # Errors
    ///
    /// It is not a directory, or cannot be opened.
    pub fn open(path: &Path) -> io::Result<Self> {
        let root = rustix::fs::open(
            path,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            root,
            last: Mutex::new(String::new()),
        })
    }

    /// The directory at `path`, or `$DATA` itself for the empty path.
    fn dir(&self, path: &str) -> io::Result<OwnedFd> {
        let name = if path.is_empty() { "." } else { path };
        let fd = rustix::fs::openat2(
            &self.root,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        )?;
        path.clone_into(&mut self.last.lock().unwrap_or_else(PoisonError::into_inner));
        Ok(fd)
    }
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what)
}

/// `path` checked, as its parent directory and last name.
fn split(path: &str) -> io::Result<(&str, &str)> {
    state::check_path(path).map_err(|_| invalid("not a path the join writes"))?;
    Ok(path.rsplit_once('/').unwrap_or(("", path)))
}

fn mode(mode: u32) -> io::Result<Mode> {
    if mode & !0o777 != 0 {
        return Err(invalid("a mode with more than permission bits"));
    }
    Ok(Mode::from_bits_truncate(mode))
}

fn absent(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
}

fn write_all(fd: impl AsFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match rustix::io::write(&fd, bytes) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => bytes = bytes.get(n..).unwrap_or_default(),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

impl Data for DataDir {
    /// Looked up as a path only (`O_PATH`), so its directory need not be
    /// readable: `exists("people")` asks about `$DATA` itself, which a
    /// service's Landlock rules never let it open to read. A link as the
    /// last name is there; a link on the way is refused.
    fn exists(&self, path: &str) -> io::Result<bool> {
        split(path)?;
        match rustix::fs::openat2(
            &self.root,
            path,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        ) {
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        state::check_path(path).map_err(|_| invalid("not a path the join writes"))?;
        let fd = rustix::fs::openat2(
            &self.root,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        )?;
        let stat = rustix::fs::fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(invalid("not a regular file"));
        }
        let mut out = Zeroizing::new(Vec::new());
        let mut buf = Zeroizing::new([0u8; 4096]);
        loop {
            match rustix::io::read(&fd, &mut buf[..]) {
                Ok(0) => return Ok(out),
                Ok(n) => {
                    out.extend_from_slice(buf.get(..n).unwrap_or_default());
                    if out.len() > limit {
                        return Err(io::Error::from(io::ErrorKind::FileTooLarge));
                    }
                }
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn write(&self, path: &str, bytes: &[u8], file_mode: u32) -> io::Result<()> {
        let (parent, name) = split(path)?;
        let file_mode = mode(file_mode)?;
        let dir = self.dir(parent)?;
        // A fixed temporary name: a torn one from a power cut is overwritten
        // here (join.md, failure modes). `check_path` keeps every real name
        // from starting with a dot, so it cannot be one.
        let temp = format!(".{name}.tmp");
        let file = rustix::fs::openat(
            &dir,
            temp.as_str(),
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::TRUNC
                | OFlags::NOFOLLOW
                | OFlags::NOCTTY
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            file_mode,
        )?;
        let stat = rustix::fs::fstat(&file)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(invalid("the temporary name is not a regular file"));
        }
        rustix::fs::fchmod(&file, file_mode)?;
        write_all(&file, bytes)?;
        rustix::fs::fsync(&file)?;
        drop(file);
        rustix::fs::renameat(&dir, temp.as_str(), &dir, name)?;
        rustix::fs::fsync(&dir)?;
        Ok(())
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        let (parent, name) = split(path)?;
        let dir = match self.dir(parent) {
            Ok(d) => d,
            Err(e) if absent(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        match rustix::fs::unlinkat(&dir, name, AtFlags::empty()) {
            Ok(()) => {}
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        rustix::fs::fsync(&dir)?;
        Ok(())
    }

    fn make_dir(&self, path: &str, dir_mode: u32) -> io::Result<()> {
        let (parent, name) = split(path)?;
        let dir_mode = mode(dir_mode)?;
        let dir = self.dir(parent)?;
        match rustix::fs::mkdirat(&dir, name, dir_mode) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        // Opened beneath `$DATA` again, so a link put there is refused, and
        // its mode set exactly, whatever the umask was.
        let made = self.dir(path)?;
        rustix::fs::fchmod(&made, dir_mode)?;
        rustix::fs::fsync(&dir)?;
        Ok(())
    }

    fn remove_dir(&self, path: &str) -> io::Result<()> {
        let (parent, name) = split(path)?;
        let dir = match self.dir(parent) {
            Ok(d) => d,
            Err(e) if absent(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        match rustix::fs::unlinkat(&dir, name, AtFlags::REMOVEDIR) {
            Ok(()) => {}
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        rustix::fs::fsync(&dir)?;
        Ok(())
    }

    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        state::check_path(path).map_err(|_| invalid("not a path the join writes"))?;
        let dir = self.dir(path)?;
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            if names.len() >= LIST_MAX {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "more entries than the join writes",
                ));
            }
            // A name that is not UTF-8 is kept, lossily: it is still an
            // entry, and the caller judges its name.
            names.push(String::from_utf8_lossy(name).into_owned());
        }
        Ok(names)
    }

    fn point(&self, path: &str, target: &str) -> io::Result<()> {
        let (parent, name) = split(path)?;
        if target.contains('/') {
            return Err(invalid("a link's target is a name in its own directory"));
        }
        state::check_path(target).map_err(|_| invalid("not a name the join writes"))?;
        let dir = self.dir(parent)?;
        let temp = format!(".{name}.tmp");
        match rustix::fs::unlinkat(&dir, temp.as_str(), AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        rustix::fs::symlinkat(target, &dir, temp.as_str())?;
        rustix::fs::renameat(&dir, temp.as_str(), &dir, name)?;
        rustix::fs::fsync(&dir)?;
        Ok(())
    }

    fn pointed(&self, path: &str) -> io::Result<Option<String>> {
        let (parent, name) = split(path)?;
        let dir = match self.dir(parent) {
            Ok(d) => d,
            Err(e) if absent(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        match rustix::fs::readlinkat(&dir, name, Vec::new()) {
            Ok(target) => String::from_utf8(target.into_bytes())
                .map(Some)
                .map_err(|_| invalid("a link whose target is not UTF-8")),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(rustix::io::Errno::INVAL) => Err(invalid("not a link")),
            Err(e) => Err(e.into()),
        }
    }

    fn sync(&self) -> io::Result<()> {
        let last = self
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let dir = match self.dir(&last) {
            Err(e) if absent(&e) => self.dir("")?,
            other => other?,
        };
        Ok(rustix::fs::syncfs(&dir)?)
    }
}

#[cfg(test)]
mod tests;
