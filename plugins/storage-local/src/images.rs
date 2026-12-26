//! The machine's image cache (vm-images.md, "Fetching onto a machine"):
//! images fetched from the library, kept read-only under the state
//! directory for VMs to boot from or copy.
//!
//! Layout under `images/`:
//!
//! - `<id>`: the image, a sparse file of its length, holes where its blocks
//!   are all zeros. Its modification time is when it was last opened, which
//!   is the order the cache gives room back in.
//! - `<id>.ns`: the namespaces it was fetched for, one a line, replaced
//!   whole by rename. An image is opened only for a namespace it was
//!   fetched for: the fetch is the proof, since `nl-links` signs a read link
//!   only for an image the namespace holds.
//! - `.<id>.fetch`: a fetch under way, made by [`Images::begin`] and either
//!   renamed into place or removed by [`Images::finish`]. One left by a
//!   crash is removed when the cache opens.
//!
//! The cache does not reach the bucket. A [`Pending`] fetch's file goes to
//! `nl-backup`'s `image-fetch` step, which fills it; the cache then reads it
//! back and keeps it only if its SHA-256 is the image's id.

use std::fmt;
use std::io;
use std::os::fd::{AsFd, OwnedFd};

use nl_vm_images::ImageId;
use nl_vm_images::blocks::{BLOCK, ImageCheck, block_len};
use nl_vm_images::record::Record;
use rustix::fs::{
    AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, SeekFrom, Timespec, Timestamps,
    UTIME_NOW, UTIME_OMIT, flock, fstat, fsync, ftruncate, futimens, openat, renameat, seek,
    unlinkat,
};
use rustix::io::{Errno, pread};

use crate::VolumeId;

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const PRIVATE: Mode = Mode::RUSR.union(Mode::WUSR);
/// The largest namespace list the cache reads: every namespace on a cluster
/// fits many times over.
const MAX_NAMESPACES: usize = 64 * 1024;
/// One byte past it, to tell a list at the limit from a longer one.
const READ_NAMESPACES: u64 = 64 * 1024 + 1;

/// Why the cache refused or failed.
#[derive(Debug)]
pub enum ImageError {
    /// The cache does not hold the image for this namespace.
    Missing,
    /// The image is held, but was never fetched for this namespace.
    Namespace,
    /// A VM still has the image open.
    InUse,
    /// A fetch of the image is under way.
    Fetching,
    /// The image needs more room than the cache can give back, with every
    /// image a VM has open kept.
    NoRoom { need: u64, free: u64 },
    /// The fetched bytes are not the image the id names.
    Checksum,
    /// The record does not hold together.
    Record,
    /// A system call failed, or a file in the cache is not what it should be.
    Io(io::Error),
}

impl fmt::Display for ImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("the image is not on this machine"),
            Self::Namespace => f.write_str("the image was not fetched for this namespace"),
            Self::InUse => f.write_str("a VM still has the image open"),
            Self::Fetching => f.write_str("a fetch of the image is under way"),
            Self::NoRoom { need, free } => {
                write!(f, "image cache: needs {need} bytes, {free} can be freed")
            }
            Self::Checksum => f.write_str("the fetched bytes are not the image"),
            Self::Record => f.write_str("the image's record does not hold together"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ImageError {}

impl From<io::Error> for ImageError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Errno> for ImageError {
    fn from(e: Errno) -> Self {
        Self::Io(e.into())
    }
}

/// One cached image, as [`Images::list`] finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cached {
    pub id: ImageId,
    pub length: u64,
    /// Bytes it takes on disk.
    pub used: u64,
    pub namespaces: Vec<VolumeId>,
}

/// A fetch under way: the file `nl-backup` fills.
#[derive(Debug)]
pub struct Pending {
    fd: OwnedFd,
    id: ImageId,
    length: u64,
}

impl Pending {
    /// The file to hand to `image-fetch` as its out descriptor.
    pub fn file(&self) -> &OwnedFd {
        &self.fd
    }

    pub fn id(&self) -> &ImageId {
        &self.id
    }
}

/// The cache over the state directory's `images/`.
#[derive(Debug)]
pub struct Images {
    dir: OwnedFd,
    /// Bytes the cache's images may take on disk.
    limit: u64,
}

fn image_name(id: &ImageId) -> String {
    id.to_string()
}

fn ns_name(id: &ImageId) -> String {
    format!("{id}.ns")
}

fn fetch_name(id: &ImageId) -> String {
    format!(".{id}.fetch")
}

/// Disk bytes and last-open time of an open file.
fn usage(fd: impl AsFd) -> io::Result<(u64, u64, (i64, i64))> {
    let st = fstat(fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::other("not a regular file"));
    }
    let length = u64::try_from(st.st_size).map_err(|_| io::Error::other("negative size"))?;
    let used = u64::try_from(st.st_blocks).unwrap_or(0).saturating_mul(512);
    Ok((
        length,
        used,
        (st.st_mtime, i64::try_from(st.st_mtime_nsec).unwrap_or(0)),
    ))
}

impl Images {
    /// Opens `images/` under the state directory `root`, making it if need
    /// be, and removes fetches a crash left. `limit` is the bytes on disk
    /// the cache may take (the plugin's config, 64 GiB by default); the
    /// store's volume capacity is set with it already taken off.
    pub fn open_dir(root: impl AsFd, limit: u64) -> Result<Self, ImageError> {
        match rustix::fs::mkdirat(&root, "images", Mode::RWXU) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        let dir = openat(&root, "images", DIR_FLAGS, Mode::empty())?;
        let images = Self { dir, limit };
        for name in images.names()? {
            if name.starts_with('.') && name.ends_with(".fetch") {
                images.remove(&name)?;
            }
        }
        fsync(&images.dir)?;
        Ok(images)
    }

    fn names(&self) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        for entry in Dir::read_from(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != "." && name != ".." {
                out.push(name);
            }
        }
        Ok(out)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        match unlinkat(&self.dir, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn open_image(&self, id: &ImageId) -> Result<Option<OwnedFd>, ImageError> {
        match openat(
            &self.dir,
            image_name(id),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(fd)),
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The namespaces the image was fetched for.
    pub fn namespaces(&self, id: &ImageId) -> Result<Vec<VolumeId>, ImageError> {
        let fd = match openat(
            &self.dir,
            ns_name(id),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut text = Vec::new();
        io::Read::read_to_end(
            &mut io::Read::take(std::fs::File::from(fd), READ_NAMESPACES),
            &mut text,
        )?;
        if text.len() > MAX_NAMESPACES {
            return Err(ImageError::Io(io::Error::other("namespace list too long")));
        }
        let text = String::from_utf8(text)
            .map_err(|_| ImageError::Io(io::Error::other("namespace list is not text")))?;
        text.lines()
            .map(|l| VolumeId::new(l).map_err(|e| ImageError::Io(io::Error::other(e))))
            .collect()
    }

    fn write_namespaces(&self, id: &ImageId, list: &[VolumeId]) -> Result<(), ImageError> {
        let temp = format!(".{id}.ns.tmp");
        let fd = openat(
            &self.dir,
            &temp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE,
        )?;
        let mut text = String::new();
        for ns in list {
            text.push_str(ns.as_str());
            text.push('\n');
        }
        let mut file = std::fs::File::from(fd);
        io::Write::write_all(&mut file, text.as_bytes())?;
        fsync(&file)?;
        renameat(&self.dir, &temp, &self.dir, ns_name(id))?;
        fsync(&self.dir)?;
        Ok(())
    }

    /// The image's length if it is held for `namespace`.
    pub fn held(&self, namespace: &VolumeId, id: &ImageId) -> Result<Option<u64>, ImageError> {
        let Some(fd) = self.open_image(id)? else {
            return Ok(None);
        };
        if !self.namespaces(id)?.contains(namespace) {
            return Ok(None);
        }
        Ok(Some(usage(&fd)?.0))
    }

    /// The image for a VM: read-only, under a shared `flock` that lasts as
    /// long as any copy of the descriptor, so the cache does not give its
    /// room back while a QEMU reads it. Marks it as just used.
    pub fn open(&self, namespace: &VolumeId, id: &ImageId) -> Result<(OwnedFd, u64), ImageError> {
        let fd = self.open_image(id)?.ok_or(ImageError::Missing)?;
        if !self.namespaces(id)?.contains(namespace) {
            return Err(ImageError::Namespace);
        }
        let (length, _, _) = usage(&fd)?;
        match flock(&fd, FlockOperation::NonBlockingLockShared) {
            Ok(()) => {}
            // Only a removal holds it exclusively, and only for a moment.
            Err(Errno::WOULDBLOCK) => return Err(ImageError::InUse),
            Err(e) => return Err(e.into()),
        }
        Self::touch(&fd)?;
        Ok((fd, length))
    }

    fn touch(fd: impl AsFd) -> io::Result<()> {
        let times = Timestamps {
            last_access: Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            last_modification: Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_NOW,
            },
        };
        // The file is read-only to everyone, so the time is set as its
        // owner, which this process is.
        Ok(futimens(fd, &times)?)
    }

    /// Every image the cache holds, by id.
    pub fn list(&self) -> Result<Vec<Cached>, ImageError> {
        let mut out = Vec::new();
        for name in self.names()? {
            let Some(id) = ImageId::parse(&name) else {
                continue;
            };
            let Some(fd) = self.open_image(&id)? else {
                continue;
            };
            let (length, used, _) = usage(&fd)?;
            out.push(Cached {
                namespaces: self.namespaces(&id)?,
                id,
                length,
                used,
            });
        }
        out.sort_by(|a, b| a.id.bytes().cmp(b.id.bytes()));
        Ok(out)
    }

    /// Bytes the cache's files take on disk now, fetches included.
    pub fn used(&self) -> Result<u64, ImageError> {
        let mut used = 0u64;
        for name in self.names()? {
            let fd = match openat(
                &self.dir,
                &name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            if let Ok((_, u, _)) = usage(&fd) {
                used = used.saturating_add(u);
            }
        }
        Ok(used)
    }

    /// Removes the image if no VM has it open. Removing one the cache does
    /// not hold is not an error.
    pub fn evict(&mut self, id: &ImageId) -> Result<(), ImageError> {
        let Some(fd) = self.open_image(id)? else {
            self.remove(&ns_name(id))?;
            return Ok(());
        };
        match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => return Err(ImageError::InUse),
            Err(e) => return Err(e.into()),
        }
        // The lock is held to the unlink, so no open slips in between: an
        // open after it finds no file.
        self.remove(&image_name(id))?;
        self.remove(&ns_name(id))?;
        fsync(&self.dir)?;
        Ok(())
    }

    /// Gives room back, least recently opened first and never an image a
    /// VM has open, until `need` more bytes fit under the limit.
    pub fn make_room(&mut self, need: u64) -> Result<(), ImageError> {
        let mut used = self.used()?;
        if used.saturating_add(need) <= self.limit {
            return Ok(());
        }
        let mut images = Vec::new();
        for c in self.list()? {
            if let Some(fd) = self.open_image(&c.id)? {
                let (_, used, when) = usage(&fd)?;
                images.push((when, used, c.id));
            }
        }
        images.sort_by_key(|i| i.0);
        for (_, size, id) in images {
            if used.saturating_add(need) <= self.limit {
                break;
            }
            match self.evict(&id) {
                Ok(()) => used = used.saturating_sub(size),
                Err(ImageError::InUse) => {}
                Err(e) => return Err(e),
            }
        }
        if used.saturating_add(need) <= self.limit {
            Ok(())
        } else {
            Err(ImageError::NoRoom {
                need,
                free: self.limit.saturating_sub(used),
            })
        }
    }

    /// Starts a fetch of the image `record` describes: makes room for its
    /// blocks that hold data, then an empty file of its length. One fetch of
    /// an image at a time: a second would write to the file the first checks
    /// and keeps. So every fetch begun is ended, with [`Images::finish`] or
    /// [`Images::abandon`].
    pub fn begin(&mut self, record: &Record) -> Result<Pending, ImageError> {
        if !record.check() {
            return Err(ImageError::Record);
        }
        let name = fetch_name(&record.id);
        let fd = match openat(
            &self.dir,
            &name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE,
        ) {
            Ok(fd) => fd,
            Err(Errno::EXIST) => return Err(ImageError::Fetching),
            Err(e) => return Err(e.into()),
        };
        let need = record.present.count().saturating_mul(BLOCK);
        let ready = self
            .make_room(need)
            .and_then(|()| Ok(ftruncate(&fd, record.length)?));
        if let Err(e) = ready {
            self.remove(&name)?;
            return Err(e);
        }
        Ok(Pending {
            fd,
            id: record.id,
            length: record.length,
        })
    }

    /// Ends a fetch that `image-fetch` reported done and whose file is the image
    /// ([`Pending::check`]): keeps it for `namespace`. An image held already, for
    /// another namespace, keeps its file; the fetch only adds the namespace.
    pub fn finish(&mut self, checked: Checked, namespace: &VolumeId) -> Result<(), ImageError> {
        let Checked(pending) = checked;
        let kept = self.keep(&pending, namespace);
        if kept.is_err() {
            // Gone already if it was renamed; otherwise the next fetch
            // would find this one still under way.
            self.remove(&fetch_name(&pending.id))?;
        }
        kept
    }

    fn keep(&self, pending: &Pending, namespace: &VolumeId) -> Result<(), ImageError> {
        let name = fetch_name(&pending.id);
        let id = pending.id;
        if self.open_image(&id)?.is_none() {
            fsync(&pending.fd)?;
            // Read-only to everyone, this process included: nothing writes
            // a cached image again.
            rustix::fs::fchmod(&pending.fd, Mode::RUSR)?;
            renameat(&self.dir, &name, &self.dir, image_name(&id))?;
        } else {
            self.remove(&name)?;
        }
        fsync(&self.dir)?;
        let mut list = self.namespaces(&id)?;
        if !list.contains(namespace) {
            list.push(namespace.clone());
            list.sort();
            self.write_namespaces(&id, &list)?;
        }
        Ok(())
    }

    /// Drops a fetch that failed.
    pub fn abandon(&mut self, pending: Pending) -> Result<(), ImageError> {
        self.remove(&fetch_name(&pending.id))?;
        Ok(())
    }
}

/// A fetched file that is the image it was fetched as.
#[derive(Debug)]
pub struct Checked(Pending);

impl Pending {
    /// Reads the file back: it is kept only if its SHA-256 is the image's id,
    /// whatever the fetch said. That takes seconds for a large one, so it is done
    /// without the cache, which others wait for. What isn't the image comes back,
    /// to be dropped ([`Images::abandon`]).
    pub fn check(self) -> Result<Checked, (Self, ImageError)> {
        match is_image(&self.fd, &self.id, self.length) {
            Ok(true) => Ok(Checked(self)),
            Ok(false) => Err((self, ImageError::Checksum)),
            Err(e) => Err((self, e.into())),
        }
    }
}

/// The file's SHA-256 over its blocks, holes read as zeros without
/// reading them, is `id`.
fn is_image(fd: impl AsFd, id: &ImageId, length: u64) -> io::Result<bool> {
    let (have, _, _) = usage(&fd)?;
    if have != length {
        return Ok(false);
    }
    let mut check = ImageCheck::new(length);
    let mut buf = vec![0u8; usize::try_from(BLOCK).unwrap_or(0)];
    let blocks = length.div_ceil(BLOCK);
    let mut data_at = 0u64;
    for i in 0..blocks {
        let start = i.saturating_mul(BLOCK);
        let len = block_len(length, i);
        let end = start.saturating_add(len);
        if data_at < start {
            data_at = match seek(&fd, SeekFrom::Data(start)) {
                Ok(at) => at,
                Err(Errno::NXIO) => length,
                Err(e) => return Err(e.into()),
            };
        }
        if data_at >= end {
            check.block(None);
            continue;
        }
        let want = buf
            .get_mut(..usize::try_from(len).unwrap_or(0))
            .ok_or_else(|| io::Error::other("block length"))?;
        let mut got = 0usize;
        while let Some(rest) = want.get_mut(got..).filter(|r| !r.is_empty()) {
            let n = pread(&fd, rest, start.saturating_add(got as u64))?;
            if n == 0 {
                return Ok(false);
            }
            got = got.saturating_add(n);
        }
        check.block(Some(want));
    }
    Ok(check.finish(id))
}

#[cfg(test)]
mod tests;
