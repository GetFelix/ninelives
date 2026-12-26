//! The registry on disk: open it, fold it, and commit entries so that each
//! is synced before anything acts on it (issuer.md, "The registry", I1 and
//! I10).
//!
//! [`Disk`] is the file, so tests can cut power at any write.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::entry::{AlertKind, Entry, Hash, Start};
use crate::log::{self, Corrupt, Unwritable};
use crate::state::{Refusal, State};

/// The registry file.
pub trait Disk {
    /// The whole file.
    ///
    /// # Errors
    ///
    /// It cannot be read.
    fn read_all(&mut self) -> io::Result<Vec<u8>>;

    /// Cuts the file to `len` bytes and syncs.
    ///
    /// # Errors
    ///
    /// The cut or the sync failed.
    fn truncate(&mut self, len: u64) -> io::Result<()>;

    /// Appends `bytes` and returns once they are synced (`fdatasync`).
    ///
    /// # Errors
    ///
    /// The write or the sync failed. Some of `bytes` may be on disk.
    fn append(&mut self, bytes: &[u8]) -> io::Result<()>;

    /// Keeps a torn tail somewhere outside the log, synced, before it is
    /// cut off, so that a damaged length that only looked like a tear loses
    /// nothing an operator could want back.
    ///
    /// # Errors
    ///
    /// It could not be kept. The tail is then not cut.
    fn keep(&mut self, tail: &[u8]) -> io::Result<()>;
}

/// The registry as a file.
#[derive(Debug)]
pub struct FileDisk {
    file: File,
    path: PathBuf,
}

impl FileDisk {
    /// Opens an existing registry.
    ///
    /// # Errors
    ///
    /// It cannot be opened.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).append(true).open(path)?;
        Ok(Self {
            file,
            path: path.to_owned(),
        })
    }

    /// Makes a new, empty registry, and syncs its directory so the name
    /// survives a power cut.
    ///
    /// # Errors
    ///
    /// It exists, or it or its directory cannot be written.
    pub fn create(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .open(path)?;
        sync_dir(path)?;
        Ok(Self {
            file,
            path: path.to_owned(),
        })
    }
}

fn sync_dir(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => File::open(dir)?.sync_all(),
        _ => File::open(".")?.sync_all(),
    }
}

impl Disk for FileDisk {
    fn read_all(&mut self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.file.seek(SeekFrom::Start(0))?;
        self.file.read_to_end(&mut out)?;
        Ok(out)
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)?;
        self.file.sync_data()
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all(bytes)?;
        self.file.sync_data()
    }

    /// Writes `<registry>.torn-<offset>`, the offset being where the tail
    /// started, so two tears at different places never share a file.
    fn keep(&mut self, tail: &[u8]) -> io::Result<()> {
        let offset = self
            .file
            .metadata()?
            .len()
            .saturating_sub(u64::try_from(tail.len()).map_err(io::Error::other)?);
        let mut name = self.path.clone().into_os_string();
        name.push(format!(".torn-{offset}"));
        let kept = PathBuf::from(name);
        match OpenOptions::new().write(true).create_new(true).open(&kept) {
            Ok(mut file) => {
                file.write_all(tail)?;
                file.sync_all()?;
                sync_dir(&kept)
            }
            // A power cut between keeping and cutting: the same tail again.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && std::fs::read(&kept)? == tail => {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

/// Why the registry cannot be opened. Each but the last is exit 78: an
/// operator restores the registry or rebuilds the issuer.
#[derive(Debug)]
pub enum OpenError {
    /// The log does not read.
    Corrupt(Corrupt),
    /// An entry does not follow from those before it (its index).
    Refused(usize, Refusal),
    /// The log holds no Start.
    Empty,
    /// The disk failed: reading, or cutting a torn tail.
    Io(io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt(e) => write!(f, "{e}"),
            Self::Refused(i, r) => write!(f, "registry entry {i}: {r}"),
            Self::Empty => f.write_str("registry has no start entry"),
            Self::Io(e) => write!(f, "registry: {e}"),
        }
    }
}

impl std::error::Error for OpenError {}

/// Why an entry was not committed.
#[derive(Debug)]
pub enum CommitError {
    /// It does not follow from the registry. Nothing was written.
    Refused(Refusal),
    /// It cannot be written. Nothing was written.
    Unwritable(Unwritable),
    /// The disk failed and the file is back as it was. The entry is not in
    /// the registry; the request that wanted it fails.
    Io(io::Error),
    /// The disk failed and the file could not be put back, or an earlier
    /// failure did that. The issuer stops: what is on disk is now unknown.
    Poisoned,
}

impl fmt::Display for CommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "registry refused entry: {r}"),
            Self::Unwritable(e) => write!(f, "registry entry: {e}"),
            Self::Io(e) => write!(f, "registry write failed: {e}"),
            Self::Poisoned => f.write_str("registry write failed and could not be undone"),
        }
    }
}

impl std::error::Error for CommitError {}

/// The registry: the file and what it folds to.
#[derive(Debug)]
pub struct Registry<D: Disk> {
    disk: D,
    state: State,
    alerts: Vec<Raised>,
    last: Hash,
    len: u64,
    poisoned: bool,
}

/// An alert entry, with the hash that names it to Admin's Alerts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Raised {
    /// The entry's hash.
    pub entry: Hash,
    /// Which alert.
    pub kind: AlertKind,
    /// What it is about.
    pub subject: Vec<u8>,
    /// When.
    pub time: u64,
}

impl Raised {
    fn of(entry: &Entry, hash: Hash) -> Option<Raised> {
        match entry {
            Entry::Alert {
                kind,
                subject,
                time,
            } => Some(Raised {
                entry: hash,
                kind: *kind,
                subject: subject.clone(),
                time: *time,
            }),
            _ => None,
        }
    }
}

/// What opening found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opened {
    /// How many entries were read, the torn tail's alert not counted.
    pub entries: usize,
    /// A torn tail was cut off, and a `registry-torn` alert written.
    pub torn: bool,
}

impl<D: Disk> Registry<D> {
    /// Writes Start to an empty registry.
    ///
    /// # Errors
    ///
    /// The file is not empty, or the write failed.
    pub fn create(mut disk: D, start: Start) -> Result<Self, CommitError> {
        if !disk.read_all().map_err(CommitError::Io)?.is_empty() {
            return Err(CommitError::Refused(Refusal::Start));
        }
        let mut registry = Self {
            disk,
            state: State::default(),
            alerts: Vec::new(),
            last: log::GENESIS,
            len: 0,
            poisoned: false,
        };
        registry.commit(&Entry::Start(Box::new(start)))?;
        Ok(registry)
    }

    /// Reads and folds the whole registry (I10). A torn tail is cut off and
    /// alerted, at `now`.
    ///
    /// # Errors
    ///
    /// See [`OpenError`].
    pub fn open(mut disk: D, now: u64) -> Result<(Self, Opened), OpenError> {
        let bytes = disk.read_all().map_err(OpenError::Io)?;
        let read = log::read(&bytes).map_err(OpenError::Corrupt)?;
        let mut state = State::default();
        for (i, (entry, _)) in read.entries.iter().enumerate() {
            state.apply(entry).map_err(|r| OpenError::Refused(i, r))?;
        }
        if state.start().is_none() {
            return Err(OpenError::Empty);
        }
        let len = u64::try_from(read.end).map_err(|e| OpenError::Io(io::Error::other(e)))?;
        if read.torn {
            let tail = bytes.get(read.end..).unwrap_or_default();
            disk.keep(tail).map_err(OpenError::Io)?;
            disk.truncate(len).map_err(OpenError::Io)?;
        }
        let alerts = read
            .entries
            .iter()
            .filter_map(|(entry, hash)| Raised::of(entry, *hash))
            .collect();
        let mut registry = Self {
            disk,
            state,
            alerts,
            last: read.last,
            len,
            poisoned: false,
        };
        let opened = Opened {
            entries: read.entries.len(),
            torn: read.torn,
        };
        if read.torn {
            let alert = Entry::Alert {
                kind: AlertKind::RegistryTorn,
                subject: read.last.to_vec(),
                time: now,
            };
            registry.commit(&alert).map_err(|e| match e {
                CommitError::Io(e) => OpenError::Io(e),
                other => OpenError::Io(io::Error::other(other.to_string())),
            })?;
        }
        Ok((registry, opened))
    }

    /// What the registry says.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The alerts after the one whose entry is `after`, or from the first,
    /// oldest first. `None` if no alert has that hash.
    #[must_use]
    pub fn alerts_after(&self, after: Option<&Hash>) -> Option<&[Raised]> {
        let from = match after {
            None => 0,
            Some(after) => self
                .alerts
                .iter()
                .position(|a| a.entry == *after)?
                .saturating_add(1),
        };
        self.alerts.get(from..)
    }

    /// Every entry, read back from the file, each with its chain hash, for
    /// Admin's Log. The registry keeps only what entries fold to, so this
    /// reads the whole file; a relay asks about once a minute.
    ///
    /// # Errors
    ///
    /// The file does not read, or no longer reads as whole entries.
    pub fn entries(&mut self) -> io::Result<Vec<(Entry, Hash)>> {
        let bytes = self.disk.read_all()?;
        let read = log::read(&bytes).map_err(|e| io::Error::other(e.to_string()))?;
        if read.torn || read.last != self.last {
            return Err(io::Error::other(
                "the registry file changed under the issuer",
            ));
        }
        Ok(read.entries)
    }

    /// The last entry's hash: the cursor after it.
    #[must_use]
    pub fn last(&self) -> Hash {
        self.last
    }

    /// Checks `entry`, appends it, syncs, and only then applies it (I1).
    ///
    /// # Errors
    ///
    /// See [`CommitError`].
    pub fn commit(&mut self, entry: &Entry) -> Result<(), CommitError> {
        if self.poisoned {
            return Err(CommitError::Poisoned);
        }
        let mut next = self.state.clone();
        next.apply(entry).map_err(CommitError::Refused)?;
        let (bytes, hash) = log::bytes(&self.last, entry).map_err(CommitError::Unwritable)?;
        let added = u64::try_from(bytes.len()).map_err(|e| CommitError::Io(io::Error::other(e)))?;
        if let Err(e) = self.disk.append(&bytes) {
            // Part of the entry may be on disk. Cut back to the last whole
            // entry; if even that fails, nothing more may be written.
            if self.disk.truncate(self.len).is_err() {
                self.poisoned = true;
                return Err(CommitError::Poisoned);
            }
            return Err(CommitError::Io(e));
        }
        self.state = next;
        self.alerts.extend(Raised::of(entry, hash));
        self.last = hash;
        self.len = self.len.saturating_add(added);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
