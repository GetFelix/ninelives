//! The journal of requests acted on this boot, `$DATA/ops/acted` (nl-ops.md,
//! "Interfaces"): one line per request, `<boot> <request> <kind>\n`, synced
//! before the byte goes to the FIFO (O2).

use std::fmt;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{Mode, OFlags, fsync, open, openat, renameat};
use rustix::io::Errno;

use crate::request::{BootId, Kind, Request, RequestId};

/// The journal's name in its directory.
pub const NAME: &str = "acted";

/// Where a fresh journal is written before it replaces the old one.
const TEMP: &str = "acted.new";

/// The most requests one boot's journal holds. A full journal refuses to
/// act; the machine is stopped long before a boot sees this many.
pub const MAX_LINES: usize = 64;

/// One line: a 36-byte boot id, a space, 32 hex digits, a space, a kind of
/// at most 8 bytes and a newline.
const MAX_LINE: usize = 36 + 1 + 32 + 1 + 8 + 1;

/// The largest journal read.
const MAX_LEN: usize = MAX_LINES * MAX_LINE;

/// Why the journal could not be opened or written. Every one stops the
/// request before the FIFO.
#[derive(Debug)]
pub enum JournalError {
    /// A system call failed.
    Io(io::Error),
    /// The file holds something no journal writes, or more than
    /// [`MAX_LINES`] lines.
    Corrupt,
    /// An earlier write or sync failed, so the file may end in part of a
    /// line, or hold one that is not on disk. Opening it again settles it.
    Broken,
    /// [`MAX_LINES`] requests were already acted on this boot.
    Full,
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JournalError::Io(e) => write!(f, "journal: {e}"),
            JournalError::Corrupt => f.write_str("journal: not a journal nl-ops wrote"),
            JournalError::Broken => f.write_str("journal: an earlier write failed"),
            JournalError::Full => f.write_str("journal: full for this boot"),
        }
    }
}

impl From<io::Error> for JournalError {
    fn from(e: io::Error) -> Self {
        JournalError::Io(e)
    }
}

impl From<Errno> for JournalError {
    fn from(e: Errno) -> Self {
        JournalError::Io(e.into())
    }
}

/// The open journal for one boot.
#[derive(Debug)]
pub struct Journal {
    file: File,
    boot: BootId,
    acted: Vec<RequestId>,
    broken: bool,
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW);

fn line(boot: &BootId, request: &RequestId, kind: Kind) -> String {
    format!("{} {} {}\n", boot.as_str(), request.as_str(), kind.as_str())
}

/// One complete line of a journal.
type Line = (BootId, RequestId, Kind);

/// The complete lines of `text`, and whether it ends in a torn line: one a
/// crash cut before its newline. A torn line was never synced, so its byte
/// was never written, and it is dropped. Any other line in no journal's form
/// is [`JournalError::Corrupt`].
fn parse(text: &[u8]) -> Result<(Vec<Line>, bool), JournalError> {
    let text = std::str::from_utf8(text).map_err(|_| JournalError::Corrupt)?;
    let (body, torn) = match text.rsplit_once('\n') {
        Some((body, tail)) => (Some(body), !tail.is_empty()),
        None => (None, !text.is_empty()),
    };
    let mut lines = Vec::new();
    if let Some(body) = body {
        for l in body.split('\n') {
            let mut parts = l.split(' ');
            let (Some(b), Some(r), Some(k), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(JournalError::Corrupt);
            };
            lines.push((
                BootId::parse(b).ok_or(JournalError::Corrupt)?,
                RequestId::parse(r).ok_or(JournalError::Corrupt)?,
                Kind::parse(k).ok_or(JournalError::Corrupt)?,
            ));
        }
    }
    if lines.len() > MAX_LINES {
        return Err(JournalError::Corrupt);
    }
    Ok((lines, torn))
}

impl Journal {
    /// Opens the journal in `dir` for `boot`. A journal that names another
    /// boot is replaced by an empty one first (written to `acted.new`,
    /// synced, renamed, the directory synced), so it only ever holds this
    /// boot's requests. A missing journal is made empty the same way.
    pub fn open(dir: &Path, boot: BootId) -> Result<Self, JournalError> {
        let dir = open(dir, DIR_FLAGS, Mode::empty())?;
        let existing = match openat(
            &dir,
            NAME,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let mut text = Vec::new();
                File::from(fd)
                    .take(u64::try_from(MAX_LEN).unwrap_or(u64::MAX).saturating_add(1))
                    .read_to_end(&mut text)?;
                if text.len() > MAX_LEN {
                    return Err(JournalError::Corrupt);
                }
                Some(parse(&text)?)
            }
            Err(Errno::NOENT) => None,
            Err(e) => return Err(e.into()),
        };
        let acted = match existing {
            Some((lines, false)) if lines.iter().all(|(b, _, _)| *b == boot) => {
                lines.into_iter().map(|(_, r, _)| r).collect()
            }
            other => {
                // Missing, torn, or another boot's: write this boot's
                // complete lines afresh.
                let keep: Vec<Line> = other
                    .map(|(lines, _)| lines)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(b, _, _)| *b == boot)
                    .collect();
                Self::replace(&dir, &keep)?;
                keep.into_iter().map(|(_, r, _)| r).collect()
            }
        };
        let file = File::from(openat(
            &dir,
            NAME,
            OFlags::WRONLY | OFlags::APPEND | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?);
        Ok(Self {
            file,
            boot,
            acted,
            broken: false,
        })
    }

    /// Replaces the journal with `lines`: written to `acted.new`, synced,
    /// renamed over it, and the directory synced.
    fn replace(dir: &OwnedFd, lines: &[Line]) -> Result<(), JournalError> {
        let mut temp = File::from(openat(
            dir,
            TEMP,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_raw_mode(0o600),
        )?);
        for (b, r, k) in lines {
            temp.write_all(line(b, r, *k).as_bytes())?;
        }
        fsync(&temp)?;
        drop(temp);
        renameat(dir, TEMP, dir, NAME)?;
        fsync(dir)?;
        Ok(())
    }

    /// The boot this journal is for.
    #[must_use]
    pub fn boot(&self) -> &BootId {
        &self.boot
    }

    /// Whether `request` was acted on this boot.
    #[must_use]
    pub fn has(&self, request: &RequestId) -> bool {
        self.acted.contains(request)
    }

    /// Records `request` as acted on and syncs the file. Only once this
    /// returns may its byte go to the FIFO (O2). After a failure it records
    /// nothing more: a line written after part of another would be one no
    /// journal has, and `nl-ops` could not open it again.
    pub fn record(&mut self, request: &Request) -> Result<(), JournalError> {
        if self.broken {
            return Err(JournalError::Broken);
        }
        if self.acted.len() >= MAX_LINES {
            return Err(JournalError::Full);
        }
        self.broken = true;
        self.file
            .write_all(line(&self.boot, &request.request, request.kind).as_bytes())?;
        fsync(&self.file)?;
        self.broken = false;
        self.acted.push(request.request.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests;
