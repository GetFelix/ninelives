//! A copy's state file, `state/<volume>`: the copy's id, random and made
//! with the file, so a machine whose disk was replaced does not pass for
//! the copy it lost; and the highest epoch the copy has seen, written and
//! synced before a higher epoch is answered, so a restart never takes an
//! older holder's writes again. A copy a write or flush failed on is marked
//! there too, so it stays refused after a restart (V11).

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// What the file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub copy: String,
    pub epoch: u64,
    /// A write or flush failed on the copy: it is never used again (V11).
    /// Linux reports a failed flush once, so after a restart nothing else
    /// would say that the file may lack what it answered for.
    pub failed: bool,
}

const FORMAT: &str = "ninelives storage-replicated state 1";

impl State {
    fn text(&self) -> String {
        let failed = if self.failed { "failed\n" } else { "" };
        format!(
            "{FORMAT}\ncopy {}\nepoch {}\n{failed}",
            self.copy, self.epoch
        )
    }

    /// Parses the file's text strictly: anything else is an error, never a
    /// default, because a default epoch would let an old holder in.
    pub fn parse(text: &str) -> Option<State> {
        let mut lines = text.strip_suffix('\n')?.split('\n');
        if lines.next()? != FORMAT {
            return None;
        }
        let copy = lines.next()?.strip_prefix("copy ")?;
        let epoch = lines.next()?.strip_prefix("epoch ")?;
        let failed = match lines.next() {
            None => false,
            Some("failed") => true,
            Some(_) => return None,
        };
        if lines.next().is_some()
            || copy.is_empty()
            || !copy.bytes().all(|b| b.is_ascii_hexdigit())
            || epoch.starts_with('+')
        {
            return None;
        }
        Some(State {
            copy: copy.to_owned(),
            epoch: epoch.parse().ok()?,
            failed,
        })
    }
}

/// The state files of one service, under its own directory.
#[derive(Debug, Clone)]
pub struct States {
    dir: PathBuf,
}

impl States {
    pub fn new(dir: &Path) -> States {
        States {
            dir: dir.to_owned(),
        }
    }

    fn path(&self, volume: &str) -> PathBuf {
        self.dir.join(volume)
    }

    /// The copy's state, or `None` if it has no file.
    pub fn read(&self, volume: &str) -> io::Result<Option<State>> {
        match fs::read_to_string(self.path(volume)) {
            Ok(text) => State::parse(&text).map(Some).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("state/{volume} does not parse"),
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Replaces the file whole and syncs it and the directory, so after a
    /// crash it reads as the old state or the new one, never part of either.
    pub fn write(&self, volume: &str, state: &State) -> io::Result<()> {
        let tmp = self.dir.join(format!(".{volume}.tmp"));
        let mut file = File::create(&tmp)?;
        file.write_all(state.text().as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, self.path(volume))?;
        File::open(&self.dir)?.sync_all()
    }

    /// Raises the epoch the file holds. A lower or equal one changes nothing.
    pub fn raise(&self, volume: &str, epoch: u64) -> io::Result<()> {
        let mut state = self.read(volume)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("state/{volume} is missing"),
            )
        })?;
        if epoch <= state.epoch {
            return Ok(());
        }
        state.epoch = epoch;
        self.write(volume, &state)
    }

    /// Marks the copy as failed, for good. A copy with no file is none.
    pub fn fail(&self, volume: &str) -> io::Result<()> {
        match self.read(volume)? {
            Some(state) if !state.failed => self.write(
                volume,
                &State {
                    failed: true,
                    ..state
                },
            ),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
