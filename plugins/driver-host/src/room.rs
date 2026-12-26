//! Room on one partition that more than one service promises from
//! (storage-replicated.md, "Room"). storage-local's volumes and
//! storage-replicated's copies lie on the machine's volumes partition, and
//! each promises full lengths, so each has to know what the other promised.
//!
//! Every service has a file that says how much it has promised, in its
//! directory in `/run`. Before it promises more, it writes what it would
//! have promised in all, and only then reads the others' files. Of two that
//! do so at once at least one sees the other, so they never promise more
//! than there is; both may be refused, and are asked again.
//!
//! `/run` is empty after a boot, and each service writes its file when it
//! starts. Until every other has, what they promised isn't known, and
//! nothing new is promised.

use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// This service's file and the others'.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Room {
    own: PathBuf,
    beside: Vec<PathBuf>,
}

impl Room {
    #[must_use]
    pub fn new(own: PathBuf, beside: Vec<PathBuf>) -> Self {
        Self { own, beside }
    }

    /// Says that this service has promised `promised` bytes in all, and
    /// answers what the others have: `None` while one of them hasn't said.
    pub fn say(&self, promised: u64) -> io::Result<Option<u64>> {
        // The others read it as other users, so the directory says who may,
        // and never half written.
        let new = self.own.with_extension("new");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&new)?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.write_all(promised.to_string().as_bytes())?;
        fs::rename(&new, &self.own)?;
        self.others()
    }

    /// What the others have promised, as [`Self::say`] answers it.
    pub fn others(&self) -> io::Result<Option<u64>> {
        let mut all = 0_u64;
        for file in &self.beside {
            match read(file)? {
                Some(n) => all = all.saturating_add(n),
                None => return Ok(None),
            }
        }
        Ok(Some(all))
    }
}

fn read(file: &Path) -> io::Result<Option<u64>> {
    let said = match fs::read_to_string(file) {
        Ok(said) => said,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    said.parse().map(Some).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: not a number of bytes", file.display()),
        )
    })
}

#[cfg(test)]
mod tests;
