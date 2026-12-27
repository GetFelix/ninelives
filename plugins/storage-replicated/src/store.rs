//! The service's copies on this machine, under its own directory (V9):
//! `volumes/<volume>.raw` and `state/<volume>`. A copy is made with a new
//! random id, which the service tells the record with `made`; at start the
//! service finds its copies again from these two folders, and its process
//! id, new and random, is what a holder hears in the hello's answer.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use crate::copy::CopyFile;
use crate::gate::{Gate, Ticket};
use crate::keeper::{Caller, Volumes};
use crate::state::{State, States};

/// Whether the caller is the volume's holder at the ticket's epoch: the
/// record's word, read from the log by the service, against the caller's
/// certificate. The keeper takes a session only from the holder.
pub type Authorize = Box<dyn Fn(&str, Ticket, &dyn Caller) -> bool + Send + Sync>;

#[derive(Debug, Clone)]
struct Kept {
    gate: Arc<Gate>,
    copy: Arc<CopyFile>,
}

pub struct Store {
    volumes: PathBuf,
    states: States,
    kept: Mutex<BTreeMap<String, Kept>>,
    process: u64,
    authorize: Authorize,
}

fn random_u64() -> io::Result<u64> {
    let mut b = [0u8; 8];
    rustix::rand::getrandom(&mut b, rustix::rand::GetRandomFlags::empty())?;
    Ok(u64::from_be_bytes(b))
}

fn valid(volume: &str) -> bool {
    !volume.is_empty()
        && volume.len() <= crate::frame::MAX_VOLUME_ID
        && volume
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl Store {
    /// Opens the store under `root`, making its two folders if they are
    /// missing, and finds every copy kept there. A copy whose state file is
    /// missing or doesn't parse, or whose length doesn't match, is an error:
    /// the service doesn't start on a store it can't read.
    pub fn open(
        root: &Path,
        lengths: &BTreeMap<String, u64>,
        authorize: Authorize,
    ) -> io::Result<Store> {
        let volumes = root.join("volumes");
        let state_dir = root.join("state");
        fs::create_dir_all(&volumes)?;
        fs::create_dir_all(&state_dir)?;
        let states = States::new(&state_dir);
        let mut kept = BTreeMap::new();
        for entry in fs::read_dir(&volumes)? {
            let name = entry?.file_name();
            let Some(volume) = name.to_str().and_then(|n| n.strip_suffix(".raw")) else {
                continue;
            };
            if !valid(volume) {
                continue;
            }
            let state = states.read(volume)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("state/{volume} is missing"),
                )
            })?;
            // A copy the record no longer lists is left for its delete.
            let Some(length) = lengths.get(volume) else {
                continue;
            };
            let copy = CopyFile::open(&volumes.join(format!("{volume}.raw")), *length)?;
            let gate = Gate::new(state.epoch);
            if state.failed {
                gate.fail();
            }
            kept.insert(
                volume.to_owned(),
                Kept {
                    gate: Arc::new(gate),
                    copy: Arc::new(copy),
                },
            );
        }
        Ok(Store {
            volumes,
            states,
            kept: Mutex::new(kept),
            process: random_u64()?,
            authorize,
        })
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Kept>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes this machine's copy of a volume, and returns its new id for
    /// the record's `made`.
    pub fn make(&self, volume: &str, length: u64) -> io::Result<String> {
        if !valid(volume) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "volume id"));
        }
        let mut kept = self.kept();
        if kept.contains_key(volume) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the copy exists",
            ));
        }
        let id = format!("{:016x}{:016x}", random_u64()?, random_u64()?);
        // The state first, so a crash between the two leaves a state with no
        // file, which is made again, never a file with no state, which the
        // service would refuse to start on.
        self.states.write(
            volume,
            &State {
                copy: id.clone(),
                epoch: 0,
                failed: false,
            },
        )?;
        let path = self.volumes.join(format!("{volume}.raw"));
        let copy = match CopyFile::create(&path, length) {
            Ok(copy) => copy,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                fs::remove_file(&path)?;
                CopyFile::create(&path, length)?
            }
            Err(e) => return Err(e),
        };
        kept.insert(
            volume.to_owned(),
            Kept {
                gate: Arc::new(Gate::new(0)),
                copy: Arc::new(copy),
            },
        );
        Ok(id)
    }

    /// Deletes this machine's copy: the record no longer lists it.
    pub fn delete(&self, volume: &str) -> io::Result<()> {
        if !valid(volume) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "volume id"));
        }
        let mut kept = self.kept();
        if let Some(k) = kept.remove(volume) {
            // Nothing enters the gate again, whatever still holds it.
            k.gate.fail();
        }
        for path in [
            self.volumes.join(format!("{volume}.raw")),
            self.states_path(volume),
        ] {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn states_path(&self, volume: &str) -> PathBuf {
        self.volumes.with_file_name("state").join(volume)
    }

    /// The copy's id, from its state file. A state without its file is what
    /// a crash in the middle of `make` or `delete` leaves: no copy.
    pub fn copy_id(&self, volume: &str) -> io::Result<Option<String>> {
        let Some(state) = self.states.read(volume)? else {
            return Ok(None);
        };
        let file = self.volumes.join(format!("{volume}.raw"));
        Ok(file.try_exists()?.then_some(state.copy))
    }

    /// Whether a write or flush failed on this machine's copy, now or before
    /// a restart. The service doesn't ask to open such a copy: it deletes it
    /// and makes it again under a new id once the record allows (V11).
    pub fn has_failed(&self, volume: &str) -> bool {
        self.kept().get(volume).is_some_and(|k| k.gate.failed())
    }

    /// The copies kept here.
    pub fn volumes(&self) -> Vec<String> {
        self.kept().keys().cloned().collect()
    }

    /// The copies on disk, kept or not: every volume with a state file. At
    /// start the service knows no lengths until it has read the records, so
    /// it opens the store with none and adopts each copy once its record
    /// says how long it is.
    pub fn on_disk(&self) -> io::Result<Vec<String>> {
        let mut found = Vec::new();
        for entry in fs::read_dir(self.volumes.with_file_name("state"))? {
            let name = entry?.file_name();
            if let Some(volume) = name.to_str().filter(|n| valid(n)) {
                found.push(volume.to_owned());
            }
        }
        found.sort();
        Ok(found)
    }

    /// The bytes the copies on disk were made for, kept or not: their files'
    /// lengths, which don't change.
    pub fn promised(&self) -> io::Result<u64> {
        let mut all = 0_u64;
        for entry in fs::read_dir(&self.volumes)? {
            match entry?.metadata() {
                Ok(file) => all = all.saturating_add(file.len()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(all)
    }

    /// Keeps the copy of `volume` found on disk, at the length its record
    /// has, as [`Store::open`] does with the lengths it is given. Nothing if
    /// it is kept already. A copy whose file isn't that long is an error.
    pub fn adopt(&self, volume: &str, length: u64) -> io::Result<()> {
        if !valid(volume) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "volume id"));
        }
        let mut kept = self.kept();
        if kept.contains_key(volume) {
            return Ok(());
        }
        let state = self.states.read(volume)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("state/{volume} is missing"),
            )
        })?;
        let copy = CopyFile::open(&self.volumes.join(format!("{volume}.raw")), length)?;
        let gate = Gate::new(state.epoch);
        if state.failed {
            gate.fail();
        }
        kept.insert(
            volume.to_owned(),
            Kept {
                gate: Arc::new(gate),
                copy: Arc::new(copy),
            },
        );
        Ok(())
    }
}

impl Store {
    /// Takes this machine's copy of `volume` for its own holder, opened at
    /// `epoch` by the record: raises the copy's gate to the holder's ticket,
    /// durably, which waits for a write in hand and ends an older holder's
    /// session here. A keeper's session at that epoch is the other copy's,
    /// and never this machine's, so the holder's ticket is session 1.
    pub fn hold(&self, volume: &str, epoch: u64) -> io::Result<(Arc<Gate>, Arc<CopyFile>, Ticket)> {
        let kept = self.kept().get(volume).cloned().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("{volume}: no copy here"))
        })?;
        let ticket = Ticket { epoch, session: 1 };
        kept.gate
            .raise(ticket, |e| self.states.raise(volume, e))
            .map_err(|r| io::Error::other(format!("{volume}: the copy's gate: {r:?}")))?;
        Ok((kept.gate, kept.copy, ticket))
    }
}

impl Volumes for Store {
    fn accept(
        &self,
        volume: &str,
        copy: &str,
        ticket: Ticket,
        caller: &dyn Caller,
    ) -> Option<(Arc<Gate>, Arc<CopyFile>)> {
        if !(self.authorize)(volume, ticket, caller) {
            return None;
        }
        // The holder names the copy it means; a file made again under a new
        // id is not that copy.
        if self.copy_id(volume).ok().flatten().as_deref() != Some(copy) {
            return None;
        }
        self.kept()
            .get(volume)
            .map(|k| (k.gate.clone(), k.copy.clone()))
    }

    fn persist(&self, volume: &str, epoch: u64) -> io::Result<()> {
        self.states.raise(volume, epoch)
    }

    fn failed(&self, volume: &str) -> io::Result<()> {
        if let Some(kept) = self.kept().get(volume) {
            kept.gate.fail();
        }
        self.states.fail(volume)
    }

    fn process(&self) -> u64 {
        self.process
    }
}

#[cfg(test)]
mod tests;
