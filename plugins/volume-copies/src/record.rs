//! A volume's record and the rules for the requests on it.
//!
//! The record is written only here. A machine's service asks; the answer
//! is the record's next state or a refusal with its reason, and nothing
//! else changes. Every accepted request moves the generation (V5), so a
//! request decided on an older record is refused and the asker reads again.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// A start of a VM: which one, and the machine it is to run on. Placement,
/// vm-ha and a migration each write a new, higher one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Start {
    pub number: u64,
    pub machine: String,
}

/// The record of one volume.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Record {
    /// Bytes, as made. Each copy has the full length on its machine.
    pub length: u64,
    /// The fence epoch (0013): one higher with every accepted open.
    pub epoch: u64,
    /// The machine that opened it at `epoch`.
    pub holder: Option<String>,
    /// The start it was opened for.
    pub start: Option<Start>,
    /// The newest start there is, which is the only one an open may name.
    pub newest: Option<Start>,
    /// Moves with every accepted request.
    pub generation: u64,
    /// The copies, by id, that have every answered write.
    pub current: BTreeSet<String>,
    /// Every copy kept for the volume, by id, and its machine.
    pub copies: BTreeMap<String, String>,
    /// The machines a copy is to be kept on.
    pub placed: BTreeSet<String>,
    /// The holder closed it with every copy flushed.
    pub clean: bool,
    /// The labels it was placed by, for placing a copy again.
    pub labels: BTreeSet<String>,
    /// Machines whose copy is being made again elsewhere: the machine that
    /// stayed away, and the one its copy goes to. The old copy leaves the
    /// record once the new one is added.
    pub replacing: BTreeMap<String, String>,
}

/// What a machine's service asks, on its own stream, so `from` is known
/// from the grant and not from the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ask", rename_all = "kebab-case")]
pub enum Ask {
    /// The VM is to run here, or this machine's service restarted under it,
    /// on this machine's copy `copy`, by its id: a machine whose disk was
    /// replaced has a new file under a new id, and must not open it as the
    /// old one.
    Open { start: u64, copy: String },
    /// A copy stopped answering.
    Drop {
        copy: String,
        epoch: u64,
        generation: u64,
    },
    /// A copy has everything again.
    Add {
        copy: String,
        epoch: u64,
        generation: u64,
    },
    /// The VM stopped or is moving, with every copy flushed.
    Close { epoch: u64, generation: u64 },
    /// The service made this machine's file, with a new random id.
    Made { copy: String },
}

/// Why a request was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refusal {
    /// No such volume.
    Unknown,
    /// This machine keeps no current copy.
    NotCurrent,
    /// The start is not the newest, or names another machine.
    NotNewestStart,
    /// The asker is not the holder at that epoch: it is over.
    NotHolder,
    /// The record moved since the request was decided: read and ask again.
    Generation,
    /// The copy isn't one of this volume's, or is in the wrong state for it.
    NoSuchCopy,
    /// Dropping the last current copy, or the holder's own.
    LastCopy,
    /// The machine isn't one the volume is placed on, or has its copy.
    NotPlaced,
    /// `use-copy` while the holder's machine has its lease: it may be running
    /// on with its own copy and answering writes nobody else has.
    HolderAlive,
    /// `use-copy` without the operator's word that the holder's machine is off.
    NotConfirmed,
    /// `use-copy` for a copy that already counts.
    AlreadyCurrent,
    /// A number would overflow.
    Overflow,
}

fn next(n: u64) -> Result<u64, Refusal> {
    n.checked_add(1).ok_or(Refusal::Overflow)
}

impl Record {
    /// The copy on `machine`, if it keeps one.
    pub fn copy_on(&self, machine: &str) -> Option<&str> {
        self.copies
            .iter()
            .find(|(_, m)| m.as_str() == machine)
            .map(|(id, _)| id.as_str())
    }

    /// The machines whose copy is current: where the volume may be attached.
    pub fn hosts(&self) -> BTreeSet<String> {
        self.current
            .iter()
            .filter_map(|id| self.copies.get(id).cloned())
            .collect()
    }

    /// The record after `from` asks `ask`, or why not.
    pub fn ask(&self, from: &str, ask: &Ask) -> Result<Record, Refusal> {
        let mut next_record = self.clone();
        match ask {
            Ask::Open { start, copy } => {
                let copy = copy.as_str();
                if self.copies.get(copy).map(String::as_str) != Some(from)
                    || !self.current.contains(copy)
                {
                    return Err(Refusal::NotCurrent);
                }
                // Only the newest start, and only on its own machine, so a VM
                // that was replaced never gets its disk back, whatever
                // restarts on its machine (V10). An open that names the start
                // already opened comes from its holder's service restarting.
                let newest = self.newest.as_ref().ok_or(Refusal::NotNewestStart)?;
                if newest.number != *start || newest.machine != from {
                    return Err(Refusal::NotNewestStart);
                }
                // A holder that didn't close cleanly may have answered writes
                // only its own copy has, or the asker's copy may have writes
                // no one was answered for: only the asker's copy counts until
                // the two are compared.
                if !self.clean && self.holder.is_some() {
                    next_record.current = BTreeSet::from([copy.to_owned()]);
                }
                next_record.epoch = next(self.epoch)?;
                next_record.holder = Some(from.to_owned());
                next_record.start = Some(newest.clone());
                next_record.clean = false;
            }
            Ask::Drop {
                copy,
                epoch,
                generation,
            } => {
                self.holder_at(from, *epoch, *generation)?;
                if !self.current.contains(copy) {
                    return Err(Refusal::NoSuchCopy);
                }
                if self.copy_on(from) == Some(copy.as_str()) || self.current.len() < 2 {
                    return Err(Refusal::LastCopy);
                }
                next_record.current.remove(copy);
            }
            Ask::Add {
                copy,
                epoch,
                generation,
            } => {
                self.holder_at(from, *epoch, *generation)?;
                if !self.copies.contains_key(copy) || self.current.contains(copy) {
                    return Err(Refusal::NoSuchCopy);
                }
                next_record.current.insert(copy.clone());
            }
            Ask::Close { epoch, generation } => {
                self.holder_at(from, *epoch, *generation)?;
                next_record.clean = true;
            }
            Ask::Made { copy } => {
                if !self.placed.contains(from) {
                    return Err(Refusal::NotPlaced);
                }
                if self.copies.contains_key(copy) {
                    return Err(Refusal::NoSuchCopy);
                }
                // A machine's file made again (after a failed write, V11, or
                // a replaced disk) takes its old copy's place, unless that
                // one still counts: then it can't go without a drop first.
                if let Some(old) = self.copy_on(from) {
                    if self.epoch != 0 && self.current.contains(old) {
                        return Err(Refusal::NotPlaced);
                    }
                    let old = old.to_owned();
                    next_record.copies.remove(&old);
                    next_record.current.remove(&old);
                }
                next_record.copies.insert(copy.clone(), from.to_owned());
                // Before the first open every copy is the same empty file.
                // After it, a new copy counts only once it has been filled
                // and the holder adds it.
                if self.epoch == 0 {
                    next_record.current.insert(copy.clone());
                }
            }
        }
        next_record.generation = next(self.generation)?;
        Ok(next_record)
    }

    fn holder_at(&self, from: &str, epoch: u64, generation: u64) -> Result<(), Refusal> {
        if self.holder.as_deref() != Some(from) || self.epoch != epoch {
            return Err(Refusal::NotHolder);
        }
        if self.generation != generation {
            return Err(Refusal::Generation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
