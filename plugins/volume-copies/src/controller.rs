//! The controller's step: one input in log order, the outputs it makes.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::place::{self, Machine, Reason};
use crate::record::{Ask, Record, Refusal, Start};

/// One thing read from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// A machine's facts, from its service.
    Machine { name: String, facts: Machine },
    /// A machine got or lost its felixd lease, at the log's time `at`.
    Lease {
        machine: String,
        held: bool,
        at: i64,
    },
    /// Only the log's time, so a machine away long enough is noticed.
    Tick { at: i64 },
    /// A volume to make, from admission.
    Make {
        volume: String,
        length: u64,
        labels: BTreeSet<String>,
    },
    /// A new start of the VM that uses the volume, from placement, vm-ha or
    /// a migration.
    Start { volume: String, start: Start },
    /// A request from a machine's service; `from` is the stream's machine.
    Asked {
        from: String,
        volume: String,
        ask: Ask,
    },
    /// An operator's order to accept the copy on `machine` though it is
    /// behind. `confirmed_off` is the operator's word that the holder's
    /// machine is off, which the preview asks for.
    UseCopy {
        volume: String,
        machine: String,
        confirmed_off: bool,
    },
    /// The volume was deleted.
    Delete { volume: String },
}

/// What the step decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// The volume's record, as it now stands.
    Record { volume: String, record: Record },
    /// Its copies are to be kept on these machines.
    Placed {
        volume: String,
        machines: [String; 2],
    },
    /// Fewer than two machines fit, and why each one was passed over.
    Unplaced {
        volume: String,
        passed: BTreeMap<String, Reason>,
    },
    /// The answer to a machine's request or an operator's order.
    Answer {
        volume: String,
        from: String,
        outcome: Result<(), Refusal>,
    },
    /// A start that wasn't newer than the newest, so it changed nothing.
    StaleStart { volume: String, start: Start },
    /// The record is gone; each machine's service deletes its file.
    Deleted {
        volume: String,
        machines: BTreeSet<String>,
    },
    /// `gone` stayed away for [`AWAY`]: its copy is made again on `new`,
    /// whose service makes the file and the holder fills it.
    Rebuild {
        volume: String,
        gone: String,
        new: String,
    },
    /// The copy on `machine` left the record: the new one was added in its
    /// place, or it was the new one and the old one's machine came back.
    /// Its service deletes the file.
    Dropped { volume: String, machine: String },
}

/// How long a machine stays away before its copies are made again
/// elsewhere: longer than an image upgrade's reboot.
pub const AWAY: i64 = 15 * 60;

/// The controller's state: every volume's record and every machine's facts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Controller {
    pub volumes: BTreeMap<String, Record>,
    pub machines: BTreeMap<String, Machine>,
    pub leases: BTreeSet<String>,
    /// Machines without their lease, and since when, by the log's time.
    pub lost: BTreeMap<String, i64>,
}

impl Controller {
    /// The bytes promised on each machine: every placed volume's length.
    pub fn promised(&self) -> BTreeMap<String, u64> {
        let mut promised: BTreeMap<String, u64> = BTreeMap::new();
        for record in self.volumes.values() {
            for machine in &record.placed {
                let total = promised.entry(machine.clone()).or_insert(0);
                *total = total.saturating_add(record.length);
            }
        }
        promised
    }

    /// Takes one input, in log order.
    pub fn step(&mut self, input: Input) -> Vec<Output> {
        match input {
            Input::Machine { name, facts } => {
                self.machines.insert(name, facts);
                Vec::new()
            }
            Input::Lease { machine, held, at } => {
                let mut out = Vec::new();
                if held {
                    self.leases.insert(machine.clone());
                    self.lost.remove(&machine);
                    out = self.back(&machine);
                } else {
                    self.leases.remove(&machine);
                    self.lost.entry(machine).or_insert(at);
                }
                out.extend(self.rebuild(at));
                out
            }
            Input::Tick { at } => self.rebuild(at),
            Input::Make {
                volume,
                length,
                labels,
            } => self.make(volume, length, &labels),
            Input::Start { volume, start } => self.start(volume, start),
            Input::Asked { from, volume, ask } => self.asked(from, volume, &ask),
            Input::UseCopy {
                volume,
                machine,
                confirmed_off,
            } => {
                // The answer goes to the operator, by the machine named.
                match self.use_copy(&volume, &machine, confirmed_off) {
                    Ok(record) => self.accept(volume, machine, record),
                    Err(refusal) => vec![Output::Answer {
                        volume,
                        from: machine,
                        outcome: Err(refusal),
                    }],
                }
            }
            Input::Delete { volume } => match self.volumes.remove(&volume) {
                Some(record) => {
                    let mut machines = record.placed;
                    machines.extend(record.copies.into_values());
                    vec![Output::Deleted { volume, machines }]
                }
                None => Vec::new(),
            },
        }
    }

    /// A machine that is back keeps its copies: one still being made again
    /// elsewhere is called off, and what was made of it leaves the record.
    /// Otherwise the machine's own copy would leave once the new one is
    /// added, even while its VM runs on it.
    fn back(&mut self, machine: &str) -> Vec<Output> {
        let mut out = Vec::new();
        for (volume, record) in &mut self.volumes {
            let Some(new) = record.replacing.remove(machine) else {
                continue;
            };
            record.placed.remove(&new);
            if let Some(copy) = record.copy_on(&new).map(str::to_owned) {
                record.copies.remove(&copy);
                record.current.remove(&copy);
            }
            out.push(Output::Dropped {
                volume: volume.clone(),
                machine: new,
            });
            out.push(Output::Record {
                volume: volume.clone(),
                record: record.clone(),
            });
        }
        out
    }

    /// Makes again, elsewhere, every copy whose machine has been away for
    /// [`AWAY`], one new machine per copy, while the other copy stays.
    fn rebuild(&mut self, at: i64) -> Vec<Output> {
        let away: Vec<String> = self
            .lost
            .iter()
            .filter(|(_, since)| since.saturating_add(AWAY) <= at)
            .map(|(m, _)| m.clone())
            .collect();
        let mut out = Vec::new();
        let names: Vec<String> = self.volumes.keys().cloned().collect();
        for volume in names {
            for gone in &away {
                let promised = self.promised();
                let Some(record) = self.volumes.get(&volume) else {
                    continue;
                };
                if !record.placed.contains(gone) || record.replacing.contains_key(gone) {
                    continue;
                }
                let Some(keep) = record
                    .placed
                    .iter()
                    .find(|m| *m != gone && !self.lost.contains_key(*m))
                else {
                    continue;
                };
                let Some(new) = place::choose_one(
                    &self.machines,
                    &promised,
                    record.length,
                    &record.labels,
                    &record.placed,
                    keep,
                ) else {
                    continue;
                };
                let mut next = record.clone();
                next.placed.insert(new.clone());
                next.replacing.insert(gone.clone(), new.clone());
                self.volumes.insert(volume.clone(), next.clone());
                out.push(Output::Rebuild {
                    volume: volume.clone(),
                    gone: gone.clone(),
                    new,
                });
                out.push(Output::Record {
                    volume: volume.clone(),
                    record: next,
                });
            }
        }
        out
    }

    fn make(&mut self, volume: String, length: u64, labels: &BTreeSet<String>) -> Vec<Output> {
        if self.volumes.contains_key(&volume) {
            return Vec::new();
        }
        match place::choose(&self.machines, &self.promised(), length, labels) {
            Ok(machines) => {
                let record = Record {
                    length,
                    placed: machines.iter().cloned().collect(),
                    labels: labels.clone(),
                    ..Record::default()
                };
                self.volumes.insert(volume.clone(), record.clone());
                vec![
                    Output::Placed {
                        volume: volume.clone(),
                        machines,
                    },
                    Output::Record { volume, record },
                ]
            }
            Err(passed) => vec![Output::Unplaced { volume, passed }],
        }
    }

    fn start(&mut self, volume: String, start: Start) -> Vec<Output> {
        let Some(record) = self.volumes.get_mut(&volume) else {
            return vec![Output::StaleStart { volume, start }];
        };
        if record
            .newest
            .as_ref()
            .is_some_and(|n| n.number >= start.number)
        {
            return vec![Output::StaleStart { volume, start }];
        }
        record.newest = Some(start);
        vec![Output::Record {
            volume,
            record: record.clone(),
        }]
    }

    fn asked(&mut self, from: String, volume: String, ask: &Ask) -> Vec<Output> {
        let result = self
            .volumes
            .get(&volume)
            .ok_or(Refusal::Unknown)
            .and_then(|record| record.ask(&from, ask));
        match result {
            Ok(mut record) => {
                let dropped = Self::replaced(&mut record, ask);
                let mut out = self.accept(volume.clone(), from, record);
                if let Some(machine) = dropped {
                    out.push(Output::Dropped { volume, machine });
                }
                out
            }
            Err(refusal) => vec![Output::Answer {
                volume,
                from,
                outcome: Err(refusal),
            }],
        }
    }

    /// Once a copy made again in place of one whose machine stayed away
    /// counts, the old copy leaves the record: at its `add`, or before the
    /// first open at its `made`, since a volume never has three copies that
    /// count and its holder writes to two. Returns the old one's machine.
    fn replaced(record: &mut Record, ask: &Ask) -> Option<String> {
        let (Ask::Add { copy, .. } | Ask::Made { copy }) = ask else {
            return None;
        };
        if !record.current.contains(copy) {
            return None;
        }
        let new = record.copies.get(copy)?.clone();
        let gone = record
            .replacing
            .iter()
            .find(|(_, n)| **n == new)
            .map(|(g, _)| g.clone())?;
        record.replacing.remove(&gone);
        record.placed.remove(&gone);
        if let Some(old) = record.copy_on(&gone).map(str::to_owned) {
            record.copies.remove(&old);
            record.current.remove(&old);
        }
        Some(gone)
    }

    fn accept(&mut self, volume: String, from: String, record: Record) -> Vec<Output> {
        self.volumes.insert(volume.clone(), record.clone());
        vec![
            Output::Record {
                volume: volume.clone(),
                record,
            },
            Output::Answer {
                volume,
                from,
                outcome: Ok(()),
            },
        ]
    }

    /// `use-copy`: the copy on `machine` becomes the only current one. No
    /// fence reaches a holder that runs on with one copy and is cut off from
    /// the log, so this waits until the holder's machine has lost its lease
    /// and the operator says it is off. Writes it answered since the copy
    /// stopped counting are lost.
    pub fn use_copy(
        &self,
        volume: &str,
        machine: &str,
        confirmed_off: bool,
    ) -> Result<Record, Refusal> {
        let record = self.volumes.get(volume).ok_or(Refusal::Unknown)?;
        let copy = record.copy_on(machine).ok_or(Refusal::NoSuchCopy)?;
        if let Some(holder) = &record.holder
            && holder != machine
        {
            if self.leases.contains(holder) {
                return Err(Refusal::HolderAlive);
            }
            if !confirmed_off {
                return Err(Refusal::NotConfirmed);
            }
        }
        if record.current.contains(copy) {
            return Err(Refusal::AlreadyCurrent);
        }
        let mut next = record.clone();
        next.current = BTreeSet::from([copy.to_owned()]);
        // The old holder is over: a higher epoch and no holder, so when it
        // comes back it can't add its own copy, which has drifted, and the
        // next open starts from this copy alone.
        next.epoch = record.epoch.checked_add(1).ok_or(Refusal::Overflow)?;
        next.holder = None;
        next.clean = false;
        next.generation = record.generation.checked_add(1).ok_or(Refusal::Overflow)?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests;
