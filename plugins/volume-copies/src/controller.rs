//! The controller's step: one input in log order, the outputs it makes.

use std::collections::{BTreeMap, BTreeSet};

use crate::place::{self, Machine, Reason};
use crate::record::{Ask, Record, Refusal, Start};

/// One thing read from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// A machine's facts, from its service.
    Machine { name: String, facts: Machine },
    /// A machine got or lost its felixd lease.
    Lease { machine: String, held: bool },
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
}

/// The controller's state: every volume's record and every machine's facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Controller {
    pub volumes: BTreeMap<String, Record>,
    pub machines: BTreeMap<String, Machine>,
    pub leases: BTreeSet<String>,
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
            Input::Lease { machine, held } => {
                if held {
                    self.leases.insert(machine);
                } else {
                    self.leases.remove(&machine);
                }
                Vec::new()
            }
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

    fn make(&mut self, volume: String, length: u64, labels: &BTreeSet<String>) -> Vec<Output> {
        if self.volumes.contains_key(&volume) {
            return Vec::new();
        }
        match place::choose(&self.machines, &self.promised(), length, labels) {
            Ok(machines) => {
                let record = Record {
                    length,
                    placed: machines.iter().cloned().collect(),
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
            Ok(record) => self.accept(volume, from, record),
            Err(refusal) => vec![Output::Answer {
                volume,
                from,
                outcome: Err(refusal),
            }],
        }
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
        let mut next = record.clone();
        next.current = BTreeSet::from([copy.to_owned()]);
        next.generation = record.generation.checked_add(1).ok_or(Refusal::Overflow)?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests;
