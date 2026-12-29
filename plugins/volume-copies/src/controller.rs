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
    /// Fewer than two machines fit, and why each one was passed over when
    /// it was asked for. It is tried again, and placed once two fit.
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
    /// Opening `volume` for `start` on `machine` was refused because its copy
    /// is behind (`Refusal::NotCurrent`): the old holder dropped it first.
    OpenRefused {
        volume: String,
        machine: String,
        start: u64,
    },
}

/// How long a machine stays away before its copies are made again
/// elsewhere: longer than an image upgrade's reboot.
pub const AWAY: i64 = 15 * 60;

/// The most copies made again, or waiting volumes placed, in one step. The
/// rest follow in the next steps: each record is a step, and every step
/// looks again. Each one rewrites a machine's whole list, so with 4,096
/// volumes on 64 machines 25 of them are about a fifth of a step's fuel.
pub const MOST_MOVES: usize = 25;
/// The most waiting volumes tried in one step.
pub const MOST_TRIED: usize = 32;

/// A volume that no two machines could take yet: what it asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wanted {
    pub length: u64,
    pub labels: BTreeSet<String>,
}

/// The controller's state: every volume's record and every machine's facts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Controller {
    pub volumes: BTreeMap<String, Record>,
    pub machines: BTreeMap<String, Machine>,
    pub leases: BTreeSet<String>,
    /// Machines without their lease, and since when, by the log's time.
    pub lost: BTreeMap<String, i64>,
    /// Volumes that wait for room, tried again whenever a machine's facts
    /// change, a machine gets its lease back or a volume goes.
    pub unplaced: BTreeMap<String, Wanted>,
    /// Whether the waiting volumes are to be tried again, and the name after
    /// which the next try starts.
    pub retry: Option<String>,
    /// [`Controller::promised`], kept as placements change rather than
    /// walked for each one. Not in a snapshot: counted again after one.
    #[serde(skip)]
    counted: Counted,
}

/// The bytes promised on each machine, once counted.
#[derive(Debug, Clone, Default)]
struct Counted(Option<BTreeMap<String, u64>>);

impl PartialEq for Counted {
    // Only a cache of what the volumes say.
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Counted {}

impl Controller {
    /// The bytes promised on each machine: every placed volume's length.
    pub fn promised(&self) -> BTreeMap<String, u64> {
        let mut promised: BTreeMap<String, u64> = BTreeMap::new();
        for record in self.volumes.values() {
            for machine in &record.placed {
                if let Some(total) = promised.get_mut(machine) {
                    *total = total.saturating_add(record.length);
                } else {
                    promised.insert(machine.clone(), record.length);
                }
            }
        }
        promised
    }

    /// Populates the cached [`Controller::promised`] map (e.g. after a
    /// snapshot restore) so the first placement or rebuild step after restore
    /// does not pay for a full volume scan.
    pub fn warm(&mut self) {
        self.counted();
    }

    /// [`Controller::promised`], as kept.
    fn counted(&mut self) -> &mut BTreeMap<String, u64> {
        if self.counted.0.is_none() {
            self.counted.0 = Some(self.promised());
        }
        self.counted.0.get_or_insert_default()
    }

    /// `length` more (or, not `more`, less) promised on `machine`.
    fn promise(&mut self, machine: &str, length: u64, more: bool) {
        let counted = self.counted();
        match counted.get_mut(machine) {
            Some(total) if more => *total = total.saturating_add(length),
            Some(total) => {
                *total = total.saturating_sub(length);
                if *total == 0 {
                    counted.remove(machine);
                }
            }
            None if more && length > 0 => {
                counted.insert(machine.to_owned(), length);
            }
            None => {}
        }
    }

    /// The machines a copy may go to: those that hold their lease.
    fn live(&self) -> BTreeMap<String, Machine> {
        self.machines
            .iter()
            .filter(|(name, _)| self.leases.contains(*name))
            .map(|(name, m)| (name.clone(), m.clone()))
            .collect()
    }

    /// Takes one input, in log order.
    pub fn step(&mut self, input: Input) -> Vec<Output> {
        let mut out = match input {
            Input::Machine { name, facts } => {
                if self.machines.get(&name) != Some(&facts) {
                    self.retry.get_or_insert_with(String::new);
                }
                self.machines.insert(name, facts);
                Vec::new()
            }
            Input::Lease { machine, held, at } => {
                let mut out = Vec::new();
                if held {
                    self.leases.insert(machine.clone());
                    self.lost.remove(&machine);
                    self.retry.get_or_insert_with(String::new);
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
            Input::Delete { volume } => {
                let waited = self.unplaced.remove(&volume).is_some();
                match self.volumes.remove(&volume) {
                    Some(record) => {
                        self.retry.get_or_insert_with(String::new);
                        for m in &record.placed {
                            self.promise(m, record.length, false);
                        }
                        let mut machines = record.placed;
                        machines.extend(record.copies.into_values());
                        vec![Output::Deleted { volume, machines }]
                    }
                    None if waited => vec![Output::Deleted {
                        volume,
                        machines: BTreeSet::new(),
                    }],
                    None => Vec::new(),
                }
            }
        };
        out.extend(self.try_again());
        out
    }

    /// Tries the waiting volumes again, from where the last try stopped,
    /// once something that could make room has changed.
    fn try_again(&mut self) -> Vec<Output> {
        let Some(from) = self.retry.take() else {
            return Vec::new();
        };
        if self.unplaced.is_empty() {
            return Vec::new();
        }
        let after = || {
            self.unplaced
                .range::<String, _>((std::ops::Bound::Excluded(&from), std::ops::Bound::Unbounded))
                .map(|(name, _)| name.clone())
        };
        let names: Vec<String> = after()
            .chain(self.unplaced.keys().take_while(|n| **n <= from).cloned())
            .take(MOST_TRIED)
            .collect();
        let every = names.len() == self.unplaced.len();
        let live = self.live();
        // No volume longer than the second most room left fits anywhere, so
        // those are passed over without a look at each machine.
        let mut room: Vec<u64> = live
            .iter()
            .filter(|(_, m)| m.plugins.contains(place::PLUGIN))
            .map(|(name, m)| {
                let promised = self.counted().get(name).copied().unwrap_or(0);
                m.room_bytes.saturating_sub(promised)
            })
            .collect();
        room.sort_unstable_by(|a, b| b.cmp(a));
        let second = room.get(1).copied().unwrap_or(0);
        let mut out = Vec::new();
        let mut placed = 0;
        let mut last = None;
        let mut stopped = false;
        for volume in names {
            if placed >= MOST_MOVES {
                stopped = true;
                break;
            }
            last = Some(volume.clone());
            let Some(wanted) = self.unplaced.get(&volume) else {
                continue;
            };
            if wanted.length > second {
                continue;
            }
            let Some(promised) = self.counted.0.as_ref() else {
                continue;
            };
            if let Ok(machines) = place::choose(&live, promised, wanted.length, &wanted.labels)
                && let Some(wanted) = self.unplaced.remove(&volume)
            {
                placed = placed.saturating_add(1);
                out.extend(self.placed(volume, machines, wanted));
            }
        }
        // Not all were tried: the next step goes on after the last one.
        if (stopped || !every)
            && let Some(last) = last
        {
            self.retry = Some(last);
        }
        out
    }

    fn placed(&mut self, volume: String, machines: [String; 2], wanted: Wanted) -> Vec<Output> {
        for m in &machines {
            self.promise(m, wanted.length, true);
        }
        let record = Record {
            length: wanted.length,
            placed: machines.iter().cloned().collect(),
            labels: wanted.labels,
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

    /// A machine that is back keeps its copies: one still being made again
    /// elsewhere is called off, and what was made of it leaves the record.
    /// Otherwise the machine's own copy would leave once the new one is
    /// added, even while its VM runs on it.
    fn back(&mut self, machine: &str) -> Vec<Output> {
        let mut out = Vec::new();
        let mut freed = Vec::new();
        for (volume, record) in &mut self.volumes {
            let Some(new) = record.replacing.remove(machine) else {
                continue;
            };
            record.placed.remove(&new);
            freed.push((new.clone(), record.length));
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
        for (new, length) in freed {
            self.promise(&new, length, false);
        }
        out
    }

    /// Makes again, elsewhere, every copy whose machine has been away for
    /// [`AWAY`], one new machine per copy, while the other copy stays; at
    /// most [`MOST_MOVES`] in a step, and the next steps take the rest.
    fn rebuild(&mut self, at: i64) -> Vec<Output> {
        let away: BTreeSet<String> = self
            .lost
            .iter()
            .filter(|(_, since)| since.saturating_add(AWAY) <= at)
            .map(|(m, _)| m.clone())
            .collect();
        if away.is_empty() {
            return Vec::new();
        }
        // The copies on a machine away that aren't being made again yet.
        let due: Vec<(String, String)> = self
            .volumes
            .iter()
            .flat_map(|(volume, record)| {
                record
                    .placed
                    .intersection(&away)
                    .filter(|gone| !record.replacing.contains_key(*gone))
                    .map(move |gone| (volume.clone(), gone.clone()))
            })
            .collect();
        if due.is_empty() {
            return Vec::new();
        }
        let live = self.live();
        let mut out = Vec::new();
        let mut made = 0;
        for (volume, gone) in due {
            if made >= MOST_MOVES {
                break;
            }
            self.counted();
            let Some(promised) = self.counted.0.as_ref() else {
                continue;
            };
            let Some(record) = self.volumes.get(&volume) else {
                continue;
            };
            let Some(keep) = record.placed.iter().find(|m| {
                **m != gone
                    && !self.lost.contains_key(*m)
                    && !record.replacing.values().any(|n| n == *m)
                    && (record.epoch == 0
                        || record
                            .copy_on(m)
                            .is_some_and(|c| record.current.contains(c)))
            }) else {
                continue;
            };
            let Some(new) = place::choose_one(
                &live,
                promised,
                record.length,
                &record.labels,
                &record.placed,
                keep,
            ) else {
                continue;
            };
            made = made.saturating_add(1);
            let mut next = record.clone();
            self.promise(&new, next.length, true);
            next.placed.insert(new.clone());
            next.replacing.insert(gone.clone(), new.clone());
            self.volumes.insert(volume.clone(), next.clone());
            out.push(Output::Rebuild {
                volume: volume.clone(),
                gone,
                new,
            });
            out.push(Output::Record {
                volume,
                record: next,
            });
        }
        out
    }

    fn make(&mut self, volume: String, length: u64, labels: &BTreeSet<String>) -> Vec<Output> {
        if self.volumes.contains_key(&volume) {
            return Vec::new();
        }
        let wanted = Wanted {
            length,
            labels: labels.clone(),
        };
        let live = self.live();
        match place::choose(&live, self.counted(), length, labels) {
            Ok(machines) => {
                self.unplaced.remove(&volume);
                self.placed(volume, machines, wanted)
            }
            Err(passed) => {
                self.unplaced.insert(volume.clone(), wanted);
                vec![Output::Unplaced { volume, passed }]
            }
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
                if let Some(machine) = &dropped {
                    self.promise(machine, record.length, false);
                }
                let mut out = self.accept(volume.clone(), from, record);
                if let Some(machine) = dropped {
                    out.push(Output::Dropped { volume, machine });
                }
                out
            }
            Err(refusal) => {
                let not_current = refusal == Refusal::NotCurrent;
                let mut out = vec![Output::Answer {
                    volume: volume.clone(),
                    from: from.clone(),
                    outcome: Err(refusal),
                }];
                if not_current && let Ask::Open { start, .. } = ask {
                    out.push(Output::OpenRefused {
                        volume,
                        machine: from,
                        start: *start,
                    });
                }
                out
            }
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
