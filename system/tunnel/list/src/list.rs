//! How the reports become the list. It is a function of the records alone, as
//! a felixd workload has to be.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::machines::Machines;
use crate::report::{Refused, Report, SERVICE};
use crate::{Key, MAX_MACHINES, Place};

/// How long a machine stays in the list without a report.
pub const GONE_MS: u64 = 5 * MINUTE;
/// How long its key and its joinings are remembered after that.
pub const FORGOTTEN_MS: u64 = 30 * 24 * 60 * MINUTE;
/// The least time between two changes of one machine, so that one that was
/// broken into can't keep every other machine busy with new lists.
pub const BETWEEN_MS: u64 = 10_000;
/// After this long the list is written again, though it is the same.
pub const AGAIN_MS: u64 = 60 * MINUTE;
/// The most that one record moves [`List::clock_ms`] on.
const STEP_MS: u64 = MINUTE;
/// Replaced joinings of one machine that are remembered.
const REPLACED: usize = 8;

const MINUTE: u64 = 60_000;

/// The state of the workload.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct List {
    /// The time that passed, counted only while records came: each moves it on
    /// by a minute at most. While Felix or this workload is down nobody can
    /// report, and that mustn't look like silence (K5).
    clock_ms: u64,
    /// When the broker appended the last record that counted.
    last_ms: u64,
    machines: BTreeMap<String, Machine>,
    /// Who was in the list when it was last written, and when that was.
    written: Vec<(String, [u8; 32], [u8; 4])>,
    written_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Machine {
    incarnation: String,
    /// The joinings before this one, the newest last.
    replaced: Vec<String>,
    key: [u8; 32],
    address: [u8; 4],
    /// Both by [`List::clock_ms`].
    heard: u64,
    changed: u64,
}

impl Machine {
    fn place(&self) -> Place {
        Place {
            key: Key(self.key),
            address: self.address.into(),
        }
    }
}

impl List {
    /// Takes the report `raw`, which `publisher` appended at `at_ms`, and
    /// returns the list if it has to be written. A refused one changes nothing.
    pub fn step(
        &mut self,
        raw: &[u8],
        issuer: &str,
        publisher: &str,
        at_ms: u64,
    ) -> Result<Option<Machines>, Refused> {
        let report = Report::read(raw)?;
        if principal(issuer, &report.machine, &report.incarnation) != publisher {
            return Err(Refused::Machine);
        }
        // The first record finds no time before it.
        let passed = match self.last_ms {
            0 => 0,
            last => at_ms.saturating_sub(last).min(STEP_MS),
        };
        let now = self.clock_ms.saturating_add(passed);
        let machine = self.take(&report, now)?;

        self.machines.insert(report.machine, machine);
        self.clock_ms = now;
        self.last_ms = self.last_ms.max(at_ms);
        self.machines
            .retain(|_, m| now.saturating_sub(m.heard) < FORGOTTEN_MS);
        Ok(self.changed(now))
    }

    /// The machine as `report` has it, unless something speaks against it.
    fn take(&mut self, report: &Report, now: u64) -> Result<Machine, Refused> {
        let Place { key, address } = report.place;
        let known = self.machines.get(&report.machine);
        // A key belongs to the first who said it, for as long as it is
        // remembered: the others are public, and a machine that takes one would
        // keep its owner out.
        let taken = self
            .machines
            .iter()
            .any(|(name, m)| *name != report.machine && Key(m.key).place() == key.place());
        if taken {
            return Err(Refused::Key);
        }
        let mut machine = match known {
            Some(known) => known.clone(),
            None => {
                self.make_room(now)?;
                Machine {
                    incarnation: report.incarnation.clone(),
                    replaced: Vec::new(),
                    key: key.0,
                    address: address.octets(),
                    heard: now,
                    changed: now,
                }
            }
        };
        machine.heard = now;
        if machine.replaced.contains(&report.incarnation) {
            return Err(Refused::Replaced);
        }
        if machine.incarnation != report.incarnation {
            let before = std::mem::replace(&mut machine.incarnation, report.incarnation.clone());
            machine.replaced.push(before);
            let more = machine.replaced.len().saturating_sub(REPLACED);
            machine.replaced.drain(..more);
        } else if machine.place() == report.place {
            return Ok(machine);
        } else if now.saturating_sub(machine.changed) < BETWEEN_MS {
            return Err(Refused::Often);
        }
        machine.key = key.0;
        machine.address = address.octets();
        machine.changed = now;
        Ok(machine)
    }

    /// Room for one more machine: the one that was silent for longest goes, if
    /// it isn't in the list any more.
    fn make_room(&mut self, now: u64) -> Result<(), Refused> {
        if self.machines.len() < MAX_MACHINES {
            return Ok(());
        }
        let oldest = self.machines.iter().min_by_key(|(_, m)| m.heard);
        match oldest {
            Some((name, m)) if !is_in(m, now) => {
                let name = name.clone();
                self.machines.remove(&name);
                Ok(())
            }
            _ => Err(Refused::Full),
        }
    }

    fn changed(&mut self, now: u64) -> Option<Machines> {
        let list = self.machines.iter().filter(|(_, m)| is_in(m, now));
        let same = list
            .clone()
            .map(|(name, m)| (name, &m.key, &m.address))
            .eq(self.written.iter().map(|(name, key, at)| (name, key, at)));
        if same && now.saturating_sub(self.written_at) < AGAIN_MS {
            return None;
        }
        let machines = list.clone().map(|(name, m)| (name.clone(), m.place()));
        let machines = Machines(machines.collect());
        self.written = list
            .map(|(name, m)| (name.clone(), m.key, m.address))
            .collect();
        self.written_at = now;
        Some(machines)
    }

    /// The state for a person.
    pub fn inspect(&self) -> Value {
        let machines = self.machines.iter().map(|(name, m)| {
            let silent = self.clock_ms.saturating_sub(m.heard);
            let machine = json!({
                "incarnation": m.incarnation,
                "key": Key(m.key).to_string(),
                "address": m.place().address.to_string(),
                "silent_ms": silent,
                "in": is_in(m, self.clock_ms),
            });
            (name.clone(), machine)
        });
        json!({"machines": machines.collect::<serde_json::Map<_, _>>()})
    }
}

fn is_in(machine: &Machine, now: u64) -> bool {
    now.saturating_sub(machine.heard) < GONE_MS
}

/// Felix's name for the tunnel service on a machine: the SHA-256 in hex of the
/// issuer's name, `|` and the service's subject (0009). [`Report::read`] has
/// checked both parts, since a `/` in either would name something else.
pub fn principal(issuer: &str, machine: &str, incarnation: &str) -> String {
    let subject = format!("{issuer}|nl/{machine}/{incarnation}/{SERVICE}");
    let hash = Sha256::digest(subject.as_bytes());
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
