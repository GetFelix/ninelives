//! Which machine a VM goes to, and why each other one was passed over.
//!
//! The rule is the same on every replay: only facts on the log, the times the
//! broker put on them and the controller's own record of what it promised
//! count, never a clock or what a machine says it uses now. A machine
//! fits when it carries both plugins, was heard from lately, has every label
//! asked for, and room for the VM beside everything promised on it already. Of those that fit, the one with the most memory left after
//! the VM takes it; then the one with fewest VMs; then the first by name.

use std::collections::{BTreeMap, BTreeSet};

use nl_vm_qemu::Board;
use serde::{Deserialize, Serialize};

use crate::body::Need;

/// A machine's facts, as its drivers report them: what VMs may have of it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Machine {
    /// vCPUs VMs may be given, one each.
    pub vcpus: u32,
    /// MiB VMs may be given, the host's own share already taken out.
    pub memory_mib: u64,
    /// Bytes of storage-local's pool.
    pub pool_bytes: u64,
    pub labels: BTreeSet<String>,
    /// The plugins whose host part it runs.
    pub plugins: BTreeSet<String>,
    /// Whether it is an Arm machine: its VMs are, and have a longer variable
    /// store.
    #[serde(default)]
    pub arm: bool,
    /// Until when it counts as about to stop, in milliseconds: it was asked to,
    /// and hasn't been back since. 0 if it wasn't asked.
    pub stops_ms: u64,
    /// When each plugin's driver there last spoke, by [`Clocks`].
    pub heard: BTreeMap<String, u64>,
    /// Cluster-reachable `IP:PORT` of this machine's mTLS live migration
    /// listener (`nl-vm-driver --migrate-listen`, `#337`), if advertised.
    #[serde(default)]
    pub migrate_addr: Option<String>,
}

/// A clock for each plugin's stream of events, in milliseconds, which only what
/// is on that stream moves on. The controller reads its inputs unevenly: after
/// an outage, or while one stream is flooded, it can read a request long before
/// the reports that were written before it. By any other clock every machine
/// would seem quiet then.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Clocks {
    drivers: BTreeMap<String, Clock>,
    /// The broker's time of the newest decision, which a request to stop a machine
    /// is one of.
    decided: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct Clock {
    now: u64,
    /// The broker's time of the newest record.
    newest: u64,
}

/// The most that one record moves its clock on. It is more than the time between
/// two reports of one machine, and so little that an outage makes none quiet.
pub const MOST_MS: u64 = 15 * 1000;

impl Clocks {
    /// A decision was made at `at_ms`, by the broker.
    pub fn decided(&mut self, at_ms: u64) {
        self.decided = self.decided.max(at_ms);
    }

    /// A driver of `plugin` spoke at `at_ms`, by the broker. Gives its clock.
    pub fn spoke(&mut self, plugin: &str, at_ms: u64) -> u64 {
        let clock = self.drivers.entry(plugin.to_owned()).or_default();
        let passed = at_ms.saturating_sub(clock.newest).min(MOST_MS);
        clock.now = clock.now.saturating_add(passed);
        clock.newest = clock.newest.max(at_ms);
        clock.now
    }

    pub(crate) fn now(&self, plugin: &str) -> u64 {
        self.drivers.get(plugin).map_or(0, |c| c.now)
    }
}

/// How long a machine is counted on after its last word. Its drivers say every
/// ten seconds what it has (`nl_driver_host::CHECK`), so it has missed three.
pub const QUIET_MS: u64 = 30 * 1000;

impl Machine {
    pub fn room(&self) -> Need {
        Need {
            vcpus: self.vcpus,
            memory_mib: self.memory_mib,
            pool_bytes: self.pool_bytes,
            files: MAX_FILES,
        }
    }

    /// Why nothing new goes there, whatever its room: it is about to stop, or
    /// one of its drivers is quiet, so it may be off.
    pub fn closed(&self, clocks: &Clocks) -> Option<Reason> {
        if clocks.decided < self.stops_ms {
            return Some(Reason::Stops);
        }
        let silent = |(plugin, heard): (&String, &u64)| clocks.now(plugin).saturating_sub(*heard);
        let silent = self.heard.iter().map(silent).max()?;
        let seconds = silent / 1_000;
        (silent > QUIET_MS).then_some(Reason::Quiet { seconds })
    }
}

/// The most volumes on a machine, the VMs' variable stores among them. Each
/// change of one writes that machine's whole list, in one record and one step.
pub const MAX_FILES: u32 = 4096;

/// The plugins a VM needs on its machine.
pub const PLUGINS: [&str; 2] = ["vm-qemu", "storage-local"];

/// Label prefixes that dedicate a machine exclusively to workloads carrying the
/// same label (#348). A machine with any of these rejects VMs and volumes that
/// do not explicitly ask for it, preventing untrusted tenants from sharing hosts
/// with other tenants or infrastructure.
pub const EXCLUSIVE_PREFIXES: [&str; 3] = ["tenant=", "trust=", "dedicated="];

/// Whether `label` is an exclusive isolation label (taint).
#[must_use]
pub fn is_exclusive_label(label: &str) -> bool {
    EXCLUSIVE_PREFIXES.iter().any(|p| label.starts_with(p))
}

/// Returns the prefix if `labels` names two different values for the same
/// exclusive isolation prefix (e.g. `tenant=a` and `tenant=b`).
#[must_use]
pub fn exclusive_conflict(labels: &BTreeSet<String>) -> Option<&'static str> {
    EXCLUSIVE_PREFIXES
        .into_iter()
        .find(|&prefix| labels.iter().filter(|l| l.starts_with(prefix)).count() > 1)
}

/// Why a machine was passed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// It does not run this plugin's host part.
    NoPlugin(&'static str),
    /// Not a word from it for this long, in seconds.
    Quiet { seconds: u64 },
    /// A person has it rebooted or powered off.
    Stops,
    /// It lacks this label.
    NoLabel(String),
    /// It carries an exclusive isolation label that the workload did not ask for (#348).
    Dedicated(String),
    /// Too few vCPUs left: left, asked.
    Vcpus { left: u32, asked: u32 },
    /// Too little memory left, in MiB.
    Memory { left: u64, asked: u64 },
    /// Too little of the pool left, in bytes.
    Pool { left: u64, asked: u64 },
    /// It has as many volumes as one machine may have.
    Files,
    /// It is an Arm machine, and the VM is to have BIOS or a disk on SATA.
    NoPc,
    /// It runs another VM of the owner's with this `spread`.
    Spread(String),
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPlugin(p) => write!(f, "does not run {p}"),
            Self::Quiet { seconds } if *seconds >= 120 => {
                write!(f, "not heard from for {} minutes", seconds / 60)
            }
            Self::Quiet { seconds } => write!(f, "not heard from for {seconds} seconds"),
            Self::Stops => f.write_str("about to reboot or power off"),
            Self::NoLabel(l) => write!(f, "has no label {l}"),
            Self::Dedicated(l) => write!(f, "is dedicated to {l}"),
            Self::Vcpus { left, asked } => write!(f, "{left} vCPUs left, {asked} asked"),
            Self::Memory { left, asked } => write!(f, "{left} MiB left, {asked} MiB asked"),
            Self::Pool { left, asked } => {
                write!(f, "{left} bytes of disk left, {asked} asked")
            }
            Self::Files => write!(f, "has {MAX_FILES} volumes, the most for a machine"),
            Self::NoPc => f.write_str("is an Arm machine, which has UEFI alone and no SATA disks"),
            Self::Spread(s) => write!(f, "runs another VM of spread {s}"),
        }
    }
}

/// What a machine has promised already, and to how many VMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Promised {
    pub need: Need,
    pub vms: u32,
}

/// Why `machine` cannot take `need` beside `promised` with `labels`, or
/// `None` when it can.
pub fn passed(
    machine: &Machine,
    promised: Need,
    need: Need,
    labels: &BTreeSet<String>,
) -> Option<Reason> {
    if let Some(p) = PLUGINS.iter().find(|p| !machine.plugins.contains(**p)) {
        return Some(Reason::NoPlugin(p));
    }
    if let Some(l) = labels.iter().find(|l| !machine.labels.contains(*l)) {
        return Some(Reason::NoLabel(l.clone()));
    }
    if let Some(taint) = machine
        .labels
        .iter()
        .find(|l| is_exclusive_label(l) && !labels.contains(*l))
    {
        return Some(Reason::Dedicated(taint.clone()));
    }
    let left = machine.room().minus(promised);
    if left.memory_mib < need.memory_mib {
        return Some(Reason::Memory {
            left: left.memory_mib,
            asked: need.memory_mib,
        });
    }
    if left.vcpus < need.vcpus {
        return Some(Reason::Vcpus {
            left: left.vcpus,
            asked: need.vcpus,
        });
    }
    if left.pool_bytes < need.pool_bytes {
        return Some(Reason::Pool {
            left: left.pool_bytes,
            asked: need.pool_bytes,
        });
    }
    if left.files < need.files {
        return Some(Reason::Files);
    }
    None
}

/// What a VM takes of `machine` beside its [`VmAsk::base`]: an Arm machine's
/// longer variable store.
///
/// [`VmAsk::base`]: crate::VmAsk::base
pub fn more_on(arm: bool) -> Need {
    let more = if arm {
        Board::Virt.vars_bytes().saturating_sub(crate::VARS_BYTES)
    } else {
        0
    };
    Need {
        pool_bytes: more,
        ..Need::default()
    }
}

/// The machine for `need`, which may differ by machine, and every other machine with why it was passed
/// over; `None` with every machine's reason when none fits. A machine that
/// fits but was not the best is not listed: it was not passed over for a
/// fault of its own.
pub fn choose(
    machines: &BTreeMap<String, Machine>,
    promised: &BTreeMap<String, Promised>,
    need: impl Fn(&Machine) -> Need,
    labels: &BTreeSet<String>,
    clocks: &Clocks,
) -> (Option<String>, Vec<(String, Reason)>) {
    let mut fits = Vec::new();
    let mut passed_over = Vec::new();
    for (name, machine) in machines {
        let p = promised.get(name).copied().unwrap_or_default();
        let need = need(machine);
        let closed = machine.closed(clocks);
        match closed.or_else(|| passed(machine, p.need, need, labels)) {
            Some(reason) => passed_over.push((name.clone(), reason)),
            None => {
                let left = machine.room().minus(p.need.plus(need)).memory_mib;
                fits.push((left, p.vms, name.clone()));
            }
        }
    }
    // Most memory left, then fewest VMs, then the first name.
    let best = fits
        .into_iter()
        .min_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)))
        .map(|(_, _, name)| name);
    (best, passed_over)
}

#[cfg(test)]
mod tests;
