//! The step: one input in log order, the outputs it makes.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// The default grace: a machine back within it keeps its VMs.
pub const GRACE_S: i64 = 15;
/// The most VMs whose port moves in one step. The rest follow in the next
/// steps: each record is a step, and every step looks again.
pub const MOST_MOVES: usize = 100;

/// Failover restart priority: higher-priority VMs claim surviving host room
/// first when a machine is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Low,
    #[default]
    Normal,
    High,
    Critical,
}

/// What a VM needs of a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Need {
    pub vcpus: u32,
    pub memory_mib: u64,
}

/// A machine's room for VMs, from its facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Machine {
    pub vcpus: u32,
    pub memory_mib: u64,
}

/// One thing read from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    Machine {
        name: String,
        facts: Machine,
    },
    /// A machine got or lost its felixd lease, at the log's time `at`.
    Lease {
        machine: String,
        held: bool,
        at: i64,
    },
    /// Only the log's time.
    Tick {
        at: i64,
    },
    /// Where a VM runs, from placement or an earlier move: its start, what
    /// it needs, its disks in order, and its grace (`None` for the default).
    /// One of an older start than a move already made is passed over.
    Placed {
        vm: String,
        machine: String,
        start: u64,
        need: Need,
        disks: Vec<String>,
        grace_s: Option<i64>,
        /// Its owner's spread group, `<owner>/<spread>`: VMs of one group
        /// start again apart where there is a choice.
        group: Option<String>,
        /// Restart priority when its machine is lost.
        priority: Priority,
    },
    /// The VM was deleted: it never starts again and frees its room.
    Deleted {
        vm: String,
    },
    /// A volume's provider: the machines with a current copy, and whether
    /// opening it elsewhere fences the old holder's writes.
    Volume {
        id: String,
        hosts: BTreeSet<String>,
        fenced: bool,
    },
    /// The volume was deleted.
    VolumeDeleted {
        id: String,
    },
    /// The network controller moved the VM's port to `machine`.
    PortMoved {
        vm: String,
        machine: String,
    },
    /// The new start's open was refused: the old holder dropped the disk
    /// first, so it had writes the other copy lacks.
    OpenRefused {
        vm: String,
    },
}

/// Why a VM did not move, or what became of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Report {
    /// Its port is moving to `to`; the start follows. `beside`: its
    /// `spread` couldn't be kept, so another VM of its group runs on `to`.
    Moving {
        to: String,
        #[serde(default)]
        beside: bool,
    },
    Moved {
        to: String,
        start: u64,
        #[serde(default)]
        beside: bool,
    },
    /// A disk whose provider can't fence the old copy: a person decides,
    /// with a restore from backup offered.
    Lost { disk: String },
    /// No machine with a current copy of every disk has room, or has its
    /// lease. It moves when one does.
    Waiting,
    /// The new start's open was refused; a person decides.
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Move the VM's port to `to`, before anything starts there.
    MovePort {
        vm: String,
        from: String,
        to: String,
    },
    /// The VM's new start, on `machine`: a desired entry, as placement's.
    Start {
        vm: String,
        start: u64,
        machine: String,
    },
    Report {
        vm: String,
        report: Report,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Vm {
    pub(crate) machine: String,
    pub(crate) start: u64,
    pub(crate) need: Need,
    pub(crate) disks: Vec<String>,
    pub(crate) grace_s: i64,
    /// Placed in this order, so VMs move in the order they were made within
    /// a priority tier.
    pub(crate) order: u64,
    pub(crate) state: Option<Report>,
    pub(crate) group: Option<String>,
    #[serde(default)]
    pub(crate) priority: Priority,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Volume {
    pub(crate) hosts: BTreeSet<String>,
    pub(crate) fenced: bool,
}

/// The step's state, from the log alone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub(crate) machines: BTreeMap<String, Machine>,
    pub(crate) leases: BTreeSet<String>,
    /// Machines without their lease, and since when.
    pub(crate) lost: BTreeMap<String, i64>,
    pub(crate) vms: BTreeMap<String, Vm>,
    pub(crate) volumes: BTreeMap<String, Volume>,
    pub(crate) placed: u64,
}

impl Step {
    /// Machines, leases held, machines lost, VMs, volumes, VMs moving and
    /// VMs waiting for room.
    pub fn counts(&self) -> [usize; 7] {
        let state = |f: fn(&Report) -> bool| {
            self.vms
                .values()
                .filter(|v| v.state.as_ref().is_some_and(f))
                .count()
        };
        [
            self.machines.len(),
            self.leases.len(),
            self.lost.len(),
            self.vms.len(),
            self.volumes.len(),
            state(|r| matches!(r, Report::Moving { .. })),
            state(|r| matches!(r, Report::Waiting)),
        ]
    }

    pub fn step(&mut self, input: Input) -> Vec<Output> {
        match input {
            Input::Machine { name, facts } => {
                self.machines.insert(name, facts);
                Vec::new()
            }
            Input::Lease { machine, held, at } => {
                if held {
                    self.leases.insert(machine.clone());
                    self.lost.remove(&machine);
                    // Back before anything moved: its waiting VMs stay, and
                    // those reported lost with it run again, so the next
                    // time it goes is judged and reported afresh.
                    for v in self.vms.values_mut() {
                        if v.machine == machine
                            && matches!(v.state, Some(Report::Waiting | Report::Lost { .. }))
                        {
                            v.state = None;
                        }
                    }
                } else {
                    self.leases.remove(&machine);
                    self.lost.entry(machine).or_insert(at);
                }
                self.decide(at)
            }
            Input::Tick { at } => self.decide(at),
            Input::Placed {
                vm,
                machine,
                start,
                need,
                disks,
                grace_s,
                group,
                priority,
            } => {
                let order = match self.vms.get(&vm) {
                    // Placement had not seen the move when it wrote this:
                    // taking it would put the VM back on the lost machine
                    // and use the same start twice.
                    Some(known) if known.start > start => return Vec::new(),
                    // A changed VM keeps its turn.
                    Some(known) => known.order,
                    None => {
                        self.placed = self.placed.saturating_add(1);
                        self.placed
                    }
                };
                // A change to a VM whose port is moving doesn't undo the move.
                let state = self
                    .vms
                    .get(&vm)
                    .filter(|known| known.start == start && known.machine == machine)
                    .and_then(|known| known.state.clone())
                    .filter(|state| matches!(state, Report::Moving { .. }));
                self.vms.insert(
                    vm,
                    Vm {
                        machine,
                        start,
                        need,
                        disks,
                        grace_s: grace_s.unwrap_or(GRACE_S).max(0),
                        order,
                        state,
                        group,
                        priority,
                    },
                );
                Vec::new()
            }
            Input::Deleted { vm } => {
                self.vms.remove(&vm);
                Vec::new()
            }
            Input::Volume { id, hosts, fenced } => {
                self.volumes.insert(id, Volume { hosts, fenced });
                Vec::new()
            }
            Input::VolumeDeleted { id } => {
                self.volumes.remove(&id);
                Vec::new()
            }
            Input::PortMoved { vm, machine } => self.port_moved(&vm, &machine),
            Input::OpenRefused { vm } => match self.vms.get_mut(&vm) {
                Some(v) => {
                    v.state = Some(Report::Refused);
                    vec![Output::Report {
                        vm,
                        report: Report::Refused,
                    }]
                }
                None => Vec::new(),
            },
        }
    }

    /// Where `vm` currently stands and at which start number, if known.
    pub fn vm_at(&self, vm: &str) -> Option<(&str, u64)> {
        self.vms.get(vm).map(|v| (v.machine.as_str(), v.start))
    }

    /// What is promised on each machine: every VM placed there, and every
    /// VM moving there.
    fn used(&self) -> BTreeMap<String, Need> {
        let mut used: BTreeMap<String, Need> = BTreeMap::new();
        for v in self.vms.values() {
            add(&mut used, &v.machine, v.need);
            if let Some(Report::Moving { to, .. }) = &v.state
                && *to != v.machine
            {
                add(&mut used, to, v.need);
            }
        }
        used
    }

    fn fits(&self, used: &BTreeMap<String, Need>, machine: &str, need: Need) -> bool {
        let Some(m) = self.machines.get(machine) else {
            return false;
        };
        let used = used.get(machine).copied().unwrap_or_default();
        used.vcpus.saturating_add(need.vcpus) <= m.vcpus
            && used.memory_mib.saturating_add(need.memory_mib) <= m.memory_mib
    }

    /// The VMs whose machine has been away past their grace, highest
    /// priority first and then in the order they were made, each moved, held
    /// or reported lost; at most [`MOST_MOVES`] moved in a step.
    fn decide(&mut self, at: i64) -> Vec<Output> {
        if self.lost.is_empty() {
            return Vec::new();
        }
        let mut due: Vec<(std::cmp::Reverse<Priority>, u64, String)> = self
            .vms
            .iter()
            .filter(|(_, v)| {
                let lost_past_grace = |machine: &str| {
                    self.lost
                        .get(machine)
                        .is_some_and(|since| since.saturating_add(v.grace_s) <= at)
                };
                match &v.state {
                    None | Some(Report::Waiting | Report::Moved { .. }) => {
                        lost_past_grace(&v.machine)
                    }
                    Some(Report::Moving { to, .. }) => lost_past_grace(to),
                    Some(Report::Lost { .. } | Report::Refused) => false,
                }
            })
            .map(|(name, v)| (std::cmp::Reverse(v.priority), v.order, name.clone()))
            .collect();
        if due.is_empty() {
            return Vec::new();
        }
        due.sort();
        let mut used = self.used();
        let mut out = Vec::new();
        let mut moved = 0;
        for (_, _, name) in due {
            if moved >= MOST_MOVES {
                break;
            }
            let o = self.move_one(&name, &mut used);
            if o.iter().any(|o| matches!(o, Output::MovePort { .. })) {
                moved = moved.saturating_add(1);
            }
            out.extend(o);
        }
        out
    }

    fn move_one(&mut self, name: &str, used: &mut BTreeMap<String, Need>) -> Vec<Output> {
        let Some(vm) = self.vms.get(name) else {
            return Vec::new();
        };
        // Every disk fenced by its provider, or nothing moves.
        for disk in &vm.disks {
            if !self.volumes.get(disk).is_some_and(|v| v.fenced) {
                let disk = disk.clone();
                return self.report(name, Report::Lost { disk });
            }
        }
        // Only machines with a current copy of every disk, which have their
        // lease and room; most memory left first, then the name.
        let mut hosts: Option<BTreeSet<&String>> = None;
        for disk in &vm.disks {
            let these: BTreeSet<&String> = self
                .volumes
                .get(disk)
                .map(|v| v.hosts.iter().collect())
                .unwrap_or_default();
            hosts = Some(match hosts {
                None => these,
                Some(h) => h.intersection(&these).copied().collect(),
            });
        }
        let left = |m: &String| {
            let taken = used.get(m).map_or(0, |n| n.memory_mib);
            self.machines
                .get(m)
                .map_or(0, |f| f.memory_mib.saturating_sub(taken))
        };
        // Where the others of its spread group run or are going. A spread is
        // a wish, weaker than staying up: apart where there is a choice, and
        // beside one where there is none.
        let group = self.group_on(name, vm.group.as_deref());
        let best = hosts
            .unwrap_or_else(|| self.machines.keys().collect())
            .into_iter()
            .filter(|m| **m != vm.machine && self.leases.contains(*m))
            .filter(|m| self.fits(used, m, vm.need))
            .max_by(|a, b| {
                let apart = |m: &String| !group.contains(m);
                (apart(a).cmp(&apart(b)))
                    .then_with(|| left(a).cmp(&left(b)))
                    .then_with(|| b.cmp(a))
            })
            .cloned();
        let beside = best.as_ref().is_some_and(|b| group.contains(b));
        let (from, need, waiting) = (
            vm.machine.clone(),
            vm.need,
            vm.state == Some(Report::Waiting),
        );
        match best {
            None => {
                if waiting {
                    return Vec::new();
                }
                self.report(name, Report::Waiting)
            }
            Some(to) => {
                add(used, &to, need);
                let mut out = vec![Output::MovePort {
                    vm: name.to_owned(),
                    from,
                    to: to.clone(),
                }];
                out.extend(self.report(name, Report::Moving { to, beside }));
                out
            }
        }
    }

    fn port_moved(&mut self, name: &str, machine: &str) -> Vec<Output> {
        let Some(vm) = self.vms.get_mut(name) else {
            return Vec::new();
        };
        let beside = match &vm.state {
            Some(Report::Moving { to, beside }) if to == machine => *beside,
            _ => return Vec::new(),
        };
        let Some(start) = vm.start.checked_add(1) else {
            return Vec::new();
        };
        vm.start = start;
        vm.machine = machine.to_owned();
        vm.state = Some(Report::Moved {
            to: machine.to_owned(),
            start,
            beside,
        });
        vec![
            Output::Start {
                vm: name.to_owned(),
                start,
                machine: machine.to_owned(),
            },
            Output::Report {
                vm: name.to_owned(),
                report: Report::Moved {
                    to: machine.to_owned(),
                    start,
                    beside,
                },
            },
        ]
    }

    /// The machines that the other VMs of `group` run on, or are moving to.
    fn group_on(&self, name: &str, group: Option<&str>) -> BTreeSet<String> {
        let Some(group) = group else {
            return BTreeSet::new();
        };
        self.vms
            .iter()
            .filter(|(other, v)| *other != name && v.group.as_deref() == Some(group))
            .map(|(_, v)| match &v.state {
                Some(Report::Moving { to, .. }) => to.clone(),
                _ => v.machine.clone(),
            })
            .collect()
    }

    fn report(&mut self, name: &str, report: Report) -> Vec<Output> {
        if let Some(v) = self.vms.get_mut(name) {
            v.state = Some(report.clone());
        }
        vec![Output::Report {
            vm: name.to_owned(),
            report,
        }]
    }
}

fn add(used: &mut BTreeMap<String, Need>, machine: &str, need: Need) {
    let u = used.entry(machine.to_owned()).or_default();
    u.vcpus = u.vcpus.saturating_add(need.vcpus);
    u.memory_mib = u.memory_mib.saturating_add(need.memory_mib);
}

#[cfg(test)]
mod tests;
