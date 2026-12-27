//! The backup controller's step (vm-backup.md, "Services and steps"): which
//! backups, prunes and collections to ask `nl-backup` for, and when, from
//! the log alone. Time is the log's: each input's append time, never a
//! clock, so a replay asks for the same steps.
//!
//! Its rules, from vm-backup.md:
//!
//! - A VM with a schedule is backed up once its last try, recorded or not,
//!   is a schedule's length old; a backup asked for by a person goes as soon
//!   as nothing keeps it back. One backup per VM at a time.
//! - After a backup is recorded, retention plans over the VM's backups, and
//!   the ones it prunes are asked to be deleted.
//! - **A collection never runs beside a backup.** A due collection goes
//!   first: no backup starts, and the collection waits until no backup is
//!   live. Backups run beside each other, and prunes beside anything. One
//!   that fails, or never starts, is tried again a day later on the next
//!   machine, so it never holds the backups back for good.
//! - `nl-backup` reports that it starts a step before its first request to
//!   the bucket. A report for a step the controller gave up is refused, so a
//!   step delivered late does nothing. A step not started within its
//!   deadline is given up.
//! - A step whose outcome is `unknown`, or that started and never ended,
//!   counts as live until its deadline and [`GRACE`] have passed since its
//!   start report: the bucket checks no fence, so only time says it is
//!   over. A backup whose outcome comes after that is still recorded: its
//!   manifest is in the bucket, and one not on the log would never be
//!   pruned.
//! - A backup's time is its start report's on the log, which is also the
//!   time in its manifest: a machine whose clock is wrong changes neither
//!   the schedule nor what retention prunes.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::retention::{self, Policy};

/// How long a backup may take, from its start report.
pub const BACKUP_DEADLINE: i64 = 24 * 3600;
/// How long a collection or a prune may take.
pub const COLLECT_DEADLINE: i64 = 3600;
/// How long after a step's deadline it still counts as live when nobody
/// knows how it ended.
pub const GRACE: i64 = 600;
/// How often a collection is due, once anything has been backed up.
pub const COLLECT_EVERY: i64 = 7 * 24 * 3600;
/// How long after a collection that did not finish the next one is due.
pub const COLLECT_RETRY: i64 = 24 * 3600;
/// The shortest schedule: an hour.
pub const MIN_EVERY: i64 = 3600;
/// The most steps one input asks for or lets go of: the next input takes
/// the rest, so one record never writes thousands.
pub const MOST_STEPS: usize = 100;
/// The most backups one prune names: the next prune, asked when it ends,
/// takes the rest.
pub const MOST_PRUNED: usize = 500;
/// How long a backup let go of is kept waiting for its outcome.
pub const LOST_KEEP: i64 = 7 * 24 * 3600;

/// A VM's backup schedule: how often, and what retention keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    /// Seconds between backups, at least [`MIN_EVERY`].
    pub every_s: i64,
    pub keep: Policy,
}

/// How a step ended, as `nl-backup` or its driver reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// The backup's manifest is in the bucket.
    BackedUp,
    /// A prune's manifests are deleted.
    Pruned,
    /// A collection is done.
    Collected,
    /// It failed, and did nothing that counts.
    Failed(String),
    /// Nobody can say: the machine went away.
    Unknown,
}

/// One input, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// A VM's schedule, or its removal. Its backups are kept either way.
    Schedule {
        vm: String,
        schedule: Option<Schedule>,
    },
    /// A person asks for a backup of a VM now.
    Now {
        vm: String,
    },
    /// The machine a VM is on, or none: a backup runs there.
    Placed {
        vm: String,
        host: Option<String>,
    },
    /// `nl-backup` is about to start `step`.
    Started {
        step: String,
    },
    Ended {
        step: String,
        ended: Ended,
    },
    /// Only the time.
    Tick,
}

/// An input with its place on the log and the log's time of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Seconds since the Unix epoch, from the append time.
    pub at_s: i64,
    /// The record's offset, which names the steps it causes.
    pub offset: u64,
    pub input: Input,
}

/// A step `nl-backup` is asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum What {
    /// The step's own name is the backup's id.
    BackUp {
        vm: String,
        backup: String,
    },
    Prune {
        vm: String,
        backups: Vec<String>,
    },
    Collect,
}

/// What a step writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// `nl-backup` on `host` takes `step`, starting within `deadline_s` of
    /// being asked and finishing within it of starting.
    Ask {
        step: String,
        host: String,
        what: What,
        deadline_s: i64,
    },
    /// `step`'s start report came after it was given up: it must not begin.
    Refuse { step: String },
    /// `step` was not started in time, and never will be.
    GaveUp { step: String },
    /// A backup is recorded.
    Recorded {
        vm: String,
        backup: String,
        time: i64,
    },
    /// A prune ended, and these backups of `vm` are gone.
    Pruned { vm: String, backups: Vec<String> },
    /// A backup of `vm` was not taken, and why. It is the VM's last word until
    /// the next that fails, or [`Output::Mended`].
    Missed {
        vm: String,
        backup: String,
        at_s: i64,
        why: String,
    },
    /// A backup of `vm` was taken since the one it missed, or the VM is gone.
    Mended { vm: String },
}

/// Why a backup that nobody reported the end of was missed.
const NOT_STARTED: &str = "its machine did not start it in time";
const NO_END: &str = "it started, and its machine never said how it ended";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Live {
    what: What,
    asked_s: i64,
    deadline_s: i64,
    started_s: Option<i64>,
    /// Ended `unknown`: live until its deadline and the grace have passed.
    unknown: bool,
}

impl Live {
    fn is_backup(&self) -> bool {
        matches!(self.what, What::BackUp { .. })
    }

    /// The time after which nothing of it can still be running.
    fn over_s(&self) -> i64 {
        self.started_s
            .unwrap_or(self.asked_s)
            .saturating_add(self.deadline_s)
            .saturating_add(GRACE)
    }
}

/// The controller. Its state is what a snapshot keeps.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Controller {
    schedules: BTreeMap<String, Schedule>,
    hosts: BTreeMap<String, String>,
    /// Recorded backups per VM: id and time.
    backups: BTreeMap<String, BTreeMap<String, i64>>,
    /// Each VM's last try, recorded or not.
    tried: BTreeMap<String, i64>,
    /// Backups asked for by a person and not started yet.
    wanted: BTreeSet<String>,
    /// Steps asked for and not over. A start report for any other step is
    /// refused.
    live: BTreeMap<String, Live>,
    /// Backups that started and were let go with no outcome: step to VM
    /// and time.
    lost: BTreeMap<String, (String, i64)>,
    /// VMs whose last backup was missed.
    missed: BTreeSet<String>,
    /// When the next collection is due: from the first backup on.
    collect_at_s: Option<i64>,
    /// Collections since the last one that finished: which machine is next.
    collect_tries: usize,
}

impl Controller {
    pub fn new() -> Self {
        Self::default()
    }

    /// Steps one record.
    pub fn step(&mut self, record: Record) -> Vec<Output> {
        let mut out = Vec::new();
        let now = record.at_s;
        match record.input {
            Input::Schedule { vm, schedule } => match schedule {
                Some(s) if s.every_s >= MIN_EVERY && s.keep.check().is_ok() => {
                    self.schedules.insert(vm, s);
                }
                Some(_) => {}
                None => {
                    self.schedules.remove(&vm);
                }
            },
            Input::Now { vm } => {
                self.wanted.insert(vm);
            }
            Input::Placed { vm, host } => match host {
                Some(h) => {
                    self.hosts.insert(vm, h);
                }
                None => {
                    self.hosts.remove(&vm);
                    self.wanted.remove(&vm);
                    self.mended(vm, &mut out);
                }
            },
            Input::Started { step } => match self.live.get_mut(&step) {
                // After an unknown end too, whose start was only a guess.
                Some(live) if live.started_s.is_none() || live.unknown => {
                    live.started_s = Some(now);
                }
                Some(_) => {}
                None => out.push(Output::Refuse { step }),
            },
            Input::Ended { step, ended } => self.ended(&step, ended, now, record.offset, &mut out),
            Input::Tick => {}
        }
        self.expire(now, &mut out);
        self.ask(now, record.offset, &mut out);
        out
    }

    fn ended(&mut self, step: &str, ended: Ended, now: i64, offset: u64, out: &mut Vec<Output>) {
        let Some(live) = self.live.get_mut(step) else {
            // An unknown end says nothing new of a backup already let go:
            // its outcome may still come.
            if ended == Ended::Unknown {
                return;
            }
            if let Some((vm, time)) = self.lost.remove(step)
                && ended == Ended::BackedUp
            {
                self.record(vm, step, time, now, offset, out);
            }
            return;
        };
        if ended == Ended::Unknown {
            live.unknown = true;
            // Taken as started when it was asked, if no report came: it
            // may have run without one reaching the log.
            live.started_s.get_or_insert(live.asked_s);
            return;
        }
        let Some(live) = self.live.remove(step) else {
            return;
        };
        match (live.what, ended) {
            (What::BackUp { vm, .. }, Ended::BackedUp) => {
                let time = live.started_s.unwrap_or(live.asked_s);
                self.record(vm, step, time, now, offset, out);
            }
            (What::Prune { vm, backups }, Ended::Pruned) => {
                if let Some(kept) = self.backups.get_mut(&vm) {
                    for b in &backups {
                        kept.remove(b);
                    }
                }
                out.push(Output::Pruned {
                    vm: vm.clone(),
                    backups,
                });
                // What one prune could not name.
                self.prune(&vm, now, offset, out);
            }
            (What::Collect, Ended::Collected) => {
                self.collect_at_s = Some(now.saturating_add(COLLECT_EVERY));
                self.collect_tries = 0;
            }
            (What::BackUp { vm, .. }, Ended::Failed(why)) => {
                self.miss(vm, step, now, why, out);
            }
            // Failed, or an outcome of another step's kind: nothing counts.
            _ => {}
        }
    }

    /// Says that `step` took no backup of `vm`. Not of one that is gone.
    fn miss(&mut self, vm: String, step: &str, at_s: i64, why: String, out: &mut Vec<Output>) {
        if !self.hosts.contains_key(&vm) {
            return;
        }
        self.missed.insert(vm.clone());
        out.push(Output::Missed {
            vm,
            backup: step.to_owned(),
            at_s,
            why,
        });
    }

    fn mended(&mut self, vm: String, out: &mut Vec<Output>) {
        if self.missed.remove(&vm) {
            out.push(Output::Mended { vm });
        }
    }

    /// Records a backup whose manifest is in the bucket, and asks for the
    /// ones it prunes.
    fn record(
        &mut self,
        vm: String,
        step: &str,
        time: i64,
        now: i64,
        offset: u64,
        out: &mut Vec<Output>,
    ) {
        self.backups
            .entry(vm.clone())
            .or_default()
            .insert(step.to_owned(), time);
        self.collect_at_s
            .get_or_insert(now.saturating_add(COLLECT_EVERY));
        out.push(Output::Recorded {
            vm: vm.clone(),
            backup: step.to_owned(),
            time,
        });
        self.mended(vm.clone(), out);
        self.prune(&vm, now, offset, out);
    }

    /// Asks for the backups retention prunes for `vm`, if any.
    fn prune(&mut self, vm: &str, now: i64, offset: u64, out: &mut Vec<Output>) {
        let Some(schedule) = self.schedules.get(vm) else {
            return;
        };
        let Some(kept) = self.backups.get(vm) else {
            return;
        };
        let list: Vec<retention::Backup<'_>> = kept
            .iter()
            .map(|(id, time)| retention::Backup { id, time: *time })
            .collect();
        let Ok(plan) = retention::plan(&schedule.keep, &list) else {
            return;
        };
        // Not one already being pruned.
        let pruning: BTreeSet<&String> = self
            .live
            .values()
            .filter_map(|l| match &l.what {
                What::Prune { vm: v, backups } if v == vm => Some(backups.iter()),
                _ => None,
            })
            .flatten()
            .collect();
        let backups: Vec<String> = plan
            .prune
            .into_iter()
            .filter(|b| !pruning.contains(b))
            .take(MOST_PRUNED)
            .collect();
        let Some(host) = self.hosts.get(vm).cloned() else {
            return;
        };
        if backups.is_empty() {
            return;
        }
        let step = format!("p-{offset:x}");
        self.open(
            step,
            host,
            What::Prune {
                vm: vm.to_owned(),
                backups,
            },
            COLLECT_DEADLINE,
            now,
            out,
        );
    }

    fn open(
        &mut self,
        step: String,
        host: String,
        what: What,
        deadline_s: i64,
        now: i64,
        out: &mut Vec<Output>,
    ) {
        out.push(Output::Ask {
            step: step.clone(),
            host,
            what: what.clone(),
            deadline_s,
        });
        self.live.insert(
            step,
            Live {
                what,
                asked_s: now,
                deadline_s,
                started_s: None,
                unknown: false,
            },
        );
    }

    /// Gives up steps never started in time, and lets go of those that may
    /// have run once nothing of them can be running any more.
    fn expire(&mut self, now: i64, out: &mut Vec<Output>) {
        self.lost.retain(|_, (_, time)| {
            now <= time
                .saturating_add(BACKUP_DEADLINE)
                .saturating_add(GRACE)
                .saturating_add(LOST_KEEP)
        });
        let mut gone = Vec::new();
        for (step, live) in &self.live {
            if gone.len() >= MOST_STEPS {
                break;
            }
            match live.started_s {
                None if now > live.asked_s.saturating_add(live.deadline_s) => {
                    out.push(Output::GaveUp { step: step.clone() });
                    gone.push(step.clone());
                }
                Some(_) if now > live.over_s() => gone.push(step.clone()),
                _ => {}
            }
        }
        for step in gone {
            if let Some(Live {
                what: What::BackUp { vm, .. },
                started_s,
                ..
            }) = self.live.remove(&step)
            {
                let why = started_s.map_or(NOT_STARTED, |_| NO_END);
                self.miss(vm.clone(), &step, now, why.to_owned(), out);
                if let Some(time) = started_s {
                    self.lost.insert(step, (vm, time));
                }
            }
        }
    }

    fn collection_due(&self, now: i64) -> bool {
        self.collect_at_s.is_some_and(|at| now >= at)
    }

    /// The machine a collection goes to: the first by name, and the next
    /// one after each that did not finish.
    fn collect_host(&self) -> Option<String> {
        let hosts: BTreeSet<&String> = self.hosts.values().collect();
        let n = self.collect_tries.checked_rem(hosts.len())?;
        hosts.into_iter().nth(n).cloned()
    }

    fn ask(&mut self, now: i64, offset: u64, out: &mut Vec<Output>) {
        let collecting = self.live.values().any(|l| matches!(l.what, What::Collect));
        if collecting {
            return;
        }
        if self.collection_due(now) {
            // No backup starts; the collection waits for the live ones.
            if !self.live.values().any(Live::is_backup)
                && let Some(host) = self.collect_host()
            {
                self.collect_at_s = Some(now.saturating_add(COLLECT_RETRY));
                self.collect_tries = self.collect_tries.saturating_add(1);
                self.open(
                    format!("c-{offset:x}"),
                    host,
                    What::Collect,
                    COLLECT_DEADLINE,
                    now,
                    out,
                );
            }
            return;
        }
        let backing_up: BTreeSet<String> = self
            .live
            .values()
            .filter_map(|l| match &l.what {
                What::BackUp { vm, .. } => Some(vm.clone()),
                _ => None,
            })
            .collect();
        let mut due: Vec<String> = Vec::new();
        for (vm, host) in &self.hosts {
            if backing_up.contains(vm) {
                continue;
            }
            let wanted = self.wanted.contains(vm);
            let scheduled = self.schedules.get(vm).is_some_and(|s| {
                self.tried
                    .get(vm)
                    .is_none_or(|l| now >= l.saturating_add(s.every_s))
            });
            if (wanted || scheduled) && !host.is_empty() {
                due.push(vm.clone());
            }
        }
        for (n, vm) in due.into_iter().take(MOST_STEPS).enumerate() {
            let Some(host) = self.hosts.get(&vm).cloned() else {
                continue;
            };
            let step = format!("b-{offset:x}-{n}");
            self.wanted.remove(&vm);
            self.tried.insert(vm.clone(), now);
            let backup = step.clone();
            self.open(
                step,
                host,
                What::BackUp { vm, backup },
                BACKUP_DEADLINE,
                now,
                out,
            );
        }
    }

    /// Whether `step` is live: asked, not ended, not given up.
    pub fn is_live(&self, step: &str) -> bool {
        self.live.contains_key(step)
    }

    /// Whether an outcome of `step` still counts: it is live, or it is a
    /// backup let go of whose outcome may still come.
    pub fn knows(&self, step: &str) -> bool {
        self.live.contains_key(step) || self.lost.contains_key(step)
    }

    /// Whether `vm` is on a machine, which a backup now needs.
    pub fn is_placed(&self, vm: &str) -> bool {
        self.hosts.contains_key(vm)
    }

    /// Whether `vm` has a schedule, and how many VMs do.
    pub fn schedules(&self, vm: &str) -> (bool, usize) {
        (self.schedules.contains_key(vm), self.schedules.len())
    }
}

#[cfg(test)]
mod tests;
