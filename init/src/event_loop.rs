//! The single-threaded event loop: wait, feed events to the machine, carry
//! out its actions. Everything the loop asks of the kernel goes through `Os`,
//! so the loop itself runs in unit tests against a fake.

use std::collections::VecDeque;
use std::time::Duration;

use crate::clock_watch;
use crate::machine::{Action, Event, Machine, StopKind};
use crate::provisioning;
use crate::record::Record;
use crate::service;

pub(crate) trait Os {
    /// `CLOCK_MONOTONIC`.
    fn now(&self) -> Duration;
    /// Blocks until at least one event or the deadline, then appends what
    /// arrived. It must not block on anything but the wait itself (I14).
    fn wait(&mut self, deadline: Option<Duration>, events: &mut Vec<Event>);
    /// Reaps every exited child and returns how many were orphans. A
    /// service's main process is not an orphan: its exit is appended to
    /// `services` instead, once the machine may hear it.
    fn reap(&mut self, services: &mut Vec<Event>) -> u64;
    fn record(&mut self, record: &Record);
    /// Writes `1` to the `cgroup.kill` of every service group the config
    /// names, and returns each service whose write failed, with its errno.
    /// A group that was never made has nothing in it and is not a failure.
    fn kill_groups(&mut self) -> Vec<(&'static str, i32)>;
    /// Hands the sync to a worker thread, which reports `SyncDone`. An
    /// error means no thread could run it.
    fn start_sync(&mut self) -> Result<(), i32>;
    /// Returns only if `reboot(2)` failed, with its errno.
    fn reboot(&mut self, kind: StopKind) -> i32;
    /// Carries out an action for one of the boot's services, and returns
    /// what that service's machine must hear because of it at once: a
    /// start with no launcher to send it to, or events held for a start
    /// that the action killed.
    fn service(&mut self, index: usize, action: service::Action) -> Vec<service::Event>;
    /// Hands the read of `$DATA/join/role` and `$DATA/join/env` to the
    /// worker thread, which reports `Event::Env` and then `Event::Role`. An error means it cannot be read at all, and
    /// says why.
    fn read_role(&mut self) -> Result<(), &'static str>;
    /// Hands the read of `$DATA/join/fingerprint` to the worker thread,
    /// which reports `Event::Fingerprint` for `service`. An error means it
    /// cannot be read at all, and says why.
    fn read_fingerprint(&mut self, service: &'static str) -> Result<(), &'static str>;
    /// Hands the read of `$DATA/<dir>/block` to the worker thread, which
    /// reports `Event::Block` for `service`, once a line. An error means it
    /// could not be handed over.
    fn read_block(
        &mut self,
        service: &'static str,
        block: provisioning::Provisions,
    ) -> Result<(), &'static str>;
    /// Hands every record so far to the worker thread, then a sync of the
    /// records file and its directory, which reports `RecordsSynced`. An
    /// error means the records cannot reach the disk, and says why.
    fn sync_records(&mut self) -> Result<(), i32>;
    /// Reads `CLOCK_BOOTTIME`, `CLOCK_REALTIME` and the kernel's sync
    /// state (T69); `None` if a read failed.
    fn clock(&mut self) -> Option<clock_watch::Sample>;
    /// One iteration's work, from the wakeup to the last action, took this
    /// long. It goes into the state snapshot, which is written here when
    /// it changed (init.md, "State reports"; I14).
    fn iteration_done(&mut self, took: Duration);
}

/// PID 1's loop. It has no way out but `reboot(2)` (I1).
pub(crate) fn run(os: &mut impl Os, machine: &mut Machine, first: Vec<Action>) -> ! {
    let now = os.now();
    execute_all(os, machine, now, first);
    let mut events = Vec::with_capacity(16);
    loop {
        step(os, machine, &mut events);
    }
}

/// One iteration: every event read is handled before the next wait, so a
/// SIGCHLD is always followed by its reap in the same iteration (I2).
pub(crate) fn step(os: &mut impl Os, machine: &mut Machine, events: &mut Vec<Event>) {
    events.clear();
    os.wait(machine.next_deadline(), events);
    // Deadlines are checked on every wakeup, not only on a timeout, so a
    // stream of signals cannot starve the sync bound.
    events.push(Event::Tick);
    let now = os.now();
    for event in events.drain(..) {
        let actions = machine.handle(now, event);
        execute_all(os, machine, now, actions);
    }
    let took = os.now().saturating_sub(now);
    os.iteration_done(took);
}

fn execute_all(os: &mut impl Os, machine: &mut Machine, now: Duration, actions: Vec<Action>) {
    // Actions can report back (a reap count, a failed reboot); those events
    // are handled here, at once, before the loop waits again.
    let mut queue: VecDeque<Action> = actions.into();
    let mut services = Vec::new();
    while let Some(action) = queue.pop_front() {
        let follow_up = match action {
            Action::Reap => {
                let orphans = os.reap(&mut services);
                for event in services.drain(..) {
                    queue.extend(machine.handle(now, event));
                }
                Some(Event::Reaped(orphans))
            }
            Action::Record(record) => {
                os.record(&record);
                None
            }
            Action::KillGroups => {
                // A failure's record goes ahead of the shutdown record and
                // the sync that follow the kill, in its place in the order.
                let mut first = Vec::new();
                for (service, errno) in os.kill_groups() {
                    first.extend(machine.handle(now, Event::GroupKillFailed { service, errno }));
                }
                for action in first.into_iter().rev() {
                    queue.push_front(action);
                }
                None
            }
            Action::StartSync => os.start_sync().err().map(Event::SyncFailed),
            Action::Reboot(kind) => Some(Event::RebootFailed(os.reboot(kind))),
            Action::Service(index, action) => {
                for event in os.service(index, action) {
                    queue.extend(machine.handle(now, Event::Service(index, event)));
                }
                None
            }
            Action::SyncRecords => os
                .sync_records()
                .err()
                .map(|errno| Event::RecordsSynced(Err(errno))),
            Action::SampleClock => os.clock().map(|sample| Event::ClockRead {
                sample,
                hourly: true,
            }),
            Action::ReadRole => os.read_role().err().map(|why| {
                // Neither file can be read: no service waits on either.
                queue.extend(machine.handle(now, Event::Env(Err(why))));
                Event::Role(Err(why))
            }),
            Action::ReadBlock { service, block } => {
                os.read_block(service, block).err().map(|why| Event::Block {
                    service,
                    read: Err(why),
                })
            }
            Action::ReadFingerprint(service) => {
                os.read_fingerprint(service)
                    .err()
                    .map(|why| Event::Fingerprint {
                        service,
                        read: Err(why),
                    })
            }
        };
        if let Some(event) = follow_up {
            queue.extend(machine.handle(now, event));
        }
    }
}

#[cfg(test)]
mod tests;
