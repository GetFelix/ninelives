// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use std::collections::VecDeque;

use super::*;
use crate::machine::{BootOutcome, REBOOT_RETRY, SYNC_BOUND, UPTIME_EVERY};
use crate::record::MachineState;
use crate::signals::{SIGCHLD, SIGUSR2};

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
enum Call {
    Wait(Option<Duration>),
    Reap,
    Record(Record),
    KillGroups,
    StartSync,
    Reboot(StopKind),
    Service(usize, service::Action),
    ReadRole,
    ReadFingerprint(&'static str),
    ReadBlock(&'static str, &'static str),
    SyncRecords,
}

/// Plays back one batch of events per `wait`, advancing the clock by the
/// batch's delay, and logs every call the loop makes.
struct FakeOs {
    now: Duration,
    script: VecDeque<(Duration, Vec<Event>)>,
    calls: Vec<Call>,
    children: u64,
    reboot_errno: i32,
    sync_errno: Option<i32>,
    /// What `kill_groups` reports as failed.
    kill_failures: Vec<(&'static str, i32)>,
    /// How long each record takes, so an iteration takes time.
    record_cost: Duration,
    /// Each iteration's length, as the loop reported it.
    iterations: Vec<Duration>,
    /// Why `read_fingerprint` cannot hand the read over, if it cannot.
    fingerprint_unreadable: Option<&'static str>,
    /// Why `read_block` cannot hand the read over, if it cannot.
    block_unreadable: Option<&'static str>,
}

impl FakeOs {
    fn new(script: Vec<(u64, Vec<Event>)>) -> FakeOs {
        FakeOs {
            now: Duration::from_secs(1),
            script: script
                .into_iter()
                .map(|(ms, ev)| (Duration::from_millis(ms), ev))
                .collect(),
            calls: Vec::new(),
            children: 0,
            reboot_errno: 1,
            sync_errno: None,
            kill_failures: Vec::new(),
            record_cost: Duration::ZERO,
            iterations: Vec::new(),
            fingerprint_unreadable: None,
            block_unreadable: None,
        }
    }
}

impl Os for FakeOs {
    fn now(&self) -> Duration {
        self.now
    }

    fn wait(&mut self, deadline: Option<Duration>, events: &mut Vec<Event>) {
        self.calls.push(Call::Wait(deadline));
        let (delay, batch) = self.script.pop_front().expect("script ran out");
        self.now += delay;
        events.extend(batch);
    }

    fn reap(&mut self, _services: &mut Vec<Event>) -> u64 {
        self.calls.push(Call::Reap);
        std::mem::take(&mut self.children)
    }

    fn record(&mut self, record: &Record) {
        self.calls.push(Call::Record(*record));
        self.now += self.record_cost;
    }

    fn kill_groups(&mut self) -> Vec<(&'static str, i32)> {
        self.calls.push(Call::KillGroups);
        self.kill_failures.clone()
    }

    fn start_sync(&mut self) -> Result<(), i32> {
        self.calls.push(Call::StartSync);
        self.sync_errno.map_or(Ok(()), Err)
    }

    fn reboot(&mut self, kind: StopKind) -> i32 {
        self.calls.push(Call::Reboot(kind));
        self.reboot_errno
    }

    fn service(&mut self, index: usize, action: service::Action) -> Vec<service::Event> {
        self.calls.push(Call::Service(index, action));
        Vec::new()
    }

    fn read_role(&mut self) -> Result<(), &'static str> {
        self.calls.push(Call::ReadRole);
        Ok(())
    }

    fn read_fingerprint(&mut self, service: &'static str) -> Result<(), &'static str> {
        self.calls.push(Call::ReadFingerprint(service));
        self.fingerprint_unreadable.map_or(Ok(()), Err)
    }

    fn read_block(
        &mut self,
        service: &'static str,
        block: crate::provisioning::Provisions,
    ) -> Result<(), &'static str> {
        self.calls.push(Call::ReadBlock(service, block.dir));
        self.block_unreadable.map_or(Ok(()), Err)
    }

    fn sync_records(&mut self) -> Result<(), i32> {
        self.calls.push(Call::SyncRecords);
        Ok(())
    }

    fn clock(&mut self) -> Option<crate::clock_watch::Sample> {
        None
    }

    fn iteration_done(&mut self, took: Duration) {
        self.iterations.push(took);
    }
}

fn boot(os: &mut FakeOs) -> Machine {
    let (mut machine, first) = Machine::start(BootOutcome::Up, os.now());
    let now = os.now();
    execute_all(os, &mut machine, now, first);
    machine
}

fn run_script(os: &mut FakeOs, machine: &mut Machine) {
    let mut events = Vec::new();
    while !os.script.is_empty() {
        step(os, machine, &mut events);
    }
}

/// I2: the reap a SIGCHLD calls for runs before the loop waits again.
#[test]
fn i2_sigchld_is_reaped_in_the_same_iteration() {
    let mut os = FakeOs::new(vec![(0, vec![Event::Signal(SIGCHLD)]), (0, vec![])]);
    let mut machine = boot(&mut os);
    os.calls.clear();
    os.children = 3;
    run_script(&mut os, &mut machine);
    // Nothing to wake for but the hourly uptime record.
    let uptime = Call::Wait(Some(os.now + UPTIME_EVERY));
    assert_eq!(os.calls[0], uptime);
    assert_eq!(os.calls[1], Call::Reap);
    assert_eq!(os.calls[2], uptime);
}

#[test]
fn boot_reaps_before_the_first_wait() {
    let mut os = FakeOs::new(vec![]);
    boot(&mut os);
    assert_eq!(os.calls[0], Call::Reap);
    assert_eq!(os.calls[1], Call::Record(Record::new(MachineState::Up)));
}

#[test]
fn a_power_off_request_syncs_then_powers_off() {
    let mut os = FakeOs::new(vec![
        (0, vec![Event::Signal(SIGUSR2)]),
        (10, vec![Event::SyncDone]),
    ]);
    let mut machine = boot(&mut os);
    os.calls.clear();
    run_script(&mut os, &mut machine);
    let sync = os.calls.iter().position(|c| *c == Call::StartSync).unwrap();
    let reboot = os
        .calls
        .iter()
        .position(|c| *c == Call::Reboot(StopKind::PowerOff))
        .unwrap();
    assert!(sync < reboot);
    // The wait between them carried the sync bound.
    assert!(
        os.calls[sync..reboot].contains(&Call::Wait(Some(Duration::from_secs(1) + SYNC_BOUND)))
    );
}

/// I1: reboot(2) failing returns to the loop, which records it and retries.
#[test]
fn i1_a_failed_reboot_returns_to_the_loop_and_is_retried() {
    let mut os = FakeOs::new(vec![
        (0, vec![Event::Signal(SIGUSR2)]),
        (0, vec![Event::SyncDone]),
        (REBOOT_RETRY.as_millis() as u64, vec![]),
    ]);
    let mut machine = boot(&mut os);
    run_script(&mut os, &mut machine);
    let reboots = os
        .calls
        .iter()
        .filter(|c| **c == Call::Reboot(StopKind::PowerOff))
        .count();
    assert_eq!(reboots, 2);
    assert!(os.calls.iter().any(|c| matches!(
        c,
        Call::Record(r) if r.step == Some("reboot") && r.error == Some(1)
    )));
}

/// A flood of signals cannot hold off the sync bound: deadlines are checked
/// on every wakeup.
#[test]
fn deadlines_are_checked_on_every_wakeup() {
    let mut script = vec![(0, vec![Event::Signal(SIGUSR2)])];
    for _ in 0..31 {
        script.push((1000, vec![Event::Signal(1)]));
    }
    let mut os = FakeOs::new(script);
    let mut machine = boot(&mut os);
    run_script(&mut os, &mut machine);
    assert!(os.calls.contains(&Call::Reboot(StopKind::PowerOff)));
}

/// With no thread for the sync, the loop does not run it itself, unbounded;
/// it records why and goes down at once.
#[test]
fn no_sync_thread_means_no_unbounded_sync() {
    let mut os = FakeOs::new(vec![(0, vec![Event::Signal(SIGUSR2)])]);
    os.sync_errno = Some(11);
    let mut machine = boot(&mut os);
    run_script(&mut os, &mut machine);
    let sync = os.calls.iter().position(|c| *c == Call::StartSync).unwrap();
    assert!(matches!(
        &os.calls[sync + 1],
        Call::Record(r) if r.step == Some("sync") && r.result == Some("not run") && r.error == Some(11)
    ));
    assert!(os.calls[sync..].contains(&Call::Reboot(StopKind::PowerOff)));
    // No wait came between the request and the reboot.
    assert!(!os.calls[sync..].iter().any(|c| matches!(c, Call::Wait(_))));
}

/// Final step 1 comes before the shutdown record and the sync, and a group
/// it could not kill is recorded in its place, ahead of both.
#[test]
fn the_groups_are_killed_before_the_shutdown_record_and_the_sync() {
    let mut os = FakeOs::new(vec![(0, vec![Event::Signal(SIGUSR2)])]);
    os.kill_failures = vec![("felixd", 16)];
    let mut machine = boot(&mut os);
    os.calls.clear();
    run_script(&mut os, &mut machine);
    let kill = os
        .calls
        .iter()
        .position(|c| *c == Call::KillGroups)
        .unwrap();
    assert!(matches!(
        &os.calls[kill + 1],
        Call::Record(r) if r.service == Some("felixd")
            && r.step == Some("group kill")
            && r.error == Some(16)
    ));
    assert!(matches!(
        &os.calls[kill + 2],
        Call::Record(r) if r.step == Some("shutdown")
    ));
    assert_eq!(os.calls[kill + 3], Call::StartSync);
}

/// I14: each iteration reports how long its work took, from the wakeup to
/// its last action, and the wait is not part of it.
#[test]
fn each_iteration_reports_its_own_length() {
    let mut os = FakeOs::new(vec![(5000, vec![]), (5000, vec![Event::Signal(SIGUSR2)])]);
    let mut machine = boot(&mut os);
    os.calls.clear();
    os.record_cost = Duration::from_millis(3);
    run_script(&mut os, &mut machine);
    let records: Vec<_> = os
        .calls
        .iter()
        .filter(|c| matches!(c, Call::Record(_)))
        .collect();
    assert_eq!(os.iterations.len(), 2);
    assert_eq!(os.iterations[0], Duration::ZERO);
    // The stop's records, at 3 ms each, and none of the 5 s wait.
    assert!(!records.is_empty());
    assert_eq!(
        os.iterations[1],
        Duration::from_millis(3) * u32::try_from(records.len()).unwrap()
    );
}

/// A fingerprint read that cannot be handed to the worker is recorded at
/// once, in its place, for the operator who waits for the line.
#[test]
fn a_fingerprint_that_cannot_be_read_is_recorded() {
    let mut os = FakeOs::new(Vec::new());
    let mut machine = boot(&mut os);
    os.fingerprint_unreadable = Some("no thread to read the fingerprint");
    let now = os.now();
    execute_all(
        &mut os,
        &mut machine,
        now,
        vec![Action::ReadFingerprint("join")],
    );
    let read = os
        .calls
        .iter()
        .position(|c| *c == Call::ReadFingerprint("join"))
        .unwrap();
    assert!(matches!(
        &os.calls[read + 1],
        Call::Record(r) if r.service == Some("join")
            && r.step == Some("approval")
            && r.result == Some("no thread to read the fingerprint")
            && r.fingerprint.is_none()
    ));
}

/// The same for the provisioning block: a read that cannot be handed over
/// is recorded in its place, and shows no line.
#[test]
fn a_block_that_cannot_be_read_is_recorded() {
    let mut os = FakeOs::new(Vec::new());
    let mut machine = boot(&mut os);
    os.block_unreadable = Some("no thread to read the block");
    let now = os.now();
    execute_all(
        &mut os,
        &mut machine,
        now,
        vec![Action::ReadBlock {
            service: "issuer-provision",
            block: crate::provisioning::Provisions {
                dir: "issuer",
                header: b"nl-issuer provisioning block v1",
            },
        }],
    );
    let read = os
        .calls
        .iter()
        .position(|c| *c == Call::ReadBlock("issuer-provision", "issuer"))
        .unwrap();
    assert!(matches!(
        &os.calls[read + 1],
        Call::Record(r) if r.service == Some("issuer-provision")
            && r.step == Some("provisioning")
            && r.result == Some("no thread to read the block")
            && r.block.is_none()
    ));
}
