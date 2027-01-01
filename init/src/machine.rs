//! The decision logic: a pure state machine over events that returns actions
//! (init.md, "Implementation constraints"). Nothing here makes a system call,
//! so the invariants it carries are tested without a kernel.
//!
//! The services are `Phases`: started once the machine is up, stopped from
//! the highest phase down at a stop request, after which the final steps of
//! "Ordered shutdown" run: kill every service group, sync, bounded, then
//! `reboot(2)`. A machine with no services, as in an emergency, goes
//! straight to the final steps at a stop.

use std::time::Duration;

use crate::approval::{self, Fingerprint};
use crate::clock_watch;
use crate::config;
use crate::phases::{self, Phases};
use crate::provisioning;
use crate::ptp;
use crate::record::ledger::{self, Ledger, Verdict};
use crate::record::{MachineState, Record};
use crate::service::{self, End, Exit, Report, Why};
use crate::signals::{self, Meaning};

/// Final steps 2 to 5 of the ordered shutdown, together.
pub(crate) const SYNC_BOUND: Duration = Duration::from_secs(30);
/// How often an emergency repeats its reason on the console.
pub(crate) const EMERGENCY_REPEAT: Duration = Duration::from_secs(30);
/// How long after a failed `reboot(2)` it is tried again. PID 1 cannot exit
/// (I1), so retrying is the only way forward.
pub(crate) const REBOOT_RETRY: Duration = Duration::from_secs(30);
/// How often PID 1 records its uptime, so the next boots can sum it after
/// a power cut at most this much short (I23).
pub(crate) const UPTIME_EVERY: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopKind {
    Reboot,
    PowerOff,
}

impl StopKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            StopKind::Reboot => "reboot",
            StopKind::PowerOff => "poweroff",
        }
    }
}

/// A boot step that failed, with its errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) step: &'static str,
    pub(crate) errno: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BootOutcome {
    Up,
    /// The data partition could not be mounted. The machine is up and
    /// `degraded` from the start, with the reason in its first record.
    Degraded(Failure),
    /// A fixed early mount or the `/proc/sys` lockdown failed. The machine
    /// stays up doing nothing else, repeats the reason, and still reaps and
    /// handles stop requests.
    Emergency(Failure),
    /// The loop cannot hear stop requests, so it reports and powers off.
    PowerOff(Failure),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// A signal read from the signalfd.
    Signal(u32),
    /// A `KEY_POWER` press on a watched input device.
    PowerButton,
    /// A watched input device failed with this errno and is no longer read.
    PowerButtonLost(i32),
    /// A stop request read from the request FIFO.
    Request(StopKind),
    /// The request FIFO failed with this errno and is no longer read.
    RequestLost(i32),
    /// A wakeup's bytes on the restart FIFO of this family, the service
    /// that `restart_fifo` names it after: one restart request.
    Restart(&'static str),
    /// That family's restart FIFO failed with this errno and is no longer
    /// read.
    RestartLost { family: &'static str, errno: i32 },
    /// The number of children the last reap collected.
    Reaped(u64),
    /// A service's group could not be killed in the first final step:
    /// writing its `cgroup.kill` failed with this errno.
    GroupKillFailed { service: &'static str, errno: i32 },
    /// `syncfs` on `$DATA` failed with this errno; `SyncDone` follows, as
    /// `sync()` still ran.
    SyncfsFailed(i32),
    /// The worker finished the shutdown sync.
    SyncDone,
    /// No thread could run the sync; this errno says why.
    SyncFailed(i32),
    /// `reboot(2)` returned this errno.
    RebootFailed(i32),
    /// An event for the service at this index of the boot's services.
    Service(usize, service::Event),
    /// The worker read `$DATA/join/role` after the join exited 0: the role,
    /// or why there is none.
    Role(Result<config::Role, &'static str>),
    /// The worker read `$DATA/join/env` with the role: whether its values
    /// can be used. It comes before `Role`.
    Env(Result<(), &'static str>),
    /// The worker read `$DATA/join/fingerprint` after the join, `service`,
    /// exited 75: the fingerprint, none, or why it cannot be shown.
    Fingerprint {
        service: &'static str,
        read: Result<Option<Fingerprint>, &'static str>,
    },
    /// The worker read the provisioning block after the `config_partition`
    /// service, `service`, exited 75: one of its lines, in order, or why
    /// it cannot be shown. No file sends nothing.
    Block {
        service: &'static str,
        read: Result<provisioning::Line, &'static str>,
    },
    /// The worker read the earlier boots' records: what they show of
    /// launcher-loss reboots (I23).
    Ledger(Ledger),
    /// The worker synced the records file after a launcher-loss record, or
    /// could not, with this errno.
    RecordsSynced(Result<(), i32>),
    /// The kernel cancelled the clock timer: the wall clock was set. The
    /// clocks read just after (T69).
    ClockSet(clock_watch::Sample),
    /// A reading of the clocks with no step: the first, one on a wakeup
    /// before the first sync, or the hourly one `SampleClock` asked for.
    ClockRead {
        sample: clock_watch::Sample,
        hourly: bool,
    },
    /// The loop woke up; deadlines are checked against the time.
    Tick,
}

// Most actions are records, which go out by value: boxing them would
// allocate on the loop for every state change.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// `waitid` until no exited child is left.
    Reap,
    Record(Record),
    /// Write `1` to every service group's `cgroup.kill`, launchers and
    /// orphans included. A group that could not be killed comes back as
    /// `GroupKillFailed`, whose record goes ahead of what follows.
    KillGroups,
    /// Hand the sync to the worker thread, which reports `SyncDone`.
    StartSync,
    Reboot(StopKind),
    /// An action for the service at this index of the boot's services:
    /// a message to its launcher, a signal or a `cgroup.kill` write. Its
    /// state changes come as records.
    Service(usize, service::Action),
    /// Hand the read of `$DATA/join/role` to the worker thread, which
    /// reports `Event::Role`.
    ReadRole,
    /// Hand the read of `$DATA/join/fingerprint` to the worker thread, for
    /// the join, this service, which reports `Event::Fingerprint`.
    ReadFingerprint(&'static str),
    /// Hand the read of `$DATA/<dir>/block` to the worker thread, for a
    /// `config_partition` service, which reports `Event::Block`; the block
    /// is shown only under that service's header.
    ReadBlock {
        service: &'static str,
        block: provisioning::Provisions,
    },
    /// Hand every record so far to the worker, then `fsync` the records
    /// file and its directory; the worker reports `RecordsSynced`.
    SyncRecords,
    /// Read the clocks, for the hourly slew check, and report
    /// `ClockRead` with `hourly`.
    SampleClock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Up,
    Emergency {
        failure: Failure,
        repeat_at: Duration,
    },
    /// The services are stopping, from the highest phase down.
    Stopping {
        kind: StopKind,
    },
    Syncing {
        kind: StopKind,
        deadline: Duration,
    },
    Rebooting {
        kind: StopKind,
        retry_at: Option<Duration>,
    },
}

#[derive(Debug)]
pub(crate) struct Machine {
    phase: Phase,
    orphans_reaped: u64,
    services: Phases,
    /// A service failed for good or lost its launcher; the rest run on.
    degraded: bool,
    /// A service was killed or left `stuck` during the stop, so the
    /// shutdown record reads `forced`.
    forced: bool,
    /// What the earlier boots' records show, once the worker has read them.
    ledger: Option<Ledger>,
    /// Launcher-loss reboots this boot recorded.
    losses: usize,
    /// A launcher-loss reboot waiting for its record's `fsync`: the
    /// service whose launcher was lost.
    loss_pending: Option<&'static str>,
    /// When the next uptime record is due.
    uptime_at: Duration,
    /// What PID 1 has seen of the wall clock (T69).
    clock: clock_watch::Watch,
    /// A service holding a certificate has started this boot.
    holder_started: bool,
}

impl Machine {
    /// The machine after the boot steps with no services, and its first
    /// actions.
    #[cfg(test)]
    pub(crate) fn start(outcome: BootOutcome, now: Duration) -> (Machine, Vec<Action>) {
        Machine::with_services(outcome, Phases::new(Vec::new(), 0), now)
    }

    /// As `start`, with this boot's services, which start once it is up.
    pub(crate) fn with_services(
        outcome: BootOutcome,
        services: Phases,
        now: Duration,
    ) -> (Machine, Vec<Action>) {
        let mut machine = Machine {
            phase: Phase::Up,
            orphans_reaped: 0,
            services,
            degraded: false,
            forced: false,
            ledger: None,
            losses: 0,
            loss_pending: None,
            uptime_at: now.saturating_add(UPTIME_EVERY),
            clock: clock_watch::Watch::default(),
            holder_started: false,
        };
        // A child that exited before the signal mask was set raised a SIGCHLD
        // the kernel dropped, so reap once before waiting for any (I2).
        let mut actions = vec![Action::Reap];
        match outcome {
            BootOutcome::Up => {
                actions.push(Action::Record(Record::new(MachineState::Up)));
                let started = machine.services.start(now);
                machine.services_did(started, now, &mut actions);
            }
            BootOutcome::Degraded(failure) => {
                machine.degraded = true;
                actions.push(Action::Record(Record {
                    step: Some(failure.step),
                    error: Some(failure.errno),
                    ..Record::new(MachineState::Degraded)
                }));
                // Without the data partition the boot gave only the time
                // and network services (init.md, "Failure modes").
                let started = machine.services.start(now);
                machine.services_did(started, now, &mut actions);
            }
            BootOutcome::Emergency(failure) => {
                actions.push(Action::Record(emergency_record(failure)));
                machine.phase = Phase::Emergency {
                    failure,
                    repeat_at: now.saturating_add(EMERGENCY_REPEAT),
                };
            }
            BootOutcome::PowerOff(failure) => {
                actions.push(Action::Record(emergency_record(failure)));
                machine.begin_stop(StopKind::PowerOff, Origin::Boot, now, &mut actions);
            }
        }
        (machine, actions)
    }

    /// Sets bare-metal first-boot NTS bounds on PID 1's clock watch (#270).
    pub(crate) fn set_clock_bounds(&mut self, build_time: Duration, max_forward: Duration) {
        self.clock = clock_watch::Watch::with_bounds(build_time, max_forward);
    }

    pub(crate) fn handle(&mut self, now: Duration, event: Event) -> Vec<Action> {
        let mut actions = Vec::new();
        match event {
            Event::Signal(signo) => self.on_signal(signo, now, &mut actions),
            // The platform's power button: an ordered shutdown, then power
            // off, exactly as SIGUSR2 (init.md, "Signals and stop requests").
            Event::PowerButton => {
                self.on_stop(StopKind::PowerOff, Origin::PowerButton, now, &mut actions)
            }
            // The request FIFO: as a signal or the button (init.md,
            // "Signals and requests").
            Event::Request(kind) => self.on_stop(kind, Origin::Request, now, &mut actions),
            Event::RequestLost(errno) => actions.push(Action::Record(Record {
                step: Some(REQUEST_STEP),
                result: Some("lost"),
                error: Some(errno),
                ..Record::new(self.state())
            })),
            // A restart FIFO: only the services hear it, and only while
            // they can (renew.md, "The service's restart").
            Event::Restart(family) => {
                if let Phase::Up | Phase::Stopping { .. } = self.phase {
                    let done = self.services.handle(now, phases::Event::Restart(family));
                    self.services_did(done, now, &mut actions);
                }
            }
            Event::RestartLost { family, errno } => actions.push(Action::Record(Record {
                service: Some(family),
                step: Some(RESTART_STEP),
                result: Some("lost"),
                error: Some(errno),
                ..Record::new(self.state())
            })),
            Event::PowerButtonLost(errno) => actions.push(Action::Record(Record {
                step: Some("power button"),
                result: Some("device lost"),
                error: Some(errno),
                ..Record::new(self.state())
            })),
            Event::Reaped(n) => self.orphans_reaped = self.orphans_reaped.saturating_add(n),
            Event::SyncDone => {
                // A sync that finishes after its bound passed changes nothing.
                if let Phase::Syncing { kind, .. } = self.phase {
                    actions.push(Action::Record(Record {
                        step: Some("sync"),
                        result: Some("done"),
                        ..Record::new(MachineState::Stopping)
                    }));
                    self.reboot(kind, &mut actions);
                }
            }
            Event::GroupKillFailed { service, errno } => {
                // Only the kill this machine asked for, which runs once the
                // final steps have begun.
                if let Phase::Syncing { .. } = self.phase {
                    actions.push(Action::Record(Record {
                        service: Some(service),
                        step: Some(GROUP_KILL_STEP),
                        error: Some(errno),
                        ..Record::new(MachineState::Stopping)
                    }));
                }
            }
            Event::SyncfsFailed(errno) => {
                // Only the sync this machine asked for is reported. Without
                // `syncfs` the `sync` `done` line is not written, so the next
                // boot reads this one as `forced`.
                if let Phase::Syncing { .. } = self.phase {
                    actions.push(Action::Record(Record {
                        step: Some("syncfs"),
                        error: Some(errno),
                        ..Record::new(MachineState::Stopping)
                    }));
                }
            }
            Event::SyncFailed(errno) => {
                // Running sync() on the loop's thread would hold the loop
                // without a bound, so the machine goes down without it, as
                // after a passed bound, and says so first.
                if let Phase::Syncing { kind, .. } = self.phase {
                    actions.push(Action::Record(Record {
                        step: Some("sync"),
                        result: Some("not run"),
                        error: Some(errno),
                        ..Record::new(MachineState::Stopping)
                    }));
                    self.reboot(kind, &mut actions);
                }
            }
            Event::RebootFailed(errno) => {
                if let Phase::Rebooting { kind, .. } = self.phase {
                    actions.push(Action::Record(Record {
                        step: Some("reboot"),
                        error: Some(errno),
                        ..Record::new(MachineState::Stopping)
                    }));
                    self.phase = Phase::Rebooting {
                        kind,
                        retry_at: Some(now.saturating_add(REBOOT_RETRY)),
                    };
                }
            }
            Event::Service(index, event) => {
                if let Phase::Up | Phase::Stopping { .. } = self.phase {
                    let done = self
                        .services
                        .handle(now, phases::Event::Service(index, event));
                    self.services_did(done, now, &mut actions);
                }
            }
            Event::Role(role) => {
                if let Phase::Up | Phase::Stopping { .. } = self.phase {
                    let done = self.services.handle(now, phases::Event::Role(role));
                    self.services_did(done, now, &mut actions);
                }
            }
            Event::Env(env) => {
                if let Phase::Up | Phase::Stopping { .. } = self.phase {
                    let done = self.services.handle(now, phases::Event::Env(env));
                    self.services_did(done, now, &mut actions);
                }
            }
            Event::Fingerprint { service, read } => {
                // Shown however the machine stands: it is for the operator
                // at the console, and changes nothing here.
                let record = Record {
                    service: Some(service),
                    step: Some("approval"),
                    ..Record::new(self.state())
                };
                match read {
                    Ok(None) => {}
                    Ok(Some(fingerprint)) => actions.push(Action::Record(Record {
                        fingerprint: Some(fingerprint),
                        ..record
                    })),
                    Err(why) => actions.push(Action::Record(Record {
                        result: Some(why),
                        ..record
                    })),
                }
            }
            Event::Block { service, read } => {
                // As the fingerprint: for the ceremony at the console, and
                // changes nothing here.
                let record = Record {
                    service: Some(service),
                    step: Some("provisioning"),
                    ..Record::new(self.state())
                };
                actions.push(Action::Record(match read {
                    Ok(line) => Record {
                        block: Some(line),
                        ..record
                    },
                    Err(why) => Record {
                        result: Some(why),
                        ..record
                    },
                }));
            }
            Event::Ledger(ledger) => self.ledger = Some(ledger),
            Event::ClockSet(sample) => {
                let breach = self.clock.stepped(sample, self.holder_started);
                self.on_clock(breach, now, &mut actions);
            }
            Event::ClockRead { sample, hourly } => {
                let breach = self.clock.read(sample, hourly, self.holder_started);
                self.on_clock(breach, now, &mut actions);
            }
            Event::RecordsSynced(synced) => self.on_records_synced(synced, now, &mut actions),
            Event::Tick => self.on_tick(now, &mut actions),
        }
        actions
    }

    /// When the loop must wake up even if nothing happens.
    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        match self.phase {
            Phase::Up | Phase::Stopping { .. } => Some(
                self.services
                    .next_deadline()
                    .map_or(self.uptime_at, |d| d.min(self.uptime_at)),
            ),
            Phase::Emergency { repeat_at, .. } => Some(repeat_at.min(self.uptime_at)),
            Phase::Syncing { deadline, .. } => Some(deadline),
            Phase::Rebooting { retry_at, .. } => retry_at,
        }
    }

    pub(crate) fn state(&self) -> MachineState {
        match self.phase {
            Phase::Up if self.degraded => MachineState::Degraded,
            Phase::Up => MachineState::Up,
            Phase::Emergency { .. } => MachineState::Emergency,
            Phase::Stopping { .. } | Phase::Syncing { .. } | Phase::Rebooting { .. } => {
                MachineState::Stopping
            }
        }
    }

    fn on_signal(&mut self, signo: u32, now: Duration, actions: &mut Vec<Action>) {
        match signals::meaning(signo) {
            Meaning::Reap => actions.push(Action::Reap),
            Meaning::Ignore => actions.push(Action::Record(Record {
                signal: Some(signo),
                action: Some("ignored"),
                ..Record::new(self.state())
            })),
            Meaning::Stop(requested) => {
                self.on_stop(requested, Origin::Signal(signo), now, actions);
            }
        }
    }

    fn on_stop(
        &mut self,
        requested: StopKind,
        origin: Origin,
        now: Duration,
        actions: &mut Vec<Action>,
    ) {
        match &mut self.phase {
            Phase::Up | Phase::Emergency { .. } => {
                self.begin_stop(requested, origin, now, actions);
            }
            Phase::Stopping { kind }
            | Phase::Syncing { kind, .. }
            | Phase::Rebooting { kind, .. } => {
                // A request during shutdown can only turn a reboot into a
                // power-off, the more conservative of the two.
                if requested == StopKind::PowerOff {
                    *kind = StopKind::PowerOff;
                }
                actions.push(Action::Record(Record {
                    action: Some(kind.as_str()),
                    ..origin.record(MachineState::Stopping)
                }));
            }
        }
    }

    fn on_tick(&mut self, now: Duration, actions: &mut Vec<Action>) {
        // Every phase that can run for hours, so a later boot can sum this
        // one's uptime from its last record (I23).
        if matches!(
            self.phase,
            Phase::Up | Phase::Emergency { .. } | Phase::Stopping { .. }
        ) && now >= self.uptime_at
        {
            actions.push(Action::Record(Record {
                step: Some(crate::record::ledger::UPTIME),
                ..Record::new(self.state())
            }));
            actions.push(Action::SampleClock);
            self.uptime_at = now.saturating_add(UPTIME_EVERY);
        }
        match self.phase {
            Phase::Up | Phase::Stopping { .. } => {
                let done = self.services.handle(now, phases::Event::Tick);
                self.services_did(done, now, actions);
            }
            Phase::Emergency { failure, repeat_at } if now >= repeat_at => {
                actions.push(Action::Record(emergency_record(failure)));
                self.phase = Phase::Emergency {
                    failure,
                    repeat_at: now.saturating_add(EMERGENCY_REPEAT),
                };
            }
            Phase::Syncing { kind, deadline } if now >= deadline => {
                // A disk that hangs must not keep the machine half shut down;
                // the bound is recorded before reboot(2) (I10).
                actions.push(Action::Record(Record {
                    step: Some("sync"),
                    result: Some("bound passed"),
                    ..Record::new(MachineState::Stopping)
                }));
                self.reboot(kind, actions);
            }
            Phase::Rebooting {
                kind,
                retry_at: Some(retry_at),
            } if now >= retry_at => self.reboot(kind, actions),
            _ => {}
        }
    }

    fn begin_stop(
        &mut self,
        kind: StopKind,
        origin: Origin,
        now: Duration,
        actions: &mut Vec<Action>,
    ) {
        actions.push(Action::Record(Record {
            action: Some(kind.as_str()),
            ..origin.record(MachineState::Stopping)
        }));
        self.phase = Phase::Stopping { kind };
        let done = self.services.handle(now, phases::Event::Stop);
        self.services_did(done, now, actions);
    }

    /// Carry out what the services asked for. A service that failed for
    /// good makes the machine `degraded`; every service down after a stop
    /// starts the final steps.
    fn services_did(
        &mut self,
        done: Vec<phases::Action>,
        now: Duration,
        actions: &mut Vec<Action>,
    ) {
        for action in done {
            match action {
                phases::Action::Service(index, service::Action::Report(report)) => {
                    let name = self.services.name(index);
                    actions.push(Action::Record(service_record(self.state(), name, report)));
                    // A core join waiting for an operator exits 75 after
                    // writing its fingerprint for the console.
                    if matches!(self.phase, Phase::Up)
                        && report == Report::Exited(End::Exit(Exit::Code(approval::JOIN_RETRY)))
                        && self.services.is_join(index)
                    {
                        actions.push(Action::ReadFingerprint(name));
                    }
                    // An issuer waiting for its ceremony exits 75 after
                    // writing its provisioning block for the console.
                    if matches!(self.phase, Phase::Up)
                        && report == Report::Exited(End::Exit(Exit::Code(provisioning::RETRY)))
                        && let Some(block) = self.services.provisions(index)
                    {
                        actions.push(Action::ReadBlock {
                            service: name,
                            block,
                        });
                    }
                    if matches!(self.phase, Phase::Stopping { .. })
                        && matches!(report, Report::KilledAtDeadline | Report::Stuck)
                    {
                        self.forced = true;
                    }
                    if matches!(report, Report::Failed(_) | Report::LauncherLost) {
                        self.degrade(actions);
                    }
                    // A pool's children do not outlive their service (0017):
                    // stopped, failed for good, or without its launcher,
                    // which holds the slots' sockets.
                    if matches!(
                        report,
                        Report::Stopped | Report::Failed(_) | Report::LauncherLost
                    ) && self.services.has_children(index)
                    {
                        actions.push(Action::Service(index, service::Action::KillChildren));
                    }
                    if report == Report::Starting && self.services.holds_certificate(index) {
                        self.holder_started = true;
                    }
                    if report == Report::Failed(Why::LauncherLost)
                        && self.services.reboots_on_loss(index)
                    {
                        self.launcher_loss(name, now, actions);
                    }
                }
                phases::Action::NoRole(why) => {
                    actions.push(Action::Record(Record {
                        step: Some("role"),
                        result: Some(why),
                        ..Record::new(self.state())
                    }));
                    self.degrade(actions);
                }
                phases::Action::NoEnv(why) => {
                    actions.push(Action::Record(Record {
                        step: Some("join env"),
                        result: Some(why),
                        ..Record::new(self.state())
                    }));
                    self.degrade(actions);
                }
                phases::Action::NoRestartTarget(family) => {
                    actions.push(Action::Record(Record {
                        service: Some(family),
                        step: Some(RESTART_STEP),
                        result: Some("ignored, no such service here"),
                        ..Record::new(self.state())
                    }));
                }
                phases::Action::ReadRole => actions.push(Action::ReadRole),
                phases::Action::Service(index, action) => {
                    actions.push(Action::Service(index, action));
                }
                phases::Action::AllDown => self.final_steps(now, actions),
            }
        }
    }

    /// A service that reboots on a lost launcher needs a start it cannot
    /// have (init.md, "A launcher that dies cannot be replaced"; I23).
    /// Within the limit, the reboot's record goes out and is synced first;
    /// otherwise the service stays `failed` and the record says why.
    /// Whether the reboot was refused, at the limit or with the count
    /// unknown.
    fn launcher_loss(
        &mut self,
        name: &'static str,
        now: Duration,
        actions: &mut Vec<Action>,
    ) -> bool {
        // A stop already under way, or a reboot already on its way.
        if self.phase != Phase::Up || self.loss_pending.is_some() {
            return false;
        }
        let verdict = self
            .ledger
            .map_or(Verdict::CountUnknown, |l| l.verdict(now, self.losses));
        match verdict.reason() {
            Some(reason) => {
                actions.push(Action::Record(Record {
                    service: Some(name),
                    step: Some(ledger::STEP),
                    result: Some(reason),
                    ..Record::new(self.state())
                }));
                true
            }
            None => {
                // The record the next boots count. It counts this boot too,
                // even if its sync fails: refusing is the safe error.
                actions.push(Action::Record(Record {
                    service: Some(name),
                    action: Some(StopKind::Reboot.as_str()),
                    step: Some(ledger::STEP),
                    ..Record::new(self.state())
                }));
                self.losses = self.losses.saturating_add(1);
                self.loss_pending = Some(name);
                actions.push(Action::SyncRecords);
                false
            }
        }
    }

    /// A clock change outside the policy (T69): recorded, then handled as
    /// a lost launcher of the time service, a reboot within the limit. At
    /// the limit the time service is retired for the rest of the boot, so
    /// the clock only drifts, and the machine is `degraded`.
    fn on_clock(
        &mut self,
        breach: Option<clock_watch::Breach>,
        now: Duration,
        actions: &mut Vec<Action>,
    ) {
        let Some(breach) = breach else {
            return;
        };
        actions.push(Action::Record(Record {
            step: Some(clock_watch::STEP),
            result: Some(breach.result()),
            clock_ms: Some(breach.ms()),
            ..Record::new(self.state())
        }));
        // Either service that may keep this machine's clock; one runs a boot.
        let running = [clock_watch::TIME_SERVICE, ptp::HOST_SERVICE]
            .into_iter()
            .find_map(|name| self.services.index_of(name).map(|index| (name, index)));
        let name = running.map_or(clock_watch::TIME_SERVICE, |(name, _)| name);
        if self.launcher_loss(name, now, actions)
            && let Some((_, index)) = running
        {
            let done = self
                .services
                .handle(now, phases::Event::Service(index, service::Event::Retire));
            self.services_did(done, now, actions);
            self.degrade(actions);
        }
    }

    /// The launcher-loss record is on the disk, or could not be put there.
    fn on_records_synced(
        &mut self,
        synced: Result<(), i32>,
        now: Duration,
        actions: &mut Vec<Action>,
    ) {
        let Some(name) = self.loss_pending.take() else {
            return;
        };
        // A stop that began meanwhile goes on as it was asked.
        if self.phase != Phase::Up {
            return;
        }
        match synced {
            Ok(()) => self.begin_stop(StopKind::Reboot, Origin::LauncherLoss(name), now, actions),
            // No reboot the next boots could not count.
            Err(errno) => actions.push(Action::Record(Record {
                service: Some(name),
                step: Some(ledger::STEP),
                result: Some("record not written"),
                error: Some(errno),
                ..Record::new(self.state())
            })),
        }
    }

    /// Some service will not run this boot; the rest run on.
    fn degrade(&mut self, actions: &mut Vec<Action>) {
        if !self.degraded && self.phase == Phase::Up {
            self.degraded = true;
            actions.push(Action::Record(Record::new(MachineState::Degraded)));
        }
    }

    fn final_steps(&mut self, now: Duration, actions: &mut Vec<Action>) {
        let Phase::Stopping { kind } = self.phase else {
            return;
        };
        // Final step 1: every service group, launchers included, and with
        // them every orphan a service left, since cgroup membership survives
        // reparenting. The services have all stopped, so a launcher that
        // exits now is not heard: its service stays `stopped`, never
        // `launcher lost` (init.md, "Ordered shutdown").
        actions.push(Action::KillGroups);
        // The shutdown record goes to the records file ahead of the sync,
        // which covers it; the worker appends the `sync` `done` line after
        // the sync and syncs that too (init.md, "Ordered shutdown").
        actions.push(Action::Record(Record {
            step: Some("shutdown"),
            result: Some(if self.forced { "forced" } else { "clean" }),
            ..Record::new(MachineState::Stopping)
        }));
        // The worker runs `syncfs` on `$DATA`, the fd from boot step 4,
        // then `sync()` (init.md, "Ordered shutdown", steps 3 to 5).
        actions.push(Action::StartSync);
        self.phase = Phase::Syncing {
            kind,
            deadline: now.saturating_add(SYNC_BOUND),
        };
    }

    fn reboot(&mut self, kind: StopKind, actions: &mut Vec<Action>) {
        // The final record goes out before reboot(2), which does not return.
        actions.push(Action::Record(Record {
            step: Some("reboot"),
            action: Some(kind.as_str()),
            orphans_reaped: Some(self.orphans_reaped),
            ..Record::new(MachineState::Stopping)
        }));
        actions.push(Action::Reboot(kind));
        self.phase = Phase::Rebooting {
            kind,
            retry_at: None,
        };
    }
}

/// What asked for a stop, as the stop's record names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Signal(u32),
    /// Recorded as the step `power button`.
    PowerButton,
    /// Recorded as the step `request fifo`.
    Request,
    /// Boot could not set up the loop, so the init stops on its own.
    Boot,
    /// The service's launcher was lost and the service needs a start
    /// (I23). Recorded as the step `launcher lost`, apart from the
    /// counted `launcher-loss-reboot` record before it.
    LauncherLoss(&'static str),
}

/// The step of a group that final step 1 could not kill.
pub(crate) const GROUP_KILL_STEP: &str = "group kill";

/// The step a request FIFO record names.
pub(crate) const REQUEST_STEP: &str = "request fifo";

/// The step a restart FIFO's records name.
pub(crate) const RESTART_STEP: &str = "restart fifo";

impl Origin {
    fn record(self, machine: MachineState) -> Record {
        match self {
            Origin::Signal(signo) => Record {
                signal: Some(signo),
                ..Record::new(machine)
            },
            Origin::PowerButton => Record {
                step: Some("power button"),
                ..Record::new(machine)
            },
            Origin::Request => Record {
                step: Some(REQUEST_STEP),
                ..Record::new(machine)
            },
            Origin::Boot => Record::new(machine),
            Origin::LauncherLoss(name) => Record {
                service: Some(name),
                step: Some("launcher lost"),
                ..Record::new(machine)
            },
        }
    }
}

/// A service's state change as its record (init.md, "State reports").
pub(crate) fn service_record(machine: MachineState, name: &'static str, report: Report) -> Record {
    let record = Record {
        service: Some(name),
        state: report.state(),
        ..Record::new(machine)
    };
    match report {
        Report::Exited(End::Exit(Exit::Code(code))) => Record {
            code: Some(code),
            ..record
        },
        Report::Exited(End::Exit(Exit::Signal(signo))) => Record {
            signal: u32::try_from(signo).ok(),
            ..record
        },
        Report::Exited(End::Setup { step, errno }) | Report::Failed(Why::Setup { step, errno }) => {
            Record {
                step: Some(step.as_str()),
                error: Some(errno),
                ..record
            }
        }
        Report::Exited(End::Vanished) => Record {
            result: Some("exited before ready"),
            ..record
        },
        Report::Exited(End::StartBound) => Record {
            result: Some("start bound passed"),
            ..record
        },
        Report::Exited(End::RunTimeout) => Record {
            result: Some("run timeout passed"),
            ..record
        },
        Report::Backoff(delay) => Record {
            delay: Some(delay),
            ..record
        },
        Report::Failed(Why::LauncherLost) | Report::LauncherLost => Record {
            result: Some("launcher lost"),
            ..record
        },
        Report::Failed(Why::Retired) => Record {
            result: Some("retired"),
            ..record
        },
        Report::Restarting => Record {
            step: Some(RESTART_STEP),
            ..record
        },
        Report::RestartDeferred => Record {
            step: Some(RESTART_STEP),
            result: Some("deferred until it has run 60 s"),
            ..record
        },
        Report::RestartIgnored => Record {
            step: Some(RESTART_STEP),
            result: Some("ignored, not running"),
            ..record
        },
        Report::Starting
        | Report::Running
        | Report::CrashLooping
        | Report::Stuck
        | Report::Stopping
        | Report::KilledAtDeadline
        | Report::Stopped => record,
    }
}

pub(crate) fn emergency_record(failure: Failure) -> Record {
    Record {
        step: Some(failure.step),
        // 0 for a failure that has no errno, such as phase 0's exit code.
        error: (failure.errno != 0).then_some(failure.errno),
        ..Record::new(MachineState::Emergency)
    }
}

#[cfg(test)]
mod tests;
