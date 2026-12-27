//! One service's life under the init (init.md, "Starting a service",
//! "Restart with backoff", "Ordered shutdown"): a pure state machine over
//! events that returns actions, like `machine`. Nothing here makes a system
//! call, so I4, I5, I7 and I9 are tested without a kernel.
//!
//! `phases::Phases` holds one per service, and the machine passes the
//! actions to the host, which turns them into messages to the service's
//! launcher, signals and `cgroup.kill` writes (`host/services.rs`).

use std::time::Duration;

use crate::config::Kind;

/// The first restart's delay, doubled for each consecutive restart after it.
pub(crate) const BACKOFF_FIRST: Duration = Duration::from_secs(1);
/// No restart waits longer than this, before jitter.
pub(crate) const BACKOFF_CAP: Duration = Duration::from_secs(30);
/// The restart count resets after this much continuous running: twice the
/// cap, so a service that dies at the cap never looks healthy.
pub(crate) const HEALTHY_AFTER: Duration = Duration::from_secs(60);
/// From this many consecutive restarts the service is `crash-looping`.
pub(crate) const CRASH_LOOP_AFTER: u32 = 5;
/// A start that brings neither `ready` nor `setup_failed` in this long is
/// killed and retried, so a silent launcher cannot hang a service.
pub(crate) const START_BOUND: Duration = Duration::from_secs(10);
/// A `run` cgroup still populated this long after its kill is `stuck`.
pub(crate) const KILL_WAIT: Duration = Duration::from_secs(5);
/// The jitter either way, in thousandths of the delay (±25%).
const JITTER_PERMILLE: u64 = 250;
/// A restart request (`restart_fifo`, renew.md "The control plane's
/// restart") restarts an instance only once it has run this long; one that
/// comes sooner, or while it starts, waits until then. So a helper or a
/// service that loops on its FIFO restarts the service at most once a
/// minute, and a request that comes just as an instance starts, which may
/// have read the old files, is not lost. The same as `HEALTHY_AFTER`: an
/// instance it restarts has run long enough to count as healthy, so the
/// restart count starts over.
pub(crate) const RESTART_AFTER: Duration = HEALTHY_AFTER;
/// An ignored restart request is recorded at most once in this long, so a
/// writer that floods the FIFO costs one record a minute, not one a wakeup.
pub(crate) const IGNORED_QUIET: Duration = Duration::from_secs(60);

/// The step of a child's setup that failed, as `setup_failed` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Clone,
    Ambient,
    Landlock,
    Seccomp,
    Execve,
    /// Any other step (signals, `setsid`, fds, `chdir`, rlimits).
    Other,
}

impl Step {
    /// The step as the service's record names it.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Step::Clone => "clone",
            Step::Ambient => "ambient capabilities",
            Step::Landlock => "landlock",
            Step::Seccomp => "seccomp",
            Step::Execve => "execve",
            Step::Other => "setup",
        }
    }
}

/// How a service's main process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exit {
    Code(i32),
    Signal(i32),
}

/// What ended one instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    Exit(Exit),
    /// The child exited before `execve`, or `execve` failed.
    Setup {
        step: Step,
        errno: i32,
    },
    /// The `run` cgroup emptied during a start that reported nothing.
    Vanished,
    /// No `ready` or `setup_failed` within `START_BOUND`.
    StartBound,
    /// A `once` service ran past its `run_timeout_s`.
    RunTimeout,
}

/// Why a service will not be started again before reboot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// A setup error no retry can change.
    Setup { step: Step, errno: i32 },
    /// Its launcher died, and only a reboot brings a new one.
    LauncherLost,
    /// PID 1 took it out for the rest of the boot: the time service, after
    /// a clock change outside the policy at the reboot limit (T69).
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// The launcher sent `ready`, and PID 1 recorded the pid and sent `go`.
    Ready,
    SetupFailed {
        step: Step,
        errno: i32,
    },
    /// The main process was reaped.
    Exited(Exit),
    /// `run/cgroup.events` reports `populated 0`. `random` picks the
    /// jitter of a restart that follows.
    Emptied {
        random: u32,
    },
    /// The launcher's socket ended, or its `SIGCHLD`.
    LauncherLost,
    /// The ordered shutdown reached this service's phase.
    Stop,
    /// A phase's latest start passed while this service still ran.
    Kill,
    /// Take it out for the rest of the boot: kill what runs, then `failed`,
    /// with no restart.
    Retire,
    /// A byte on the service's restart FIFO: stop the running instance as a
    /// stop would and start it again at once, with no backoff and without
    /// counting it as a restart (I5).
    Restart,
    /// The loop woke up; deadlines are checked against the time.
    Tick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// Send `start` to the service's launcher.
    Start,
    /// `SIGTERM` to the main process.
    Term,
    /// Write `1` to the service's `run/cgroup.kill`.
    Kill,
    Report(Report),
    /// Close PID 1's end of the launcher's socket without a loss: the join,
    /// done, needs no more starts, and its launcher, at the end of file,
    /// exits and closes the config partition with it (init.md, "The join's
    /// config partition fd"). Only `phases` sends it.
    Release,
    /// Write `1` to each of its pool's slots' `run/cgroup.kill` (0017): its
    /// children go with it once it is stopped or has failed for good. Only
    /// the machine sends it, and only for a service with a pool.
    KillChildren,
}

/// A service state change, for the records (init.md, "State reports").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Report {
    Starting,
    Running,
    Exited(End),
    Backoff(Duration),
    CrashLooping,
    Failed(Why),
    Stuck,
    /// The launcher died outside a shutdown; the machine is `degraded`.
    LauncherLost,
    Stopping,
    KilledAtDeadline,
    Stopped,
    /// `SIGTERM` sent for a requested restart; it starts again once its
    /// group is empty.
    Restarting,
    /// A restart request for an instance that is starting or has run for
    /// less than `RESTART_AFTER`: it is restarted once it has. Not a state
    /// change: its record carries no state.
    RestartDeferred,
    /// A restart request that changed nothing: no instance was starting or
    /// running, or the shutdown had begun. The next start, if any, reads
    /// what the request was for. No state either.
    RestartIgnored,
}

impl Report {
    /// The service state the record carries; none for a report that
    /// changes no state.
    pub(crate) fn state(self) -> Option<&'static str> {
        match self {
            Report::Starting => Some("starting"),
            Report::Running => Some("running"),
            Report::Exited(_) => Some("exited"),
            Report::Backoff(_) => Some("backoff"),
            Report::CrashLooping => Some("crash-looping"),
            Report::Failed(_) | Report::LauncherLost => Some("failed"),
            Report::Stuck => Some("stuck"),
            Report::Stopping => Some("stopping"),
            Report::KilledAtDeadline => Some("killed-at-deadline"),
            Report::Stopped => Some("stopped"),
            Report::Restarting => Some("restarting"),
            Report::RestartDeferred | Report::RestartIgnored => None,
        }
    }
}

/// What follows once a drained instance's cgroup is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    Restart,
    /// A requested restart: start again at once, not counted (I5).
    Requested,
    Done,
    Fail(Why),
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Its phase has not come yet.
    Idle,
    Backoff {
        at: Duration,
    },
    Starting {
        since: Duration,
    },
    Running {
        since: Duration,
    },
    /// `SIGTERM` sent; killed at the deadline. `restart` for a requested
    /// restart, which starts again once the group is empty.
    Stopping {
        deadline: Duration,
        restart: bool,
    },
    /// The instance ended or was killed; waiting for `populated 0` (I4).
    Draining {
        since: Duration,
        then: Then,
        stuck: bool,
        /// A main process that was killed alive and is not reaped yet: its
        /// exit is still to be recorded.
        owed: bool,
        /// `populated 0` came while the exit was still owed, with its
        /// random value for the restart. A killed process leaves its group
        /// before it can be reaped, so the two can come in either order.
        emptied: Option<u32>,
    },
    /// A `once` service that exited 0.
    Done,
    Failed,
    Stopped,
}

#[derive(Debug)]
pub(crate) struct Service {
    kind: Kind,
    stop_timeout: Duration,
    run_timeout: Option<Duration>,
    state: State,
    /// Consecutive restarts (I5).
    restarts: u32,
    /// Whether an instance ever reached `running`, for the next phase (I6).
    ever_ran: bool,
    launcher_lost: bool,
    /// Set by the first `Stop` or `Kill`; nothing starts after it (I7).
    stopping: bool,
    /// Until when an ignored restart request goes unrecorded.
    quiet_until: Option<Duration>,
    /// A restart request waits for this instance to have run
    /// `RESTART_AFTER`. A new instance clears it: it reads the files anew.
    restart_owed: bool,
}

impl Service {
    pub(crate) fn new(kind: Kind, stop_timeout_s: u32, run_timeout_s: Option<u32>) -> Service {
        Service {
            kind,
            stop_timeout: Duration::from_secs(u64::from(stop_timeout_s)),
            run_timeout: run_timeout_s.map(|s| Duration::from_secs(u64::from(s))),
            state: State::Idle,
            restarts: 0,
            ever_ran: false,
            launcher_lost: false,
            stopping: false,
            quiet_until: None,
            restart_owed: false,
        }
    }

    /// The machine starts the service when its phase comes (I6).
    pub(crate) fn start(&mut self, now: Duration) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.state == State::Idle && !self.stopping {
            if self.launcher_lost {
                self.fail(Why::LauncherLost, &mut actions);
            } else {
                self.begin_start(now, &mut actions);
            }
        }
        actions
    }

    pub(crate) fn handle(&mut self, now: Duration, event: Event) -> Vec<Action> {
        let mut actions = Vec::new();
        match event {
            Event::Ready => {
                if let State::Starting { .. } = self.state {
                    self.state = State::Running { since: now };
                    self.ever_ran = true;
                    actions.push(Action::Report(Report::Running));
                }
            }
            Event::SetupFailed { step, errno } => {
                if let State::Starting { .. } = self.state {
                    let then = if permanent(step, errno) {
                        Then::Fail(Why::Setup { step, errno })
                    } else {
                        Then::Restart
                    };
                    self.end(now, End::Setup { step, errno }, then, &mut actions);
                }
            }
            Event::Exited(exit) => self.on_exit(now, exit, &mut actions),
            Event::Emptied { random } => self.on_emptied(now, random, &mut actions),
            Event::LauncherLost => self.on_launcher_lost(now, &mut actions),
            Event::Stop => self.on_stop(now, &mut actions),
            Event::Kill => self.on_kill(now, &mut actions),
            Event::Retire => self.on_retire(now, &mut actions),
            Event::Restart => self.on_restart(now, &mut actions),
            Event::Tick => self.on_tick(now, &mut actions),
        }
        actions
    }

    /// When the loop must wake up for this service even if nothing happens.
    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        match self.state {
            State::Backoff { at } if !self.stopping => Some(at),
            State::Starting { since } => Some(since.saturating_add(START_BOUND)),
            State::Running { since } => {
                let owed = self
                    .restart_owed
                    .then(|| since.saturating_add(RESTART_AFTER));
                let timeout = self.run_timeout.map(|t| since.saturating_add(t));
                match (owed, timeout) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                }
            }
            State::Stopping { deadline, .. } => Some(deadline),
            State::Draining {
                since,
                stuck: false,
                ..
            } => Some(since.saturating_add(KILL_WAIT)),
            _ => None,
        }
    }

    /// A `once` service that exited 0 and whose group emptied.
    pub(crate) fn done(&self) -> bool {
        self.state == State::Done
    }

    /// Whether services in the next phase may start (I6): a long-running
    /// service has reached `running` once, a `once` service has exited 0.
    pub(crate) fn lets_next_phase_start(&self) -> bool {
        match self.kind {
            Kind::LongRunning => self.ever_ran,
            Kind::Once => self.state == State::Done,
        }
    }

    /// Whether the service has no process left and none will start, so the
    /// shutdown may move to the next phase down.
    pub(crate) fn is_down(&self) -> bool {
        match self.state {
            State::Idle | State::Done | State::Failed | State::Stopped => true,
            State::Backoff { .. } => self.stopping,
            // A stuck cgroup is reported and shutdown goes on.
            State::Draining { stuck, .. } => stuck,
            State::Starting { .. } | State::Running { .. } | State::Stopping { .. } => false,
        }
    }

    /// The tests' view of the restart count; the record says it itself.
    #[cfg(test)]
    pub(crate) fn crash_looping(&self) -> bool {
        self.restarts >= CRASH_LOOP_AFTER
    }

    fn begin_start(&mut self, now: Duration, actions: &mut Vec<Action>) {
        self.restart_owed = false;
        actions.push(Action::Start);
        actions.push(Action::Report(Report::Starting));
        self.state = State::Starting { since: now };
    }

    /// An instance ended: kill what it left behind and wait for the cgroup
    /// to empty before anything else (I4).
    fn end(&mut self, now: Duration, end: End, then: Then, actions: &mut Vec<Action>) {
        actions.push(Action::Kill);
        actions.push(Action::Report(Report::Exited(end)));
        // A run timeout kills a main process that is still alive.
        let owed = end == End::RunTimeout;
        self.state = draining(now, then, owed);
    }

    fn fail(&mut self, why: Why, actions: &mut Vec<Action>) {
        actions.push(Action::Report(Report::Failed(why)));
        self.state = State::Failed;
    }

    fn on_exit(&mut self, now: Duration, exit: Exit, actions: &mut Vec<Action>) {
        match self.state {
            State::Running { since } => {
                if now.saturating_sub(since) >= HEALTHY_AFTER {
                    self.restarts = 0;
                }
                // A long-running service exiting 0 is a failure: nothing
                // long-running should exit on its own.
                let then = if self.kind == Kind::Once && exit == Exit::Code(0) {
                    Then::Done
                } else if self.stopping {
                    Then::Stop
                } else {
                    Then::Restart
                };
                self.end(now, End::Exit(exit), then, actions);
            }
            State::Starting { .. } => self.end(now, End::Exit(exit), Then::Restart, actions),
            State::Stopping { restart, .. } => {
                let then = if restart && !self.stopping {
                    Then::Requested
                } else {
                    Then::Stop
                };
                self.end(now, End::Exit(exit), then, actions);
            }
            // The main process of an instance that was already killed.
            State::Draining {
                since,
                then,
                stuck,
                owed,
                emptied,
            } => {
                actions.push(Action::Report(Report::Exited(End::Exit(exit))));
                if owed {
                    match emptied {
                        Some(random) => self.drained(now, since, then, random, actions),
                        None => {
                            self.state = State::Draining {
                                since,
                                then,
                                stuck,
                                owed: false,
                                emptied: None,
                            };
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn on_emptied(&mut self, now: Duration, random: u32, actions: &mut Vec<Action>) {
        match self.state {
            // The group is empty but the killed main process is not reaped
            // yet: its exit comes next, and is recorded before the end.
            State::Draining {
                since,
                then,
                stuck,
                owed: true,
                ..
            } => {
                self.state = State::Draining {
                    since,
                    then,
                    stuck,
                    owed: true,
                    emptied: Some(random),
                };
            }
            State::Draining { since, then, .. } => self.drained(now, since, then, random, actions),
            // A start that ended without `ready` or `setup_failed`.
            State::Starting { .. } => {
                actions.push(Action::Report(Report::Exited(End::Vanished)));
                self.restart(now, now, random, actions);
            }
            _ => {}
        }
    }

    /// The instance's group is empty and its exit recorded: what follows.
    fn drained(
        &mut self,
        now: Duration,
        since: Duration,
        then: Then,
        random: u32,
        actions: &mut Vec<Action>,
    ) {
        match then {
            Then::Done => self.state = State::Done,
            Then::Fail(why) => self.fail(why, actions),
            Then::Stop => {
                actions.push(Action::Report(Report::Stopped));
                self.state = State::Stopped;
            }
            Then::Restart => self.restart(now, since, random, actions),
            Then::Requested => self.restart_now(now, actions),
        }
    }

    /// A requested restart's instance is gone: start the next one at once,
    /// with no backoff and no count, unless a stop came or the launcher is
    /// gone.
    fn restart_now(&mut self, now: Duration, actions: &mut Vec<Action>) {
        if self.stopping {
            actions.push(Action::Report(Report::Stopped));
            self.state = State::Stopped;
        } else if self.launcher_lost {
            self.fail(Why::LauncherLost, actions);
        } else {
            self.begin_start(now, actions);
        }
    }

    /// A byte on the restart FIFO. A `running` instance that has run for
    /// `RESTART_AFTER` gets `SIGTERM` and its `stop_timeout_s`, as at a stop,
    /// and starts again once its group is empty (I4). One that is starting
    /// or has run less is restarted when it has. Anything else is ignored,
    /// and recorded once a minute.
    fn on_restart(&mut self, now: Duration, actions: &mut Vec<Action>) {
        match self.state {
            _ if self.stopping => self.ignore_restart(now, actions),
            State::Running { since } if now >= since.saturating_add(RESTART_AFTER) => {
                self.begin_restart(now, actions);
            }
            State::Running { .. } | State::Starting { .. } => {
                if !self.restart_owed {
                    self.restart_owed = true;
                    actions.push(Action::Report(Report::RestartDeferred));
                }
            }
            _ => self.ignore_restart(now, actions),
        }
    }

    fn begin_restart(&mut self, now: Duration, actions: &mut Vec<Action>) {
        // It ran healthy for `RESTART_AFTER`, so the count starts over, as
        // it would at an exit (I5).
        self.restarts = 0;
        self.restart_owed = false;
        actions.push(Action::Term);
        actions.push(Action::Report(Report::Restarting));
        self.state = State::Stopping {
            deadline: now.saturating_add(self.stop_timeout),
            restart: true,
        };
    }

    fn ignore_restart(&mut self, now: Duration, actions: &mut Vec<Action>) {
        if self.quiet_until.is_none_or(|t| now >= t) {
            self.quiet_until = Some(now.saturating_add(IGNORED_QUIET));
            actions.push(Action::Report(Report::RestartIgnored));
        }
    }

    fn restart(&mut self, now: Duration, ended: Duration, random: u32, actions: &mut Vec<Action>) {
        if self.stopping {
            actions.push(Action::Report(Report::Stopped));
            self.state = State::Stopped;
            return;
        }
        if self.launcher_lost {
            self.fail(Why::LauncherLost, actions);
            return;
        }
        self.restarts = self.restarts.saturating_add(1);
        let delay = backoff(self.restarts, random);
        actions.push(Action::Report(Report::Backoff(delay)));
        if self.restarts == CRASH_LOOP_AFTER {
            actions.push(Action::Report(Report::CrashLooping));
        }
        self.state = State::Backoff {
            at: ended.saturating_add(delay).max(now),
        };
    }

    fn on_launcher_lost(&mut self, now: Duration, actions: &mut Vec<Action>) {
        if self.launcher_lost {
            return;
        }
        self.launcher_lost = true;
        // During an ordered shutdown a launcher that exits is expected.
        if self.stopping {
            return;
        }
        actions.push(Action::Report(Report::LauncherLost));
        match self.state {
            // Nothing can start the next instance.
            State::Backoff { .. } => self.fail(Why::LauncherLost, actions),
            State::Starting { .. } => {
                self.end(now, End::Vanished, Then::Fail(Why::LauncherLost), actions)
            }
            // A running instance keeps running; Idle fails at its start.
            _ => {}
        }
    }

    fn on_stop(&mut self, now: Duration, actions: &mut Vec<Action>) {
        self.stopping = true;
        match self.state {
            State::Idle | State::Backoff { .. } => {
                actions.push(Action::Report(Report::Stopped));
                self.state = State::Stopped;
            }
            State::Starting { .. } => {
                actions.push(Action::Kill);
                actions.push(Action::Report(Report::Stopping));
                self.state = draining(now, Then::Stop, false);
            }
            State::Running { .. } => {
                actions.push(Action::Term);
                actions.push(Action::Report(Report::Stopping));
                self.state = State::Stopping {
                    deadline: now.saturating_add(self.stop_timeout),
                    restart: false,
                };
            }
            // A requested restart already sent `SIGTERM`: it becomes this
            // stop, with the deadline it has.
            State::Stopping {
                deadline,
                restart: true,
            } => {
                actions.push(Action::Report(Report::Stopping));
                self.state = State::Stopping {
                    deadline,
                    restart: false,
                };
            }
            State::Draining {
                since,
                then: Then::Restart | Then::Requested,
                stuck,
                owed,
                emptied,
            } => {
                self.state = State::Draining {
                    since,
                    then: Then::Stop,
                    stuck,
                    owed,
                    emptied,
                };
            }
            State::Draining { .. }
            | State::Stopping { restart: false, .. }
            | State::Done
            | State::Failed
            | State::Stopped => {}
        }
    }

    /// The shutdown began but this service's phase has not come yet: start
    /// nothing more (I7), and leave a running instance running. A start
    /// already under way finishes and is stopped with its phase.
    pub(crate) fn hold(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        self.stopping = true;
        match self.state {
            State::Idle | State::Backoff { .. } => {
                actions.push(Action::Report(Report::Stopped));
                self.state = State::Stopped;
            }
            State::Draining {
                since,
                then: Then::Restart | Then::Requested,
                stuck,
                owed,
                emptied,
            } => {
                self.state = State::Draining {
                    since,
                    then: Then::Stop,
                    stuck,
                    owed,
                    emptied,
                };
            }
            // A requested restart under way is no restart now: its instance
            // ends and stays down, as a stop's would (I7).
            State::Stopping {
                deadline,
                restart: true,
            } => {
                actions.push(Action::Report(Report::Stopping));
                self.state = State::Stopping {
                    deadline,
                    restart: false,
                };
            }
            _ => {}
        }
        actions
    }

    fn on_kill(&mut self, now: Duration, actions: &mut Vec<Action>) {
        self.stopping = true;
        match self.state {
            State::Starting { .. } | State::Running { .. } | State::Stopping { .. } => {
                // A started instance's main process is alive; a start's is
                // not known yet.
                let owed = !matches!(self.state, State::Starting { .. });
                actions.push(Action::Kill);
                actions.push(Action::Report(Report::KilledAtDeadline));
                self.state = draining(now, Then::Stop, owed);
            }
            _ => self.on_stop(now, actions),
        }
    }

    fn on_retire(&mut self, now: Duration, actions: &mut Vec<Action>) {
        // A shutdown stops it anyway, and an ended one stays as it is.
        if self.stopping {
            return;
        }
        match self.state {
            State::Starting { .. } | State::Running { .. } | State::Stopping { .. } => {
                let owed = !matches!(self.state, State::Starting { .. });
                actions.push(Action::Kill);
                self.state = draining(now, Then::Fail(Why::Retired), owed);
            }
            State::Draining {
                since,
                stuck,
                owed,
                emptied,
                ..
            } => {
                self.state = State::Draining {
                    since,
                    then: Then::Fail(Why::Retired),
                    stuck,
                    owed,
                    emptied,
                };
            }
            State::Idle | State::Backoff { .. } => self.fail(Why::Retired, actions),
            _ => {}
        }
    }

    fn on_tick(&mut self, now: Duration, actions: &mut Vec<Action>) {
        match self.state {
            State::Backoff { at } if now >= at && !self.stopping => {
                self.begin_start(now, actions);
            }
            State::Starting { since } if now >= since.saturating_add(START_BOUND) => {
                self.end(now, End::StartBound, Then::Restart, actions);
            }
            State::Running { since } => {
                if let Some(timeout) = self.run_timeout
                    && now >= since.saturating_add(timeout)
                {
                    self.end(now, End::RunTimeout, Then::Restart, actions);
                } else if self.restart_owed
                    && !self.stopping
                    && now >= since.saturating_add(RESTART_AFTER)
                {
                    self.begin_restart(now, actions);
                }
            }
            State::Stopping { deadline, restart } if now >= deadline => {
                actions.push(Action::Kill);
                actions.push(Action::Report(Report::KilledAtDeadline));
                let then = if restart && !self.stopping {
                    Then::Requested
                } else {
                    Then::Stop
                };
                self.state = draining(now, then, true);
            }
            // The group emptied but the exit never came, which the loop's
            // reaping rules out: go on without it rather than wait forever.
            State::Draining {
                since,
                then,
                emptied: Some(random),
                ..
            } if now >= since.saturating_add(KILL_WAIT) => {
                self.drained(now, since, then, random, actions);
            }
            State::Draining {
                since,
                then,
                stuck: false,
                owed,
                emptied: None,
            } if now >= since.saturating_add(KILL_WAIT) => {
                // Reported once; the restart keeps waiting for the cgroup.
                actions.push(Action::Report(Report::Stuck));
                self.state = State::Draining {
                    since,
                    then,
                    stuck: true,
                    owed,
                    emptied: None,
                };
            }
            _ => {}
        }
    }
}

/// An instance that is draining from `since`, whose main process's exit is
/// still `owed` when it was killed alive.
fn draining(since: Duration, then: Then, owed: bool) -> State {
    State::Draining {
        since,
        then,
        stuck: false,
        owed,
        emptied: None,
    }
}

/// The n-th consecutive restart's delay (I5): `min(1 s × 2^(n-1), 30 s)`,
/// moved by up to 25% either way so a cluster-wide cold start does not
/// retry in step. `random` is any value; its remainder picks the jitter.
pub(crate) fn backoff(n: u32, random: u32) -> Duration {
    let doublings = n.saturating_sub(1).min(16);
    let base = BACKOFF_FIRST
        .saturating_mul(2u32.saturating_pow(doublings))
        .min(BACKOFF_CAP);
    let span = JITTER_PERMILLE.saturating_mul(2).saturating_add(1);
    let pick = u64::from(random).checked_rem(span).unwrap_or(0);
    // 750 to 1250 thousandths of the base.
    let permille = 1000u64.saturating_sub(JITTER_PERMILLE).saturating_add(pick);
    let millis = u64::try_from(base.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(
        millis
            .saturating_mul(permille)
            .checked_div(1000)
            .unwrap_or(0),
    )
}

/// The final steps after the last phase: the kill of every group, the
/// shutdown record and `syncfs` (init.md, "Ordered shutdown").
pub(crate) const FINAL_STEPS: Duration = Duration::from_secs(35);

/// The latest time each phase with a running service receives `SIGTERM`,
/// for a shutdown requested at `request` with a platform budget of
/// `budget_s` (I8). `running` lists each such phase with the largest
/// `stop_timeout_s` in it, in any order. With no budget there is no latest
/// time; a latest time that has already passed is `request`.
pub(crate) fn latest_starts(
    request: Duration,
    budget_s: u32,
    running: &[(u8, u32)],
) -> Vec<(u8, Option<Duration>)> {
    let phases = by_phase(running);
    let end = request
        .saturating_add(Duration::from_secs(u64::from(budget_s)))
        .saturating_sub(FINAL_STEPS);
    let mut used = Duration::ZERO;
    phases
        .into_iter()
        .map(|(phase, stop_timeout_s)| {
            used = used.saturating_add(phase_cost(stop_timeout_s));
            let latest = (budget_s != 0).then(|| end.saturating_sub(used).max(request));
            (phase, latest)
        })
        .collect()
}

/// The longest a shutdown takes from request to `reboot(2)` with no
/// platform budget: each running phase's deadline and kill wait, then the
/// final steps. The tests hold the platform budgets against it.
#[cfg(test)]
pub(crate) fn worst_case(running: &[(u8, u32)]) -> Duration {
    by_phase(running)
        .into_iter()
        .fold(FINAL_STEPS, |sum, (_, t)| sum.saturating_add(phase_cost(t)))
}

/// One entry per phase, lowest first, with its largest stop timeout.
fn by_phase(running: &[(u8, u32)]) -> Vec<(u8, u32)> {
    let mut phases: Vec<(u8, u32)> = running.to_vec();
    phases.sort_unstable();
    phases.dedup_by(|a, b| {
        if a.0 == b.0 {
            b.1 = b.1.max(a.1);
            true
        } else {
            false
        }
    });
    phases
}

fn phase_cost(stop_timeout_s: u32) -> Duration {
    Duration::from_secs(u64::from(stop_timeout_s)).saturating_add(KILL_WAIT)
}

/// Whether a setup error is one no retry can change (init.md, "Restart with
/// backoff"). Everything else, `EAGAIN` and `ENOMEM` from `clone3`
/// included, is retried: a wrong retry costs a few attempts, a wrong
/// give-up costs the service until reboot.
pub(crate) fn permanent(step: Step, errno: i32) -> bool {
    match step {
        Step::Execve => matches!(errno, ENOENT | EACCES | ENOEXEC | ELIBBAD),
        Step::Landlock => matches!(errno, EINVAL | EPERM | ENOSYS | EOPNOTSUPP),
        Step::Seccomp | Step::Ambient => matches!(errno, EINVAL | EPERM),
        Step::Clone | Step::Other => false,
    }
}

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const ENOEXEC: i32 = 8;
const EACCES: i32 = 13;
const EINVAL: i32 = 22;
const ENOSYS: i32 = 38;
const ELIBBAD: i32 = 80;
const EOPNOTSUPP: i32 = 95;

#[cfg(test)]
mod tests;
