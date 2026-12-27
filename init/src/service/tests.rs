// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::config::tests::VALID;

const T0: Duration = Duration::from_secs(5);
/// A `random` that picks no jitter: 250 of 0..=500.
const MID: u32 = 250;

fn secs(s: u64) -> Duration {
    T0 + Duration::from_secs(s)
}

fn ms(m: u64) -> Duration {
    T0 + Duration::from_millis(m)
}

fn long(stop_timeout_s: u32) -> Service {
    Service::new(Kind::LongRunning, stop_timeout_s, None)
}

fn reports(actions: &[Action]) -> Vec<Report> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Report(r) => Some(*r),
            _ => None,
        })
        .collect()
}

/// A long-running service that reached `running` at `T0`.
fn running() -> Service {
    let mut s = long(30);
    assert_eq!(
        s.start(T0),
        [Action::Start, Action::Report(Report::Starting)]
    );
    assert_eq!(
        s.handle(T0, Event::Ready),
        [Action::Report(Report::Running)]
    );
    s
}

/// Kill the instance at `at` and let its cgroup empty: one restart.
fn crash(s: &mut Service, at: Duration) -> Vec<Action> {
    let first = s.handle(at, Event::Exited(Exit::Signal(9)));
    assert_eq!(
        first,
        [
            Action::Kill,
            Action::Report(Report::Exited(End::Exit(Exit::Signal(9))))
        ]
    );
    s.handle(at, Event::Emptied { random: MID })
}

#[test]
fn backoff_doubles_from_one_second_to_thirty() {
    let want = [1, 2, 4, 8, 16, 30, 30];
    for (n, secs) in (1..).zip(want) {
        assert_eq!(backoff(n, MID), Duration::from_secs(secs), "restart {n}");
    }
    assert_eq!(backoff(u32::MAX, MID), BACKOFF_CAP);
    // The 0th restart does not exist; it is treated as the first.
    assert_eq!(backoff(0, MID), BACKOFF_FIRST);
}

#[test]
fn backoff_jitter_stays_within_a_quarter() {
    assert_eq!(backoff(1, 0), Duration::from_millis(750));
    assert_eq!(backoff(1, 500), Duration::from_millis(1250));
    assert_eq!(backoff(6, 0), Duration::from_millis(22_500));
    assert_eq!(backoff(6, 500), Duration::from_millis(37_500));
    for random in [1, 499, 501, 1_000_003, u32::MAX] {
        let d = backoff(3, random);
        assert!(
            d >= Duration::from_secs(3) && d <= Duration::from_secs(5),
            "{d:?}"
        );
    }
}

#[test]
fn a_crash_waits_for_the_cgroup_then_backs_off() {
    let mut s = running();
    let at = secs(10);
    // I4: nothing starts until `populated 0`.
    let exited = s.handle(at, Event::Exited(Exit::Code(1)));
    assert_eq!(
        exited,
        [
            Action::Kill,
            Action::Report(Report::Exited(End::Exit(Exit::Code(1))))
        ]
    );
    let emptied = s.handle(ms(10_400), Event::Emptied { random: MID });
    assert_eq!(
        emptied,
        [Action::Report(Report::Backoff(Duration::from_secs(1)))]
    );
    // The delay counts from the exit, not from the empty cgroup.
    assert_eq!(s.next_deadline(), Some(secs(11)));
    assert!(s.handle(ms(10_999), Event::Tick).is_empty());
    assert_eq!(
        s.handle(secs(11), Event::Tick),
        [Action::Start, Action::Report(Report::Starting)]
    );
}

#[test]
fn a_slow_empty_restarts_at_once() {
    let mut s = running();
    s.handle(secs(10), Event::Exited(Exit::Code(1)));
    s.handle(secs(14), Event::Emptied { random: MID });
    // One second after the exit has passed by the time the cgroup emptied.
    assert_eq!(s.next_deadline(), Some(secs(14)));
}

#[test]
fn the_fifth_restart_reports_crash_looping_and_restarts_continue() {
    let mut s = running();
    let mut at = secs(1);
    for n in 1..=7u32 {
        let actions = crash(&mut s, at);
        let delay = backoff(n, MID);
        let mut want = vec![Action::Report(Report::Backoff(delay))];
        if n == CRASH_LOOP_AFTER {
            want.push(Action::Report(Report::CrashLooping));
        }
        assert_eq!(actions, want, "restart {n}");
        assert_eq!(s.crash_looping(), n >= CRASH_LOOP_AFTER);
        at += delay;
        assert_eq!(
            s.handle(at, Event::Tick),
            [Action::Start, Action::Report(Report::Starting)]
        );
        assert_eq!(
            s.handle(at, Event::Ready),
            [Action::Report(Report::Running)]
        );
        at += Duration::from_secs(1);
    }
}

#[test]
fn sixty_seconds_of_running_resets_the_count() {
    let mut s = running();
    crash(&mut s, secs(1));
    s.handle(secs(2), Event::Tick);
    s.handle(secs(2), Event::Ready);
    crash(&mut s, secs(3));
    s.handle(secs(5), Event::Tick);
    s.handle(secs(5), Event::Ready);
    // 59 s is not enough: this is the third restart.
    assert_eq!(
        crash(&mut s, secs(64)),
        [Action::Report(Report::Backoff(Duration::from_secs(4)))]
    );
    s.handle(secs(68), Event::Tick);
    s.handle(secs(68), Event::Ready);
    // 60 s is: back to the first.
    assert_eq!(
        crash(&mut s, secs(128)),
        [Action::Report(Report::Backoff(Duration::from_secs(1)))]
    );
}

#[test]
fn a_long_running_service_exiting_zero_is_restarted() {
    let mut s = running();
    s.handle(secs(1), Event::Exited(Exit::Code(0)));
    assert_eq!(
        s.handle(secs(1), Event::Emptied { random: MID }),
        [Action::Report(Report::Backoff(Duration::from_secs(1)))]
    );
}

#[test]
fn a_once_service_that_exits_zero_is_done_and_lets_the_next_phase_start() {
    let mut s = Service::new(Kind::Once, 5, Some(60));
    s.start(T0);
    s.handle(T0, Event::Ready);
    assert!(!s.lets_next_phase_start());
    s.handle(secs(3), Event::Exited(Exit::Code(0)));
    // Not before its cgroup is empty.
    assert!(!s.lets_next_phase_start());
    assert!(s.handle(secs(3), Event::Emptied { random: MID }).is_empty());
    assert!(s.lets_next_phase_start());
    assert!(s.is_down());
    assert_eq!(s.next_deadline(), None);
}

#[test]
fn a_once_service_that_fails_is_retried_within_its_run_timeout() {
    let mut s = Service::new(Kind::Once, 5, Some(60));
    s.start(T0);
    s.handle(T0, Event::Ready);
    s.handle(secs(1), Event::Exited(Exit::Code(2)));
    assert_eq!(
        s.handle(secs(1), Event::Emptied { random: MID }),
        [Action::Report(Report::Backoff(Duration::from_secs(1)))]
    );
    s.handle(secs(2), Event::Tick);
    s.handle(secs(2), Event::Ready);
    assert_eq!(s.next_deadline(), Some(secs(62)));
    assert!(s.handle(secs(61), Event::Tick).is_empty());
    assert_eq!(
        s.handle(secs(62), Event::Tick),
        [
            Action::Kill,
            Action::Report(Report::Exited(End::RunTimeout))
        ]
    );
    // The timed-out process is reaped as well, with its own status.
    assert_eq!(
        s.handle(secs(62), Event::Exited(Exit::Signal(9))),
        [Action::Report(Report::Exited(End::Exit(Exit::Signal(9))))]
    );
    assert_eq!(
        s.handle(secs(62), Event::Emptied { random: MID }),
        [Action::Report(Report::Backoff(Duration::from_secs(2)))]
    );
    assert!(!s.lets_next_phase_start());
}

#[test]
fn a_long_running_service_reaches_the_next_phase_once() {
    let mut s = running();
    assert!(s.lets_next_phase_start());
    crash(&mut s, secs(1));
    // A later crash does not take back the start of the next phase.
    assert!(s.lets_next_phase_start());
}

#[test]
fn permanent_setup_errors_fail_the_service() {
    let cases = [
        (Step::Execve, ENOENT),
        (Step::Execve, EACCES),
        (Step::Execve, ENOEXEC),
        (Step::Execve, ELIBBAD),
        (Step::Landlock, EINVAL),
        (Step::Landlock, EPERM),
        (Step::Landlock, ENOSYS),
        (Step::Landlock, EOPNOTSUPP),
        (Step::Seccomp, EINVAL),
        (Step::Seccomp, EPERM),
        (Step::Ambient, EINVAL),
        (Step::Ambient, EPERM),
    ];
    for (step, errno) in cases {
        assert!(permanent(step, errno), "{step:?} {errno}");
        let mut s = long(5);
        s.start(T0);
        let failed = s.handle(T0, Event::SetupFailed { step, errno });
        assert_eq!(
            failed,
            [
                Action::Kill,
                Action::Report(Report::Exited(End::Setup { step, errno }))
            ]
        );
        assert_eq!(
            s.handle(T0, Event::Emptied { random: MID }),
            [Action::Report(Report::Failed(Why::Setup { step, errno }))]
        );
        assert!(s.is_down());
        assert!(s.handle(secs(100), Event::Tick).is_empty());
        assert!(s.start(secs(100)).is_empty());
    }
}

#[test]
fn other_setup_errors_are_retried() {
    const EAGAIN: i32 = 11;
    const ENOMEM: i32 = 12;
    const EIO: i32 = 5;
    let cases = [
        (Step::Clone, EAGAIN),
        (Step::Clone, ENOMEM),
        (Step::Clone, EPERM),
        (Step::Execve, ENOMEM),
        (Step::Execve, EIO),
        (Step::Landlock, ENOMEM),
        (Step::Seccomp, ENOMEM),
        (Step::Other, EINVAL),
    ];
    for (step, errno) in cases {
        assert!(!permanent(step, errno), "{step:?} {errno}");
        let mut s = long(5);
        s.start(T0);
        s.handle(T0, Event::SetupFailed { step, errno });
        assert_eq!(
            s.handle(T0, Event::Emptied { random: MID }),
            [Action::Report(Report::Backoff(Duration::from_secs(1)))]
        );
    }
}

#[test]
fn a_silent_start_is_killed_and_retried() {
    let mut s = long(5);
    s.start(T0);
    assert_eq!(s.next_deadline(), Some(secs(10)));
    assert!(s.handle(ms(9_999), Event::Tick).is_empty());
    assert_eq!(
        s.handle(secs(10), Event::Tick),
        [
            Action::Kill,
            Action::Report(Report::Exited(End::StartBound))
        ]
    );
    assert_eq!(
        s.handle(secs(10), Event::Emptied { random: MID }),
        [Action::Report(Report::Backoff(Duration::from_secs(1)))]
    );
}

#[test]
fn a_start_that_vanishes_is_retried() {
    let mut s = long(5);
    s.start(T0);
    assert_eq!(
        s.handle(secs(1), Event::Emptied { random: MID }),
        [
            Action::Report(Report::Exited(End::Vanished)),
            Action::Report(Report::Backoff(Duration::from_secs(1)))
        ]
    );
}

#[test]
fn a_cgroup_that_will_not_empty_is_stuck_once_and_never_restarted() {
    let mut s = running();
    s.handle(secs(1), Event::Exited(Exit::Code(1)));
    assert_eq!(s.next_deadline(), Some(secs(6)));
    assert!(s.handle(ms(5_999), Event::Tick).is_empty());
    assert_eq!(
        s.handle(secs(6), Event::Tick),
        [Action::Report(Report::Stuck)]
    );
    // Reported once, and I4 holds however long it stays.
    assert_eq!(s.next_deadline(), None);
    assert!(s.handle(secs(600), Event::Tick).is_empty());
    // It empties at last: the restart follows.
    assert_eq!(
        s.handle(secs(601), Event::Emptied { random: MID }),
        [Action::Report(Report::Backoff(Duration::from_secs(1)))]
    );
    assert_eq!(s.next_deadline(), Some(secs(601)));
}

#[test]
fn the_main_process_reaped_after_the_kill_starts_nothing() {
    let mut s = long(5);
    s.start(T0);
    s.handle(secs(10), Event::Tick);
    assert_eq!(
        s.handle(secs(10), Event::Exited(Exit::Signal(9))),
        [Action::Report(Report::Exited(End::Exit(Exit::Signal(9))))]
    );
    assert_eq!(
        s.handle(secs(10), Event::Emptied { random: MID }),
        [Action::Report(Report::Backoff(Duration::from_secs(1)))]
    );
}

#[test]
fn a_lost_launcher_fails_the_service_but_leaves_a_running_instance() {
    let mut s = running();
    assert_eq!(
        s.handle(secs(1), Event::LauncherLost),
        [Action::Report(Report::LauncherLost)]
    );
    assert!(!s.is_down());
    // When the instance ends, nothing can start the next one.
    s.handle(secs(2), Event::Exited(Exit::Code(1)));
    assert_eq!(
        s.handle(secs(2), Event::Emptied { random: MID }),
        [Action::Report(Report::Failed(Why::LauncherLost))]
    );
    assert!(s.is_down());
    // Reported once.
    assert!(s.handle(secs(3), Event::LauncherLost).is_empty());
}

#[test]
fn a_lost_launcher_during_backoff_or_start() {
    let mut s = running();
    crash(&mut s, secs(1));
    assert_eq!(
        s.handle(secs(1), Event::LauncherLost),
        [
            Action::Report(Report::LauncherLost),
            Action::Report(Report::Failed(Why::LauncherLost))
        ]
    );
    assert!(s.handle(secs(5), Event::Tick).is_empty());

    let mut s = long(5);
    s.start(T0);
    assert_eq!(
        s.handle(T0, Event::LauncherLost),
        [
            Action::Report(Report::LauncherLost),
            Action::Kill,
            Action::Report(Report::Exited(End::Vanished))
        ]
    );
    assert_eq!(
        s.handle(T0, Event::Emptied { random: MID }),
        [Action::Report(Report::Failed(Why::LauncherLost))]
    );

    let mut s = long(5);
    s.handle(T0, Event::LauncherLost);
    assert_eq!(
        s.start(T0),
        [Action::Report(Report::Failed(Why::LauncherLost))]
    );
}

#[test]
fn stop_sends_sigterm_then_kills_at_the_deadline() {
    let mut s = running();
    assert_eq!(
        s.handle(secs(100), Event::Stop),
        [Action::Term, Action::Report(Report::Stopping)]
    );
    assert_eq!(s.next_deadline(), Some(secs(130)));
    assert!(s.handle(ms(129_999), Event::Tick).is_empty());
    assert_eq!(
        s.handle(secs(130), Event::Tick),
        [Action::Kill, Action::Report(Report::KilledAtDeadline)]
    );
    assert!(!s.is_down());
    assert_eq!(
        s.handle(secs(130), Event::Exited(Exit::Signal(9))),
        [Action::Report(Report::Exited(End::Exit(Exit::Signal(9))))]
    );
    assert_eq!(
        s.handle(secs(130), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );
    assert!(s.is_down());
}

#[test]
fn a_group_that_empties_before_the_killed_process_is_reaped_waits_for_its_exit() {
    let mut s = running();
    s.handle(secs(100), Event::Stop);
    s.handle(secs(130), Event::Tick);
    // `populated 0` first: the exit is still to be recorded.
    assert!(
        s.handle(secs(130), Event::Emptied { random: MID })
            .is_empty()
    );
    assert!(!s.is_down());
    assert_eq!(
        s.handle(ms(130_002), Event::Exited(Exit::Signal(9))),
        [
            Action::Report(Report::Exited(End::Exit(Exit::Signal(9)))),
            Action::Report(Report::Stopped)
        ]
    );
    assert!(s.is_down());
}

#[test]
fn a_restart_after_a_run_timeout_waits_for_the_exit_too() {
    let mut s = Service::new(Kind::Once, 5, Some(60));
    s.start(T0);
    s.handle(T0, Event::Ready);
    s.handle(secs(60), Event::Tick);
    assert!(
        s.handle(secs(60), Event::Emptied { random: MID })
            .is_empty()
    );
    assert_eq!(
        s.handle(secs(60), Event::Exited(Exit::Signal(9))),
        [
            Action::Report(Report::Exited(End::Exit(Exit::Signal(9)))),
            Action::Report(Report::Backoff(Duration::from_secs(1)))
        ]
    );
}

#[test]
fn an_exit_that_never_comes_after_the_group_emptied_holds_nothing_up() {
    let mut s = running();
    s.handle(secs(100), Event::Kill);
    s.handle(secs(100), Event::Emptied { random: MID });
    assert_eq!(s.next_deadline(), Some(secs(105)));
    assert!(s.handle(ms(104_999), Event::Tick).is_empty());
    // The group is empty, so nothing is stuck: the stop just goes on.
    assert_eq!(
        s.handle(secs(105), Event::Tick),
        [Action::Report(Report::Stopped)]
    );
    assert!(s.is_down());
}

#[test]
fn a_killed_start_has_no_exit_to_wait_for() {
    let mut s = long(5);
    s.start(T0);
    s.handle(secs(1), Event::Kill);
    assert_eq!(
        s.handle(secs(1), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );
}

#[test]
fn a_service_that_exits_on_sigterm_is_stopped() {
    let mut s = running();
    s.handle(secs(100), Event::Stop);
    assert_eq!(
        s.handle(secs(101), Event::Exited(Exit::Code(0))),
        [
            Action::Kill,
            Action::Report(Report::Exited(End::Exit(Exit::Code(0))))
        ]
    );
    assert_eq!(
        s.handle(secs(101), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );
    // I7: nothing starts after the shutdown began.
    assert!(s.start(secs(102)).is_empty());
    assert!(s.handle(secs(200), Event::Tick).is_empty());
}

#[test]
fn a_stuck_service_does_not_hold_up_the_shutdown() {
    let mut s = running();
    s.handle(secs(100), Event::Stop);
    s.handle(secs(130), Event::Tick);
    assert_eq!(
        s.handle(secs(135), Event::Tick),
        [Action::Report(Report::Stuck)]
    );
    assert!(s.is_down());
}

#[test]
fn nothing_starts_once_the_shutdown_began() {
    // In backoff: stopped at once, and the backoff never fires.
    let mut s = running();
    crash(&mut s, secs(1));
    assert_eq!(
        s.handle(secs(1), Event::Stop),
        [Action::Report(Report::Stopped)]
    );
    assert!(s.handle(secs(60), Event::Tick).is_empty());

    // Draining before a restart: stopped when the cgroup empties.
    let mut s = running();
    s.handle(secs(1), Event::Exited(Exit::Code(1)));
    assert!(s.handle(secs(1), Event::Stop).is_empty());
    assert_eq!(
        s.handle(secs(1), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );

    // Starting: killed, since it has no main process to signal yet.
    let mut s = long(5);
    s.start(T0);
    assert_eq!(
        s.handle(T0, Event::Stop),
        [Action::Kill, Action::Report(Report::Stopping)]
    );
    assert!(s.handle(T0, Event::Ready).is_empty());
    assert_eq!(
        s.handle(T0, Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );

    // Its phase never came.
    let mut s = long(5);
    assert_eq!(s.handle(T0, Event::Stop), [Action::Report(Report::Stopped)]);
    assert!(s.start(T0).is_empty());
}

#[test]
fn a_launcher_that_exits_during_the_shutdown_is_not_lost() {
    let mut s = running();
    s.handle(secs(100), Event::Stop);
    assert!(s.handle(secs(100), Event::LauncherLost).is_empty());
    s.handle(secs(101), Event::Exited(Exit::Code(0)));
    assert_eq!(
        s.handle(secs(101), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );
}

#[test]
fn a_kill_at_a_latest_time_skips_the_deadline() {
    let mut s = running();
    assert_eq!(
        s.handle(secs(100), Event::Kill),
        [Action::Kill, Action::Report(Report::KilledAtDeadline)]
    );
    let mut s = running();
    s.handle(secs(100), Event::Stop);
    assert_eq!(
        s.handle(secs(110), Event::Kill),
        [Action::Kill, Action::Report(Report::KilledAtDeadline)]
    );
    s.handle(secs(110), Event::Exited(Exit::Signal(9)));
    assert_eq!(
        s.handle(secs(110), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );
}

#[test]
fn report_states_match_the_state_reports() {
    let names = [
        (Report::Starting, "starting"),
        (Report::Running, "running"),
        (Report::Exited(End::Vanished), "exited"),
        (Report::Backoff(BACKOFF_FIRST), "backoff"),
        (Report::CrashLooping, "crash-looping"),
        (Report::Failed(Why::LauncherLost), "failed"),
        (Report::LauncherLost, "failed"),
        (Report::Stuck, "stuck"),
        (Report::Stopping, "stopping"),
        (Report::KilledAtDeadline, "killed-at-deadline"),
        (Report::Stopped, "stopped"),
        (Report::Restarting, "restarting"),
    ];
    for (report, name) in names {
        assert_eq!(report.state(), Some(name));
    }
    // A deferred or ignored request changes no state.
    assert_eq!(Report::RestartDeferred.state(), None);
    assert_eq!(Report::RestartIgnored.state(), None);
}

/// A service running since `T0`, asked to restart once it may be.
fn restarting() -> Service {
    let mut s = running();
    assert_eq!(
        s.handle(secs(60), Event::Restart),
        [Action::Term, Action::Report(Report::Restarting)]
    );
    s
}

#[test]
fn a_requested_restart_terms_waits_for_the_group_and_starts_at_once() {
    let mut s = restarting();
    // Its stop timeout bounds the wait, as at a stop.
    assert_eq!(s.next_deadline(), Some(secs(90)));
    assert_eq!(
        s.handle(secs(62), Event::Exited(Exit::Signal(15))),
        [
            Action::Kill,
            Action::Report(Report::Exited(End::Exit(Exit::Signal(15))))
        ]
    );
    // I4: nothing starts until `populated 0`, and then at once, with no
    // backoff and no count (I5).
    assert!(s.handle(secs(62), Event::Tick).is_empty());
    assert_eq!(
        s.handle(secs(63), Event::Emptied { random: MID }),
        [Action::Start, Action::Report(Report::Starting)]
    );
    assert_eq!(
        s.handle(secs(63), Event::Ready),
        [Action::Report(Report::Running)]
    );
    assert!(!s.crash_looping());
}

#[test]
fn a_requested_restart_kills_at_the_deadline_then_starts() {
    let mut s = restarting();
    assert!(s.handle(secs(89), Event::Tick).is_empty());
    assert_eq!(
        s.handle(secs(90), Event::Tick),
        [Action::Kill, Action::Report(Report::KilledAtDeadline)]
    );
    // The killed main process is reaped and the group empties, in either
    // order.
    assert_eq!(
        s.handle(secs(90), Event::Emptied { random: MID }),
        Vec::new()
    );
    assert_eq!(
        s.handle(secs(90), Event::Exited(Exit::Signal(9))),
        [
            Action::Report(Report::Exited(End::Exit(Exit::Signal(9)))),
            Action::Start,
            Action::Report(Report::Starting)
        ]
    );
}

#[test]
fn requested_restarts_never_count_toward_crash_looping() {
    let mut s = running();
    let mut at = secs(0);
    for _ in 0..(CRASH_LOOP_AFTER * 2) {
        at += RESTART_AFTER;
        assert_eq!(
            s.handle(at, Event::Restart),
            [Action::Term, Action::Report(Report::Restarting)]
        );
        s.handle(at, Event::Exited(Exit::Code(0)));
        assert_eq!(
            s.handle(at, Event::Emptied { random: MID }),
            [Action::Start, Action::Report(Report::Starting)]
        );
        s.handle(at, Event::Ready);
        assert!(!s.crash_looping());
    }
    // And a crash after them backs off as a first restart.
    assert_eq!(
        crash(&mut s, at + Duration::from_secs(1)),
        [Action::Report(Report::Backoff(BACKOFF_FIRST))]
    );
}

#[test]
fn a_requested_restart_starts_the_count_over() {
    let mut s = running();
    let mut at = secs(1);
    for n in 1..=3u32 {
        crash(&mut s, at);
        at += backoff(n, MID);
        s.handle(at, Event::Tick);
        s.handle(at, Event::Ready);
    }
    // It ran a minute: the restart it is asked for resets the count, as
    // an exit after a minute would.
    at += RESTART_AFTER;
    s.handle(at, Event::Restart);
    s.handle(at, Event::Exited(Exit::Code(0)));
    s.handle(at, Event::Emptied { random: MID });
    s.handle(at, Event::Ready);
    assert_eq!(
        crash(&mut s, at + Duration::from_secs(1)),
        [Action::Report(Report::Backoff(BACKOFF_FIRST))]
    );
}

#[test]
fn a_request_within_a_minute_of_running_waits_for_the_minute() {
    let mut s = running();
    assert_eq!(
        s.handle(secs(10), Event::Restart),
        [Action::Report(Report::RestartDeferred)]
    );
    // A writer that keeps asking adds nothing: one restart is owed.
    assert!(s.handle(secs(11), Event::Restart).is_empty());
    assert_eq!(s.next_deadline(), Some(secs(60)));
    assert!(s.handle(secs(59), Event::Tick).is_empty());
    assert_eq!(
        s.handle(secs(60), Event::Tick),
        [Action::Term, Action::Report(Report::Restarting)]
    );
    // Asked again while it restarts: ignored, and recorded once a minute.
    assert_eq!(
        s.handle(secs(61), Event::Restart),
        [Action::Report(Report::RestartIgnored)]
    );
    assert!(s.handle(secs(62), Event::Restart).is_empty());
    // The new instance owes nothing: it read the files anew.
    s.handle(secs(62), Event::Exited(Exit::Signal(15)));
    s.handle(secs(62), Event::Emptied { random: MID });
    s.handle(secs(62), Event::Ready);
    assert_eq!(s.next_deadline(), None);
}

#[test]
fn a_request_while_starting_waits_for_the_minute_of_running() {
    let mut s = long(30);
    s.start(T0);
    assert_eq!(
        s.handle(T0, Event::Restart),
        [Action::Report(Report::RestartDeferred)]
    );
    s.handle(secs(2), Event::Ready);
    assert_eq!(s.next_deadline(), Some(secs(62)));
    assert_eq!(
        s.handle(secs(62), Event::Tick),
        [Action::Term, Action::Report(Report::Restarting)]
    );
    // A start that fails instead owes nothing: the next one reads anew.
    let mut s = long(30);
    s.start(T0);
    s.handle(T0, Event::Restart);
    s.handle(T0, Event::Exited(Exit::Code(1)));
    s.handle(T0, Event::Emptied { random: MID });
    s.handle(secs(1), Event::Tick);
    s.handle(secs(1), Event::Ready);
    assert_eq!(s.next_deadline(), None);
}

#[test]
fn an_owed_restart_waits_on_nothing_after_the_stop() {
    let mut s = running();
    s.handle(secs(10), Event::Restart);
    assert!(s.hold().is_empty());
    assert!(s.handle(secs(60), Event::Tick).is_empty());
}

#[test]
fn a_request_in_any_other_state_is_ignored() {
    let ignored = [Action::Report(Report::RestartIgnored)];
    // Idle, before its phase.
    let mut s = long(30);
    assert_eq!(s.handle(T0, Event::Restart), ignored);
    // Backing off after a crash.
    let mut s = running();
    crash(&mut s, secs(100));
    assert_eq!(s.handle(secs(100), Event::Restart), ignored);
    // Draining after a crash.
    let mut s = running();
    s.handle(secs(100), Event::Exited(Exit::Code(1)));
    assert_eq!(s.handle(secs(100), Event::Restart), ignored);
    // Stopping at the shutdown, and held by it before its phase.
    let mut s = running();
    s.handle(secs(100), Event::Stop);
    assert_eq!(s.handle(secs(100), Event::Restart), ignored);
    let mut s = running();
    assert!(s.hold().is_empty());
    assert_eq!(s.handle(secs(100), Event::Restart), ignored);
    // A `once` service that is done.
    let mut s = Service::new(Kind::Once, 5, Some(300));
    s.start(T0);
    s.handle(T0, Event::Ready);
    s.handle(T0, Event::Exited(Exit::Code(0)));
    s.handle(T0, Event::Emptied { random: MID });
    assert!(s.done());
    assert_eq!(s.handle(secs(100), Event::Restart), ignored);
}

#[test]
fn a_stop_during_a_requested_restart_becomes_a_stop() {
    let mut s = restarting();
    // The deadline it has stands; nothing more is sent.
    assert_eq!(
        s.handle(secs(61), Event::Stop),
        [Action::Report(Report::Stopping)]
    );
    assert_eq!(s.next_deadline(), Some(secs(90)));
    s.handle(secs(62), Event::Exited(Exit::Signal(15)));
    assert_eq!(
        s.handle(secs(62), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );
    assert!(s.is_down());
}

#[test]
fn a_stop_while_a_requested_restart_drains_stops_it() {
    let mut s = restarting();
    s.handle(secs(62), Event::Exited(Exit::Signal(15)));
    assert!(s.handle(secs(62), Event::Stop).is_empty());
    assert_eq!(
        s.handle(secs(63), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );
}

#[test]
fn a_hold_during_a_requested_restart_starts_nothing_more() {
    let mut s = restarting();
    assert_eq!(s.hold(), [Action::Report(Report::Stopping)]);
    s.handle(secs(62), Event::Exited(Exit::Signal(15)));
    assert_eq!(
        s.handle(secs(62), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );
    // Killed at its deadline instead: stopped too.
    let mut s = restarting();
    s.hold();
    assert_eq!(
        s.handle(secs(90), Event::Tick),
        [Action::Kill, Action::Report(Report::KilledAtDeadline)]
    );
    s.handle(secs(90), Event::Exited(Exit::Signal(9)));
    assert_eq!(
        s.handle(secs(90), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );
}

#[test]
fn a_kill_during_a_requested_restart_wins() {
    let mut s = restarting();
    assert_eq!(
        s.handle(secs(61), Event::Kill),
        [Action::Kill, Action::Report(Report::KilledAtDeadline)]
    );
    s.handle(secs(61), Event::Exited(Exit::Signal(9)));
    assert_eq!(
        s.handle(secs(61), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );
}

#[test]
fn a_retire_during_a_requested_restart_wins() {
    let mut s = restarting();
    assert_eq!(s.handle(secs(61), Event::Retire), [Action::Kill]);
    s.handle(secs(61), Event::Exited(Exit::Signal(9)));
    assert_eq!(
        s.handle(secs(61), Event::Emptied { random: MID }),
        [Action::Report(Report::Failed(Why::Retired))]
    );
}

#[test]
fn a_lost_launcher_during_a_requested_restart_fails_it() {
    let mut s = restarting();
    assert_eq!(
        s.handle(secs(61), Event::LauncherLost),
        [Action::Report(Report::LauncherLost)]
    );
    s.handle(secs(62), Event::Exited(Exit::Signal(15)));
    assert_eq!(
        s.handle(secs(62), Event::Emptied { random: MID }),
        [Action::Report(Report::Failed(Why::LauncherLost))]
    );
}

#[test]
fn reports_helper_keeps_only_reports() {
    let mut s = long(5);
    assert_eq!(reports(&s.start(T0)), [Report::Starting]);
}

/// The shipped phases of `VALID`, as the shutdown sees them when every
/// long-running service runs (the `once` services have exited).
fn valid_running() -> Vec<(u8, u32)> {
    let config = crate::config::load(VALID.as_bytes()).expect("VALID loads");
    config
        .services
        .iter()
        .filter(|s| s.kind == Kind::LongRunning)
        .map(|s| (s.phase, s.stop_timeout_s))
        .collect()
}

#[test]
fn with_no_budget_there_is_no_latest_time() {
    let running = [(5, 135), (4, 30), (3, 30), (1, 5)];
    for (_, latest) in latest_starts(T0, 0, &running) {
        assert_eq!(latest, None);
    }
    // felixd 140, broker 35, control plane 35, time 10, final 35.
    assert_eq!(worst_case(&running), Duration::from_secs(255));
    // With join running on a first boot, the documented 265 s.
    let first_boot = [(5, 135), (4, 30), (3, 30), (2, 5), (1, 5)];
    assert_eq!(worst_case(&first_boot), Duration::from_secs(265));
}

#[test]
fn latest_times_count_from_the_request() {
    let running = [(1, 5), (5, 135), (3, 30), (3, 5), (4, 30)];
    let r = secs(1000);
    let latest = latest_starts(r, 300, &running);
    // R + 300 - 35, less each phase at or below p.
    assert_eq!(
        latest,
        [
            (1, Some(r + Duration::from_secs(255))),
            (3, Some(r + Duration::from_secs(220))),
            (4, Some(r + Duration::from_secs(185))),
            (5, Some(r + Duration::from_secs(45))),
        ]
    );
    // Felix's phases are counted from the request: a felixd that ignores
    // SIGTERM until its deadline at R + 45 + 135 = R + 180 leaves the
    // broker its SIGTERM at R + 185 at the latest.
}

#[test]
fn a_budget_too_small_starts_every_late_phase_at_the_request() {
    let running = [(5, 135), (4, 30), (3, 30), (1, 5)];
    let r = secs(1000);
    let latest = latest_starts(r, 60, &running);
    assert_eq!(
        latest,
        [
            (1, Some(r + Duration::from_secs(15))),
            (3, Some(r)),
            (4, Some(r)),
            (5, Some(r)),
        ]
    );
    // A request near the start of time does not underflow.
    let latest = latest_starts(Duration::ZERO, 10, &running);
    assert!(latest.iter().all(|(_, t)| *t == Some(Duration::ZERO)));
}

#[test]
fn the_test_config_shuts_down_within_its_worst_case() {
    let running = valid_running();
    assert!(!running.is_empty());
    let worst = worst_case(&running);
    let sum: u64 = by_phase(&running)
        .iter()
        .map(|(_, t)| u64::from(*t) + 5)
        .sum();
    assert_eq!(worst, Duration::from_secs(sum + 35));
}

#[test]
fn hold_starts_nothing_more_and_leaves_a_running_instance() {
    let mut s = running();
    assert!(s.hold().is_empty());
    assert!(!s.is_down());
    // It crashes while its phase waits: not restarted (I7).
    s.handle(secs(1), Event::Exited(Exit::Code(1)));
    assert_eq!(
        s.handle(secs(1), Event::Emptied { random: MID }),
        [Action::Report(Report::Stopped)]
    );

    let mut s = running();
    crash(&mut s, secs(1));
    assert_eq!(s.hold(), [Action::Report(Report::Stopped)]);
    assert!(s.handle(secs(60), Event::Tick).is_empty());

    let mut s = long(5);
    assert_eq!(s.hold(), [Action::Report(Report::Stopped)]);
    assert!(s.start(T0).is_empty());
}
