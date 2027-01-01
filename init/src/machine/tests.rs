// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::signals::{SIGCHLD, SIGINT, SIGTERM, SIGUSR2};

const SIGHUP: u32 = 1;
const T0: Duration = Duration::from_secs(5);

fn secs(s: u64) -> Duration {
    T0 + Duration::from_secs(s)
}

fn up() -> Machine {
    Machine::start(BootOutcome::Up, T0).0
}

fn records(actions: &[Action]) -> Vec<Record> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Record(r) => Some(*r),
            _ => None,
        })
        .collect()
}

/// The shutdown record the final steps start with.
fn shutdown(result: &'static str) -> Action {
    Action::Record(Record {
        step: Some("shutdown"),
        result: Some(result),
        ..Record::new(MachineState::Stopping)
    })
}

fn reboots(actions: &[Action]) -> Vec<StopKind> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Reboot(k) => Some(*k),
            _ => None,
        })
        .collect()
}

const FAILURE: Failure = Failure {
    step: "mount /proc",
    errno: 2,
};

#[test]
fn a_clean_boot_reaps_then_reports_up() {
    let (machine, actions) = Machine::start(BootOutcome::Up, T0);
    assert_eq!(
        actions,
        vec![Action::Reap, Action::Record(Record::new(MachineState::Up))]
    );
    assert_eq!(machine.state(), MachineState::Up);
    assert_eq!(machine.next_deadline(), Some(T0 + UPTIME_EVERY));
}

#[test]
fn a_boot_without_the_data_partition_is_degraded_with_the_reason() {
    let (machine, actions) = Machine::start(BootOutcome::Degraded(FAILURE), T0);
    assert_eq!(
        actions,
        vec![
            Action::Reap,
            Action::Record(Record {
                step: Some(FAILURE.step),
                error: Some(FAILURE.errno),
                ..Record::new(MachineState::Degraded)
            })
        ]
    );
    assert_eq!(machine.state(), MachineState::Degraded);
    assert_eq!(machine.next_deadline(), Some(T0 + UPTIME_EVERY));
}

#[test]
fn a_degraded_machine_still_stops_on_request() {
    let (mut m, _) = Machine::start(BootOutcome::Degraded(FAILURE), T0);
    let actions = m.handle(T0, Event::Signal(SIGTERM));
    assert_eq!(m.state(), MachineState::Stopping);
    assert!(actions.contains(&Action::StartSync), "{actions:?}");
}

/// I2: a SIGCHLD always yields a reap, in every state.
#[test]
fn i2_sigchld_reaps_in_every_state() {
    let mut machines = vec![
        up(),
        Machine::start(BootOutcome::Degraded(FAILURE), T0).0,
        Machine::start(BootOutcome::Emergency(FAILURE), T0).0,
        Machine::start(BootOutcome::PowerOff(FAILURE), T0).0,
    ];
    let mut rebooting = up();
    rebooting.handle(T0, Event::Signal(SIGTERM));
    rebooting.handle(T0, Event::SyncDone);
    machines.push(rebooting);
    for mut m in machines {
        let state = m.state();
        assert_eq!(m.handle(T0, Event::Signal(SIGCHLD)), vec![Action::Reap]);
        assert_eq!(m.state(), state);
    }
}

#[test]
fn reaped_children_are_counted_in_the_final_record() {
    let mut m = up();
    m.handle(T0, Event::Reaped(2));
    m.handle(T0, Event::Reaped(3));
    m.handle(T0, Event::Signal(SIGUSR2));
    let actions = m.handle(secs(1), Event::SyncDone);
    let last = records(&actions).pop().unwrap();
    assert_eq!(last.orphans_reaped, Some(5));
}

#[test]
fn each_stop_signal_syncs_then_takes_its_action() {
    for (signo, kind) in [
        (SIGTERM, StopKind::Reboot),
        (SIGINT, StopKind::Reboot),
        (SIGUSR2, StopKind::PowerOff),
    ] {
        let mut m = up();
        let actions = m.handle(T0, Event::Signal(signo));
        assert_eq!(
            actions,
            vec![
                Action::Record(Record {
                    signal: Some(signo),
                    action: Some(kind.as_str()),
                    ..Record::new(MachineState::Stopping)
                }),
                Action::KillGroups,
                shutdown("clean"),
                Action::StartSync,
            ]
        );
        assert_eq!(m.state(), MachineState::Stopping);
        assert_eq!(m.next_deadline(), Some(T0 + SYNC_BOUND));

        let actions = m.handle(secs(1), Event::SyncDone);
        let recs = records(&actions);
        assert_eq!(recs[0].step, Some("sync"));
        assert_eq!(recs[0].result, Some("done"));
        assert_eq!(recs[1].step, Some("reboot"));
        assert_eq!(recs[1].action, Some(kind.as_str()));
        // The final record is written before reboot(2) is asked for.
        assert_eq!(actions.last(), Some(&Action::Reboot(kind)));
    }
}

#[test]
fn a_failed_syncfs_is_recorded_before_the_sync_and_the_reboot() {
    let mut m = up();
    m.handle(T0, Event::Signal(SIGUSR2));
    let actions = m.handle(secs(1), Event::SyncfsFailed(5));
    assert_eq!(
        actions,
        vec![Action::Record(Record {
            step: Some("syncfs"),
            error: Some(5),
            ..Record::new(MachineState::Stopping)
        })]
    );
    let actions = m.handle(secs(1), Event::SyncDone);
    assert_eq!(records(&actions)[0].result, Some("done"));
    assert_eq!(reboots(&actions), vec![StopKind::PowerOff]);
}

#[test]
fn a_group_that_could_not_be_killed_is_recorded_with_its_service() {
    let mut m = up();
    let failed = Event::GroupKillFailed {
        service: "felixd",
        errno: 13,
    };
    // Outside the final steps nothing asked for the kill.
    assert!(m.handle(T0, failed).is_empty());
    m.handle(T0, Event::Signal(SIGTERM));
    assert_eq!(
        m.handle(T0, failed),
        vec![Action::Record(Record {
            service: Some("felixd"),
            step: Some(GROUP_KILL_STEP),
            error: Some(13),
            ..Record::new(MachineState::Stopping)
        })]
    );
    // The machine goes on to the sync and the reboot as before.
    assert_eq!(
        reboots(&m.handle(secs(1), Event::SyncDone)),
        vec![StopKind::Reboot]
    );
}

#[test]
fn a_syncfs_failure_outside_the_sync_changes_nothing() {
    let mut m = up();
    assert!(m.handle(T0, Event::SyncfsFailed(5)).is_empty());
    m.handle(T0, Event::Signal(SIGUSR2));
    m.handle(secs(30), Event::Tick);
    // After the bound passed the machine is rebooting already.
    assert!(m.handle(secs(31), Event::SyncfsFailed(5)).is_empty());
}

/// I10, with the exception it allows: a bound that passed is recorded first.
#[test]
fn i10_a_hung_sync_is_recorded_then_reboots_anyway() {
    let mut m = up();
    m.handle(T0, Event::Signal(SIGUSR2));
    assert!(m.handle(secs(29), Event::Tick).is_empty());
    let actions = m.handle(secs(30), Event::Tick);
    let recs = records(&actions);
    assert_eq!(recs[0].result, Some("bound passed"));
    assert_eq!(reboots(&actions), vec![StopKind::PowerOff]);
    // A sync that finishes late does not reboot a second time.
    assert!(reboots(&m.handle(secs(31), Event::SyncDone)).is_empty());
}

#[test]
fn a_request_during_shutdown_only_turns_reboot_into_power_off() {
    let mut m = up();
    m.handle(T0, Event::Signal(SIGTERM));
    let actions = m.handle(T0, Event::Signal(SIGUSR2));
    assert_eq!(records(&actions)[0].action, Some("poweroff"));
    // A later reboot request does not undo it, and starts nothing new.
    let actions = m.handle(T0, Event::Signal(SIGTERM));
    assert_eq!(records(&actions)[0].action, Some("poweroff"));
    assert!(!actions.contains(&Action::StartSync));
    let actions = m.handle(secs(1), Event::SyncDone);
    assert_eq!(reboots(&actions), vec![StopKind::PowerOff]);
}

#[test]
fn a_request_while_rebooting_changes_the_retry() {
    let mut m = up();
    m.handle(T0, Event::Signal(SIGTERM));
    m.handle(T0, Event::SyncDone);
    m.handle(T0, Event::RebootFailed(1));
    m.handle(T0, Event::Signal(SIGUSR2));
    let actions = m.handle(T0 + REBOOT_RETRY, Event::Tick);
    assert_eq!(reboots(&actions), vec![StopKind::PowerOff]);
}

#[test]
fn other_signals_are_recorded_and_change_nothing() {
    let mut m = up();
    for signo in [SIGHUP, 3, 6, 10, 11, 30, 34, 64] {
        let actions = m.handle(T0, Event::Signal(signo));
        assert_eq!(
            actions,
            vec![Action::Record(Record {
                signal: Some(signo),
                action: Some("ignored"),
                ..Record::new(MachineState::Up)
            })]
        );
        assert_eq!(m.state(), MachineState::Up);
    }
}

#[test]
fn an_emergency_repeats_its_reason_and_still_stops() {
    let (mut m, actions) = Machine::start(BootOutcome::Emergency(FAILURE), T0);
    let first = records(&actions)[0];
    assert_eq!(first.machine, MachineState::Emergency);
    assert_eq!(first.step, Some("mount /proc"));
    assert_eq!(first.error, Some(2));
    assert!(!actions.iter().any(|a| matches!(a, Action::Reboot(_))));

    assert!(m.handle(secs(29), Event::Tick).is_empty());
    assert_eq!(records(&m.handle(secs(30), Event::Tick)), vec![first]);
    assert_eq!(m.next_deadline(), Some(secs(60)));

    let actions = m.handle(secs(31), Event::Signal(SIGUSR2));
    assert!(actions.contains(&Action::StartSync));
    let actions = m.handle(secs(32), Event::SyncDone);
    assert_eq!(reboots(&actions), vec![StopKind::PowerOff]);
}

#[test]
fn a_loop_that_cannot_hear_requests_powers_off() {
    let (mut m, actions) = Machine::start(BootOutcome::PowerOff(FAILURE), T0);
    assert_eq!(records(&actions)[0].machine, MachineState::Emergency);
    assert_eq!(records(&actions)[1].action, Some("poweroff"));
    assert!(actions.contains(&Action::StartSync));
    let actions = m.handle(T0 + SYNC_BOUND, Event::Tick);
    assert_eq!(reboots(&actions), vec![StopKind::PowerOff]);
}

/// I1: a failed reboot(2) is recorded and tried again; nothing gives up.
#[test]
fn i1_a_failed_reboot_is_retried() {
    let mut m = up();
    m.handle(T0, Event::Signal(SIGUSR2));
    m.handle(T0, Event::SyncDone);
    let actions = m.handle(T0, Event::RebootFailed(1));
    assert_eq!(records(&actions)[0].error, Some(1));
    assert_eq!(m.next_deadline(), Some(T0 + REBOOT_RETRY));
    assert!(
        m.handle(T0 + REBOOT_RETRY - Duration::from_millis(1), Event::Tick)
            .is_empty()
    );
    let actions = m.handle(T0 + REBOOT_RETRY, Event::Tick);
    assert_eq!(reboots(&actions), vec![StopKind::PowerOff]);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64: deterministic, so a failure reproduces from its seed.
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn event(&mut self) -> Event {
        match self.next() % 10 {
            0 => Event::Signal((self.next() % 65) as u32),
            1 => Event::Signal([SIGTERM, SIGINT, SIGUSR2][(self.next() % 3) as usize]),
            2 => Event::Signal(SIGCHLD),
            3 => Event::Reaped(self.next() % 4),
            4 => Event::SyncDone,
            8 => Event::SyncfsFailed(5),
            9 => Event::GroupKillFailed {
                service: "felixd",
                errno: 16,
            },
            7 => Event::SyncFailed(11),
            5 => Event::RebootFailed((self.next() % 40) as i32),
            _ => Event::Tick,
        }
    }
}

/// Random event sequences from every boot outcome, checking after each event:
/// - I1: once stopping, the machine always has a deadline to wake for, so a
///   failed step can never leave it wedged;
/// - I2: every SIGCHLD yields a reap;
/// - I10: reboot(2) is asked for only after the sync started and then
///   finished, could not run, or ran out its bound; the last two are
///   recorded first.
#[test]
fn i1_i2_i10_hold_over_random_event_sequences() {
    for seed in 1..=500u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let outcome = match seed % 3 {
            0 => BootOutcome::Up,
            1 => BootOutcome::Emergency(FAILURE),
            _ => BootOutcome::PowerOff(FAILURE),
        };
        let mut now = T0;
        let (mut m, first) = Machine::start(outcome, now);
        let mut sync_started_at = first.contains(&Action::StartSync).then_some(now);
        let mut sync_done = false;
        for _ in 0..200 {
            now += Duration::from_millis(rng.next() % 5000);
            let event = rng.event();
            let actions = m.handle(now, event);
            if event == Event::Signal(SIGCHLD) {
                assert!(actions.contains(&Action::Reap), "seed {seed}: I2");
            }
            if actions.contains(&Action::StartSync) {
                assert!(sync_started_at.is_none(), "seed {seed}: one sync per stop");
                // Final step 1 comes first, in the same batch, once.
                let kill = actions.iter().position(|a| *a == Action::KillGroups);
                let sync = actions.iter().position(|a| *a == Action::StartSync);
                assert!(
                    kill.is_some() && kill < sync,
                    "seed {seed}: kill before sync"
                );
                sync_started_at = Some(now);
            }
            if matches!(event, Event::SyncDone | Event::SyncFailed(_)) && sync_started_at.is_some()
            {
                sync_done = true;
            }
            if let Some(i) = actions.iter().position(|a| matches!(a, Action::Reboot(_))) {
                let started = sync_started_at.expect("reboot without a sync");
                let bound_passed = now >= started + SYNC_BOUND;
                assert!(sync_done || bound_passed, "seed {seed}: I10");
                if !sync_done {
                    assert!(
                        records(&actions[..i])
                            .iter()
                            .any(|r| r.result == Some("bound passed")),
                        "seed {seed}: bound not recorded"
                    );
                }
            }
            if actions.iter().any(|a| matches!(a, Action::Reboot(_))) {
                // reboot(2) returning means it failed; the loop says so at once.
                m.handle(now, Event::RebootFailed(1));
            }
            if m.state() == MachineState::Stopping {
                assert!(
                    m.next_deadline().is_some(),
                    "seed {seed}: I1, stopping with nothing to wake for"
                );
            }
        }
    }
}

#[test]
fn a_sync_with_no_thread_is_recorded_and_the_machine_goes_down() {
    let mut m = up();
    m.handle(T0, Event::Signal(SIGUSR2));
    let actions = m.handle(T0, Event::SyncFailed(11));
    let recs = records(&actions);
    assert_eq!(recs[0].result, Some("not run"));
    assert_eq!(recs[0].error, Some(11));
    assert_eq!(reboots(&actions), vec![StopKind::PowerOff]);
}

#[test]
fn the_power_button_powers_off_like_sigusr2() {
    for mut m in [up(), Machine::start(BootOutcome::Emergency(FAILURE), T0).0] {
        let actions = m.handle(T0, Event::PowerButton);
        assert_eq!(
            actions,
            vec![
                Action::Record(Record {
                    step: Some("power button"),
                    action: Some("poweroff"),
                    ..Record::new(MachineState::Stopping)
                }),
                Action::KillGroups,
                shutdown("clean"),
                Action::StartSync,
            ]
        );
        let actions = m.handle(secs(1), Event::SyncDone);
        assert_eq!(reboots(&actions), vec![StopKind::PowerOff]);
    }
}

#[test]
fn the_power_button_during_a_reboot_turns_it_into_power_off() {
    let mut m = up();
    m.handle(T0, Event::Signal(SIGTERM));
    let actions = m.handle(T0, Event::PowerButton);
    let rec = records(&actions)[0];
    assert_eq!(rec.step, Some("power button"));
    assert_eq!(rec.action, Some("poweroff"));
    assert!(!actions.contains(&Action::StartSync), "no second sync");
    assert_eq!(
        reboots(&m.handle(secs(1), Event::SyncDone)),
        vec![StopKind::PowerOff]
    );
    // Pressed again while rebooting: recorded, still power off, nothing new.
    let actions = m.handle(secs(2), Event::PowerButton);
    assert_eq!(records(&actions)[0].action, Some("poweroff"));
    assert!(reboots(&actions).is_empty());
}

#[test]
fn a_lost_power_button_is_recorded_in_the_current_state() {
    let mut m = up();
    let actions = m.handle(T0, Event::PowerButtonLost(19));
    assert_eq!(
        actions,
        vec![Action::Record(Record {
            step: Some("power button"),
            result: Some("device lost"),
            error: Some(19),
            ..Record::new(MachineState::Up)
        })]
    );
    assert_eq!(m.state(), MachineState::Up);
    let mut m = Machine::start(BootOutcome::Emergency(FAILURE), T0).0;
    assert_eq!(
        records(&m.handle(T0, Event::PowerButtonLost(19)))[0].machine,
        MachineState::Emergency
    );
}

mod with_services {
    use super::*;
    use crate::config::Kind;
    use crate::phases::{self, Phases, Spec};
    use crate::service::{self, Exit, Step};

    const NAMES: [&str; 2] = ["time", "felixd"];

    fn spec(phase: u8, stop_timeout_s: u32) -> Spec {
        Spec {
            name: NAMES[usize::from(phase)],
            phase,
            kind: Kind::LongRunning,
            stop_timeout_s,
            run_timeout_s: None,
            roles: &crate::config::ALL_ROLES,
            join_env: false,
            reboot_on_loss: false,
            children: false,
            holds_certificate: false,
            restart_fifo: None,
            first_boot: false,
            provisions: None,
        }
    }

    /// Two phases, one service each; both running.
    fn running() -> Machine {
        running_with(false)
    }

    /// The same, with felixd rebooting the machine on a lost launcher.
    fn running_with(reboot_on_loss: bool) -> Machine {
        let felixd = Spec {
            reboot_on_loss,
            ..spec(1, 30)
        };
        let phases = Phases::new(vec![spec(0, 5), felixd], 0);
        let (mut m, actions) = Machine::with_services(BootOutcome::Up, phases, T0);
        assert!(actions.contains(&Action::Service(0, service::Action::Start)));
        let actions = m.handle(T0, Event::Service(0, service::Event::Ready));
        assert!(actions.contains(&Action::Service(1, service::Action::Start)));
        m.handle(T0, Event::Service(1, service::Event::Ready));
        m
    }

    fn gone(m: &mut Machine, now: Duration, index: usize) -> Vec<Action> {
        let mut actions = m.handle(
            now,
            Event::Service(index, service::Event::Exited(Exit::Code(0))),
        );
        actions.extend(m.handle(
            now,
            Event::Service(index, service::Event::Emptied { random: 0 }),
        ));
        actions
    }

    /// First boot: the join in phase 0, a core-only service in phase 1.
    fn first_boot() -> Machine {
        first_boot_with(false)
    }

    /// The same, with the phase 1 service taking values from the join.
    fn first_boot_with(join_env: bool) -> Machine {
        let specs = vec![
            Spec {
                name: "join",
                phase: 0,
                kind: Kind::Once,
                stop_timeout_s: 5,
                run_timeout_s: Some(300),
                roles: &crate::config::ALL_ROLES,
                join_env: false,
                reboot_on_loss: false,
                children: false,
                holds_certificate: false,
                restart_fifo: None,
                first_boot: true,
                provisions: None,
            },
            Spec {
                name: "felix-controlplane",
                phase: 1,
                kind: Kind::LongRunning,
                stop_timeout_s: 30,
                run_timeout_s: None,
                roles: &[crate::config::Role::Core],
                join_env,
                reboot_on_loss: false,
                children: false,
                holds_certificate: false,
                restart_fifo: None,
                first_boot: false,
                provisions: None,
            },
        ];
        let phases = Phases::new(specs, 0).with_role(phases::Role::AfterJoin(0));
        let (mut m, _) = Machine::with_services(BootOutcome::Up, phases, T0);
        m.handle(T0, Event::Service(0, service::Event::Ready));
        let actions = gone(&mut m, T0, 0);
        assert!(actions.contains(&Action::ReadRole));
        assert!(!actions.contains(&Action::Service(1, service::Action::Start)));
        m
    }

    /// The join, at index 0, exits with `code` and the machine hears it.
    fn join_exits(m: &mut Machine, code: i32) -> Vec<Action> {
        m.handle(
            secs(1),
            Event::Service(0, service::Event::Exited(Exit::Code(code))),
        )
    }

    #[test]
    fn a_join_that_exits_75_has_its_fingerprint_read() {
        let mut m = Machine::with_services(
            BootOutcome::Up,
            Phases::new(
                vec![Spec {
                    name: "join",
                    phase: 0,
                    kind: Kind::Once,
                    stop_timeout_s: 5,
                    run_timeout_s: Some(300),
                    roles: &crate::config::ALL_ROLES,
                    join_env: false,
                    reboot_on_loss: false,
                    children: false,
                    holds_certificate: false,
                    restart_fifo: None,
                    first_boot: true,
                    provisions: None,
                }],
                0,
            )
            .with_role(phases::Role::AfterJoin(0)),
            T0,
        )
        .0;
        m.handle(T0, Event::Service(0, service::Event::Ready));
        let actions = join_exits(&mut m, 75);
        assert!(actions.contains(&Action::ReadFingerprint("join")));
        // Its record comes first, so the line follows the exit.
        let read = actions
            .iter()
            .position(|a| *a == Action::ReadFingerprint("join"))
            .unwrap();
        assert!(actions[..read].iter().any(|a| matches!(
            a,
            Action::Record(r) if r.service == Some("join") && r.code == Some(75)
        )));
    }

    #[test]
    fn only_the_join_s_75_reads_a_fingerprint() {
        // Another exit of the join.
        let mut m = Machine::with_services(
            BootOutcome::Up,
            Phases::new(
                vec![Spec {
                    first_boot: true,
                    provisions: None,
                    kind: Kind::Once,
                    ..spec(0, 5)
                }],
                0,
            ),
            T0,
        )
        .0;
        m.handle(T0, Event::Service(0, service::Event::Ready));
        let actions = join_exits(&mut m, 78);
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, Action::ReadFingerprint(_)))
        );
        // A 75 from a service that is not the join.
        let mut m = Machine::with_services(
            BootOutcome::Up,
            Phases::new(
                vec![Spec {
                    kind: Kind::Once,
                    ..spec(0, 5)
                }],
                0,
            ),
            T0,
        )
        .0;
        m.handle(T0, Event::Service(0, service::Event::Ready));
        let actions = join_exits(&mut m, 75);
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, Action::ReadFingerprint(_)))
        );
    }

    /// An issuer's provisioning service, `config_partition` with its
    /// `state_dir` `issuer`, alone in phase 0.
    fn provisioning() -> Machine {
        let specs = vec![Spec {
            name: "issuer-provision",
            kind: Kind::Once,
            run_timeout_s: Some(300),
            provisions: Some(crate::provisioning::Provisions {
                dir: "issuer",
                header: b"nl-issuer provisioning block v1",
            }),
            ..spec(0, 5)
        }];
        let (mut m, _) = Machine::with_services(BootOutcome::Up, Phases::new(specs, 0), T0);
        m.handle(T0, Event::Service(0, service::Event::Ready));
        m
    }

    fn reads_block(actions: &[Action]) -> bool {
        actions
            .iter()
            .any(|a| matches!(a, Action::ReadBlock { .. }))
    }

    #[test]
    fn a_provisioning_service_that_exits_75_has_its_block_read() {
        let mut m = provisioning();
        let actions = join_exits(&mut m, 75);
        let want = Action::ReadBlock {
            service: "issuer-provision",
            block: crate::provisioning::Provisions {
                dir: "issuer",
                header: b"nl-issuer provisioning block v1",
            },
        };
        let read = actions.iter().position(|a| *a == want).unwrap();
        // After its exit's record, so the block follows the exit.
        assert!(actions[..read].iter().any(|a| matches!(
            a,
            Action::Record(r) if r.service == Some("issuer-provision") && r.code == Some(75)
        )));
        // It is not the join: no fingerprint.
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, Action::ReadFingerprint(_)))
        );
    }

    #[test]
    fn only_the_provisioning_service_s_75_reads_a_block() {
        // Its other exits.
        for code in [0, 1, 78] {
            let mut m = provisioning();
            assert!(!reads_block(&join_exits(&mut m, code)), "{code}");
        }
        // The join's 75, and another `once` service's.
        for first_boot in [true, false] {
            let mut m = Machine::with_services(
                BootOutcome::Up,
                Phases::new(
                    vec![Spec {
                        first_boot,
                        kind: Kind::Once,
                        ..spec(0, 5)
                    }],
                    0,
                ),
                T0,
            )
            .0;
            m.handle(T0, Event::Service(0, service::Event::Ready));
            assert!(!reads_block(&join_exits(&mut m, 75)), "{first_boot}");
        }
    }

    /// Like the join, the provisioning service lets go of the config
    /// partition only once it is done after exit 0, and once.
    #[test]
    fn the_provisioning_service_done_releases_its_launcher_once() {
        let mut m = provisioning();
        let mut actions = join_exits(&mut m, 75);
        actions.extend(m.handle(
            secs(1),
            Event::Service(0, service::Event::Emptied { random: 0 }),
        ));
        assert_eq!(releases(&actions), 0);
        let mut actions = Vec::new();
        for s in 2..120 {
            actions.extend(m.handle(secs(s), Event::Tick));
            if actions.contains(&Action::Service(0, service::Action::Start)) {
                break;
            }
        }
        assert!(actions.contains(&Action::Service(0, service::Action::Start)));
        m.handle(secs(130), Event::Service(0, service::Event::Ready));
        let exited = m.handle(
            secs(131),
            Event::Service(0, service::Event::Exited(Exit::Code(0))),
        );
        assert_eq!(releases(&exited), 0);
        let emptied = m.handle(
            secs(131),
            Event::Service(0, service::Event::Emptied { random: 0 }),
        );
        assert_eq!(releases(&emptied), 1);
        assert!(emptied.contains(&Action::Service(0, service::Action::Release)));
        let mut rest = m.handle(secs(132), Event::Tick);
        rest.extend(m.handle(secs(133), Event::Request(StopKind::PowerOff)));
        assert_eq!(releases(&rest), 0);
    }

    /// Each line the worker sends is one record, in the order sent; a
    /// block that cannot be shown is one record with the reason.
    #[test]
    fn the_block_is_recorded_line_by_line_for_the_console() {
        let mut m = provisioning();
        let text = format!(
            "nl-issuer provisioning block v1\n{}\nAAAA\nfingerprint 0a1b-2c3d-4e5f-6789-abcd-ef01-2345-6789\n",
            "A".repeat(64)
        );
        let block = crate::provisioning::parse(text.as_bytes(), b"nl-issuer provisioning block v1")
            .unwrap();
        let mut shown = Vec::new();
        for line in block.lines() {
            shown.extend(m.handle(
                secs(1),
                Event::Block {
                    service: "issuer-provision",
                    read: Ok(*line),
                },
            ));
        }
        let want: Vec<Record> = block
            .lines()
            .iter()
            .map(|line| Record {
                service: Some("issuer-provision"),
                step: Some("provisioning"),
                block: Some(*line),
                ..Record::new(MachineState::Up)
            })
            .collect();
        assert_eq!(records(&shown), want);
        let bad = m.handle(
            secs(1),
            Event::Block {
                service: "issuer-provision",
                read: Err("block malformed"),
            },
        );
        assert_eq!(
            records(&bad),
            [Record {
                service: Some("issuer-provision"),
                step: Some("provisioning"),
                result: Some("block malformed"),
                ..Record::new(MachineState::Up)
            }]
        );
        assert_eq!(m.state(), MachineState::Up);
    }

    fn releases(actions: &[Action]) -> usize {
        actions
            .iter()
            .filter(|a| matches!(a, Action::Service(_, service::Action::Release)))
            .count()
    }

    /// The join's exit 0, once its group is empty, lets its launcher go, so
    /// the launcher closes the config partition; nothing else does.
    #[test]
    fn the_join_done_releases_its_launcher_once() {
        let specs = vec![Spec {
            name: "join",
            phase: 0,
            kind: Kind::Once,
            stop_timeout_s: 5,
            run_timeout_s: Some(300),
            roles: &crate::config::ALL_ROLES,
            join_env: false,
            reboot_on_loss: false,
            children: false,
            holds_certificate: false,
            restart_fifo: None,
            first_boot: true,
            provisions: None,
        }];
        let phases = Phases::new(specs, 0).with_role(phases::Role::AfterJoin(0));
        let (mut m, _) = Machine::with_services(BootOutcome::Up, phases, T0);
        m.handle(T0, Event::Service(0, service::Event::Ready));
        // A 75 is a retry: the launcher is kept for the next start.
        let mut actions = join_exits(&mut m, 75);
        actions.extend(m.handle(
            secs(1),
            Event::Service(0, service::Event::Emptied { random: 0 }),
        ));
        assert_eq!(releases(&actions), 0);
        // The retry starts once its backoff is over, and exits 0.
        let mut actions = Vec::new();
        for s in 2..120 {
            actions.extend(m.handle(secs(s), Event::Tick));
            if actions.contains(&Action::Service(0, service::Action::Start)) {
                break;
            }
        }
        assert!(actions.contains(&Action::Service(0, service::Action::Start)));
        m.handle(secs(130), Event::Service(0, service::Event::Ready));
        let exited = m.handle(
            secs(131),
            Event::Service(0, service::Event::Exited(Exit::Code(0))),
        );
        // Not until the group is empty.
        assert_eq!(releases(&exited), 0);
        let emptied = m.handle(
            secs(131),
            Event::Service(0, service::Event::Emptied { random: 0 }),
        );
        assert_eq!(releases(&emptied), 1);
        assert!(emptied.contains(&Action::Service(0, service::Action::Release)));
        // And never again, through the stop either.
        let mut rest = m.handle(secs(132), Event::Tick);
        rest.extend(m.handle(secs(133), Event::Request(StopKind::PowerOff)));
        assert_eq!(releases(&rest), 0);
    }

    /// An issuer's two provisioning services, each with its own block,
    /// both in phase 0.
    fn two_provisioning() -> Machine {
        let people = crate::provisioning::Provisions {
            dir: "people",
            header: b"nl-people provisioning block v1",
        };
        let specs = vec![
            Spec {
                name: "issuer-provision",
                kind: Kind::Once,
                run_timeout_s: Some(300),
                provisions: Some(crate::provisioning::Provisions {
                    dir: "issuer",
                    header: b"nl-issuer provisioning block v1",
                }),
                ..spec(0, 5)
            },
            Spec {
                name: "people-provision",
                kind: Kind::Once,
                run_timeout_s: Some(300),
                provisions: Some(people),
                ..spec(0, 5)
            },
        ];
        let (mut m, _) = Machine::with_services(BootOutcome::Up, Phases::new(specs, 0), T0);
        m.handle(T0, Event::Service(0, service::Event::Ready));
        m.handle(T0, Event::Service(1, service::Event::Ready));
        m
    }

    /// Each provisioning service's 75 reads its own block, under its own
    /// header; each one's exit 0 lets its own launcher go, once.
    #[test]
    fn two_provisioning_services_read_their_own_blocks_and_release_once_each() {
        let mut m = two_provisioning();
        let waiting = m.handle(
            secs(1),
            Event::Service(1, service::Event::Exited(Exit::Code(75))),
        );
        let reads: Vec<_> = waiting
            .iter()
            .filter_map(|a| match a {
                Action::ReadBlock { service, block } => Some((*service, block.dir, block.header)),
                _ => None,
            })
            .collect();
        assert_eq!(
            reads,
            [(
                "people-provision",
                "people",
                b"nl-people provisioning block v1".as_slice()
            )]
        );
        // A 75 is a retry: its launcher is kept.
        let emptied = m.handle(
            secs(1),
            Event::Service(1, service::Event::Emptied { random: 0 }),
        );
        assert_eq!(releases(&emptied), 0);
        let mut released = Vec::new();
        for index in [0, 1] {
            if index == 1 {
                for s in 2..120 {
                    if m.handle(secs(s), Event::Tick)
                        .contains(&Action::Service(1, service::Action::Start))
                    {
                        break;
                    }
                }
                m.handle(secs(130), Event::Service(1, service::Event::Ready));
            }
            let mut actions = m.handle(
                secs(131),
                Event::Service(index, service::Event::Exited(Exit::Code(0))),
            );
            actions.extend(m.handle(
                secs(131),
                Event::Service(index, service::Event::Emptied { random: 0 }),
            ));
            released.extend(actions.into_iter().filter_map(|a| match a {
                Action::Service(i, service::Action::Release) => Some(i),
                _ => None,
            }));
        }
        assert_eq!(released, [0, 1]);
        let mut rest = m.handle(secs(132), Event::Tick);
        rest.extend(m.handle(secs(133), Event::Request(StopKind::PowerOff)));
        assert_eq!(releases(&rest), 0);
    }

    /// A `once` service that is not the join keeps its launcher.
    #[test]
    fn only_the_join_is_released() {
        let mut m = Machine::with_services(
            BootOutcome::Up,
            Phases::new(
                vec![Spec {
                    kind: Kind::Once,
                    ..spec(0, 5)
                }],
                0,
            ),
            T0,
        )
        .0;
        m.handle(T0, Event::Service(0, service::Event::Ready));
        let actions = gone(&mut m, secs(1), 0);
        assert_eq!(releases(&actions), 0);
    }

    #[test]
    fn the_fingerprint_read_is_recorded_for_the_console() {
        let mut m = first_boot();
        let fingerprint =
            crate::approval::parse(b"0a1b 2c3d 4e5f 6789 abcd ef01 2345 6789\n").unwrap();
        let shown = m.handle(
            secs(1),
            Event::Fingerprint {
                service: "join",
                read: Ok(Some(fingerprint)),
            },
        );
        assert_eq!(
            records(&shown),
            [Record {
                service: Some("join"),
                step: Some("approval"),
                fingerprint: Some(fingerprint),
                ..Record::new(MachineState::Up)
            }]
        );
        // No file: nothing to show.
        let none = m.handle(
            secs(1),
            Event::Fingerprint {
                service: "join",
                read: Ok(None),
            },
        );
        assert!(none.is_empty());
        // A malformed file is recorded, never shown, and degrades nothing.
        let bad = m.handle(
            secs(1),
            Event::Fingerprint {
                service: "join",
                read: Err("fingerprint malformed"),
            },
        );
        assert_eq!(
            records(&bad),
            [Record {
                service: Some("join"),
                step: Some("approval"),
                result: Some("fingerprint malformed"),
                ..Record::new(MachineState::Up)
            }]
        );
        assert_eq!(m.state(), MachineState::Up);
    }

    #[test]
    fn the_role_read_after_the_join_starts_the_services_for_it() {
        let mut m = first_boot();
        let actions = m.handle(secs(1), Event::Role(Ok(crate::config::Role::Core)));
        assert!(actions.contains(&Action::Service(1, service::Action::Start)));
        assert_eq!(m.state(), MachineState::Up);
    }

    #[test]
    fn no_role_after_the_join_is_recorded_and_degrades_the_machine() {
        let mut m = first_boot();
        let actions = m.handle(secs(1), Event::Role(Err("unknown role")));
        assert!(!actions.contains(&Action::Service(1, service::Action::Start)));
        assert_eq!(
            records(&actions),
            [
                Record {
                    step: Some("role"),
                    result: Some("unknown role"),
                    ..Record::new(MachineState::Up)
                },
                Record::new(MachineState::Degraded),
            ]
        );
        assert_eq!(m.state(), MachineState::Degraded);
    }

    #[test]
    fn an_env_that_cannot_be_used_is_recorded_and_degrades_the_machine() {
        let mut m = first_boot_with(true);
        let mut actions = m.handle(secs(1), Event::Env(Err("join env too large")));
        actions.extend(m.handle(secs(1), Event::Role(Ok(crate::config::Role::Core))));
        assert!(!actions.contains(&Action::Service(1, service::Action::Start)));
        assert_eq!(
            records(&actions),
            [
                Record {
                    step: Some("join env"),
                    result: Some("join env too large"),
                    ..Record::new(MachineState::Up)
                },
                Record::new(MachineState::Degraded),
            ]
        );
    }

    #[test]
    fn a_good_env_starts_the_service_that_needs_it() {
        let mut m = first_boot_with(true);
        assert!(m.handle(secs(1), Event::Env(Ok(()))).is_empty());
        let actions = m.handle(secs(1), Event::Role(Ok(crate::config::Role::Core)));
        assert!(actions.contains(&Action::Service(1, service::Action::Start)));
        assert_eq!(m.state(), MachineState::Up);
    }

    #[test]
    fn an_invalid_role_at_boot_is_recorded_once_the_machine_is_up() {
        let phases = Phases::new(vec![spec(0, 5)], 0)
            .with_role(phases::Role::Missing("role file too large"));
        let (m, actions) = Machine::with_services(BootOutcome::Up, phases, T0);
        assert_eq!(
            records(&actions)[..3],
            [
                Record::new(MachineState::Up),
                Record {
                    step: Some("role"),
                    result: Some("role file too large"),
                    ..Record::new(MachineState::Up)
                },
                Record::new(MachineState::Degraded),
            ]
        );
        assert!(actions.contains(&Action::Service(0, service::Action::Start)));
        assert_eq!(m.state(), MachineState::Degraded);
    }

    #[test]
    fn services_start_once_the_machine_is_up() {
        let phases = Phases::new(vec![spec(0, 5)], 0);
        let (m, actions) = Machine::with_services(BootOutcome::Up, phases, T0);
        assert_eq!(
            actions,
            [
                Action::Reap,
                Action::Record(Record::new(MachineState::Up)),
                Action::Service(0, service::Action::Start),
                Action::Record(Record {
                    service: Some("time"),
                    state: Some("starting"),
                    ..Record::new(MachineState::Up)
                }),
            ]
        );
        // The start bound.
        assert_eq!(m.next_deadline(), Some(secs(10)));
    }

    #[test]
    fn an_emergency_starts_no_service() {
        let phases = Phases::new(vec![spec(0, 5)], 0);
        let (mut m, actions) = Machine::with_services(BootOutcome::Emergency(FAILURE), phases, T0);
        assert!(!actions.iter().any(|a| matches!(a, Action::Service(..))));
        let actions = m.handle(secs(1), Event::Signal(SIGTERM));
        assert!(actions.contains(&Action::StartSync));
    }

    #[test]
    fn a_stop_stops_the_services_before_the_sync() {
        let mut m = running();
        let actions = m.handle(secs(1), Event::Signal(SIGTERM));
        assert!(actions.contains(&Action::Service(1, service::Action::Term)));
        assert!(!actions.contains(&Action::StartSync));
        assert_eq!(m.state(), MachineState::Stopping);
        assert_eq!(m.next_deadline(), Some(secs(31)));
        let actions = gone(&mut m, secs(2), 1);
        assert!(actions.contains(&Action::Service(0, service::Action::Term)));
        assert!(!actions.contains(&Action::StartSync));
        let actions = gone(&mut m, secs(3), 0);
        // Every service exited on its own: the shutdown record says so,
        // ahead of the sync that covers it.
        let at = |a: &Action| actions.iter().position(|b| b == a);
        assert!(at(&Action::KillGroups).unwrap() < at(&shutdown("clean")).unwrap());
        assert!(at(&shutdown("clean")).unwrap() < at(&Action::StartSync).unwrap());
        assert_eq!(m.next_deadline(), Some(secs(3) + SYNC_BOUND));
        // A launcher that exits now changes nothing.
        assert!(
            m.handle(secs(4), Event::Service(0, service::Event::LauncherLost))
                .is_empty()
        );
    }

    #[test]
    fn a_service_that_ignores_sigterm_is_killed_at_its_deadline() {
        let mut m = running();
        m.handle(secs(1), Event::Signal(SIGUSR2));
        let actions = m.handle(secs(31), Event::Tick);
        assert!(actions.contains(&Action::Service(1, service::Action::Kill)));
        // The group can empty before the killed process is reaped: the
        // service waits for its exit before the next phase is stopped.
        let actions = m.handle(
            secs(31),
            Event::Service(1, service::Event::Emptied { random: 0 }),
        );
        assert!(!actions.contains(&Action::Service(0, service::Action::Term)));
        let actions = m.handle(
            secs(31),
            Event::Service(1, service::Event::Exited(Exit::Signal(9))),
        );
        assert!(actions.contains(&Action::Service(0, service::Action::Term)));
        let actions = gone(&mut m, secs(32), 0);
        assert!(actions.contains(&Action::StartSync));
        assert!(actions.contains(&shutdown("forced")));
        assert_eq!(
            reboots(&m.handle(secs(33), Event::SyncDone)),
            [StopKind::PowerOff]
        );
    }

    #[test]
    fn a_second_request_while_services_stop_only_turns_reboot_into_power_off() {
        let mut m = running();
        m.handle(secs(1), Event::Signal(SIGTERM));
        let actions = m.handle(secs(2), Event::Signal(SIGUSR2));
        // No second round of SIGTERM.
        assert!(!actions.iter().any(|a| matches!(a, Action::Service(..))));
        gone(&mut m, secs(3), 1);
        gone(&mut m, secs(4), 0);
        assert_eq!(
            reboots(&m.handle(secs(5), Event::SyncDone)),
            [StopKind::PowerOff]
        );
    }

    #[test]
    fn a_service_that_fails_for_good_makes_the_machine_degraded() {
        let phases = Phases::new(vec![spec(0, 5), spec(0, 5)], 0);
        let (mut m, _) = Machine::with_services(BootOutcome::Up, phases, T0);
        let failed = |m: &mut Machine, index: usize| {
            m.handle(
                T0,
                Event::Service(
                    index,
                    service::Event::SetupFailed {
                        step: Step::Execve,
                        errno: 2,
                    },
                ),
            );
            m.handle(
                T0,
                Event::Service(index, service::Event::Emptied { random: 0 }),
            )
        };
        let actions = failed(&mut m, 0);
        assert_eq!(
            records(&actions),
            [
                Record {
                    service: Some("time"),
                    state: Some("failed"),
                    step: Some("execve"),
                    error: Some(2),
                    ..Record::new(MachineState::Up)
                },
                Record::new(MachineState::Degraded),
            ]
        );
        assert_eq!(m.state(), MachineState::Degraded);
        // Recorded once.
        let again = records(&failed(&mut m, 1));
        assert!(!again.contains(&Record::new(MachineState::Degraded)));
        // Ignored signals now carry the state.
        let actions = m.handle(T0, Event::Signal(SIGHUP));
        assert_eq!(
            records(&actions).first().map(|r| r.machine),
            Some(MachineState::Degraded)
        );
        // A stop still stops.
        let actions = m.handle(secs(1), Event::Signal(SIGTERM));
        assert!(actions.contains(&Action::StartSync));
    }

    #[test]
    fn a_lost_launcher_makes_the_machine_degraded() {
        let mut m = running();
        let actions = m.handle(secs(1), Event::Service(1, service::Event::LauncherLost));
        assert_eq!(
            records(&actions),
            [
                Record {
                    service: Some("felixd"),
                    state: Some("failed"),
                    result: Some("launcher lost"),
                    ..Record::new(MachineState::Up)
                },
                Record::new(MachineState::Degraded)
            ]
        );
    }

    /// I23's machine trace: felixd loses its launcher while it runs, and
    /// later needs a start. Returns the actions of that start.
    fn felixd_needs_a_start(m: &mut Machine, ledger: Option<Ledger>) -> Vec<Action> {
        if let Some(l) = ledger {
            assert!(m.handle(T0, Event::Ledger(l)).is_empty());
        }
        let lost = m.handle(secs(1), Event::Service(1, service::Event::LauncherLost));
        assert!(
            !lost.contains(&Action::SyncRecords),
            "a lost launcher alone"
        );
        assert!(reboots(&lost).is_empty());
        let mut actions = gone(m, secs(2), 1);
        // The restart after its backoff, which has no launcher to go to.
        actions.extend(m.handle(secs(60), Event::Tick));
        actions
    }

    fn ledger(recent: [Option<Duration>; 2], reach: Duration, complete: bool) -> Ledger {
        Ledger {
            count: 9,
            recent,
            reach,
            complete,
        }
    }

    fn loss_records(actions: &[Action]) -> Vec<Record> {
        records(actions)
            .into_iter()
            .filter(|r| r.step == Some(ledger::STEP))
            .collect()
    }

    #[test]
    fn i23_within_the_limit_a_lost_launcher_reboots_after_its_record_is_synced() {
        let mut m = running_with(true);
        let actions = felixd_needs_a_start(&mut m, Some(ledger([None; 2], Duration::ZERO, true)));
        assert_eq!(
            loss_records(&actions),
            [Record {
                service: Some("felixd"),
                action: Some("reboot"),
                step: Some(ledger::STEP),
                ..Record::new(MachineState::Degraded)
            }]
        );
        // The sync comes after the record, and nothing stops before it.
        let record = actions
            .iter()
            .position(|a| matches!(a, Action::Record(r) if r.step == Some(ledger::STEP)));
        let sync = actions.iter().position(|a| *a == Action::SyncRecords);
        assert!(record < sync && sync.is_some());
        assert_eq!(m.state(), MachineState::Degraded);
        assert!(!actions.contains(&Action::Service(0, service::Action::Term)));

        let actions = m.handle(secs(61), Event::RecordsSynced(Ok(())));
        assert_eq!(
            records(&actions)[0],
            Record {
                service: Some("felixd"),
                action: Some("reboot"),
                step: Some("launcher lost"),
                ..Record::new(MachineState::Stopping)
            }
        );
        // An ordered shutdown, then reboot(2).
        let mut actions = m.handle(
            secs(62),
            Event::Service(0, service::Event::Exited(Exit::Code(0))),
        );
        actions.extend(m.handle(
            secs(62),
            Event::Service(0, service::Event::Emptied { random: 0 }),
        ));
        assert!(actions.contains(&Action::StartSync));
        assert_eq!(
            reboots(&m.handle(secs(63), Event::SyncDone)),
            [StopKind::Reboot]
        );
    }

    #[test]
    fn i23_two_reboots_in_the_last_day_leave_the_service_failed() {
        let mut m = running_with(true);
        let recent = [
            Some(Duration::from_secs(3600)),
            Some(Duration::from_secs(20 * 3600)),
        ];
        let actions = felixd_needs_a_start(&mut m, Some(ledger(recent, Duration::ZERO, true)));
        assert_eq!(
            loss_records(&actions),
            [Record {
                service: Some("felixd"),
                step: Some(ledger::STEP),
                result: Some("limit reached"),
                ..Record::new(MachineState::Degraded)
            }]
        );
        assert!(!actions.contains(&Action::SyncRecords));
        assert_eq!(m.state(), MachineState::Degraded);
    }

    #[test]
    fn i23_records_that_cannot_show_the_count_give_no_reboot() {
        for l in [
            None,
            Some(ledger([None; 2], Duration::from_secs(3600), false)),
        ] {
            let mut m = running_with(true);
            let actions = felixd_needs_a_start(&mut m, l);
            assert_eq!(loss_records(&actions)[0].result, Some("count unknown"));
            assert!(!actions.contains(&Action::SyncRecords));
        }
    }

    #[test]
    fn i23_a_record_that_could_not_be_synced_gives_no_reboot() {
        let mut m = running_with(true);
        felixd_needs_a_start(&mut m, Some(ledger([None; 2], Duration::ZERO, true)));
        let actions = m.handle(secs(61), Event::RecordsSynced(Err(5)));
        assert_eq!(
            records(&actions),
            [Record {
                service: Some("felixd"),
                step: Some(ledger::STEP),
                result: Some("record not written"),
                error: Some(5),
                ..Record::new(MachineState::Degraded)
            }]
        );
        assert_eq!(m.state(), MachineState::Degraded);
        // A later sync result changes nothing.
        assert!(m.handle(secs(62), Event::RecordsSynced(Ok(()))).is_empty());
    }

    #[test]
    fn i23_a_service_without_the_setting_stays_failed() {
        let mut m = running_with(false);
        let actions = felixd_needs_a_start(&mut m, Some(ledger([None; 2], Duration::ZERO, true)));
        assert!(loss_records(&actions).is_empty());
        assert!(!actions.contains(&Action::SyncRecords));
        assert!(actions.iter().any(|a| matches!(
            a,
            Action::Record(r) if r.state == Some("failed")
        )));
    }

    #[test]
    fn i23_a_stop_while_the_record_syncs_goes_on_as_asked() {
        let mut m = running_with(true);
        felixd_needs_a_start(&mut m, Some(ledger([None; 2], Duration::ZERO, true)));
        m.handle(secs(61), Event::Request(StopKind::PowerOff));
        let actions = m.handle(secs(61), Event::RecordsSynced(Ok(())));
        assert!(records(&actions).is_empty());
    }

    // The clock watch (T69, #270). "time" is service 0.

    fn sample(boot_s: i64, place_ms: i64, synced: bool) -> clock_watch::Sample {
        let boot = i128::from(boot_s) * 1_000_000_000;
        clock_watch::Sample {
            boot_ns: boot,
            real_ns: 1_766_000_000_000_000_000 + boot + i128::from(place_ms) * 1_000_000,
            mono_ns: boot,
            raw_ns: boot,
            synced,
        }
    }

    fn clock_records(actions: &[Action]) -> Vec<Record> {
        records(actions)
            .into_iter()
            .filter(|r| r.step == Some(clock_watch::STEP))
            .collect()
    }

    /// Running, its ledger read, and the clock synced and read once.
    fn watching(recent: [Option<Duration>; 2]) -> Machine {
        let mut m = running();
        assert!(
            m.handle(T0, Event::Ledger(ledger(recent, Duration::ZERO, true)))
                .is_empty()
        );
        let read = Event::ClockRead {
            sample: sample(1, 0, true),
            hourly: false,
        };
        assert!(m.handle(T0, read).is_empty());
        m
    }

    #[test]
    fn t69_a_step_past_a_second_after_the_sync_reboots_as_a_lost_time_launcher() {
        let mut m = watching([None; 2]);
        // A leap second passes.
        assert!(
            m.handle(secs(10), Event::ClockSet(sample(2, 1000, true)))
                .is_empty()
        );
        let actions = m.handle(secs(11), Event::ClockSet(sample(3, 2101, true)));
        assert_eq!(
            clock_records(&actions),
            [Record {
                step: Some(clock_watch::STEP),
                result: Some("step"),
                clock_ms: Some(1101),
                ..Record::new(MachineState::Up)
            }]
        );
        assert_eq!(
            loss_records(&actions),
            [Record {
                service: Some("time"),
                action: Some("reboot"),
                step: Some(ledger::STEP),
                ..Record::new(MachineState::Up)
            }]
        );
        assert!(actions.contains(&Action::SyncRecords));
        let actions = m.handle(secs(12), Event::RecordsSynced(Ok(())));
        assert_eq!(records(&actions)[0].action, Some("reboot"));
        assert_eq!(m.state(), MachineState::Stopping);
    }

    #[test]
    fn t69_at_the_reboot_limit_the_time_service_is_retired_and_the_machine_degraded() {
        let hour = Duration::from_secs(3600);
        let mut m = watching([Some(hour), Some(2 * hour)]);
        let actions = m.handle(secs(10), Event::ClockSet(sample(2, -5000, true)));
        assert_eq!(clock_records(&actions)[0].clock_ms, Some(-5000));
        assert_eq!(loss_records(&actions)[0].result, Some("limit reached"));
        assert!(!actions.contains(&Action::SyncRecords));
        // Its instance is killed, and it fails once its group is empty.
        assert!(actions.contains(&Action::Service(0, service::Action::Kill)));
        assert_eq!(m.state(), MachineState::Degraded);
        let mut actions = m.handle(
            secs(11),
            Event::Service(0, service::Event::Exited(Exit::Signal(9))),
        );
        actions.extend(m.handle(
            secs(11),
            Event::Service(0, service::Event::Emptied { random: 0 }),
        ));
        let failed: Vec<Record> = records(&actions)
            .into_iter()
            .filter(|r| r.service == Some("time") && r.state == Some("failed"))
            .collect();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].result, Some("retired"));
        // Never started again.
        let later = m.handle(secs(120), Event::Tick);
        assert!(!later.contains(&Action::Service(0, service::Action::Start)));
        assert!(reboots(&later).is_empty());
    }

    #[test]
    fn t69_before_the_sync_only_a_started_certificate_holder_bounds_the_step() {
        // No holder: an hour's step passes.
        let mut m = running();
        m.handle(T0, Event::Ledger(ledger([None; 2], Duration::ZERO, true)));
        m.handle(
            T0,
            Event::ClockRead {
                sample: sample(1, 0, false),
                hourly: false,
            },
        );
        assert!(
            m.handle(secs(10), Event::ClockSet(sample(2, 3_600_000, false)))
                .is_empty()
        );

        // felixd holds a certificate and has started: one 60 s step passes,
        // a second does not.
        let felixd = Spec {
            holds_certificate: true,
            ..spec(1, 30)
        };
        let phases = Phases::new(vec![spec(0, 5), felixd], 0);
        let (mut m, _) = Machine::with_services(BootOutcome::Up, phases, T0);
        m.handle(T0, Event::Service(0, service::Event::Ready));
        m.handle(T0, Event::Ledger(ledger([None; 2], Duration::ZERO, true)));
        m.handle(
            T0,
            Event::ClockRead {
                sample: sample(1, 0, false),
                hourly: false,
            },
        );
        assert!(
            m.handle(secs(10), Event::ClockSet(sample(2, 60_000, false)))
                .is_empty()
        );
        let actions = m.handle(secs(11), Event::ClockSet(sample(3, 61_000, false)));
        assert_eq!(clock_records(&actions)[0].result, Some("step before sync"));
    }

    #[test]
    fn t69_bare_metal_first_boot_step_outside_bounds_reboots() {
        let build = Duration::from_secs(1_800_000_000);
        let mut m = running();
        m.set_clock_bounds(build, clock_watch::MAX_FORWARD_FROM_BUILD);
        m.handle(T0, Event::Ledger(ledger([None; 2], Duration::ZERO, true)));
        let s = |boot_s: i64, real_s: i64| clock_watch::Sample {
            boot_ns: i128::from(boot_s) * 1_000_000_000,
            real_ns: i128::from(real_s) * 1_000_000_000,
            mono_ns: i128::from(boot_s) * 1_000_000_000,
            raw_ns: i128::from(boot_s) * 1_000_000_000,
            synced: false,
        };
        assert!(
            m.handle(
                T0,
                Event::ClockRead {
                    sample: s(1, 0),
                    hourly: false,
                }
            )
            .is_empty()
        );
        // Attacker jumps the clock 10 years ahead past build_time + MAX_FORWARD_FROM_BUILD.
        let far = 1_800_000_000 + 10 * 365 * 86_400;
        let actions = m.handle(secs(10), Event::ClockSet(s(2, far)));
        assert_eq!(
            clock_records(&actions)[0].result,
            Some("step past forward bound")
        );
        assert_eq!(loss_records(&actions)[0].service, Some("time"));
        assert!(actions.contains(&Action::SyncRecords));
    }

    #[test]
    fn a_pools_children_go_once_their_service_is_stopped_or_failed() {
        let felixd = Spec {
            children: true,
            ..spec(1, 30)
        };
        let phases = Phases::new(vec![spec(0, 5), felixd], 0);
        let (mut m, _) = Machine::with_services(BootOutcome::Up, phases, T0);
        m.handle(T0, Event::Service(0, service::Event::Ready));
        m.handle(T0, Event::Service(1, service::Event::Ready));
        // A crash and restart keep them: a restarted service finds them in
        // `slots`.
        let actions = gone(&mut m, secs(1), 1);
        assert!(!actions.contains(&Action::Service(1, service::Action::KillChildren)));
        // Lost for good: they go.
        let actions = m.handle(secs(2), Event::Service(1, service::Event::LauncherLost));
        assert!(actions.contains(&Action::Service(1, service::Action::KillChildren)));
        // A service with no pool never sends it.
        let actions = m.handle(secs(3), Event::Service(0, service::Event::LauncherLost));
        assert!(!actions.contains(&Action::Service(0, service::Action::KillChildren)));
    }

    #[test]
    fn t69_the_hourly_uptime_record_asks_for_a_clock_reading() {
        let mut m = running();
        let actions = m.handle(T0 + UPTIME_EVERY, Event::Tick);
        let uptime = actions
            .iter()
            .position(|a| matches!(a, Action::Record(r) if r.step == Some("uptime")));
        let sample = actions.iter().position(|a| *a == Action::SampleClock);
        assert!(uptime.is_some() && uptime < sample);
    }

    /// The two services, felixd with a restart FIFO of its own.
    fn restartable() -> Machine {
        let felixd = Spec {
            restart_fifo: Some("felixd"),
            ..spec(1, 30)
        };
        let phases = Phases::new(vec![spec(0, 5), felixd], 0);
        let (mut m, _) = Machine::with_services(BootOutcome::Up, phases, T0);
        m.handle(T0, Event::Service(0, service::Event::Ready));
        m.handle(T0, Event::Service(1, service::Event::Ready));
        m
    }

    #[test]
    fn a_restart_request_restarts_its_service_and_is_recorded() {
        let mut m = restartable();
        let actions = m.handle(secs(60), Event::Restart("felixd"));
        assert_eq!(
            actions,
            [
                Action::Service(1, service::Action::Term),
                Action::Record(Record {
                    service: Some("felixd"),
                    state: Some("restarting"),
                    step: Some("restart fifo"),
                    ..Record::new(MachineState::Up)
                }),
            ]
        );
        m.handle(
            secs(61),
            Event::Service(1, service::Event::Exited(Exit::Signal(15))),
        );
        let actions = m.handle(
            secs(61),
            Event::Service(1, service::Event::Emptied { random: 0 }),
        );
        assert!(actions.contains(&Action::Service(1, service::Action::Start)));
        // A restart is no failure: the machine stays `up`.
        assert_eq!(m.state(), MachineState::Up);
    }

    #[test]
    fn a_deferred_restart_request_is_recorded_without_a_state() {
        let mut m = restartable();
        assert_eq!(
            m.handle(secs(10), Event::Restart("felixd")),
            [Action::Record(Record {
                service: Some("felixd"),
                step: Some("restart fifo"),
                result: Some("deferred until it has run 60 s"),
                ..Record::new(MachineState::Up)
            })]
        );
        // It wakes the loop for the restart.
        assert_eq!(m.next_deadline(), Some(secs(60)));
        assert!(
            m.handle(secs(60), Event::Tick)
                .contains(&Action::Service(1, service::Action::Term))
        );
    }

    #[test]
    fn a_restart_request_for_no_service_here_is_recorded() {
        let mut m = restartable();
        assert_eq!(
            m.handle(secs(60), Event::Restart("broker")),
            [Action::Record(Record {
                service: Some("broker"),
                step: Some("restart fifo"),
                result: Some("ignored, no such service here"),
                ..Record::new(MachineState::Up)
            })]
        );
    }

    #[test]
    fn a_restart_request_during_the_shutdown_restarts_nothing() {
        let mut m = restartable();
        m.handle(secs(60), Event::Signal(SIGTERM));
        let actions = m.handle(secs(60), Event::Restart("felixd"));
        assert!(!actions.contains(&Action::Service(1, service::Action::Start)));
        assert!(!actions.contains(&Action::Service(1, service::Action::Term)));
        assert!(
            records(&actions)
                .iter()
                .all(|r| r.result == Some("ignored, not running")),
            "{actions:?}"
        );
    }
}

#[test]
fn an_uptime_record_goes_out_every_hour() {
    let mut m = up();
    assert!(
        m.handle(T0 + UPTIME_EVERY - Duration::from_millis(1), Event::Tick)
            .is_empty()
    );
    let actions = m.handle(T0 + UPTIME_EVERY, Event::Tick);
    // Then the clock reading for the hourly slew check (T69).
    assert_eq!(
        actions,
        [
            Action::Record(Record {
                step: Some("uptime"),
                ..Record::new(MachineState::Up)
            }),
            Action::SampleClock
        ]
    );
    assert_eq!(m.next_deadline(), Some(T0 + 2 * UPTIME_EVERY));
}

#[test]
fn service_reports_become_records() {
    use crate::service::{End, Exit, Report, Step, Why};
    let up = MachineState::Up;
    let rec = |report| service_record(up, "time", report);
    let base = |state| Record {
        service: Some("time"),
        state: Some(state),
        ..Record::new(up)
    };
    let cases = [
        (Report::Running, base("running")),
        (
            Report::Exited(End::Exit(Exit::Code(3))),
            Record {
                code: Some(3),
                ..base("exited")
            },
        ),
        (
            Report::Exited(End::Exit(Exit::Signal(9))),
            Record {
                signal: Some(9),
                ..base("exited")
            },
        ),
        (
            Report::Exited(End::StartBound),
            Record {
                result: Some("start bound passed"),
                ..base("exited")
            },
        ),
        (
            Report::Exited(End::RunTimeout),
            Record {
                result: Some("run timeout passed"),
                ..base("exited")
            },
        ),
        (
            Report::Exited(End::Vanished),
            Record {
                result: Some("exited before ready"),
                ..base("exited")
            },
        ),
        (
            Report::Backoff(Duration::from_millis(1250)),
            Record {
                delay: Some(Duration::from_millis(1250)),
                ..base("backoff")
            },
        ),
        (
            Report::Failed(Why::Setup {
                step: Step::Landlock,
                errno: 22,
            }),
            Record {
                step: Some("landlock"),
                error: Some(22),
                ..base("failed")
            },
        ),
        (
            Report::Failed(Why::LauncherLost),
            Record {
                result: Some("launcher lost"),
                ..base("failed")
            },
        ),
        (Report::CrashLooping, base("crash-looping")),
        (Report::KilledAtDeadline, base("killed-at-deadline")),
    ];
    for (report, want) in cases {
        assert_eq!(rec(report), want, "{report:?}");
    }
}

#[test]
fn a_request_stops_like_a_signal_and_names_the_fifo() {
    for (kind, action) in [
        (StopKind::PowerOff, "poweroff"),
        (StopKind::Reboot, "reboot"),
    ] {
        let mut m = up();
        let actions = m.handle(T0, Event::Request(kind));
        assert_eq!(
            actions,
            vec![
                Action::Record(Record {
                    step: Some("request fifo"),
                    action: Some(action),
                    ..Record::new(MachineState::Stopping)
                }),
                Action::KillGroups,
                shutdown("clean"),
                Action::StartSync,
            ]
        );
        assert_eq!(reboots(&m.handle(secs(1), Event::SyncDone)), vec![kind]);
    }
}

#[test]
fn a_power_off_request_during_a_reboot_turns_it_into_power_off() {
    let mut m = up();
    m.handle(T0, Event::Request(StopKind::Reboot));
    let actions = m.handle(T0, Event::Request(StopKind::PowerOff));
    assert!(!actions.contains(&Action::StartSync), "no second sync");
    assert_eq!(
        reboots(&m.handle(secs(1), Event::SyncDone)),
        vec![StopKind::PowerOff]
    );
}

#[test]
fn a_lost_restart_fifo_is_recorded_and_changes_nothing() {
    let mut m = up();
    let actions = m.handle(
        T0,
        Event::RestartLost {
            family: "control-plane",
            errno: 5,
        },
    );
    assert_eq!(
        actions,
        vec![Action::Record(Record {
            service: Some("control-plane"),
            step: Some("restart fifo"),
            result: Some("lost"),
            error: Some(5),
            ..Record::new(MachineState::Up)
        })]
    );
    assert_eq!(m.state(), MachineState::Up);
}

#[test]
fn a_restart_request_in_an_emergency_does_nothing() {
    let mut m = Machine::start(BootOutcome::Emergency(FAILURE), T0).0;
    assert!(m.handle(T0, Event::Restart("control-plane")).is_empty());
}

#[test]
fn a_lost_request_fifo_is_recorded_and_changes_nothing() {
    let mut m = up();
    let actions = m.handle(T0, Event::RequestLost(5));
    assert_eq!(
        actions,
        vec![Action::Record(Record {
            step: Some("request fifo"),
            result: Some("lost"),
            error: Some(5),
            ..Record::new(MachineState::Up)
        })]
    );
    assert_eq!(m.state(), MachineState::Up);
}
