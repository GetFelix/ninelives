// Test arithmetic on small, known values.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::config::tests::VALID;
use crate::select::RoleFile;
use crate::service::{Exit, Report};

const T0: Duration = Duration::from_secs(5);
const MID: u32 = 250;

fn secs(s: u64) -> Duration {
    T0 + Duration::from_secs(s)
}

fn long(phase: u8, stop_timeout_s: u32) -> Spec {
    Spec {
        name: "test",
        phase,
        kind: Kind::LongRunning,
        stop_timeout_s,
        run_timeout_s: None,
        roles: &ALL_ROLES,
        join_env: false,
        reboot_on_loss: false,
        children: false,
        holds_certificate: false,
        restart_fifo: None,
        first_boot: false,
        provisions: None,
    }
}

fn once(phase: u8) -> Spec {
    Spec {
        name: "test",
        phase,
        kind: Kind::Once,
        stop_timeout_s: 5,
        run_timeout_s: Some(300),
        roles: &ALL_ROLES,
        join_env: false,
        reboot_on_loss: false,
        children: false,
        holds_certificate: false,
        restart_fifo: None,
        first_boot: false,
        provisions: None,
    }
}

/// The indices of the services the actions start.
fn started(actions: &[Action]) -> Vec<usize> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Service(i, service::Action::Start) => Some(*i),
            _ => None,
        })
        .collect()
}

/// The indices of the services the actions send `SIGTERM` to.
fn termed(actions: &[Action]) -> Vec<usize> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Service(i, service::Action::Term) => Some(*i),
            _ => None,
        })
        .collect()
}

/// The indices of the services killed at a deadline or a latest time.
fn killed_at_deadline(actions: &[Action]) -> Vec<usize> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Service(i, service::Action::Report(Report::KilledAtDeadline)) => Some(*i),
            _ => None,
        })
        .collect()
}

fn ready(p: &mut Phases, now: Duration, index: usize) -> Vec<Action> {
    p.handle(now, Event::Service(index, service::Event::Ready))
}

/// The service at `index` exits with `code` and its cgroup empties.
fn exits(p: &mut Phases, now: Duration, index: usize, code: i32) -> Vec<Action> {
    let mut actions = p.handle(
        now,
        Event::Service(index, service::Event::Exited(Exit::Code(code))),
    );
    actions.extend(p.handle(
        now,
        Event::Service(index, service::Event::Emptied { random: MID }),
    ));
    actions
}

/// firewall 0 (once), time 1, join 2 (once), two in 3, broker 4, felixd 5.
fn machine() -> Phases {
    Phases::new(
        vec![
            once(0),
            long(1, 5),
            once(2),
            long(3, 5),
            long(3, 30),
            long(4, 30),
            long(5, 135),
        ],
        0,
    )
}

/// `machine()` with every service up.
fn up(budget_s: u32) -> Phases {
    let mut p = Phases::new(machine().specs, budget_s);
    p.start(T0);
    ready(&mut p, T0, 0);
    exits(&mut p, T0, 0, 0);
    ready(&mut p, T0, 1);
    ready(&mut p, T0, 2);
    exits(&mut p, T0, 2, 0);
    ready(&mut p, T0, 3);
    ready(&mut p, T0, 4);
    ready(&mut p, T0, 5);
    ready(&mut p, T0, 6);
    assert_eq!(p.started, Some(5));
    p
}

#[test]
fn phases_start_in_order() {
    let mut p = machine();
    assert_eq!(started(&p.start(T0)), [0]);
    // The firewall runs but has not exited 0: nothing else yet (I6).
    assert!(started(&ready(&mut p, T0, 0)).is_empty());
    assert_eq!(started(&exits(&mut p, secs(1), 0, 0)), [1]);
    // A long-running service lets the next phase start once it runs.
    assert_eq!(started(&ready(&mut p, secs(2), 1)), [2]);
    ready(&mut p, secs(3), 2);
    assert_eq!(started(&exits(&mut p, secs(4), 2, 0)), [3, 4]);
    // Both services of phase 3 must run.
    assert!(started(&ready(&mut p, secs(5), 3)).is_empty());
    assert_eq!(started(&ready(&mut p, secs(6), 4)), [5]);
    assert_eq!(started(&ready(&mut p, secs(7), 5)), [6]);
}

#[test]
fn a_once_service_that_fails_holds_back_the_next_phase() {
    let mut p = machine();
    p.start(T0);
    ready(&mut p, T0, 0);
    let actions = exits(&mut p, secs(1), 0, 1);
    assert!(started(&actions).is_empty());
    // Its retry starts after the backoff; still nothing in phase 1.
    let actions = p.handle(secs(3), Event::Tick);
    assert_eq!(started(&actions), [0]);
    ready(&mut p, secs(3), 0);
    let actions = exits(&mut p, secs(4), 0, 2);
    assert!(started(&actions).is_empty());
    assert_eq!(p.started, Some(0));
    // Twice failed, then it exits 0: phase 1 starts.
    p.handle(secs(10), Event::Tick);
    ready(&mut p, secs(10), 0);
    assert_eq!(started(&exits(&mut p, secs(11), 0, 0)), [1]);
}

#[test]
fn a_later_crash_does_not_stop_the_next_phase() {
    let mut p = machine();
    p.start(T0);
    ready(&mut p, T0, 0);
    exits(&mut p, T0, 0, 0);
    ready(&mut p, T0, 1);
    // time crashes after phase 2 started; phase 2 carries on.
    exits(&mut p, secs(1), 1, 1);
    ready(&mut p, secs(1), 2);
    assert_eq!(started(&exits(&mut p, secs(2), 2, 0)), [3, 4]);
}

#[test]
fn shutdown_goes_from_the_highest_phase_down() {
    let mut p = up(0);
    assert_eq!(termed(&p.handle(secs(100), Event::Stop)), [6]);
    assert_eq!(p.next_deadline(), Some(secs(235)));
    // felixd exits; the broker is next.
    assert_eq!(termed(&exits(&mut p, secs(110), 6, 0)), [5]);
    assert_eq!(termed(&exits(&mut p, secs(111), 5, 0)), [3, 4]);
    // Phase 3 stops in parallel; phase 1 waits for both.
    assert!(termed(&exits(&mut p, secs(112), 3, 0)).is_empty());
    assert_eq!(termed(&exits(&mut p, secs(113), 4, 0)), [1]);
    let last = exits(&mut p, secs(114), 1, 0);
    assert!(termed(&last).is_empty());
    assert!(last.contains(&Action::AllDown));
    // Once.
    assert!(!p.handle(secs(115), Event::Tick).contains(&Action::AllDown));
}

#[test]
fn nothing_restarts_after_the_stop() {
    let mut p = up(0);
    // time crashes and waits out its backoff when the stop comes.
    exits(&mut p, secs(1), 1, 1);
    p.handle(secs(1), Event::Stop);
    assert!(started(&p.handle(secs(60), Event::Tick)).is_empty());
    // The broker crashes while felixd is stopping: not restarted (I7).
    let actions = exits(&mut p, secs(2), 5, 1);
    assert!(started(&actions).is_empty());
    assert!(termed(&actions).is_empty());
    // felixd goes; phase 4 is already down, so phase 3 is next.
    assert_eq!(termed(&exits(&mut p, secs(3), 6, 0)), [3, 4]);
}

#[test]
fn a_stop_before_every_phase_started_stops_what_runs() {
    let mut p = machine();
    p.start(T0);
    ready(&mut p, T0, 0);
    exits(&mut p, T0, 0, 0);
    ready(&mut p, T0, 1);
    // join is starting when the stop comes; phase 3 never starts.
    let actions = p.handle(secs(1), Event::Stop);
    assert!(started(&actions).is_empty());
    // join is the highest phase up; it is still starting, so it is killed.
    assert!(actions.contains(&Action::Service(2, service::Action::Kill)));
    let actions = p.handle(
        secs(1),
        Event::Service(2, service::Event::Emptied { random: MID }),
    );
    assert_eq!(termed(&actions), [1]);
    assert!(started(&ready(&mut p, secs(1), 2)).is_empty());
    let actions = exits(&mut p, secs(2), 1, 0);
    assert!(actions.contains(&Action::AllDown));
}

#[test]
fn a_stop_with_nothing_up_is_all_down_at_once() {
    let mut p = Phases::new(vec![once(0)], 0);
    p.start(T0);
    ready(&mut p, T0, 0);
    exits(&mut p, T0, 0, 0);
    assert_eq!(p.handle(secs(1), Event::Stop), [Action::AllDown]);
}

#[test]
fn with_a_budget_felixd_cannot_push_felix_past_it() {
    // B = 200: latest(4) = R + 85, while felixd's own deadline is R + 135.
    let mut p = up(200);
    let r = secs(100);
    assert_eq!(termed(&p.handle(r, Event::Stop)), [6]);
    assert_eq!(p.next_deadline(), Some(r + Duration::from_secs(85)));
    // felixd ignores SIGTERM.
    assert!(termed(&p.handle(r + Duration::from_secs(84), Event::Tick)).is_empty());
    let actions = p.handle(r + Duration::from_secs(85), Event::Tick);
    assert_eq!(killed_at_deadline(&actions), [6]);
    assert_eq!(termed(&actions), [5]);
}

#[test]
fn a_budget_too_small_starts_every_phase_at_the_request() {
    let mut p = up(60);
    let actions = p.handle(secs(100), Event::Stop);
    // Every phase whose latest time has passed starts at R: everything
    // above phase 1 gets SIGTERM, then is killed for phase 1's turn at
    // R + 15 at the latest.
    assert_eq!(termed(&actions), [6, 5, 3, 4]);
    assert_eq!(killed_at_deadline(&actions), [6, 5]);
    let actions = p.handle(secs(115), Event::Tick);
    assert_eq!(killed_at_deadline(&actions), [3, 4]);
    assert_eq!(termed(&actions), [1]);
}

#[test]
fn a_stuck_service_does_not_hold_up_the_lower_phases() {
    let mut p = up(0);
    let r = secs(100);
    p.handle(r, Event::Stop);
    // felixd ignores SIGTERM and its cgroup never empties.
    let actions = p.handle(r + Duration::from_secs(135), Event::Tick);
    assert_eq!(killed_at_deadline(&actions), [6]);
    let actions = p.handle(r + Duration::from_secs(140), Event::Tick);
    assert!(actions.contains(&Action::Service(6, service::Action::Report(Report::Stuck))));
    assert_eq!(termed(&actions), [5]);
}

#[test]
fn the_test_config_starts_in_its_phases() {
    let config: &'static _ = Box::leak(Box::new(
        crate::config::load(VALID.as_bytes()).expect("VALID loads"),
    ));
    let (specs, role) = crate::select::services(config, RoleFile::Read(Ok(config::Role::Core)));
    let lowest = specs.iter().map(|s| s.phase).min();
    let mut p = Phases::new(specs.clone(), config.machine.shutdown_budget_s).with_role(role);
    let first = started(&p.start(T0));
    assert!(!first.is_empty());
    for i in first {
        assert_eq!(specs.get(i).map(|s| s.phase), lowest);
    }
}

// ------------------------------------------------------------------ the role

/// The test config on first boot: time 0 (phase 1), join 1 (phase 2),
/// renew-felixd 2 and felix-controlplane 3 (phase 3, the second core
/// only), felix-broker 4 (phase 4, core and storage), felixd 5 (phase 5).
fn first_boot() -> Phases {
    let config: &'static _ = Box::leak(Box::new(
        crate::config::load(VALID.as_bytes()).expect("VALID loads"),
    ));
    let (specs, role) = crate::select::services(config, RoleFile::Absent);
    assert_eq!(role, Role::AfterJoin(2));
    Phases::new(specs, 0).with_role(role)
}

/// Starts `first_boot()` up to the join's exit and returns that exit's
/// actions.
fn through_the_join(p: &mut Phases) -> Vec<Action> {
    assert_eq!(started(&p.start(T0)), [0]);
    through_the_rest_of_the_join(p)
}

/// The same, after `start`.
fn through_the_rest_of_the_join(p: &mut Phases) -> Vec<Action> {
    assert_eq!(started(&ready(p, T0, 0)), [1]);
    ready(p, T0, 1);
    exits(p, T0, 1, 0)
}

#[test]
fn on_first_boot_nothing_after_the_join_starts_before_the_role_is_read() {
    let mut p = first_boot();
    let actions = through_the_join(&mut p);
    assert!(started(&actions).is_empty());
    assert_eq!(
        actions.iter().filter(|a| **a == Action::ReadRole).count(),
        1
    );
    // Asked once, however often the loop wakes up.
    let actions = p.handle(secs(1), Event::Tick);
    assert!(!actions.contains(&Action::ReadRole));
    assert!(started(&actions).is_empty());
}

#[test]
fn the_role_drops_the_services_not_for_it() {
    let mut p = first_boot();
    through_the_join(&mut p);
    let actions = p.handle(secs(1), Event::Role(Ok(config::Role::Worker)));
    // renew-felixd runs on every role; felix-controlplane is core only.
    assert_eq!(started(&actions), [2]);
    // felix-broker is not for a worker, so phase 4 is skipped.
    assert_eq!(started(&ready(&mut p, secs(1), 2)), [5]);
}

#[test]
fn a_core_machine_runs_every_service() {
    let mut p = first_boot();
    through_the_join(&mut p);
    let actions = p.handle(secs(1), Event::Role(Ok(config::Role::Core)));
    assert_eq!(started(&actions), [2, 3]);
    ready(&mut p, secs(1), 2);
    assert_eq!(started(&ready(&mut p, secs(1), 3)), [4]);
}

#[test]
fn no_role_after_the_join_starts_no_role_gated_service() {
    let mut p = first_boot();
    through_the_join(&mut p);
    let actions = p.handle(secs(1), Event::Role(Err("unknown role")));
    assert!(actions.contains(&Action::NoRole("unknown role")));
    assert_eq!(started(&actions), [2]);
    assert_eq!(started(&ready(&mut p, secs(1), 2)), [5]);
}

#[test]
fn an_env_that_cannot_be_used_drops_only_the_services_that_need_it() {
    let mut p = first_boot();
    through_the_join(&mut p);
    let actions = p.handle(secs(1), Event::Env(Err("join env too large")));
    assert_eq!(actions, [Action::NoEnv("join env too large")]);
    let actions = p.handle(secs(1), Event::Role(Ok(config::Role::Worker)));
    assert_eq!(started(&actions), [2]);
    // felixd, phase 5, needed the env; nothing is left to start.
    assert!(started(&ready(&mut p, secs(1), 2)).is_empty());
}

#[test]
fn a_good_env_changes_nothing() {
    let mut p = first_boot();
    through_the_join(&mut p);
    assert!(p.handle(secs(1), Event::Env(Ok(()))).is_empty());
    p.handle(secs(1), Event::Role(Ok(config::Role::Worker)));
    assert_eq!(started(&ready(&mut p, secs(1), 2)), [5]);
}

#[test]
fn an_env_nobody_asked_for_is_ignored() {
    let mut p = first_boot();
    p.start(T0);
    assert!(
        p.handle(secs(1), Event::Env(Err("join env too large")))
            .is_empty()
    );
    through_the_rest_of_the_join(&mut p);
    p.handle(secs(1), Event::Role(Ok(config::Role::Worker)));
    assert_eq!(started(&ready(&mut p, secs(1), 2)), [5]);
}

#[test]
fn an_env_that_failed_at_boot_is_reported_when_the_phases_start() {
    let config: &'static _ = Box::leak(Box::new(
        crate::config::load(VALID.as_bytes()).expect("VALID loads"),
    ));
    let (specs, role) = crate::select::services(config, RoleFile::Read(Ok(config::Role::Worker)));
    let felixd = specs
        .iter()
        .position(|s| s.name == "felixd")
        .expect("felixd");
    let mut p = Phases::new(specs, 0)
        .with_role(role)
        .with_env(Err("join env unreadable"));
    let actions = p.start(T0);
    assert_eq!(actions.first(), Some(&Action::NoEnv("join env unreadable")));
    let mut seen = started(&actions);
    for index in 0..felixd {
        seen.extend(started(&ready(&mut p, T0, index)));
    }
    assert!(!seen.contains(&felixd));
}

#[test]
fn a_role_nobody_asked_for_is_ignored() {
    let mut p = first_boot();
    p.start(T0);
    // The join has not run, so this cannot be its answer.
    let actions = p.handle(secs(1), Event::Role(Ok(config::Role::Core)));
    assert!(actions.is_empty());
    assert_eq!(started(&ready(&mut p, secs(1), 0)), [1]);
    ready(&mut p, secs(1), 1);
    assert!(exits(&mut p, secs(1), 1, 0).contains(&Action::ReadRole));
}

#[test]
fn a_failed_join_reads_no_role_and_starts_nothing_after_it() {
    let mut p = first_boot();
    p.start(T0);
    ready(&mut p, T0, 0);
    ready(&mut p, T0, 1);
    // Exit 78 is the join's permanent failure.
    let actions = exits(&mut p, T0, 1, 78);
    assert!(!actions.contains(&Action::ReadRole));
    assert!(started(&actions).is_empty());
}

#[test]
fn a_missing_role_at_boot_is_reported_first() {
    let mut p = Phases::new(machine().specs, 0).with_role(Role::Missing("role file too large"));
    let actions = p.start(T0);
    assert_eq!(
        actions.first(),
        Some(&Action::NoRole("role file too large"))
    );
    assert_eq!(started(&actions), [0]);
}

#[test]
fn a_stop_while_waiting_for_the_role_stops_what_runs() {
    let mut p = first_boot();
    through_the_join(&mut p);
    let actions = p.handle(secs(1), Event::Stop);
    assert_eq!(termed(&actions), [0]);
    // A late answer starts nothing.
    let actions = p.handle(secs(2), Event::Role(Ok(config::Role::Core)));
    assert!(started(&actions).is_empty());
}

// ---------------------------------------------------------- restart requests

/// A join in phase 0 and the broker's two role variants in phase 1, which
/// share one restart FIFO, `broker`.
fn variants() -> Phases {
    let join = Spec {
        name: "join",
        first_boot: true,
        ..once(0)
    };
    let broker = Spec {
        name: "broker",
        roles: &[config::Role::Core],
        restart_fifo: Some("broker"),
        ..long(1, 60)
    };
    let storage = Spec {
        name: "broker-storage",
        roles: &[config::Role::Storage],
        restart_fifo: Some("broker"),
        ..long(1, 60)
    };
    Phases::new(vec![join, broker, storage], 0).with_role(Role::AfterJoin(0))
}

/// The indices of the services whose restart request the actions ignore.
fn ignored(actions: &[Action]) -> Vec<usize> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Service(i, service::Action::Report(Report::RestartIgnored)) => Some(*i),
            _ => None,
        })
        .collect()
}

#[test]
fn a_restart_request_reaches_the_variant_that_runs_here() {
    let mut p = variants();
    p.start(T0);
    ready(&mut p, T0, 0);
    exits(&mut p, T0, 0, 0);
    // Before the role is read neither variant runs, so both ignore it.
    let actions = p.handle(secs(1), Event::Restart("broker"));
    assert_eq!(ignored(&actions), [1, 2]);
    let actions = p.handle(secs(1), Event::Role(Ok(config::Role::Storage)));
    assert_eq!(started(&actions), [2]);
    ready(&mut p, secs(1), 2);
    // The core variant is dropped and hears nothing.
    let actions = p.handle(secs(100), Event::Restart("broker"));
    assert_eq!(termed(&actions), [2]);
    assert!(ignored(&actions).is_empty());
}

#[test]
fn a_restart_request_for_a_family_not_here_is_reported() {
    let mut p = variants();
    p.start(T0);
    assert_eq!(
        p.handle(secs(1), Event::Restart("control-plane")),
        [Action::NoRestartTarget("control-plane")]
    );
    // A service without a FIFO is no target either.
    let mut p = up(0);
    assert_eq!(
        p.handle(secs(100), Event::Restart("test")),
        [Action::NoRestartTarget("test")]
    );
}
