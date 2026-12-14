use super::*;

#[test]
fn the_hook_tries_root_a_service_uid_and_a_mount_in_that_order() {
    assert_eq!(
        attempts(Some(1901)),
        vec![Attempt::Root, Attempt::ServiceUid(1901), Attempt::Mount]
    );
}

#[test]
fn without_a_service_it_tries_root_and_a_mount() {
    assert_eq!(attempts(None), vec![Attempt::Root, Attempt::Mount]);
}

#[test]
fn a_refusal_is_recorded_with_its_errno() {
    let r = record(AFTER_DROP, Attempt::Root.action(), Err(1));
    assert_eq!(r.step, Some(AFTER_DROP));
    assert_eq!(r.action, Some("setresuid 0"));
    assert_eq!(r.result, Some("refused"));
    assert_eq!(r.error, Some(1));
}

#[test]
fn a_call_that_went_through_is_recorded_as_allowed() {
    let r = record(AFTER_FILTER, Attempt::Mount.action(), Ok(()));
    assert_eq!(r.action, Some("mount"));
    assert_eq!(r.result, Some("allowed"));
    assert_eq!(r.error, None);
}

#[test]
fn every_action_has_its_own_name() {
    let names: Vec<_> = attempts(Some(1)).iter().map(|a| a.action()).collect();
    assert_eq!(names, ["setresuid 0", "setresuid service", "mount"]);
}

#[test]
fn a_launcher_tries_each_call_its_filter_and_drop_deny_in_order() {
    let names: Vec<_> = LauncherAttempt::ALL.iter().map(|a| a.action()).collect();
    assert_eq!(
        names,
        [
            "ptrace pid 1",
            "mount",
            "setresuid 0",
            "socket packet",
            "prlimit64 pid 1",
            "sched_setaffinity pid 1"
        ]
    );
}

#[test]
fn a_launcher_attempt_is_recorded_under_its_service() {
    let r = launcher_record("probe-crash", (LauncherAttempt::Prlimit, Err(1)));
    assert_eq!(r.service, Some("probe-crash"));
    assert_eq!(r.step, Some(LAUNCHER));
    assert_eq!(r.action, Some("prlimit64 pid 1"));
    assert_eq!(r.result, Some("refused"));
    assert_eq!(r.error, Some(1));
}
