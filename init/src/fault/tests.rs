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

#[test]
fn each_bad_start_breaks_one_launcher_check() {
    for start in BadStart::ALL {
        let (name, value) = start.value();
        let listed = name == BAD_START_NAME.as_bytes();
        let printable = value.iter().all(|b| (0x20..=0x7e).contains(b));
        // Exactly one of the two checks fails.
        assert!(listed != printable, "{start:?}");
    }
    assert_eq!(BadStart::Preload.value().0, b"LD_PRELOAD");
}

#[test]
fn the_throwaway_service_lists_only_the_fault_name() {
    let config = crate::config::load(crate::config::tests::VALID.as_bytes()).unwrap();
    let s = config.services.iter().find(|s| s.name == "felixd").unwrap();
    assert!(!s.join_env.is_empty());
    let copy = bad_start_service(s);
    assert_eq!(copy.join_env, [BAD_START_NAME]);
    assert_eq!(
        Service {
            join_env: s.join_env.clone(),
            ..copy
        },
        *s
    );
}

#[test]
fn bad_start_records_say_how_the_launcher_answered() {
    let r = bad_start_record("probe-crash", BadStart::Preload, Answer::Refused(Some(1)));
    assert_eq!(r.step, Some(BAD_START));
    assert_eq!(r.action, Some("LD_PRELOAD"));
    assert_eq!(
        (r.result, r.code, r.error),
        (Some("refused"), Some(1), None)
    );
    let r = bad_start_record("probe-crash", BadStart::Binary, Answer::Allowed);
    assert_eq!(r.result, Some("allowed"));
    let r = bad_start_record("probe-crash", BadStart::Unlisted, Answer::Error(32));
    assert_eq!((r.result, r.error), (Some("error"), Some(32)));
}

#[test]
fn a_launchers_report_records_its_drop_then_each_attempt() {
    let dropped = crate::privilege::State {
        uid: [1901; 3],
        gid: [1901; 3],
        groups: 0,
        permitted: 0,
        effective: 0,
        inheritable: 0,
        ambient: 0,
        bounding: 0,
        securebits: 0b1111,
        no_new_privs: true,
        dumpable: false,
        fsuid: 1901,
        fsgid: 1901,
    };
    let attempts: Vec<_> = LauncherAttempt::ALL
        .into_iter()
        .map(|a| (a, Err(1)))
        .collect();
    let records = launcher_records("probe-crash", Report { attempts, dropped });
    assert_eq!(records.len(), 1 + LauncherAttempt::ALL.len());
    let first = &records[0];
    assert_eq!(first.step, Some(LAUNCHER_DROP));
    assert_eq!(first.service, Some("probe-crash"));
    assert_eq!(first.privilege, Some(dropped));
    assert!(records[1..].iter().all(|r| r.step == Some(LAUNCHER)));
}
