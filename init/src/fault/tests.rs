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
    let fds = Fds {
        open: 7,
        extra: 0,
        stdin: true,
        stdio: true,
    };
    let records = launcher_records(
        "probe-crash",
        Report {
            attempts,
            dropped,
            fds,
        },
    );
    assert_eq!(records.len(), 1 + 3 + LauncherAttempt::ALL.len());
    let first = &records[0];
    assert_eq!(first.step, Some(LAUNCHER_DROP));
    assert_eq!(first.service, Some("probe-crash"));
    assert_eq!(first.privilege, Some(dropped));
    assert!(records[1..4].iter().all(|r| r.step == Some(LAUNCHER_FDS)
        && r.service == Some("probe-crash")
        && r.result == Some("ok")));
    assert!(records[4..].iter().all(|r| r.step == Some(LAUNCHER)));
}

fn fifo(ino: u64) -> Option<FdStat> {
    Some(FdStat {
        kind: 0o010_600,
        dev: 14,
        ino,
        rdev: 0,
    })
}

const NULL: Option<FdStat> = Some(FdStat {
    kind: 0o020_666,
    dev: 5,
    ino: 4,
    rdev: (1 << 8) | 3,
});

fn other() -> Option<FdStat> {
    Some(FdStat {
        kind: 0o100_644,
        dev: 3,
        ino: 9,
        rdev: 0,
    })
}

#[test]
fn a_launcher_holding_only_its_own_fds_has_none_extra() {
    let open = [
        (0, NULL),
        (1, fifo(77)),
        (2, fifo(77)),
        (3, other()),
        (4, other()),
        (5, other()),
        (6, other()),
    ];
    assert_eq!(
        fds(&open, &[3, 4, 5, 6]),
        Fds {
            open: 7,
            extra: 0,
            stdin: true,
            stdio: true
        }
    );
    // One it does not mean to hold, wherever it is.
    let mut leaked = open.to_vec();
    leaked.push((40, other()));
    assert_eq!(fds(&leaked, &[3, 4, 5, 6]).extra, 1);
    assert_eq!(fds(&open, &[3, 4, 5]).extra, 1);
}

#[test]
fn stdin_must_be_dev_null_and_stdout_and_stderr_one_pipe() {
    let with = |zero, one, two| fds(&[(0, zero), (1, one), (2, two)], &[]);
    assert!(with(NULL, fifo(1), fifo(1)).stdin);
    assert!(with(NULL, fifo(1), fifo(1)).stdio);
    // Another character device, a pipe, or no answer from fstat.
    let zero = NULL.map(|s| FdStat {
        rdev: (1 << 8) | 5,
        ..s
    });
    assert!(!with(zero, fifo(1), fifo(1)).stdin);
    assert!(!with(fifo(1), fifo(1), fifo(1)).stdin);
    assert!(!with(None, fifo(1), fifo(1)).stdin);
    // Two different pipes, a file, or one missing.
    assert!(!with(NULL, fifo(1), fifo(2)).stdio);
    assert!(!with(NULL, other(), other()).stdio);
    assert!(!fds(&[(0, NULL), (1, fifo(1))], &[]).stdio);
    assert_eq!(fds(&[], &[]), Fds::default());
}

#[test]
fn each_fd_record_says_ok_or_wrong() {
    let bad = Fds {
        open: 9,
        extra: 2,
        stdin: false,
        stdio: false,
    };
    let [extra, stdin, stdio] = fd_records("probe-fs", bad);
    assert_eq!(extra.action, Some("extra fds"));
    assert_eq!(extra.result, Some("wrong"));
    assert_eq!(extra.code, Some(2));
    assert_eq!(stdin.action, Some("stdin"));
    assert_eq!(stdin.result, Some("wrong"));
    assert_eq!(stdio.action, Some("stdout and stderr"));
    assert_eq!(stdio.result, Some("wrong"));
}

#[test]
fn the_planting_record_says_ok_or_the_errno() {
    let r = plant_record(Ok(()));
    assert_eq!((r.step, r.result, r.error), (Some(PLANT), Some("ok"), None));
    let r = plant_record(Err(30));
    assert_eq!((r.result, r.error), (Some("error"), Some(30)));
}

#[test]
fn the_link_is_planted_in_the_test_images_probe_links_state_directory() {
    let base = include_str!("../../../images/init.toml");
    let test = include_str!("../../../images/test/init.toml");
    let config = crate::config::load(format!("{base}\n{test}").as_bytes()).unwrap();
    let probe = config
        .services
        .iter()
        .find(|s| s.exec.get(2).map(String::as_str) == Some("links"))
        .unwrap();
    assert_eq!(probe.state_dir.as_deref(), Some(PLANT_DIR));
    // Where the link points is the init's runtime directory, under /run.
    assert_eq!(PLANT_TARGET, format!("/run/{}", "ninelives"));
    assert!(!PLANT_NAME.contains('/'));
}

#[test]
fn the_credential_record_says_ok_or_the_errno_and_never_the_value() {
    let r = credential_record(Ok(()));
    assert_eq!(
        (r.step, r.result, r.error),
        (Some(CREDENTIAL), Some("ok"), None)
    );
    let r = credential_record(Err(28));
    assert_eq!((r.result, r.error), (Some("error"), Some(28)));
    assert!(!format!("{r:?}").contains(CREDENTIAL_VALUE));
}

#[test]
fn the_credential_is_planted_in_the_test_images_probe_secret_credential_directory() {
    let base = include_str!("../../../images/init.toml");
    let test = include_str!("../../../images/test/init.toml");
    let config = crate::config::load(format!("{base}\n{test}").as_bytes()).unwrap();
    let probe = config
        .services
        .iter()
        .find(|s| s.exec.get(2).map(String::as_str) == Some("secret"))
        .unwrap();
    assert_eq!(CREDENTIAL_DIR, format!("credentials/{}", probe.name));
    // The init makes that directory, as it makes one for every service.
    assert!(
        crate::data::dirs(&config)
            .iter()
            .any(|d| d.path == CREDENTIAL_DIR)
    );
    assert!(!CREDENTIAL_NAME.contains('/'));
    // A value nothing else in the image or on the console would hold.
    assert!(CREDENTIAL_VALUE.len() >= 32);
    assert!(!test.contains(CREDENTIAL_VALUE));
}
