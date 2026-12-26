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
        group_ids: [0; crate::privilege::MAX_GROUPS],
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

#[test]
fn the_switch_disk_is_known_by_its_serial_alone() {
    assert!(is_switch_serial(b"ninelives-fault\n"));
    assert!(is_switch_serial(b"ninelives-fault"));
    assert!(!is_switch_serial(b"ninelives-faults\n"));
    assert!(!is_switch_serial(b""));
}

#[test]
fn the_switch_word_is_its_first_line() {
    assert_eq!(parse_switch(b"records-flood\n"), Switch::RecordsFlood);
    assert_eq!(parse_switch(b"records-flood\0\0\0"), Switch::RecordsFlood);
    assert_eq!(parse_switch(b"records-flood"), Switch::RecordsFlood);
    assert_eq!(parse_switch(b"records-flooding\n"), Switch::Unknown);
    assert_eq!(parse_switch(b" records-flood\n"), Switch::Unknown);
    assert_eq!(parse_switch(b""), Switch::Unknown);
    assert_eq!(parse_switch(&[0; SWITCH_READ]), Switch::Unknown);
    assert_eq!(parse_switch(b"skip-sync\n"), Switch::SkipSync);
    assert_eq!(parse_switch(b"skip-syncs\n"), Switch::Unknown);
}

#[test]
fn only_the_skip_sync_word_skips_the_sync() {
    assert!(Switch::SkipSync.skip_sync());
    for other in [
        Switch::Off,
        Switch::RecordsFlood,
        Switch::InitPanic,
        Switch::LoopHang,
        Switch::Unknown,
    ] {
        assert!(!other.skip_sync(), "{other:?}");
    }
    assert_eq!(Switch::SkipSync.fire(), None);
    assert_eq!(Switch::SkipSync.flood(), 0);
}

#[test]
fn the_writer_record_says_what_the_last_shutdown_left() {
    use crate::probe::writer::{BLOCK, block};
    let r = writer_record(Ok(Some(block())));
    assert_eq!(
        (r.step, r.result, r.bytes, r.error),
        (Some(WRITER), Some("found"), Some(BLOCK as u64), None)
    );
    let r = writer_record(Ok(None));
    assert_eq!((r.result, r.bytes), (Some("missing"), None));
    let r = writer_record(Ok(Some(Vec::new())));
    assert_eq!((r.result, r.bytes), (Some("wrong"), Some(0)));
    let mut short = block();
    short.truncate(BLOCK / 2);
    assert_eq!(writer_record(Ok(Some(short))).result, Some("wrong"));
    let mut long = block();
    long.push(b'x');
    assert_eq!(writer_record(Ok(Some(long))).result, Some("wrong"));
    let mut zeroed = block();
    if let Some(b) = zeroed.get_mut(100) {
        *b = 0;
    }
    assert_eq!(writer_record(Ok(Some(zeroed))).result, Some("wrong"));
    let r = writer_record(Err(13));
    assert_eq!((r.result, r.error), (Some("error"), Some(13)));
}

#[test]
fn the_skip_record_says_the_sync_was_skipped() {
    let r = skip_sync_record(MachineState::Stopping);
    assert_eq!((r.step, r.result), (Some(SKIP_SYNC_STEP), Some("skipped")));
}

#[test]
fn only_the_flood_word_makes_flood_records() {
    assert_eq!(Switch::RecordsFlood.flood(), FLOOD_RECORDS);
    assert_eq!(Switch::Off.flood(), 0);
    assert_eq!(Switch::Unknown.flood(), 0);
}

#[test]
fn the_switch_record_says_what_was_read() {
    let r = switch_record(Ok(Switch::Off));
    assert_eq!(
        (r.step, r.result, r.error),
        (Some(SWITCH), Some("none"), None)
    );
    assert_eq!(
        switch_record(Ok(Switch::RecordsFlood)).result,
        Some(RECORDS_FLOOD)
    );
    assert_eq!(switch_record(Ok(Switch::Unknown)).result, Some("unknown"));
    assert_eq!(switch_record(Ok(Switch::SkipSync)).result, Some(SKIP_SYNC));
    let r = switch_record(Err(5));
    assert_eq!((r.result, r.error), (Some("error"), Some(5)));
}

#[test]
fn only_plain_device_names_go_after_dev() {
    for good in ["vda", "vdb", "nvme0n1", "dm-0", "sda"] {
        assert!(is_device_name(good), "{good}");
    }
    for bad in ["", "..", "a/b", "vd b", &"x".repeat(33)] {
        assert!(!is_device_name(bad), "{bad}");
    }
}

#[test]
fn the_flood_makes_a_batch_a_round_and_waits_on_a_half_full_ring() {
    use crate::record::journal::RING;
    assert_eq!(flood_batch(FLOOD_RECORDS, 0), FLOOD_BATCH);
    assert_eq!(flood_batch(10, 0), 10);
    assert_eq!(flood_batch(0, 0), 0);
    assert_eq!(flood_batch(FLOOD_RECORDS, RING / 2 - 1), FLOOD_BATCH);
    assert_eq!(flood_batch(FLOOD_RECORDS, RING / 2), 0);
    // A full batch on top of a ring just under half still fits the ring.
    assert!(RING / 2 + usize::try_from(FLOOD_BATCH).unwrap() <= RING);
}

#[test]
fn the_flood_outweighs_what_init_may_hold() {
    use crate::record::journal::FILE_MAX;
    use crate::record::{Header, encode_json};
    let r = flood_record(MachineState::Up, false);
    // The shortest such line the records file can hold: no boot id, no
    // wall clock, the clock at zero. Even so, the flood alone is more than
    // both records files can hold, so it must rotate more than once.
    let mut line = Vec::new();
    let header = Header {
        boot: None,
        mono: std::time::Duration::ZERO,
        wall: None,
        dropped: 0,
    };
    encode_json(&mut line, &header, &r);
    let shortest = u64::try_from(line.len()).unwrap();
    assert!(
        FLOOD_RECORDS * shortest > 2 * FILE_MAX,
        "{shortest} bytes a line"
    );
    assert_eq!((r.step, r.result), (Some(FLOOD), Some("flooding")));
    assert_eq!(flood_record(MachineState::Up, true).result, Some("done"));
}

#[test]
fn the_records_usage_counts_the_two_records_files_alone() {
    let init = vec![
        ("records.jsonl".to_owned(), 100),
        ("records.jsonl.1".to_owned(), 4000),
        ("records.jsonl.2".to_owned(), 7),
        ("other".to_owned(), 9),
    ];
    assert_eq!(
        records_usage(&init),
        Usage {
            bytes: 4100,
            files: 2
        }
    );
    assert_eq!(records_usage(&[]), Usage { bytes: 0, files: 0 });
}

#[test]
fn each_output_is_counted_with_its_rotated_file() {
    let output = vec![
        ("probe-flood".to_owned(), 10),
        ("kernel".to_owned(), 5),
        ("probe-flood.1".to_owned(), 16),
        ("kernel.1".to_owned(), 1),
        ("probe-exit".to_owned(), 3),
    ];
    assert_eq!(
        output_usage(&output),
        vec![
            (Some("kernel".to_owned()), Usage { bytes: 6, files: 2 }),
            (Some("probe-exit".to_owned()), Usage { bytes: 3, files: 1 }),
            (
                Some("probe-flood".to_owned()),
                Usage {
                    bytes: 26,
                    files: 2
                }
            ),
        ]
    );
}

#[test]
fn outputs_past_the_name_limit_are_summed_without_a_name() {
    let output: Vec<(String, u64)> = (0..USAGE_NAMES_MAX + 3)
        .map(|i| (format!("s{i:03}"), 2))
        .collect();
    let usage = output_usage(&output);
    assert_eq!(usage.len(), USAGE_NAMES_MAX + 1);
    assert_eq!(usage.last(), Some(&(None, Usage { bytes: 6, files: 3 })));
}

#[test]
fn usage_records_put_the_records_first_then_each_output() {
    let records = usage_records(
        &[("records.jsonl".to_owned(), 50)],
        &[("probe-flood".to_owned(), 70)],
    );
    assert_eq!(records.len(), 2);
    assert_eq!(
        (records[0].step, records[0].action, records[0].service),
        (Some(USAGE), Some("records"), None)
    );
    assert_eq!((records[0].bytes, records[0].files), (Some(50), Some(1)));
    assert_eq!(
        (records[1].action, records[1].service, records[1].bytes),
        (Some("output"), Some("probe-flood"), Some(70))
    );
    let e = usage_error(13);
    assert_eq!(
        (e.step, e.result, e.error),
        (Some(USAGE), Some("error"), Some(13))
    );
}

#[test]
fn the_switch_names_a_panic_and_a_hang() {
    assert_eq!(parse_switch(b"init-panic\n"), Switch::InitPanic);
    assert_eq!(parse_switch(b"loop-hang\0\0"), Switch::LoopHang);
    assert_eq!(parse_switch(b"init-panicked\n"), Switch::Unknown);
    assert_eq!(Switch::InitPanic.fire(), Some(Fire::Panic));
    assert_eq!(Switch::LoopHang.fire(), Some(Fire::Hang));
    for other in [Switch::Off, Switch::RecordsFlood, Switch::Unknown] {
        assert_eq!(other.fire(), None);
    }
    // A panic or a hang floods nothing.
    assert_eq!(Switch::InitPanic.flood(), 0);
    assert_eq!(Switch::LoopHang.flood(), 0);
    assert_eq!(
        switch_record(Ok(Switch::InitPanic)).result,
        Some(INIT_PANIC)
    );
    assert_eq!(switch_record(Ok(Switch::LoopHang)).result, Some(LOOP_HANG));
}

#[test]
fn the_fire_record_says_what_fires_and_whether_the_records_were_synced() {
    let r = fire_record(MachineState::Up, Fire::Panic, Ok(()));
    assert_eq!(
        (r.step, r.action, r.result, r.error),
        (Some(FIRE), Some("panic"), Some("ok"), None)
    );
    let r = fire_record(MachineState::Up, Fire::Hang, Err(5));
    assert_eq!(
        (r.action, r.result, r.error),
        (Some("hang"), Some("error"), Some(5))
    );
}

#[test]
fn every_launcher_step_is_failed_once_in_the_launchers_order() {
    let all = FailAt::all();
    assert_eq!(
        all.len(),
        launcher::DROP.len() + 1 + launcher::SANDBOX.len()
    );
    assert_eq!(all.first(), Some(&FailAt::Step(launcher::Step::CloseFds)));
    assert_eq!(all.get(launcher::DROP.len()), Some(&FailAt::ReadBack));
    assert_eq!(all.last(), Some(&FailAt::Step(launcher::Step::OwnSandbox)));
    let names: Vec<&str> = all.iter().map(|a| a.name()).collect();
    for (i, name) in names.iter().enumerate() {
        assert!(!names[..i].contains(name), "{name} twice");
        // Each must survive the trip through the launcher's reply.
        assert!(
            launcher::failure_code(name).is_some(),
            "{name} not in FAILURES"
        );
    }
}

#[test]
fn a_launcher_stopped_at_its_step_is_recorded_as_stopped() {
    let at = FailAt::Step(launcher::Step::Uid);
    let r = failed_step_record(
        "probe-a",
        at,
        Some(Failure {
            step: "launcher: setresuid",
            errno: STEP_FAILED,
        }),
    );
    assert_eq!(r.step, Some(LAUNCHER_STEP));
    assert_eq!(r.service, Some("probe-a"));
    assert_eq!(r.action, Some("launcher: setresuid"));
    assert_eq!(r.result, Some("stopped"));
    assert_eq!(r.error, Some(STEP_FAILED));
}

#[test]
fn a_launcher_that_came_up_or_failed_elsewhere_is_not_stopped() {
    let at = FailAt::ReadBack;
    assert_eq!(failed_step_record("s", at, None).result, Some("up"));
    let elsewhere = Failure {
        step: "launcher: verify uid",
        errno: 1,
    };
    let r = failed_step_record("s", at, Some(elsewhere));
    assert_eq!(r.result, Some("other step"));
    assert_eq!(r.error, Some(1));
    let errno = Failure {
        step: "launcher: read back",
        errno: 1,
    };
    assert_eq!(
        failed_step_record("s", at, Some(errno)).result,
        Some("other error")
    );
}

struct Drop {
    applied: Vec<crate::privilege::Step>,
}

impl crate::privilege::PrivilegeOps for Drop {
    fn apply(&mut self, step: crate::privilege::Step) -> Result<(), i32> {
        self.applied.push(step);
        Ok(())
    }

    fn read_back(&mut self) -> Result<State, i32> {
        Err(5)
    }
}

#[test]
fn the_drop_fail_switch_fails_pid_1s_last_drop_step_without_its_call() {
    assert_eq!(parse_switch(b"drop-fail\n"), Switch::DropFail);
    assert_eq!(
        switch_record(Ok(Switch::DropFail)).result,
        Some("drop-fail")
    );
    assert_eq!(
        Switch::DropFail.fail_drop(),
        Some(crate::privilege::Step::NoNewPrivs)
    );
    assert_eq!(Switch::Off.fail_drop(), None);
    assert_eq!(Switch::SkipSync.fail_drop(), None);
    let mut ops = Drop {
        applied: Vec::new(),
    };
    let got = crate::privilege::drop_root(&mut FailingDrop {
        ops: &mut ops,
        at: Switch::DropFail.fail_drop(),
    });
    assert_eq!(
        got,
        Err(Failure {
            step: "drop: no_new_privs",
            errno: STEP_FAILED
        })
    );
    // Every step before it made its call; the failed one did not.
    assert_eq!(ops.applied, crate::privilege::STEPS[..8].to_vec());
}

#[test]
fn without_the_switch_the_drop_is_the_ops_own() {
    let mut ops = Drop {
        applied: Vec::new(),
    };
    let got = crate::privilege::drop_root(&mut FailingDrop {
        ops: &mut ops,
        at: None,
    });
    // The fake's read-back fails, so every step ran.
    assert_eq!(got.unwrap_err().step, "drop: read back");
    assert_eq!(ops.applied, crate::privilege::STEPS.to_vec());
}
