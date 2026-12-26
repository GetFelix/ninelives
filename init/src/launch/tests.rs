use super::*;

const NAMES: [&str; 2] = ["FELIX_BROKERS", "FELIXD_NODE_ID"];

fn start(generation: u64) -> Vec<u8> {
    encode_start(
        generation,
        &[
            ("FELIX_BROKERS", "10.0.0.2:7000"),
            ("FELIXD_NODE_ID", "n-1"),
        ],
    )
    .unwrap()
}

#[test]
fn start_round_trips_and_passes_the_launchers_checks() {
    let bytes = start(7);
    let command = decode_command(&bytes).unwrap();
    let (generation, values) = check_start(&command, &NAMES, Some(6)).unwrap();
    assert_eq!(generation, 7);
    assert_eq!(
        values,
        [
            ("FELIX_BROKERS", "10.0.0.2:7000"),
            ("FELIXD_NODE_ID", "n-1")
        ]
    );
}

#[test]
fn a_service_without_join_env_gets_an_empty_start() {
    let bytes = encode_start(1, &[]).unwrap();
    // Header, count, scope.
    assert_eq!(bytes.len(), 11);
    let command = decode_command(&bytes).unwrap();
    assert_eq!(check_start(&command, &[] as &[&str], None).unwrap().0, 1);
}

#[test]
fn the_scope_round_trips_for_the_phase_0_service_only() {
    use crate::config::Role;
    use crate::firewall::Scope;
    for scope in [
        Scope::FirstBoot,
        Scope::Role(Role::Core),
        Scope::Role(Role::Storage),
        Scope::Role(Role::Worker),
        Scope::Role(Role::Issuer),
    ] {
        let bytes = encode_start_with(3, &[], Some(scope)).unwrap();
        let command = decode_command(&bytes).unwrap();
        assert_eq!(check_scope(&command, true), Ok(Some(scope)));
        assert_eq!(check_scope(&command, false), Err(Bad::Scope));
    }
    let bytes = encode_start(3, &[]).unwrap();
    let command = decode_command(&bytes).unwrap();
    assert_eq!(check_scope(&command, false), Ok(None));
    assert_eq!(check_scope(&command, true), Err(Bad::Scope));
}

#[test]
fn a_scope_byte_that_names_no_scope_is_refused() {
    let mut bytes = encode_start(3, &[]).unwrap();
    for code in [6u8, 9, 0xff] {
        if let Some(last) = bytes.last_mut() {
            *last = code;
        }
        assert_eq!(decode_command(&bytes), Err(Bad::Scope));
    }
    // A start cut before its scope byte.
    bytes.pop();
    assert_eq!(decode_command(&bytes), Err(Bad::Length));
}

#[test]
fn go_ready_and_setup_failed_round_trip() {
    assert_eq!(
        decode_command(&encode_go(3)).unwrap(),
        Command::Go { generation: 3 }
    );
    for reply in [
        Reply::Ready { generation: 9 },
        Reply::Started { generation: 9 },
        Reply::SetupFailed {
            generation: 9,
            step: Step::Landlock,
            errno: 1,
        },
    ] {
        assert_eq!(decode_reply(&encode_reply(reply)).unwrap(), reply);
        assert_eq!(reply.generation(), 9);
    }
}

#[test]
fn every_step_round_trips_with_a_distinct_name() {
    let mut names = std::collections::BTreeSet::new();
    for step in STEPS {
        assert_eq!(Step::from_code(step.code()), Some(step));
        assert!(names.insert(step.name()), "{step:?}");
    }
    assert_eq!(Step::from_code(0), None);
    assert_eq!(Step::from_code(14), None);
}

/// The launcher holds its own `join_env` list: a `start` naming other
/// variables, fewer or more, or the same in another order, is refused.
#[test]
fn the_launcher_refuses_names_other_than_its_own() {
    for values in [
        vec![("LD_PRELOAD", "/tmp/x.so"), ("FELIXD_NODE_ID", "n-1")],
        vec![("FELIX_BROKERS", "a")],
        vec![
            ("FELIX_BROKERS", "a"),
            ("FELIXD_NODE_ID", "b"),
            ("PATH", "/tmp"),
        ],
        vec![("FELIXD_NODE_ID", "b"), ("FELIX_BROKERS", "a")],
    ] {
        let bytes = encode_start(1, &values).unwrap();
        let command = decode_command(&bytes).unwrap();
        assert_eq!(
            check_start(&command, &NAMES, None),
            Err(Bad::Names),
            "{values:?}"
        );
    }
}

/// A compromised PID 1 can send bytes `encode_start` would never make, so
/// the launcher checks every value itself.
#[test]
fn the_launcher_refuses_a_value_a_join_could_not_write() {
    for value in [
        "a\nb",
        "tab\there",
        "\u{7f}",
        "é",
        &"x".repeat(MAX_VALUE + 1),
    ] {
        let mut bytes = header(START, 1);
        bytes.push(1);
        bytes.push(13);
        bytes.extend_from_slice(b"FELIX_BROKERS");
        bytes.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
        let command = decode_command(&bytes).unwrap();
        assert_eq!(
            check_start(&command, &["FELIX_BROKERS"], None),
            Err(Bad::Value),
            "{value:?}"
        );
    }
}

#[test]
fn a_value_of_exactly_max_value_bytes_is_accepted() {
    let value = "x".repeat(MAX_VALUE);
    let bytes = encode_start(1, &[("FELIX_BROKERS", &value)]).unwrap();
    let command = decode_command(&bytes).unwrap();
    assert!(check_start(&command, &["FELIX_BROKERS"], None).is_ok());
}

#[test]
fn pid1_refuses_to_send_a_bad_value() {
    assert_eq!(encode_start(1, &[("A", "a\0b")]), Err(Bad::Value));
    assert_eq!(
        encode_start(1, &[("A", &"x".repeat(MAX_VALUE + 1))]),
        Err(Bad::Value)
    );
}

#[test]
fn a_start_that_would_not_fit_one_datagram_is_refused() {
    let value = "x".repeat(MAX_VALUE);
    let names: Vec<String> = (0..8).map(|i| format!("V{i}")).collect();
    let values: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), value.as_str())).collect();
    assert!(start_max_len(&names) > MAX_DATAGRAM);
    assert_eq!(encode_start(1, &values), Err(Bad::TooLarge));
}

#[test]
fn start_max_len_is_the_worst_case_encoding() {
    let value = "x".repeat(MAX_VALUE);
    let values: Vec<(&str, &str)> = NAMES.iter().map(|n| (*n, value.as_str())).collect();
    assert_eq!(
        encode_start(1, &values).unwrap().len(),
        start_max_len(&NAMES)
    );
}

/// A `start` already seen, or an older one, cannot start another instance.
#[test]
fn the_launcher_refuses_a_generation_it_has_already_passed() {
    let bytes = start(5);
    let command = decode_command(&bytes).unwrap();
    assert_eq!(check_start(&command, &NAMES, Some(5)), Err(Bad::Generation));
    assert_eq!(check_start(&command, &NAMES, Some(9)), Err(Bad::Generation));
    assert!(check_start(&command, &NAMES, Some(4)).is_ok());
    assert!(check_start(&command, &NAMES, None).is_ok());
}

#[test]
fn go_is_not_a_start() {
    let bytes = encode_go(2);
    let command = decode_command(&bytes).unwrap();
    assert_eq!(check_start(&command, &NAMES, None), Err(Bad::UnknownType));
}

#[test]
fn a_truncated_or_padded_start_is_refused() {
    let bytes = start(1);
    for len in 0..bytes.len() {
        assert!(decode_command(&bytes[..len]).is_err(), "{len}");
    }
    let mut padded = bytes.clone();
    padded.push(0);
    assert_eq!(decode_command(&padded), Err(Bad::Length));
}

#[test]
fn a_name_or_value_that_is_not_utf8_is_refused() {
    let mut bytes = header(START, 1);
    bytes.extend_from_slice(&[1, 1, 0xff, 1, 0, b'a']);
    assert_eq!(decode_command(&bytes), Err(Bad::Names));
    let mut bytes = header(START, 1);
    bytes.extend_from_slice(&[1, 1, b'A', 1, 0, 0xff]);
    assert_eq!(decode_command(&bytes), Err(Bad::Value));
}

/// PID 1 reads what a process at the service's uid wrote, so every layout
/// is exact and anything else is refused.
#[test]
fn pid1_refuses_anything_but_the_exact_reply_layouts() {
    let ready = encode_reply(Reply::Ready { generation: 1 });
    let failed = encode_reply(Reply::SetupFailed {
        generation: 1,
        step: Step::Execve,
        errno: 2,
    });
    assert_eq!(decode_reply(&[]), Err(Bad::Empty));
    let started = encode_reply(Reply::Started { generation: 1 });
    for bytes in [&ready, &failed, &started] {
        for len in 1..bytes.len() {
            assert_eq!(decode_reply(&bytes[..len]), Err(Bad::Length), "{len}");
        }
        let mut padded = bytes.clone();
        padded.push(0);
        assert_eq!(decode_reply(&padded), Err(Bad::Length));
    }
    // PID 1's own messages are not replies.
    assert_eq!(decode_reply(&encode_go(1)), Err(Bad::UnknownType));
    assert_eq!(decode_reply(&start(1)), Err(Bad::UnknownType));
    // Nor are the launcher's commands.
    assert_eq!(decode_command(&ready), Err(Bad::UnknownType));
    assert_eq!(decode_reply(&vec![0; MAX_DATAGRAM + 1]), Err(Bad::TooLarge));
}

#[test]
fn pid1_refuses_an_unknown_step_or_an_errno_out_of_range() {
    let mut bytes = encode_reply(Reply::SetupFailed {
        generation: 1,
        step: Step::Execve,
        errno: 2,
    });
    bytes[HEADER] = 0;
    assert_eq!(decode_reply(&bytes), Err(Bad::UnknownStep));
    for errno in [-1, MAX_ERRNO + 1, i32::MIN, i32::MAX] {
        let mut bytes = encode_reply(Reply::SetupFailed {
            generation: 1,
            step: Step::Execve,
            errno: 2,
        });
        bytes[HEADER + 1..].copy_from_slice(&errno.to_le_bytes());
        assert_eq!(decode_reply(&bytes), Err(Bad::Errno), "{errno}");
    }
}

#[test]
fn the_layouts_are_fixed() {
    assert_eq!(
        start(0x0102_0304_0506_0708)[..HEADER],
        [START, 8, 7, 6, 5, 4, 3, 2, 1]
    );
    assert_eq!(encode_go(1), [GO, 1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        encode_reply(Reply::SetupFailed {
            generation: 1,
            step: Step::Clone3,
            errno: 22,
        }),
        [SETUP_FAILED, 1, 0, 0, 0, 0, 0, 0, 0, 2, 22, 0, 0, 0]
    );
}

/// init.md's example `join_env`, the largest list in the design, fits.
#[test]
fn the_example_join_env_fits_one_datagram() {
    let names = [
        "FELIX_BROKERS",
        "FELIX_AUTH_TENANT",
        "FELIX_CONTROLPLANE_URL",
        "FELIX_SERVER_NAME",
        "FELIXD_NODE_ID",
    ];
    assert!(start_max_len(&names) <= MAX_DATAGRAM);
}

#[test]
fn up_round_trips_with_every_failure() {
    assert_eq!(decode_up(&encode_up(Up::Up)), Ok(Up::Up));
    for step in launcher::FAILURES {
        let up = Up::Failed { step, errno: 13 };
        assert_eq!(decode_up(&encode_up(up)), Ok(up), "{step}");
    }
    assert_eq!(encode_up(Up::Up), [UP, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        encode_up(Up::Failed {
            step: "launcher: setresuid",
            errno: 1,
        }),
        [UP_FAILED, 0, 0, 0, 0, 0, 0, 0, 0, 10, 1, 0, 0, 0]
    );
}

/// PID 1 refuses anything but the two exact layouts at generation 0, and
/// never records a step name the launcher wrote.
#[test]
fn pid1_refuses_a_bad_up() {
    let failed = |code: u8, errno: i32| {
        let mut out = header(UP_FAILED, 0);
        out.push(code);
        out.extend_from_slice(&errno.to_le_bytes());
        out
    };
    assert_eq!(decode_up(&[]), Err(Bad::Empty));
    assert_eq!(decode_up(&header(UP, 1)), Err(Bad::Generation));
    assert_eq!(decode_up(&header(READY, 0)), Err(Bad::UnknownType));
    let mut long = header(UP, 0);
    long.push(0);
    assert_eq!(decode_up(&long), Err(Bad::Length));
    assert_eq!(decode_up(&header(UP_FAILED, 0)), Err(Bad::Length));
    assert_eq!(decode_up(&failed(u8::MAX, 1)), Err(Bad::UnknownStep));
    assert_eq!(decode_up(&failed(30, 1)), Err(Bad::UnknownStep));
    assert_eq!(decode_up(&failed(0, -1)), Err(Bad::Errno));
    assert_eq!(decode_up(&failed(0, 4096)), Err(Bad::Errno));
    // A step without a code is sent as one PID 1 refuses.
    assert_eq!(
        decode_up(&encode_up(Up::Failed {
            step: "made up",
            errno: 1,
        })),
        Err(Bad::UnknownStep)
    );
    // And the start replies are not first messages.
    assert_eq!(decode_reply(&encode_up(Up::Up)), Err(Bad::UnknownType));
}

#[cfg(feature = "test-image")]
mod faults {
    use super::super::*;
    use crate::fault::LauncherAttempt;
    use crate::privilege::State;

    fn every(got: Result<(), i32>) -> Vec<crate::fault::Fault> {
        LauncherAttempt::ALL.into_iter().map(|a| (a, got)).collect()
    }

    fn dropped() -> State {
        State {
            uid: [1901, 1902, 1903],
            gid: [1904, 1905, 1906],
            groups: 2,
            // Not in the report: the launcher compared them itself.
            group_ids: [0; crate::privilege::MAX_GROUPS],
            permitted: 1,
            effective: 2,
            inheritable: 3,
            ambient: 4,
            bounding: u64::MAX,
            securebits: 0b1111,
            no_new_privs: true,
            dumpable: false,
            fsuid: 1907,
            fsgid: 1908,
        }
    }

    const FDS: crate::fault::Fds = crate::fault::Fds {
        open: 7,
        extra: 1,
        stdin: true,
        stdio: false,
    };

    fn encode(got: Result<(), i32>) -> Vec<u8> {
        encode_faults(&every(got), &dropped(), FDS)
    }

    #[test]
    fn faults_round_trip_refused_and_allowed() {
        let mut faults = every(Err(1));
        faults[3] = (LauncherAttempt::Socket, Ok(()));
        let bytes = encode_faults(&faults, &dropped(), FDS);
        assert_eq!(bytes.len(), FAULTS_LEN);
        let report = decode_faults(&bytes).unwrap();
        assert_eq!(report.attempts, faults);
        assert_eq!(report.dropped, dropped());
        assert_eq!(report.fds, FDS);
    }

    #[test]
    fn pid1_refuses_a_bad_faults_message() {
        let good = encode(Err(1));
        assert_eq!(decode_faults(&good[..good.len() - 1]), Err(Bad::Length));
        let mut padded = good.clone();
        padded.push(0);
        assert_eq!(decode_faults(&padded), Err(Bad::Length));
        let mut swapped = good.clone();
        swapped[HEADER] = 1;
        assert_eq!(decode_faults(&swapped), Err(Bad::UnknownStep));
        let mut generation = good.clone();
        generation[1] = 1;
        assert_eq!(decode_faults(&generation), Err(Bad::Generation));
        let huge = encode(Err(MAX_ERRNO + 1));
        assert_eq!(decode_faults(&huge), Err(Bad::Errno));
        let negative = encode(Err(-1));
        assert_eq!(decode_faults(&negative), Err(Bad::Errno));
        assert_eq!(decode_faults(&encode_up(Up::Up)), Err(Bad::UnknownType));
        // no_new_privs, then dumpable, then the two fd flags: each 0 or 1.
        let flags = FAULTS_LEN - FDS_LEN - 2 * 4 - 2;
        for at in [flags, flags + 1, FAULTS_LEN - 2, FAULTS_LEN - 1] {
            let mut flag = good.clone();
            flag[at] = 2;
            assert_eq!(decode_faults(&flag), Err(Bad::Value), "{at}");
        }
        // More extra fds than open ones.
        let more = encode_faults(
            &every(Err(1)),
            &dropped(),
            crate::fault::Fds { extra: 8, ..FDS },
        );
        assert_eq!(decode_faults(&more), Err(Bad::Value));
    }

    #[test]
    fn each_bad_start_decodes_and_only_the_launchers_checks_refuse_it() {
        use crate::fault::{BAD_START_NAME, BadStart};
        for start in BadStart::ALL {
            let bytes = encode_start_unchecked(1, &[start.value()]);
            let command = decode_command(&bytes).unwrap();
            assert!(check_scope(&command, false).is_ok());
            let want = if start == BadStart::Binary {
                Bad::Value
            } else {
                Bad::Names
            };
            assert_eq!(check_start(&command, &[BAD_START_NAME], None), Err(want));
        }
    }

    #[test]
    fn the_unchecked_start_matches_the_checked_one_for_a_good_value() {
        assert_eq!(
            encode_start_unchecked(3, &[(b"NAME", b"value")]),
            encode_start(3, &[("NAME", "value")]).unwrap()
        );
    }

    #[test]
    fn up_is_not_faults() {
        assert_eq!(decode_up(&encode(Err(1))), Err(Bad::UnknownType));
    }
}
