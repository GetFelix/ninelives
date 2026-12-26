use super::*;
use crate::config::{self, tests::VALID};

fn service(name: &str) -> Service {
    config::load(VALID.as_bytes())
        .unwrap()
        .services
        .into_iter()
        .find(|s| s.name == name)
        .unwrap()
}

fn good(ids: Ids) -> State {
    State {
        uid: [ids.uid; 3],
        gid: [ids.gid; 3],
        groups: ids.ngroups,
        group_ids: ids.groups,
        permitted: ids.capabilities,
        effective: 0,
        inheritable: ids.capabilities,
        ambient: 0,
        bounding: ids.capabilities,
        securebits: SECUREBITS,
        no_new_privs: true,
        dumpable: false,
        fsuid: ids.uid,
        fsgid: ids.gid,
    }
}

#[test]
fn a_service_without_capabilities_keeps_none() {
    let ids = ids(&service("felixd")).unwrap();
    assert_eq!(
        ids,
        Ids {
            uid: 1105,
            gid: 1105,
            groups: [0; crate::privilege::MAX_GROUPS],
            ngroups: 0,
            capabilities: 0,
        }
    );
}

#[test]
fn a_services_ambient_list_becomes_its_mask() {
    assert_eq!(ids(&service("time")).unwrap().capabilities, 1 << 25);
    assert_eq!(ids(&service("firewall")).unwrap().capabilities, 1 << 12);
    let mut network = service("time");
    network.ambient = vec!["CAP_NET_ADMIN".into(), "CAP_NET_RAW".into()];
    assert_eq!(ids(&network).unwrap().capabilities, 1 << 12 | 1 << 13);
}

/// Every capability `init check` allows has a number here, and nothing
/// more, so the two lists cannot drift.
#[test]
fn the_launcher_knows_exactly_the_capabilities_init_check_allows() {
    let allowed: std::collections::BTreeSet<&str> = config::CAPABILITIES
        .iter()
        .flat_map(|(_, _, caps)| caps.iter().copied())
        .collect();
    let known: std::collections::BTreeSet<&str> =
        CAPABILITIES.iter().map(|(name, _)| *name).collect();
    assert_eq!(allowed, known);
}

#[test]
fn the_launcher_refuses_what_init_check_would_have() {
    let mut s = service("felixd");
    s.ambient = vec!["CAP_SYS_ADMIN".into()];
    assert_eq!(ids(&s), Err("launcher: unknown capability"));
    let mut s = service("felixd");
    s.uid = 0;
    assert_eq!(ids(&s), Err("launcher: uid or gid 0"));
    let mut s = service("felixd");
    s.gid = 0;
    assert_eq!(ids(&s), Err("launcher: uid or gid 0"));
}

#[test]
fn the_securebits_are_noroot_and_no_setuid_fixup_locked_without_ambient_raise() {
    // NOROOT 0, its lock 1, NO_SETUID_FIXUP 2, its lock 3.
    assert_eq!(SECUREBITS, 1 << 0 | 1 << 1 | 1 << 2 | 1 << 3);
    // NO_CAP_AMBIENT_RAISE (6) would stop a service getting its capabilities.
    assert_eq!(SECUREBITS & (1 << 6), 0);
}

#[derive(Default)]
struct Fake {
    applied: Vec<Step>,
    fail: Option<Step>,
    state: Option<State>,
}

impl LauncherOps for Fake {
    fn apply(&mut self, step: Step, _ids: Ids) -> Result<(), i32> {
        self.applied.push(step);
        if self.fail == Some(step) {
            Err(1)
        } else {
            Ok(())
        }
    }
    fn read_back(&mut self) -> Result<State, i32> {
        self.state.ok_or(5)
    }
}

#[test]
fn a_clean_set_up_runs_every_step_in_order_and_checks_the_drop() {
    let ids = ids(&service("time")).unwrap();
    let mut fake = Fake {
        state: Some(good(ids)),
        ..Fake::default()
    };
    assert_eq!(set_up(&mut fake, ids), Ok(good(ids)));
    let want: Vec<Step> = DROP.iter().chain(&SANDBOX).copied().collect();
    assert_eq!(fake.applied, want);
}

#[test]
fn the_oom_score_and_fds_come_before_any_id_change() {
    let at = |step| DROP.iter().position(|s| *s == step).unwrap();
    for early in [Step::CloseFds, Step::OpenFiles, Step::OomScore] {
        for id in [Step::Groups, Step::Gid, Step::Uid] {
            assert!(at(early) < at(id), "{early:?} after {id:?}");
        }
    }
    assert!(at(Step::Securebits) < at(Step::Uid));
    assert!(at(Step::BoundingSet) < at(Step::Uid));
    assert!(at(Step::Uid) < at(Step::Capabilities));
    assert!(at(Step::Gid) < at(Step::Uid));
}

#[test]
fn the_first_failing_step_stops_the_launcher() {
    let ids = ids(&service("felixd")).unwrap();
    for step in DROP.iter().chain(&SANDBOX).copied() {
        let mut fake = Fake {
            fail: Some(step),
            state: Some(good(ids)),
            ..Fake::default()
        };
        assert_eq!(
            set_up(&mut fake, ids),
            Err(Failure {
                step: step.name(),
                errno: 1,
            })
        );
        assert_eq!(fake.applied.last(), Some(&step));
    }
}

/// A launcher never builds or applies a sandbox, or starts anything, before
/// the kernel confirms its drop.
#[test]
fn a_drop_the_kernel_does_not_confirm_stops_before_the_sandbox() {
    let ids = ids(&service("time")).unwrap();
    let base = good(ids);
    let cases: [(State, &str); 12] = [
        (
            State {
                uid: [1102, 1102, 0],
                ..base
            },
            "launcher: verify uid",
        ),
        (
            State {
                gid: [0, 1102, 1102],
                ..base
            },
            "launcher: verify gid",
        ),
        (State { fsuid: 0, ..base }, "launcher: verify fsuid"),
        (State { groups: 1, ..base }, "launcher: verify groups"),
        (
            State {
                permitted: u64::MAX,
                ..base
            },
            "launcher: verify permitted",
        ),
        (
            State {
                inheritable: 0,
                ..base
            },
            "launcher: verify inheritable",
        ),
        (
            State {
                effective: 1 << 25,
                ..base
            },
            "launcher: verify effective",
        ),
        (
            State {
                ambient: 1 << 25,
                ..base
            },
            "launcher: verify ambient",
        ),
        (
            State {
                bounding: u64::MAX,
                ..base
            },
            "launcher: verify bounding",
        ),
        (
            State {
                securebits: 0,
                ..base
            },
            "launcher: verify securebits",
        ),
        (
            State {
                no_new_privs: false,
                ..base
            },
            "launcher: verify no_new_privs",
        ),
        (
            State {
                dumpable: true,
                ..base
            },
            "launcher: verify dumpable",
        ),
    ];
    for (state, step) in cases {
        let mut fake = Fake {
            state: Some(state),
            ..Fake::default()
        };
        assert_eq!(set_up(&mut fake, ids), Err(Failure { step, errno: 1 }));
        assert_eq!(fake.applied, DROP, "{step}");
    }
}

#[test]
fn a_failed_read_back_stops_before_the_sandbox() {
    let ids = ids(&service("felixd")).unwrap();
    let mut fake = Fake::default();
    assert_eq!(
        set_up(&mut fake, ids),
        Err(Failure {
            step: "launcher: read back",
            errno: 5,
        })
    );
    assert_eq!(fake.applied, DROP);
}

#[test]
fn step_names_are_distinct() {
    let names: std::collections::BTreeSet<&str> =
        DROP.iter().chain(&SANDBOX).map(|s| s.name()).collect();
    assert_eq!(names.len(), DROP.len() + SANDBOX.len());
}

/// Every name a launcher can fail with has a code, so its report to PID 1
/// never loses the step.
#[test]
fn every_failure_has_a_code() {
    let steps = DROP.iter().chain(&SANDBOX).map(|s| s.name());
    let others = [
        "launcher: uid or gid 0",
        "launcher: unknown capability",
        "launcher: read back",
        "launcher: cgroup",
    ];
    for name in steps.chain(others) {
        assert!(failure_code(name).is_some(), "{name}");
    }
    let names: std::collections::BTreeSet<&str> = FAILURES.iter().copied().collect();
    assert_eq!(names.len(), FAILURES.len());
    assert_eq!(failure_code("launcher: something else"), None);
}

/// Each name `check` returns has a code, found by failing it.
#[test]
fn every_verify_failure_has_a_code() {
    let ids = ids(&service("time")).unwrap();
    let base = good(ids);
    let states = [
        State {
            uid: [0; 3],
            ..base
        },
        State {
            gid: [0; 3],
            ..base
        },
        State { fsuid: 0, ..base },
        State { groups: 1, ..base },
        State {
            permitted: 0,
            ..base
        },
        State {
            inheritable: 0,
            ..base
        },
        State {
            effective: 1,
            ..base
        },
        State { ambient: 1, ..base },
        State {
            bounding: 0,
            ..base
        },
        State {
            securebits: 0,
            ..base
        },
        State {
            no_new_privs: false,
            ..base
        },
        State {
            dumpable: true,
            ..base
        },
    ];
    for state in states {
        let name = check(ids, &state).unwrap_err();
        assert!(failure_code(name).is_some(), "{name}");
    }
}

/// The drop alone stops at the kernel's confirmation: no sandbox step.
#[test]
fn the_drop_alone_runs_no_sandbox_step() {
    let ids = ids(&service("time")).unwrap();
    let mut fake = Fake {
        state: Some(good(ids)),
        ..Fake::default()
    };
    assert_eq!(drop_privilege(&mut fake, ids), Ok(good(ids)));
    assert_eq!(fake.applied, DROP);
}

#[test]
fn a_launcher_closes_every_fd_but_its_socket_and_its_pipe() {
    assert_eq!(gaps(&[3, 4]), vec![(0, 2), (5, u32::MAX)]);
    assert_eq!(gaps(&[9, 4]), vec![(0, 3), (5, 8), (10, u32::MAX)]);
    assert_eq!(gaps(&[0, 0]), vec![(1, u32::MAX)]);
    assert_eq!(gaps(&[u32::MAX, 5]), vec![(0, 4), (6, u32::MAX - 1)]);
    assert_eq!(gaps(&[]), vec![(0, u32::MAX)]);
}

#[test]
fn gaps_keep_the_config_partition_too() {
    // The join's launcher: fd 3, then the socket and the pipe above it.
    assert_eq!(gaps(&[3, 4, 5]), vec![(0, 2), (6, u32::MAX)]);
    assert_eq!(
        gaps(&[9, 3, 6]),
        vec![(0, 2), (4, 5), (7, 8), (10, u32::MAX)]
    );
    assert_eq!(gaps(&[0, 1, 2]), vec![(3, u32::MAX)]);
    assert_eq!(gaps(&[u32::MAX, 3, 3]), vec![(0, 2), (4, u32::MAX - 1)]);
}

#[test]
fn a_services_groups_are_set_sorted_and_checked_whole() {
    let mut s = service("felixd");
    s.groups = vec![953, 951];
    let ids = ids(&s).unwrap();
    assert_eq!((ids.ngroups, ids.groups), (2, [951, 953, 0, 0]));
    let mut state = good(ids);
    assert_eq!(check(ids, &state), Ok(()));
    // A group the kernel shows that the config didn't give, or one more.
    state.group_ids = [951, 954, 0, 0];
    assert_eq!(check(ids, &state), Err("launcher: verify groups"));
    state.group_ids = [951, 953, 0, 0];
    state.groups = 3;
    assert_eq!(check(ids, &state), Err("launcher: verify groups"));
    // None, as before, for a service without them.
    let plain = super::ids(&service("felixd")).unwrap();
    let mut state = good(plain);
    state.groups = 1;
    state.group_ids = [951, 0, 0, 0];
    assert_eq!(check(plain, &state), Err("launcher: verify groups"));
}

#[test]
fn groups_the_config_check_would_refuse_are_refused_here_too() {
    for groups in [vec![0], vec![951, 951], vec![1, 2, 3, 4, 5]] {
        let mut s = service("felixd");
        s.groups = groups.clone();
        assert_eq!(ids(&s), Err("launcher: groups"), "{groups:?}");
    }
}
