use super::{Expected, Kind, Service, expected, oom_problem, process_problems};

fn service(group: &str, id: u32, caps: u64, oom: i16) -> Service {
    Service {
        group: group.to_string(),
        uid: id,
        gid: id,
        groups: [0; crate::privilege::MAX_GROUPS],
        caps,
        oom,
    }
}

fn services() -> Vec<Service> {
    vec![
        service("ninelives/system/time", 1002, 1 << 25, -500),
        service("ninelives/felix/broker", 1201, 0, 300),
        service("ninelives/felixd", 1105, 0, 0),
    ]
}

const PID1: (u32, u32, u64) = (900, 900, (1 << 5) | (1 << 22));

#[test]
fn a_cgroup_names_what_its_process_should_be() {
    let s = services();
    let e = |c: &str| expected(c, &s, PID1);
    assert_eq!(
        e("0::/ninelives/init\n"),
        Some(Expected {
            uid: 900,
            gid: 900,
            groups: [0; crate::privilege::MAX_GROUPS],
            caps: PID1.2,
            oom: None,
            kind: Kind::Pid1
        })
    );
    assert_eq!(
        e("0::/ninelives/system/time/launcher\n"),
        Some(Expected {
            uid: 1002,
            gid: 1002,
            groups: [0; crate::privilege::MAX_GROUPS],
            caps: 1 << 25,
            oom: None,
            kind: Kind::Launcher
        })
    );
    assert_eq!(
        e("0::/ninelives/felix/broker/run\n").map(|x| (x.uid, x.oom, x.kind)),
        Some((1201, Some(300), Kind::Service))
    );
    assert_eq!(e("0::/ninelives/felixd/run\n").map(|x| x.uid), Some(1105));
    // Outside every leaf the init made, or a group's inner node.
    for c in [
        "0::/\n",
        "",
        "0::/ninelives/system/time\n",
        "0::/ninelives/system/time/run/x\n",
        "0::/ninelives/system/timex/run\n",
        "0::/ninelives/system\n",
        "0::/other/ninelives/init\n",
        "1:name=x:/ninelives/init\n",
    ] {
        assert_eq!(e(c), None, "{c:?}");
    }
}

fn status(uid: &str, gid: &str, groups: &str, caps: [&str; 5], nnp: &str, seccomp: &str) -> String {
    let [prm, eff, inh, amb, bnd] = caps;
    format!(
        "Name:\tx\nUid:\t{uid}\nGid:\t{gid}\nGroups:\t{groups}\nCapInh:\t{inh}\n\
         CapPrm:\t{prm}\nCapEff:\t{eff}\nCapBnd:\t{bnd}\nCapAmb:\t{amb}\n\
         NoNewPrivs:\t{nnp}\nSeccomp:\t{seccomp}\n"
    )
}

const ZERO: &str = "0000000000000000";
const TIME: &str = "0000000002000000";
const KILL_BOOT: &str = "0000000000400020";

fn time_as(kind: Kind) -> Expected {
    Expected {
        uid: 1002,
        gid: 1002,
        groups: [0; crate::privilege::MAX_GROUPS],
        caps: 1 << 25,
        oom: (kind == Kind::Service).then_some(-500),
        kind,
    }
}

#[test]
fn each_kind_holds_its_own_capabilities() {
    let ids = "1002\t1002\t1002\t1002";
    let ok = |caps, kind| process_problems(&status(ids, ids, "", caps, "1", "2"), time_as(kind));
    assert_eq!(
        ok([TIME, ZERO, TIME, ZERO, TIME], Kind::Launcher),
        Vec::<String>::new()
    );
    assert_eq!(
        ok([TIME, TIME, TIME, TIME, TIME], Kind::Service),
        Vec::<String>::new()
    );
    // A service may drop what it holds, never its bounding set.
    assert_eq!(
        ok([ZERO, ZERO, ZERO, ZERO, TIME], Kind::Service),
        Vec::<String>::new()
    );
    assert_eq!(ok([TIME, TIME, TIME, TIME, ZERO], Kind::Service).len(), 1);
    // A launcher with its capability effective or ambient.
    assert_eq!(ok([TIME, TIME, TIME, ZERO, TIME], Kind::Launcher).len(), 1);
    assert_eq!(ok([TIME, ZERO, TIME, TIME, TIME], Kind::Launcher).len(), 1);
    // More than the service holds, anywhere.
    let more = "0000000002001000";
    for i in 0..5 {
        let mut caps = [TIME, TIME, TIME, TIME, TIME];
        caps[i] = more;
        assert_eq!(ok(caps, Kind::Service).len(), 1, "{i}");
    }
    let pid1 = Expected {
        uid: 900,
        gid: 900,
        groups: [0; crate::privilege::MAX_GROUPS],
        caps: PID1.2,
        oom: None,
        kind: Kind::Pid1,
    };
    let ids = "900\t900\t900\t900";
    let p1 = |caps| process_problems(&status(ids, ids, "", caps, "1", "2"), pid1);
    assert_eq!(
        p1([KILL_BOOT, ZERO, ZERO, ZERO, KILL_BOOT]),
        Vec::<String>::new()
    );
    // Effective while it signals a service or reboots.
    assert_eq!(
        p1([KILL_BOOT, KILL_BOOT, ZERO, ZERO, KILL_BOOT]),
        Vec::<String>::new()
    );
    assert_eq!(p1([KILL_BOOT, ZERO, KILL_BOOT, ZERO, KILL_BOOT]).len(), 1);
    assert_eq!(p1([ZERO, ZERO, ZERO, ZERO, KILL_BOOT]).len(), 1);
}

#[test]
fn ids_groups_no_new_privs_and_seccomp_hold_for_every_kind() {
    let ids = "1002\t1002\t1002\t1002";
    let caps = [ZERO, ZERO, ZERO, ZERO, ZERO];
    for kind in [Kind::Pid1, Kind::Launcher, Kind::Service] {
        let e = Expected {
            caps: 0,
            ..time_as(kind)
        };
        let got = |uid: &str, gid: &str, groups: &str, nnp: &str, sc: &str| {
            process_problems(&status(uid, gid, groups, caps, nnp, sc), e)
        };
        assert!(got(ids, ids, "", "1", "2").is_empty(), "{kind:?}");
        assert!(got("1002\t0\t1002\t1002", ids, "", "1", "2")[0].starts_with("Uid"));
        assert!(got(ids, "1002\t1002\t1002", "", "1", "2")[0].starts_with("Gid"));
        assert!(got(ids, ids, "1002", "1", "2")[0].starts_with("Groups"));
        assert!(got(ids, ids, "", "0", "2")[0].starts_with("NoNewPrivs"));
        assert!(got(ids, ids, "", "1", "0")[0].starts_with("Seccomp"));
    }
    // Nothing readable is everything wrong.
    assert_eq!(process_problems("", time_as(Kind::Launcher)).len(), 10);
}

#[test]
fn a_service_process_holds_its_own_oom_score_and_no_other() {
    let service = time_as(Kind::Service);
    assert_eq!(oom_problem(Some("-500\n"), service), None);
    for bad in ["-1000\n", "0\n", "-499\n", "x\n", "", "-500 1\n"] {
        let got = oom_problem(Some(bad), service);
        assert!(
            got.is_some_and(|p| p.starts_with("oom_score_adj")),
            "{bad:?}"
        );
    }
    // A file that could not be read is wrong, not passed.
    assert!(oom_problem(None, service).is_some());
    // PID 1 and launchers are left to other checks.
    for kind in [Kind::Pid1, Kind::Launcher] {
        assert_eq!(
            oom_problem(Some("-1000\n"), time_as(kind)),
            None,
            "{kind:?}"
        );
        assert_eq!(oom_problem(None, time_as(kind)), None, "{kind:?}");
    }
}

#[test]
fn a_slot_s_launcher_and_child_are_its_own() {
    let mut s = services();
    s.push(Service {
        group: "ninelives/felixd/children/2".to_string(),
        uid: 200_002,
        gid: 2100,
        groups: [0; crate::privilege::MAX_GROUPS],
        caps: 0,
        oom: 500,
    });
    let e = |c: &str| expected(c, &s, PID1).map(|x| (x.uid, x.gid, x.caps, x.oom, x.kind));
    assert_eq!(
        e("0::/ninelives/felixd/children/2/launcher\n"),
        Some((200_002, 2100, 0, None, Kind::Launcher))
    );
    assert_eq!(
        e("0::/ninelives/felixd/children/2/run\n"),
        Some((200_002, 2100, 0, Some(500), Kind::Service))
    );
    // The service's own leaves stay the service's.
    assert_eq!(e("0::/ninelives/felixd/run\n").map(|x| x.0), Some(1105));
    // Inner nodes of the pool, and a slot not listed, are no process's.
    for c in [
        "0::/ninelives/felixd/children\n",
        "0::/ninelives/felixd/children/2\n",
        "0::/ninelives/felixd/children/3/run\n",
    ] {
        assert_eq!(e(c), None, "{c:?}");
    }
}

#[test]
fn a_service_with_groups_must_show_exactly_those() {
    let e = Expected {
        groups: [951, 953, 0, 0],
        ..time_as(Kind::Service)
    };
    let status = |groups: &str| {
        format!(
            "Uid:\t1002\t1002\t1002\t1002\nGid:\t1002\t1002\t1002\t1002\nGroups:\t{groups}\n\
             CapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapBnd:\t2000000\nCapAmb:\t0\n\
             NoNewPrivs:\t1\nSeccomp:\t2\n"
        )
    };
    let groups = |p: Vec<String>| p.into_iter().filter(|l| l.starts_with("Groups")).count();
    assert_eq!(groups(process_problems(&status("951 953 "), e)), 0);
    assert_eq!(groups(process_problems(&status("953 951"), e)), 0);
    for wrong in [
        "",
        "951",
        "951 953 954",
        "951 954",
        "x",
        "951 953 954 955 956",
    ] {
        assert_eq!(groups(process_problems(&status(wrong), e)), 1, "{wrong:?}");
    }
    // A service without groups still has to show none.
    assert_eq!(
        groups(process_problems(&status("951"), time_as(Kind::Service))),
        1
    );
    assert_eq!(
        groups(process_problems(&status(""), time_as(Kind::Service))),
        0
    );
}
