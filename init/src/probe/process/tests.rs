use super::{Expected, Kind, expected, process_problems};

fn services() -> Vec<(String, u32, u32, u64)> {
    vec![
        ("ninelives/system/time".to_string(), 1002, 1002, 1 << 25),
        ("ninelives/felix/broker".to_string(), 1201, 1201, 0),
        ("ninelives/felixd".to_string(), 1105, 1105, 0),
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
            caps: PID1.2,
            kind: Kind::Pid1
        })
    );
    assert_eq!(
        e("0::/ninelives/system/time/launcher\n"),
        Some(Expected {
            uid: 1002,
            gid: 1002,
            caps: 1 << 25,
            kind: Kind::Launcher
        })
    );
    assert_eq!(
        e("0::/ninelives/felix/broker/run\n").map(|x| (x.uid, x.kind)),
        Some((1201, Kind::Service))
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
        caps: 1 << 25,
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
        caps: PID1.2,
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
