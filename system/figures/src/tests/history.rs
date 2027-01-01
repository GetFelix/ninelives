use std::collections::BTreeMap;

use super::{ISSUER, Machines, T, placed};
use crate::Figure::Cpu;
use crate::fold::View;
use crate::history::*;
use crate::place::Unreadable;
use crate::report::Refused;
use crate::state;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

/// The workload, the machines and the cache that its outputs make.
#[derive(Default)]
struct World {
    history: History,
    machines: Machines,
    cache: BTreeMap<String, String>,
    /// The most outputs of one step.
    most: usize,
}

impl World {
    fn put(&mut self, out: Vec<Out>) {
        self.most = self.most.max(out.len());
        for Out { key, value } in out {
            match value {
                Some(value) => drop(self.cache.insert(key, value)),
                None => assert!(self.cache.remove(&key).is_some(), "wasn't there: {key}"),
            }
        }
    }

    fn report(&mut self, machine: &str, at: u64, cpu: u64, vms: &[(&str, u64)]) {
        let (raw, who) = self.machines.report(machine, at, &[(Cpu, cpu)], vms);
        let out = self.history.reported(&raw, ISSUER, &who, at).unwrap();
        self.put(out);
    }

    fn place(&mut self, name: &str, value: &[u8]) {
        let out = self.history.placed(format!("vm/{name}").as_bytes(), value);
        self.put(out.unwrap());
    }

    fn keys(&self, start: &str) -> Vec<&str> {
        let keys = self.cache.keys().filter_map(|k| k.strip_prefix(start));
        keys.collect()
    }

    fn cpu(&self, key: &str) -> Vec<Option<(u64, u64)>> {
        View::read(self.cache[key].as_bytes())
            .unwrap()
            .steps(Cpu)
            .to_vec()
    }
}

#[test]
fn what_the_cache_holds() {
    let mut w = World::default();
    w.place("shop", &placed("a", "Ann", 7));
    for n in 1..=7 {
        w.report("a", T + n * 10_000, n, &[("shop", 100 * n)]);
    }
    assert_eq!(
        w.cache.keys().collect::<Vec<_>>(),
        [
            "node/a/m/2026-12-24T21",
            "node/a/now",
            "vm/_41nn/shop/7/m/2026-12-24T21",
            "vm/_41nn/shop/7/now",
        ]
    );
    assert_eq!(w.cpu("node/a/m/2026-12-24T21"), [Some((3, 6))]);
    assert_eq!(
        w.cache["vm/_41nn/shop/7/now"],
        format!("{{\"at\":{},\"cpu\":700,\"format\":1}}", T + 70_000)
    );
}

#[test]
fn node_now_keeps_service_telemetry_and_rollups_keep_data() {
    let mut w = World::default();
    let services = BTreeMap::from([
        (
            "broker".to_owned(),
            BTreeMap::from([
                ("up".to_owned(), 1),
                ("ready".to_owned(), 1),
                ("led".to_owned(), 41),
            ]),
        ),
        (
            "controlplane".to_owned(),
            BTreeMap::from([("up".to_owned(), 1), ("under_replicated".to_owned(), 2)]),
        ),
        (
            "felixd".to_owned(),
            BTreeMap::from([
                ("up".to_owned(), 1),
                ("held".to_owned(), 6),
                ("steps".to_owned(), 1200),
            ]),
        ),
    ]);
    for n in 1..=7u64 {
        let at = T + n * 10_000;
        let report = crate::report::Report {
            machine: "core-1".to_owned(),
            incarnation: super::INC.to_owned(),
            boot: "b".to_owned(),
            up_ms: 100_000 + n * 10_000,
            span_ms: 10_000,
            ago_ms: 0,
            node: super::figures(&[(Cpu, 100 * n), (crate::Figure::Data, 410)]),
            vms: BTreeMap::new(),
            services: services.clone(),
        };
        let raw = report.write().unwrap();
        let who = Machines::publisher("core-1");
        let out = w.history.reported(&raw, ISSUER, &who, at).unwrap();
        w.put(out);
    }
    let now_val: serde_json::Value =
        serde_json::from_str(&w.cache["node/core-1/now"]).expect("node now json");
    assert_eq!(now_val["cpu"], 700);
    assert_eq!(now_val["data"], 410);
    assert_eq!(now_val["services"]["broker"]["led"], 41);
    assert_eq!(now_val["services"]["controlplane"]["under_replicated"], 2);
    assert_eq!(now_val["services"]["felixd"]["steps"], 1200);
    let view = View::read(w.cache["node/core-1/m/2026-12-24T21"].as_bytes()).unwrap();
    assert_eq!(view.steps(crate::Figure::Data), [Some((410, 410))]);
}

/// F1.
#[test]
fn only_a_machine_speaks_of_itself_and_what_is_on_it() {
    let mut w = World::default();
    w.place("shop", &placed("b", "ann", 7));
    let (raw, _) = w.machines.report("a", T + 1, &[(Cpu, 1)], &[]);
    for who in ["", "a", &Machines::publisher("b")] {
        let before = w.history.clone();
        assert_eq!(
            w.history.reported(&raw, ISSUER, who, T + 1),
            Err(Refused::Machine)
        );
        assert_eq!(w.history, before);
    }
    // The VM is on b, and one is on neither.
    w.report("a", T + 1, 1, &[("shop", 1000), ("other", 1000)]);
    assert_eq!(w.keys(""), ["node/a/now"]);
    w.report("b", T + 2, 1, &[("shop", 5)]);
    assert_eq!(w.keys("vm/"), ["ann/shop/7/now"]);
    // It moves, and its graph goes on.
    w.place("shop", &placed("a", "ann", 7));
    w.report("b", T + 10_000, 1, &[("shop", 1000)]);
    assert!(w.cache["vm/ann/shop/7/now"].contains("\"cpu\":5"));
    w.report("a", T + 10_001, 1, &[("shop", 6)]);
    assert!(w.cache["vm/ann/shop/7/now"].contains("\"cpu\":6"));
    assert_eq!(w.keys("vm/").len(), 1);
}

#[test]
fn a_name_that_is_given_again_starts_a_new_graph() {
    let mut w = World::default();
    w.place("shop", &placed("a", "ann", 7));
    w.report("a", T + 10_000, 1, &[("shop", 1)]);
    w.report("a", T + 70_000, 1, &[("shop", 1)]);
    w.place("shop", b"");
    // What it was stays. What it is doesn't.
    assert_eq!(w.keys("vm/"), ["ann/shop/7/m/2026-12-24T21"]);
    w.report("a", T + 80_000, 1, &[("shop", 1)]);
    assert_eq!(w.keys("vm/").len(), 1);
    w.place("shop", &placed("a", "bob", 9));
    w.report("a", T + 90_000, 1, &[("shop", 2)]);
    assert_eq!(
        w.keys("vm/"),
        ["ann/shop/7/m/2026-12-24T21", "bob/shop/9/now"]
    );
    // The deletion wasn't read, because this workload wasn't there for it.
    w.place("shop", &placed("a", "bob", 12));
    assert_eq!(w.keys("vm/bob"), Vec::<&str>::new());
}

#[test]
fn what_is_no_placement() {
    let mut h = History::default();
    for value in [
        &b"x"[..],
        b"{}",
        br#"{"format":2,"host":"a","owner":"o","made":1}"#,
        br#"{"format":1,"host":"a/b","owner":"o","made":1}"#,
        br#"{"format":1,"host":"a","owner":"","made":1}"#,
        br#"{"format":1,"host":"a","owner":"o"}"#,
    ] {
        assert_eq!(h.placed(b"vm/x", value), Err(Unreadable));
        assert_eq!(h.placed(b"nics/x", value), Ok(vec![]));
        assert_eq!(h.placed(b"\xff", value), Ok(vec![]));
    }
    assert_eq!(h.placed(b"vm/a/b", &placed("a", "o", 1)), Err(Unreadable));
    assert_eq!(h.placed(b"vm/x", b""), Ok(vec![]));
    assert_eq!(h, History::default());
}

#[test]
fn a_flood_and_what_is_sent_twice_count_once() {
    let mut w = World::default();
    w.report("a", T, 1, &[]);
    let (raw, who) = w.machines.report("a", T + 10_000, &[(Cpu, 5)], &[]);
    let mut first = w.history.reported(&raw, ISSUER, &who, T + 10_000).unwrap();
    assert_eq!(first.len(), 1);
    first = w.history.reported(&raw, ISSUER, &who, T + 10_500).unwrap();
    assert_eq!(first, [], "sent again");
    let mut took = 0;
    for n in 0..100 {
        let at = T + 11_000 + n;
        let (raw, who) = w.machines.report("a", at, &[(Cpu, 5)], &[]);
        took += w.history.reported(&raw, ISSUER, &who, at).unwrap().len();
    }
    assert_eq!(took, 11, "14 in the minute, and 3 were before");
}

/// Two machines and a VM over 40 days: a report every 10 minutes, which is
/// enough to see what is deleted, and when.
#[test]
fn views_go_when_their_time_is_over() {
    let mut w = World::default();
    w.place("shop", &placed("a", "ann", 7));
    let start = T - 21 * HOUR;
    let mut at = start;
    while at < start + 40 * DAY {
        at += 600_000;
        w.report("a", at, 1, &[("shop", 1)]);
        if at < start + DAY {
            w.report("b", at + 1, 1, &[]);
        }
    }
    let count = |start: &str| w.keys(start).len();
    // The hour that just ended, and those that ended less than a day ago.
    assert_eq!(count("node/a/m/"), 24);
    assert_eq!(count("node/a/h/"), 35);
    // February has no day that is over.
    assert_eq!(w.keys("node/a/d/"), ["2026-12", "2027-01"]);
    assert_eq!(count("vm/ann/shop/7/m/"), 24);
    // The other machine was off for 39 days.
    assert_eq!(w.keys("node/b/"), ["d/2026-12"]);
    // Two years later nothing is left of either, but of what reports now.
    for n in 0..200 {
        w.report("c", at + 800 * DAY + n * 10_000, 1, &[]);
    }
    assert_eq!(w.keys("vm/"), Vec::<&str>::new());
    assert_eq!(w.keys("node/a"), Vec::<&str>::new());
    assert_eq!(w.keys("node/b"), Vec::<&str>::new());
    assert!(w.most <= 2 + 2 * 64 + 60, "{}", w.most);
}

/// F5: a day of reports, folded in one go and with a restart from a snapshot at
/// every hour.
#[test]
fn a_restart_changes_nothing() {
    let run = |restart: bool| {
        let mut w = World::default();
        for n in 1..=8640u64 {
            let at = T + n * 10_000;
            if n % 2000 == 100 {
                let on = ["a", "b"][(n / 2000 % 2) as usize];
                w.place("shop", &placed(on, "ann", n / 4000));
            }
            w.report("a", at, n % 1001, &[("shop", n % 7)]);
            if n % 3000 < 2000 {
                w.report("b", at + 3000, n * 31 % 1001, &[("shop", n % 11)]);
            }
            if restart && n % 360 == 17 {
                let chunks = state::write(&w.history).unwrap();
                let back: History = state::read(&chunks).unwrap();
                assert_eq!(back, w.history);
                w.history = back;
            }
        }
        (w.cache, state::write(&w.history).unwrap())
    };
    let one = run(false);
    assert!(one == run(true));
    assert!(one.0.len() > 60, "{}", one.0.len());
}

#[test]
fn a_snapshot_that_is_cut_does_not_read() {
    let mut w = World::default();
    w.report("a", T, 1, &[]);
    let chunks = state::write(&w.history).unwrap();
    assert_eq!(chunks.len(), 1);
    let short = vec![chunks[0][..chunks[0].len() - 1].to_vec()];
    assert!(state::read::<History>(&short).is_err());
    assert!(state::read::<History>(&[chunks[0].clone(), vec![0]]).is_err());
    assert!(state::read::<History>(&[]).is_err());
    let empty = state::write(&History::default()).unwrap();
    assert_eq!(state::read::<History>(&empty), Ok(History::default()));
    // One that is larger than a chunk is cut and put together.
    let long = "x".repeat(5 << 19);
    let chunks = state::write(&long).unwrap();
    assert_eq!(chunks.len(), 3);
    assert_eq!(state::read::<String>(&chunks).unwrap(), long);
}

/// What a cluster with 1,000 VMs costs in a snapshot.
#[test]
fn a_large_cluster_fits() {
    let mut w = World::default();
    let names: Vec<String> = (0..1000).map(|n| format!("vm-{n}")).collect();
    for (n, name) in names.iter().enumerate() {
        w.place(name, &placed(&format!("m{}", n / 50), "ann", n as u64));
    }
    for minute in 1..=60 {
        for m in 0..20 {
            let vms: Vec<_> = names[m * 50..(m + 1) * 50]
                .iter()
                .map(|name| (name.as_str(), minute * 13 % 1000))
                .collect();
            let at = T + minute * 60_000 + m as u64;
            w.report(&format!("m{m}"), at, minute, &vms);
        }
    }
    let size: usize = state::write(&w.history).unwrap().iter().map(Vec::len).sum();
    assert!(size < 4 << 20, "{size}");
    assert!(w.most <= 51 + 64 + 64, "{}", w.most);
}
