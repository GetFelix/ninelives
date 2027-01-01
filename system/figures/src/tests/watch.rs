use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{ISSUER, Machines, T, placed};
use crate::Figure::Cpu;
use crate::place::Unreadable;
use crate::state;
use crate::watch::*;

const S: u64 = 1000;
const MIN: u64 = 60 * S;
const DAY: u64 = 24 * 60 * MIN;

/// The workload, with an alarm that goes off when it is due.
#[derive(Default)]
struct World {
    alerts: Alerts,
    machines: Machines,
    /// `event of since` of each alert, with the time it was written.
    said: Vec<(u64, String)>,
    firing: BTreeMap<String, Value>,
    messages: Vec<(u64, String, Value)>,
    alarm: Option<u64>,
    /// How often the alarm was set.
    set: usize,
}

impl World {
    fn put(&mut self, at: u64, out: Vec<Out>) {
        for out in out {
            match out {
                Out::Alert { key, value } => {
                    let v: Value = serde_json::from_str(&value).unwrap();
                    let text = |key: &str| v[key].as_str().unwrap_or("-").to_owned();
                    assert!(key.contains(&text("rule")), "{key}");
                    let word = text("event") + " " + &text("rule") + " " + &text("of");
                    self.said.push((at, word));
                }
                Out::Firing { key, value } => match value {
                    Some(v) => {
                        let v = serde_json::from_str(&v).unwrap();
                        assert!(self.firing.insert(key, v).is_none());
                    }
                    None => drop(self.firing.remove(&key).unwrap()),
                },
                Out::Message { tell, value } => {
                    let value = serde_json::from_str(&value).unwrap();
                    self.messages.push((at, tell, value));
                }
                Out::Alarm(alarm) => {
                    self.alarm = Some(alarm);
                    self.set += 1;
                }
            }
        }
    }

    /// The alarm goes off for as long as it is due by `now`.
    fn wait(&mut self, now: u64) {
        while let Some(due) = self.alarm.filter(|due| *due <= now) {
            self.alarm = None;
            let out = self.alerts.fired(due);
            self.put(due, out);
        }
    }

    fn report(&mut self, machine: &str, at: u64, cpu: u64, vms: &[(&str, u64)]) {
        self.wait(at);
        let (raw, who) = self.machines.report(machine, at, &[(Cpu, cpu)], vms);
        let out = self.alerts.reported(&raw, ISSUER, &who, at).unwrap();
        self.put(at, out);
    }

    fn place(&mut self, at: u64, name: &str, value: &[u8]) {
        self.wait(at);
        let key = format!("vm/{name}");
        let out = self.alerts.placed(key.as_bytes(), value, at).unwrap();
        self.put(at, out);
    }

    fn decide(&mut self, at: u64, action: &str, name: &str, who: &str, body: Value) {
        self.wait(at);
        let raw = json!({"format": 1, "request": 1, "id": format!("alert/{name}"),
            "requester": who, "outcome": "granted",
            "type": format!("ninelives:alert/{action}@1"), "key": name, "body": body});
        let out = self.alerts.decided(raw.to_string().as_bytes(), at).unwrap();
        self.put(at, out);
    }

    fn words(&self) -> Vec<&str> {
        self.said.iter().map(|(_, word)| word.as_str()).collect()
    }
}

fn quiet(of: &str) -> Value {
    json!({"of": of, "figure": "quiet", "above": 60, "tell": "oncall"})
}

fn busy(of: &str) -> Value {
    json!({"of": of, "figure": "cpu", "above": 900, "for_s": 30, "tell": "oncall"})
}

/// F4.
#[test]
fn a_machine_that_goes_quiet_is_told_once_it_is_time() {
    let mut w = World::default();
    w.decide(T, "set", "off", "op", quiet("node/*"));
    for n in 1..=60 {
        let at = T + n * 10 * S;
        w.report("a", at, 1, &[]);
        if n <= 30 {
            w.report("b", at + 1, 1, &[]);
        }
    }
    // Its last span ended at 300 seconds, and it is quiet for 60 at 360.
    assert_eq!(w.said, [(T + 360 * S + 1, "start off node/b".to_owned())]);
    let entry = &w.firing["op/off/node/b"];
    assert_eq!(
        (&entry["value"], &entry["figure"]),
        (&json!(60), &json!("quiet"))
    );
    assert_eq!(entry["since"], json!(T + 300 * S + 1));
    let (at, tell, message) = &w.messages[0];
    assert_eq!((*at, tell.as_str()), (T + 390 * S + 1, "oncall"));
    assert_eq!(message["alerts"][0], *entry);
    // The alarm isn't set with every report.
    assert!(w.set < 20, "{}", w.set);
    w.report("b", T + 610 * S, 1, &[]);
    assert_eq!(w.words(), ["start off node/b", "end off node/b"]);
    assert!(w.firing.is_empty());
}

/// It didn't run for half an hour. The alarm goes off before the reports of that
/// time are read, and nobody was quiet.
#[test]
fn an_outage_of_its_own_is_nobodys_silence() {
    let mut w = World::default();
    w.decide(T, "set", "off", "op", quiet("node/*"));
    w.report("a", T + 10 * S, 1, &[]);
    w.report("b", T + 10 * S, 1, &[]);
    let now = T + 30 * MIN;
    let out = w.alerts.fired(now);
    assert_eq!(out, [Out::Alarm(now + 30 * S)]);
    w.alarm = Some(now + 30 * S);
    // The reports are read at their own times, and it isn't through at the next.
    let read = |w: &mut World, n: std::ops::Range<u64>| {
        for n in n {
            for m in ["a", "b"] {
                let at = T + n * 10 * S;
                let (raw, who) = w.machines.report(m, at, &[(Cpu, 1)], &[]);
                let out = w.alerts.reported(&raw, ISSUER, &who, at).unwrap();
                w.put(at, out);
            }
        }
    };
    read(&mut w, 2..100);
    assert_eq!(w.alerts.fired(now + 30 * S), [Out::Alarm(now + MIN)]);
    read(&mut w, 100..184);
    w.alarm = Some(now + MIN);
    w.wait(now + MIN);
    assert_eq!(w.words(), Vec::<&str>::new());
    // Then b is off, and this workload starts with nothing left to read.
    w.report("a", now + 65 * S, 1, &[]);
    w.wait(now + 5 * MIN);
    assert_eq!(w.words(), ["start off node/b", "start off node/a"]);
}

/// After an outage, a VM that was made or a rule that was set in that time may be
/// read before any report. The alarm stays where it is then.
#[test]
fn what_is_read_before_the_reports_ends_no_wait() {
    let mut w = World::default();
    w.decide(T, "set", "off", "op", quiet("node/*"));
    w.report("a", T + 10 * S, 1, &[]);
    let now = T + 30 * MIN;
    assert_eq!(w.alerts.fired(now), [Out::Alarm(now + 30 * S)]);
    w.alarm = None;
    w.place(T + MIN, "shop", &placed("a", "ann", 7));
    w.decide(T + 2 * MIN, "set", "all", "op", quiet("node/*"));
    let (raw, who) = w.machines.report("a", T + 3 * MIN, &[(Cpu, 1)], &[]);
    let out = w.alerts.reported(&raw, ISSUER, &who, T + 3 * MIN);
    assert_eq!((out, w.alarm), (Ok(Vec::new()), None));
    assert_eq!(w.alerts.fired(now + 30 * S), [Out::Alarm(now + MIN)]);
    assert_eq!(w.words(), Vec::<&str>::new());
}

/// When all are quiet, nothing comes that says so but the alarm.
#[test]
fn all_quiet_at_once_is_one_message() {
    let mut w = World::default();
    w.decide(T, "set", "off", "op", quiet("node/*"));
    for n in 1..=3 {
        for m in 0..150 {
            w.report(&format!("m{m}"), T + n * 10 * S + m, 1, &[]);
        }
    }
    w.wait(T + 10 * MIN);
    assert_eq!((w.firing.len(), w.messages.len()), (150, 1));
    let message = &w.messages[0].2;
    assert_eq!(message["alerts"].as_array().unwrap().len(), 100);
    assert_eq!(message["more"], json!(50));
}

#[test]
fn a_limit_on_a_figure() {
    let mut w = World::default();
    w.decide(T, "set", "busy", "op", busy("node/a"));
    let cpu = |n: u64| if (10..20).contains(&n) { 950 } else { 100 };
    for n in 1..=30 {
        w.report("a", T + n * 10 * S, cpu(n), &[]);
        w.report("b", T + n * 10 * S, 1000, &[]);
    }
    assert_eq!(
        w.said,
        [
            (T + 120 * S, "start busy node/a".to_owned()),
            (T + 220 * S, "end busy node/a".to_owned())
        ]
    );
    // Both went out, each half a minute after it was seen.
    w.wait(T + DAY);
    let at: Vec<u64> = w.messages.iter().map(|m| (m.0 - T) / S).collect();
    assert_eq!(at, [150, 250]);
}

/// F2: a rule about all VMs is about its owner's.
#[test]
fn a_rule_is_about_ones_own_vms() {
    let mut w = World::default();
    w.place(T, "shop", &placed("a", "ann", 1));
    w.place(T, "db", &placed("a", "bob", 2));
    w.decide(T, "set", "hot", "ann", busy("vm/*"));
    w.decide(T, "set", "one", "ann", busy("vm/db"));
    w.decide(T, "set", "mine", "ann", quiet("vm/*"));
    for n in 1..=6 {
        w.report("a", T + n * 10 * S, 1, &[("shop", 1000), ("db", 1000)]);
    }
    assert_eq!(w.words(), ["start hot vm/shop"]);
    // It is stopped, and then deleted.
    for n in 7..=20 {
        w.report("a", T + n * 10 * S, 1, &[("db", 1000)]);
    }
    assert_eq!(w.words()[1..], ["start mine vm/shop"]);
    assert_eq!(w.firing.len(), 2);
    w.place(T + 210 * S, "shop", b"");
    assert_eq!(w.words()[2..], ["end hot vm/shop", "end mine vm/shop"]);
    // Its name is another's now.
    w.place(T + 220 * S, "shop", &placed("a", "bob", 3));
    for n in 23..40 {
        w.report("a", T + n * 10 * S, 1, &[("shop", 1000)]);
    }
    assert_eq!(w.words().len(), 4);
}

/// A VM that was made and never reported is quiet as well.
#[test]
fn a_vm_that_never_came_up() {
    let mut w = World::default();
    w.decide(T, "set", "mine", "ann", quiet("vm/shop"));
    w.report("a", T, 1, &[]);
    w.place(T + S, "shop", &placed("a", "ann", 1));
    for n in 1..=10 {
        w.report("a", T + n * 10 * S, 1, &[]);
    }
    assert_eq!(w.said, [(T + 61 * S, "start mine vm/shop".to_owned())]);
}

#[test]
fn a_rule_that_is_changed_or_deleted() {
    let mut w = World::default();
    w.report("b", T, 1, &[]);
    w.report("a", T + S, 1, &[]);
    w.decide(T + 2 * S, "set", "off", "op", quiet("node/*"));
    for n in 1..=9 {
        w.report("a", T + n * 10 * S, 1000, &[]);
    }
    // It was set after b's last report.
    assert_eq!(w.words(), ["start off node/b"]);
    w.decide(T + 91 * S, "set", "off", "op", quiet("node/*"));
    assert_eq!(w.words().len(), 1, "the same again");
    w.decide(T + 92 * S, "set", "off", "op", busy("node/*"));
    assert_eq!(w.words()[1..], ["end off node/b"]);
    for n in 10..=14 {
        w.report("a", T + n * 10 * S, 1000, &[]);
    }
    assert_eq!(w.words()[2..], ["start off node/a"]);
    w.decide(T + 150 * S, "delete", "off", "op", json!({}));
    w.decide(T + 150 * S, "delete", "off", "op", json!({}));
    assert_eq!(w.words()[3..], ["end off node/a"]);
    assert!(w.firing.is_empty());
}

#[test]
fn what_is_told_again_and_what_is_forgotten() {
    let mut w = World::default();
    let mut rule = quiet("node/*");
    rule["again_s"] = json!(86_400);
    w.decide(T, "set", "off", "op", rule);
    w.report("b", T, 1, &[]);
    for n in 1..=24 * 40 {
        // One report an hour, of a machine that is known to be slow.
        w.report("a", T + n * 60 * MIN, 1, &[]);
    }
    let b = |word: &str| {
        let word = format!("{word} off node/b");
        w.said.iter().filter(|(_, w)| *w == word).count()
    };
    assert_eq!((b("start"), b("end")), (1, 1));
    assert!((29..=30).contains(&b("again")), "{}", b("again"));
    assert!(!w.firing.contains_key("op/off/node/b"));
}

#[test]
fn decisions_that_are_none() {
    let mut a = Alerts::default();
    for raw in [
        "",
        "{}",
        r#"{"format":2,"outcome":"granted"}"#,
        r#"{"format":1,"outcome":"granted","type":"ninelives:alert/set@1"}"#,
    ] {
        assert_eq!(a.decided(raw.as_bytes(), T), Err(Unreadable), "{raw}");
    }
    for raw in [
        r#"{"format":1,"outcome":"rejected","type":"ninelives:alert/set@1","key":"x"}"#,
        r#"{"format":1,"outcome":"granted","type":"ninelives:vm/create@1","key":"x"}"#,
        r#"{"format":1,"outcome":"accepted","spec":{}}"#,
    ] {
        assert_eq!(a.decided(raw.as_bytes(), T), Ok(vec![]), "{raw}");
    }
    assert_eq!(a, Alerts::default());
    // Admission let it through, and it isn't one.
    let mut w = World::default();
    w.decide(T, "set", "x", "op", json!({"of": "all"}));
    w.decide(T, "set", "a/b", "op", busy("node/*"));
    assert_eq!(w.words(), ["refused x -", "refused a/b -"]);
    for n in 0..=MAX_RULES {
        w.decide(T, "set", &format!("r{n}"), "op", busy("node/*"));
    }
    assert_eq!(w.words()[2..], ["refused r1000 -"]);
    // One that is there can still be changed.
    w.decide(T, "set", "r5", "op", quiet("node/*"));
    assert_eq!(w.words().len(), 3);
}

/// F5.
#[test]
fn a_restart_changes_nothing() {
    let run = |restart: bool| {
        let mut w = World::default();
        w.decide(T, "set", "off", "op", quiet("node/*"));
        w.decide(T, "set", "busy", "op", busy("node/*"));
        w.place(T, "shop", &placed("a", "ann", 1));
        w.decide(T, "set", "hot", "ann", busy("vm/*"));
        for n in 1..=3000u64 {
            let at = T + n * 10 * S;
            let high = |k: u64| if n / k % 3 == 1 { 950 } else { 50 };
            if n / 50 % 4 != 2 {
                w.report("a", at, high(7), &[("shop", high(9))]);
            }
            if n / 70 % 3 != 1 {
                w.report("b", at + 5, high(5), &[]);
            }
            if restart && n % 40 == 3 {
                let chunks = state::write(&w.alerts).unwrap();
                w.alerts = state::read(&chunks).unwrap();
            }
        }
        (w.said, w.firing, w.messages, w.alarm, w.alerts)
    };
    let one = run(false);
    assert!(one == run(true));
    assert!(one.0.len() > 100, "{}", one.0.len());
}

#[test]
fn service_telemetry_alerts_fire_and_clear_on_shard_latency_and_expiry_rules() {
    let mut w = World::default();
    let send_with_services = |w: &mut World, machine: &str, at: u64, services: Value| {
        w.wait(at);
        let (raw, who) = w.machines.report(machine, at, &[(Cpu, 100)], &[]);
        let mut payload: Value = serde_json::from_slice(&raw).unwrap();
        payload["services"] = services;
        let out = w
            .alerts
            .reported(payload.to_string().as_bytes(), ISSUER, &who, at)
            .unwrap();
        w.put(at, out);
    };

    // Valid rules: shard health, broker fsync latency, felixd divergences, expiring credentials.
    w.decide(
        T,
        "set",
        "no-majority",
        "op",
        json!({"of": "node/*", "figure": "controlplane.without_majority", "above": 0, "for_s": 0, "tell": "ops"}),
    );
    w.decide(
        T,
        "set",
        "under-rep",
        "op",
        json!({"of": "node/*", "figure": "controlplane.under_replicated", "above": 0, "for_s": 0, "tell": "ops"}),
    );
    w.decide(
        T,
        "set",
        "slow-fsync",
        "op",
        json!({"of": "node/*", "figure": "broker.sync_ms", "above": 100, "for_s": 0, "tell": "ops"}),
    );
    w.decide(
        T,
        "set",
        "broker-cert",
        "op",
        json!({"of": "node/*", "figure": "broker.credential_s", "below": 86_400, "for_s": 0, "tell": "ops"}),
    );
    w.decide(
        T,
        "set",
        "felixd-token",
        "op",
        json!({"of": "node/*", "figure": "felixd.token_s", "below": 3_600, "for_s": 0, "tell": "ops"}),
    );
    w.decide(
        T,
        "set",
        "felixd-div",
        "op",
        json!({"of": "node/*", "figure": "felixd.divergences", "above": 0, "for_s": 0, "tell": "ops"}),
    );
    // Invalid rules: service metric on VM, above on expiry metric, below on non-expiry metric.
    w.decide(
        T,
        "set",
        "bad-vm-svc",
        "op",
        json!({"of": "vm/*", "figure": "broker.sync_ms", "above": 100, "tell": "ops"}),
    );
    w.decide(
        T,
        "set",
        "bad-dir-1",
        "op",
        json!({"of": "node/*", "figure": "broker.credential_s", "above": 100, "tell": "ops"}),
    );
    w.decide(
        T,
        "set",
        "bad-dir-2",
        "op",
        json!({"of": "node/*", "figure": "controlplane.without_majority", "below": 1, "tell": "ops"}),
    );

    // Healthy report: nothing fires.
    send_with_services(
        &mut w,
        "core-1",
        T + 10 * S,
        json!({
            "controlplane": {"up": 1, "under_replicated": 0, "without_majority": 0},
            "broker": {"up": 1, "sync_ms_sum": 120, "sync_count": 10, "credential_s": 604_800},
            "felixd": {"up": 1, "divergences": 0, "token_s": 86_400}
        }),
    );
    assert!(w.firing.is_empty(), "{:?}", w.firing);

    // Degraded report: all 6 service rules fire!
    send_with_services(
        &mut w,
        "core-1",
        T + 20 * S,
        json!({
            "controlplane": {"up": 1, "under_replicated": 2, "without_majority": 1},
            "broker": {"up": 1, "sync_ms_sum": 2_500, "sync_count": 10, "credential_s": 1_800},
            "felixd": {"up": 1, "divergences": 1, "token_s": 900}
        }),
    );
    for rule in [
        "no-majority",
        "under-rep",
        "slow-fsync",
        "broker-cert",
        "felixd-token",
        "felixd-div",
    ] {
        let key = format!("op/{rule}/node/core-1");
        assert!(w.firing.contains_key(&key), "missing firing {key}");
    }
    assert_eq!(
        w.firing["op/broker-cert/node/core-1"]["below"],
        json!(86_400)
    );
    assert_eq!(
        w.firing["op/broker-cert/node/core-1"]["value"],
        json!(1_800)
    );
    assert_eq!(w.firing["op/slow-fsync/node/core-1"]["value"], json!(250));

    // Recovered report: all 6 clear cleanly!
    send_with_services(
        &mut w,
        "core-1",
        T + 30 * S,
        json!({
            "controlplane": {"up": 1, "under_replicated": 0, "without_majority": 0},
            "broker": {"up": 1, "sync_ms_sum": 50, "sync_count": 10, "credential_s": 604_800},
            "felixd": {"up": 1, "divergences": 0, "token_s": 86_400}
        }),
    );
    assert!(w.firing.is_empty(), "{:?}", w.firing);
}
