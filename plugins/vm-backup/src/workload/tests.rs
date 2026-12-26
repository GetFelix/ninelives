#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use serde_json::{Value, json};

use super::*;

const ISSUER: &str = "nl-test";
const INC: &str = "0123456789abcdef0123456789abcdef";
const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;

struct Log {
    w: Workload,
    settings: Settings,
    offset: u64,
}

impl Log {
    fn new() -> Self {
        Log {
            w: Workload::default(),
            settings: Settings::read([("issuer", ISSUER)]).unwrap(),
            offset: 0,
        }
    }

    fn read(
        &mut self,
        at_ms: u64,
        stream: &str,
        key: &str,
        payload: &[u8],
        publisher: Option<&str>,
    ) -> Result<Vec<Written>, NotTaken> {
        self.offset += 1;
        self.w.step(
            &self.settings,
            Read {
                stream,
                offset: self.offset,
                key: key.as_bytes(),
                payload,
                publisher,
                at_ms,
            },
        )
    }

    fn decision(&mut self, at_ms: u64, kind: &str, vm: &str, body: Value) -> Vec<Written> {
        let d = json!({"format": 1, "request": 40, "outcome": "granted", "type": kind,
            "key": vm, "body": body, "requester": "p:alice"});
        self.read(
            at_ms,
            DECISIONS,
            "40",
            d.to_string().as_bytes(),
            Some("admission"),
        )
        .unwrap()
    }

    fn placed(&mut self, at_ms: u64, vm: &str, host: Option<&str>) -> Vec<Written> {
        let payload = host
            .map(|h| json!({"format": 1, "host": h, "owner": "p:alice", "made": 3}).to_string())
            .unwrap_or_default();
        self.read(
            at_ms,
            PLACEMENT,
            &format!("vm/{vm}"),
            payload.as_bytes(),
            Some("vm-placement"),
        )
        .unwrap()
    }

    fn event(
        &mut self,
        at_ms: u64,
        host: &str,
        resource: &str,
        epoch: u64,
        status: Value,
        publisher: &str,
    ) -> Result<Vec<Written>, NotTaken> {
        let e = json!({"format": 1, "value": {"resource": resource,
            "observed": {"status": status, "epoch": epoch, "host": host}}});
        self.read(
            at_ms,
            OBSERVED,
            resource,
            e.to_string().as_bytes(),
            Some(publisher),
        )
    }

    /// The driver on `host` says what its machine is.
    fn driver(&mut self, at_ms: u64, host: &str) -> Vec<Written> {
        let me = driver(host);
        self.event(
            at_ms,
            host,
            &format!("vm-backup.host.{host}"),
            1,
            json!({"incarnation": INC}),
            &me,
        )
        .unwrap()
    }

    fn report(
        &mut self,
        at_ms: u64,
        host: &str,
        step: &str,
        epoch: u64,
        state: &str,
    ) -> Vec<Written> {
        let me = driver(host);
        self.event(
            at_ms,
            host,
            &format!("vm-backup.step.{step}"),
            epoch,
            json!({"state": state}),
            &me,
        )
        .unwrap()
    }
}

fn driver(host: &str) -> String {
    principal(ISSUER, host, INC).unwrap()
}

fn find<'a>(out: &'a [Written], to: To, key: &str) -> Option<&'a Written> {
    out.iter().find(|w| w.to == to && w.key == key)
}

fn json_of(w: &Written) -> Value {
    serde_json::from_slice(w.value.as_ref().unwrap()).unwrap()
}

/// The step the first ask in `out` names.
fn asked(out: &[Written]) -> String {
    out.iter()
        .find_map(|w| {
            (w.to == To::Desired)
                .then(|| w.key.strip_prefix("vm-backup.step."))
                .flatten()
                .map(str::to_owned)
        })
        .unwrap()
}

fn daily() -> Value {
    json!({"every_s": 86400, "keep": {"last": 2}})
}

#[test]
fn a_scheduled_vm_is_backed_up_on_its_machine_and_recorded() {
    let mut log = Log::new();
    log.driver(T0, "h1");
    let out = log.decision(T0, body::SCHEDULE, "web", daily());
    let answer = json_of(find(&out, To::Answers, &log.offset.to_string()).unwrap());
    assert_eq!(answer["outcome"], "scheduled");
    assert_eq!(answer["vm"], "web");
    let schedule = json_of(find(&out, To::Out, "schedule/web").unwrap());
    assert_eq!(schedule["every_s"], 86400);
    assert_eq!(schedule["keep"]["last"], 2);

    let out = log.placed(T0 + 1000, "web", Some("h1"));
    let step = asked(&out);
    let entry = json_of(find(&out, To::Desired, &format!("vm-backup.step.{step}")).unwrap());
    assert_eq!(entry["host"], "h1");
    assert_eq!(entry["what"]["kind"], "back_up");
    assert_eq!(entry["what"]["vm"], "web");
    assert_eq!(entry["what"]["backup"], step.as_str());
    let list = json_of(find(&out, To::Desired, "vm-backup.host.h1").unwrap());
    assert_eq!(list["steps"], json!([step]));

    // The driver waits for the go before it touches the bucket.
    let out = log.report(T0 + 2000, "h1", &step, 1, "started");
    let go = json_of(find(&out, To::Out, &format!("step/{step}")).unwrap());
    assert_eq!(go["state"], "go");

    let out = log.report(T0 + 60_000, "h1", &step, 1, "backed_up");
    // The step is forgotten, and so is its go.
    assert_eq!(
        find(&out, To::Out, &format!("step/{step}")).unwrap().value,
        None
    );
    let rec = json_of(find(&out, To::Out, &format!("backup/web/{step}")).unwrap());
    assert_eq!(rec["time"], (T0 + 2000) / 1000);
    let gone = find(&out, To::Desired, &format!("vm-backup.step.{step}")).unwrap();
    assert_eq!(gone.value, None);
    assert_eq!(
        find(&out, To::Desired, "vm-backup.host.h1").unwrap().value,
        None
    );
}

#[test]
fn backups_past_the_keep_rules_are_pruned_and_their_records_go() {
    let mut log = Log::new();
    log.driver(T0, "h1");
    log.decision(T0, body::SCHEDULE, "web", daily());
    let mut at = T0;
    let mut backups = Vec::new();
    let mut out = log.placed(at, "web", Some("h1"));
    for _ in 0..3 {
        let step = asked(&out);
        log.report(at + 1000, "h1", &step, 1, "started");
        out = log.report(at + 2000, "h1", &step, 1, "backed_up");
        backups.push(step);
        at += 25 * HOUR;
        if backups.len() < 3 {
            out = log.driver(at, "h1");
        }
    }
    // The third backup leaves one too many: a prune of the first is asked.
    let prune = asked(&out);
    let entry = json_of(find(&out, To::Desired, &format!("vm-backup.step.{prune}")).unwrap());
    assert_eq!(entry["what"]["kind"], "prune");
    assert_eq!(entry["what"]["backups"], json!([backups[0]]));
    log.report(at + 1000, "h1", &prune, 1, "started");
    let out = log.report(at + 2000, "h1", &prune, 1, "pruned");
    let key = format!("backup/web/{}", backups[0]);
    assert_eq!(find(&out, To::Out, &key).unwrap().value, None);
}

#[test]
fn only_the_machines_own_driver_speaks_for_it_and_its_steps() {
    let mut log = Log::new();
    // A driver whose principal isn't the machine's.
    let other = driver("h2");
    let e = log.event(
        T0,
        "h1",
        "vm-backup.host.h1",
        1,
        json!({"incarnation": INC}),
        &other,
    );
    assert!(matches!(e, Err(NotTaken::Unreadable(_))));
    // A claim on another machine's name.
    let e = log.event(
        T0,
        "h1",
        "vm-backup.host.h2",
        1,
        json!({"incarnation": INC}),
        &driver("h1"),
    );
    assert!(matches!(e, Err(NotTaken::Unreadable(_))));

    log.driver(T0, "h1");
    log.driver(T0, "h2");
    log.placed(T0, "web", Some("h1"));
    let out = log.decision(T0, body::NOW, "web", json!({}));
    let step = asked(&out);
    // h2's driver can't report h1's step, and its event says nothing.
    let out = log.report(T0 + 1000, "h2", &step, 1, "started");
    assert!(find(&out, To::Out, &format!("step/{step}")).is_none());
    // Nor can h1's be reported by h2's principal.
    let e = log.event(
        T0,
        "h1",
        &format!("vm-backup.step.{step}"),
        1,
        json!({"state": "started"}),
        &driver("h2"),
    );
    assert!(matches!(e, Err(NotTaken::Unreadable(_))));
    // A report under an older claim than one already heard counts for nothing.
    log.report(T0 + 2000, "h1", &step, 2, "started");
    let out = log.report(T0 + 3000, "h1", &step, 1, "failed");
    assert!(out.is_empty());
    assert!(log.w.controller().is_live(&step));
}

#[test]
fn a_start_after_the_step_was_given_up_is_refused() {
    let mut log = Log::new();
    log.driver(T0, "h1");
    let out = log.placed(T0, "web", Some("h1"));
    assert!(out.is_empty());
    let out = log.decision(T0, body::NOW, "web", json!({}));
    assert_eq!(
        json_of(find(&out, To::Answers, &log.offset.to_string()).unwrap())["outcome"],
        "asked"
    );
    let step = asked(&out);
    // Never started within the 24 hours: given up, and off the machine's list.
    let out = log.driver(T0 + 25 * HOUR, "h1");
    assert!(find(&out, To::Out, &format!("step/{step}")).is_none());
    assert_eq!(
        find(&out, To::Desired, "vm-backup.host.h1").unwrap().value,
        None
    );
    // Its driver comes back to it late, and it may not start.
    let out = log.report(T0 + 25 * HOUR + 1000, "h1", &step, 1, "started");
    assert!(out.is_empty() || find(&out, To::Out, &format!("step/{step}")).is_none());
}

#[test]
fn other_records_are_only_the_logs_time() {
    let mut log = Log::new();
    let d = json!({"format": 1, "request": 1, "outcome": "refused",
        "type": body::NOW, "key": "web"});
    let out = log
        .read(
            T0,
            DECISIONS,
            "1",
            d.to_string().as_bytes(),
            Some("admission"),
        )
        .unwrap();
    assert!(out.is_empty());
    let d = json!({"format": 1, "request": 2, "outcome": "granted",
        "type": "ninelives:vm/start@1", "key": "web", "body": {}});
    let out = log
        .read(
            T0,
            DECISIONS,
            "2",
            d.to_string().as_bytes(),
            Some("admission"),
        )
        .unwrap();
    assert!(out.is_empty());
    let out = log
        .read(T0, PLACEMENT, "nics/web", b"{}", Some("vm-placement"))
        .unwrap();
    assert!(out.is_empty());
    assert_eq!(
        log.read(T0, "wl.ipam.out", "x", b"", None),
        Err(NotTaken::Input("wl.ipam.out".to_owned()))
    );
    assert!(matches!(
        log.read(T0, DECISIONS, "3", b"nope", Some("admission")),
        Err(NotTaken::Unreadable(_))
    ));
}

#[test]
fn the_state_survives_a_snapshot() {
    let mut log = Log::new();
    log.driver(T0, "h1");
    log.decision(T0, body::SCHEDULE, "web", daily());
    let out = log.placed(T0, "web", Some("h1"));
    let step = asked(&out);
    let kept = serde_json::to_vec(&log.w).unwrap();
    log.w = serde_json::from_slice(&kept).unwrap();
    let out = log.report(T0 + 1000, "h1", &step, 1, "started");
    assert_eq!(
        json_of(find(&out, To::Out, &format!("step/{step}")).unwrap())["state"],
        "go"
    );
}

#[test]
fn settings_need_the_issuer_and_nothing_else() {
    assert!(Settings::read([]).is_err());
    assert!(Settings::read([("issuer", "")]).is_err());
    assert!(Settings::read([("issuer", "x"), ("colour", "red")]).is_err());
    assert_eq!(
        Settings::read([("issuer", "x")]).unwrap().issuer,
        "x".to_owned()
    );
}

fn outcome(log: &mut Log, kind: &str, vm: &str, body: Value) -> String {
    let out = log.decision(T0, kind, vm, body);
    let answer = json_of(find(&out, To::Answers, &log.offset.to_string()).unwrap());
    answer["outcome"].as_str().unwrap().to_owned()
}

#[test]
fn every_request_is_answered_and_none_can_grow_the_state_for_ever() {
    let mut log = Log::new();
    log.driver(T0, "h1");
    // No VM of that name, a body that doesn't read, a name that isn't one.
    assert_eq!(outcome(&mut log, body::NOW, "ghost", json!({})), "no_vm");
    assert_eq!(
        outcome(&mut log, body::NOW, "web", json!({"x": 1})),
        "invalid"
    );
    let bad = json!({"every_s": 60, "keep": {"last": 1}});
    assert_eq!(outcome(&mut log, body::SCHEDULE, "web", bad), "invalid");
    assert_eq!(outcome(&mut log, body::SCHEDULE, "Web", daily()), "invalid");
    // Schedules stop at MAX_SCHEDULES; changing or taking one away still goes.
    for n in 0..MAX_SCHEDULES {
        assert_eq!(
            outcome(&mut log, body::SCHEDULE, &format!("vm{n}"), daily()),
            "scheduled"
        );
    }
    assert_eq!(
        outcome(&mut log, body::SCHEDULE, "one-more", daily()),
        "too_many"
    );
    assert_eq!(
        outcome(&mut log, body::SCHEDULE, "vm7", daily()),
        "scheduled"
    );
    let off = json!({"off": true});
    assert_eq!(outcome(&mut log, body::SCHEDULE, "vm7", off), "unscheduled");
    assert_eq!(
        outcome(&mut log, body::SCHEDULE, "one-more", daily()),
        "scheduled"
    );
}

#[test]
fn one_record_asks_for_at_most_a_hundred_steps() {
    let mut log = Log::new();
    log.driver(T0, "h1");
    for n in 0..150 {
        let vm = format!("vm{n}");
        log.placed(T0, &vm, Some("h1"));
        let out = log.decision(T0, body::SCHEDULE, &vm, daily());
        let step = asked(&out);
        log.report(T0 + 1000, "h1", &step, 1, "started");
        log.report(T0 + 2000, "h1", &step, 1, "backed_up");
    }
    // A day later all 150 are due at once.
    let steps = |out: &[Written]| {
        out.iter()
            .filter(|w| w.key.starts_with("vm-backup.step.") && w.value.is_some())
            .count()
    };
    let out = log.driver(T0 + 25 * HOUR, "h1");
    assert_eq!(steps(&out), 100);
    let out = log.driver(T0 + 25 * HOUR + 1000, "h1");
    assert_eq!(steps(&out), 50);
}
