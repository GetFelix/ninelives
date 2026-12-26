#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{self, Addressed, OutputHeader};
use serde_json::json;

use super::*;
use crate::testing::{MemLog, claim, run};

const DECIDED: &str = "wl.admission.out";
const PLACEMENT: &str = "wl.vm-placement.out";

fn out(name: &str, key: &str, value: &Value) -> Vec<u8> {
    let payload = value.to_string().into_bytes();
    let header = OutputHeader {
        input_offset: 1,
        index: 0,
    };
    let addressed = Addressed {
        name,
        key: Some(key.as_bytes()),
        payload: &payload,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

fn granted(request: u64, kind: &str, key: &str, body: Value) -> Vec<u8> {
    let resource = kind
        .trim_start_matches("ninelives:")
        .split('/')
        .next()
        .unwrap();
    let decision = json!({"format": 1, "request": request, "id": format!("{resource}/{key}"),
        "outcome": "granted", "type": kind, "key": key, "body": body});
    out("out", &format!("{resource}/{key}"), &decision)
}

fn description() -> Value {
    json!({"vcpus": 2, "memory_mib": 2048, "disks": [
        {"size_gib": 20, "image": "lib/debian-13", "boot": true},
        {"volume": "pgdata", "serial": "pg"},
        {"size_gib": 5, "name": "scratch", "read_only": true},
    ], "nics": [{"network": "office"}]})
}

/// `vm-placement`'s answer at `at` to the decision at `decision`.
fn answer(log: &mut MemLog, at: u64, decision: u64, outcome: &str) {
    let mut value = json!({"format": 1, "request": 0, "vm": "db", "outcome": outcome});
    if outcome == "refused" {
        value["word"] = "attached".into();
        value["reason"] = "pgdata is attached to web".into();
    }
    log.put(PLACEMENT, at, out("answers", &decision.to_string(), &value));
}

/// Admission's decisions: db made at 1, another VM's in between, db started,
/// a refusal, and db stopped; and vm-placement's answers to the VMs' ones.
fn decisions() -> MemLog {
    let mut log = MemLog::default();
    log.put(DECIDED, 0, claim(1, None, "node-a"));
    log.put(DECIDED, 1, granted(10, CREATE, "db", description()));
    log.put(DECIDED, 2, granted(11, CREATE, "web", json!({"vcpus": 1})));
    log.put(
        DECIDED,
        3,
        granted(12, "ninelives:vm/start@1", "db", json!({})),
    );
    let refused = json!({"format": 1, "request": 13, "id": "vm/db", "outcome": "rejected",
        "reason": "no_grant", "detail": ""});
    log.put(DECIDED, 4, out("out", "vm/db", &refused));
    // A volume's decision of the same name is not the VM's.
    log.put(
        DECIDED,
        5,
        granted(14, "ninelives:volume/grow@1", "db", json!({})),
    );
    log.put(
        DECIDED,
        6,
        granted(15, "ninelives:vm/stop@1", "db", json!({"how": "clean"})),
    );
    answer(&mut log, 0, 1, "placed");
    answer(&mut log, 1, 2, "placed");
    answer(&mut log, 2, 3, "changed");
    answer(&mut log, 3, 5, "changed");
    answer(&mut log, 4, 6, "changed");
    log
}

/// [`decisions`] with a reconfigure of db at 7, its body `{"vcpus": 4}`.
fn reconfigured() -> MemLog {
    let mut log = decisions();
    log.put(
        DECIDED,
        7,
        granted(16, RECONFIGURE, "db", json!({"vcpus": 4})),
    );
    log
}

fn there(log: &MemLog) -> Described {
    match run(described(log, "db")).unwrap() {
        Found::There(described) => described,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_description_is_the_latest_create_and_seen_the_latest_grant() {
    let made = there(&decisions());
    assert_eq!(made.body, description());
    assert_eq!((made.decision, made.seen), (1, 15));
    // A reconfigure after it takes its place once vm-placement carried it
    // out.
    let mut log = reconfigured();
    answer(&mut log, 5, 7, "changed");
    let now = there(&log);
    assert_eq!(
        (now.body, now.decision, now.seen),
        (json!({"vcpus": 4}), 7, 16)
    );
}

#[test]
fn a_refused_attach_leaves_the_vm_as_it_was() {
    // The reconfigure that attached a volume was granted, and vm-placement
    // refused it: db has what its create gave it, and a change of it still
    // names the refused grant as `if`.
    let mut log = reconfigured();
    answer(&mut log, 5, 7, "refused");
    let was = there(&log);
    assert_eq!((was.body, was.decision, was.seen), (description(), 1, 16));
    // Another attach after it, refused too, changes nothing either.
    log.put(
        DECIDED,
        8,
        granted(17, RECONFIGURE, "db", json!({"vcpus": 8})),
    );
    answer(&mut log, 6, 8, "refused");
    let was = there(&log);
    assert_eq!((was.body, was.decision, was.seen), (description(), 1, 17));
    // The same attach again, once carried out, is what db has.
    log.put(
        DECIDED,
        9,
        granted(18, RECONFIGURE, "db", json!({"vcpus": 4})),
    );
    answer(&mut log, 7, 9, "changed");
    let now = there(&log);
    assert_eq!(
        (now.body, now.decision, now.seen),
        (json!({"vcpus": 4}), 9, 18)
    );
}

#[test]
fn a_refused_delete_or_second_create_leaves_the_vm_as_it_was() {
    let mut log = reconfigured();
    answer(&mut log, 5, 7, "changed");
    log.put(
        DECIDED,
        8,
        granted(17, DELETE, "db", json!({"volumes": "keep"})),
    );
    answer(&mut log, 6, 8, "refused");
    let still = there(&log);
    assert_eq!((still.decision, still.seen), (7, 17));
    log.put(DECIDED, 9, granted(18, CREATE, "db", json!({"vcpus": 1})));
    answer(&mut log, 7, 9, "refused");
    let still = there(&log);
    assert_eq!(
        (still.body, still.decision, still.seen),
        (json!({"vcpus": 4}), 7, 18)
    );
}

#[test]
fn a_grant_with_no_answer_yet_is_said() {
    // vm-placement has answered nothing after the reconfigure's decision.
    let log = reconfigured();
    assert_eq!(
        run(described(&log, "db")).unwrap(),
        Found::Unanswered { decision: 7 }
    );
    // Nor when it answered a later decision's first, nor when it has no
    // stream at all.
    let mut log = reconfigured();
    log.put(DECIDED, 8, granted(17, CREATE, "web2", json!({"vcpus": 1})));
    answer(&mut log, 5, 8, "placed");
    assert_eq!(
        run(described(&log, "db")).unwrap(),
        Found::Unanswered { decision: 7 }
    );
    let mut log = reconfigured();
    log.streams.remove(PLACEMENT);
    assert_eq!(
        run(described(&log, "db")).unwrap(),
        Found::Unanswered { decision: 7 }
    );
    // A delete's `deleted`, which comes once a machine says so, is no sign
    // that later decisions were answered.
    let mut log = decisions();
    log.put(DECIDED, 7, granted(16, DELETE, "web", json!({})));
    answer(&mut log, 5, 7, "deleting");
    log.put(
        DECIDED,
        8,
        granted(17, RECONFIGURE, "db", json!({"vcpus": 4})),
    );
    answer(&mut log, 6, 8, "changed");
    answer(&mut log, 7, 2, "deleted");
    assert_eq!(there(&log).decision, 8);
}

#[test]
fn an_answer_further_back_than_was_read_is_said() {
    let mut log = reconfigured();
    answer(&mut log, 5, 7, "changed");
    log.floors.insert(PLACEMENT.to_owned(), 6);
    answer(&mut log, 6, 2, "deleted");
    assert_eq!(
        run(described(&log, "db")).unwrap(),
        Found::AnswerUnread { decision: 7 }
    );
}

#[test]
fn a_deleted_vm_and_one_never_made_say_so() {
    let mut log = decisions();
    log.put(
        DECIDED,
        7,
        granted(16, DELETE, "db", json!({"volumes": "keep"})),
    );
    answer(&mut log, 5, 7, "deleting");
    assert_eq!(
        run(described(&log, "db")).unwrap(),
        Found::Deleted { decision: 7 }
    );
    assert_eq!(run(described(&log, "nope")).unwrap(), Found::Never);
    assert_eq!(
        run(described(&MemLog::default(), "db")).unwrap(),
        Found::Never
    );
}

#[test]
fn what_is_trimmed_or_too_far_back_is_unread() {
    let mut log = decisions();
    log.floors.insert(DECIDED.to_owned(), 2);
    assert_eq!(
        run(described(&log, "db")).unwrap(),
        Found::Unread { from: 2 }
    );
    let mut log = decisions();
    let at = SCAN + 10;
    log.put(
        DECIDED,
        at,
        granted(99, "ninelives:vm/start@1", "other", json!({})),
    );
    assert_eq!(
        run(described(&log, "db")).unwrap(),
        Found::Unread {
            from: at + 1 - SCAN
        }
    );
}

#[test]
fn seen_is_the_latest_grant_about_the_key_of_that_resource() {
    let mut log = decisions();
    log.put(
        DECIDED,
        7,
        granted(16, "ninelives:network/create@1", "office", json!({})),
    );
    log.put(
        DECIDED,
        8,
        granted(17, "ninelives:network/change@1", "office", json!({})),
    );
    // A VM of the same name is another resource.
    log.put(DECIDED, 9, granted(18, CREATE, "office", description()));
    assert_eq!(run(seen(&log, "network", "office")).unwrap(), Some(17));
    assert_eq!(run(seen(&log, "volume", "db")).unwrap(), Some(14));
    assert_eq!(run(seen(&log, "vm", "db")).unwrap(), Some(15));
    assert_eq!(run(seen(&log, "network", "lab")).unwrap(), None);
    // A resource whose name only starts the same is not it.
    assert_eq!(run(seen(&log, "net", "office")).unwrap(), None);
}

fn placement(volumes: &[(&str, &str)]) -> Volumes {
    let mut log = MemLog::default();
    for (at, (name, id)) in volumes.iter().enumerate() {
        let record = json!({"format": 1, "id": id, "length": 1, "owner": "ann", "made": 1});
        log.put(
            PLACEMENT,
            at as u64,
            out("out", &format!("volume/{name}"), &record),
        );
    }
    run(Volumes::read(&log)).unwrap()
}

#[test]
fn each_disk_is_named_by_its_volume() {
    let described = Described {
        body: description(),
        decision: 26,
        seen: 30,
    };
    let volumes = placement(&[
        ("db-disk0", "v1a-d0"),
        ("scratch", "v1a-d2"),
        ("x", "v1a-d1"),
    ]);
    let disks = disks(&described, &volumes).unwrap();
    let names: Vec<&str> = disks.iter().map(|d| d.volume.as_str()).collect();
    assert_eq!(names, ["db-disk0", "pgdata", "scratch"]);
    assert_eq!(disks[0].json(), json!({"volume": "db-disk0", "boot": true}));
    assert_eq!(disks[1].json(), json!({"volume": "pgdata", "serial": "pg"}));
    assert_eq!(
        disks[2].json(),
        json!({"volume": "scratch", "read_only": true})
    );
}

#[test]
fn a_disk_with_no_volume_is_said() {
    let described = Described {
        body: description(),
        decision: 26,
        seen: 30,
    };
    // Another decision's disk 0, and not this one's.
    let volumes = placement(&[("db-disk0", "v1b-d0"), ("scratch", "v1a-d2")]);
    let why = disks(&described, &volumes).unwrap_err();
    assert!(why.contains("disk 0") && why.contains("v1a-d0"), "{why}");
    let described = Described {
        body: json!({"vcpus": 1}),
        decision: 1,
        seen: 1,
    };
    assert!(disks(&described, &volumes).is_err());
}
