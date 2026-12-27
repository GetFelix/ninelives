#![allow(clippy::arithmetic_side_effects, clippy::panic)]

use felixd_core::output::{Addressed, OutputHeader};
use serde_json::json;

use super::*;
use crate::testing::{MemLog, claim, run};

const STREAM: &str = "wl.vm-backup.out";

/// An output named `name` keyed `key`, as the controller's shell writes it
/// (system/controllers/vm-backup on backup/workload: `desired`, `out` and
/// `answers`).
fn output(name: &str, key: &str, value: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: 1,
        index: 0,
    };
    let addressed = Addressed {
        name,
        key: Some(key.as_bytes()),
        payload: value,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

/// The records `nl_vm_backup::workload::Workload::step` writes for a
/// schedule, a backup now, the backup's start and end, and a prune, with
/// the values as its tests read them (plugins/vm-backup/src/workload on
/// backup/workload).
fn records() -> MemLog {
    let mut log = MemLog::default();
    let mut at = 0;
    let mut put = |log: &mut MemLog, payload: Vec<u8>| {
        log.put(STREAM, at, payload);
        at += 1;
    };
    let v = |value: serde_json::Value| value.to_string().into_bytes();
    put(&mut log, claim(1, None, "node-a"));
    put(
        &mut log,
        output(
            "answers",
            "40",
            &v(json!({"format": 1, "request": 7, "vm": "web",
            "outcome": "scheduled"})),
        ),
    );
    put(
        &mut log,
        output(
            "out",
            "schedule/web",
            &v(json!({"format": 1, "every_s": 86400,
            "keep": {"last": 2, "daily": 0, "weekly": 0, "monthly": 0}})),
        ),
    );
    // A backup asked for, started and taken.
    let entry = json!({"format": 1, "host": "pve-1",
        "what": {"kind": "back_up", "vm": "web", "backup": "b-29-0"}, "deadline_s": 86400});
    put(
        &mut log,
        output("desired", "vm-backup.step.b-29-0", &v(entry.clone())),
    );
    put(
        &mut log,
        output(
            "desired",
            "vm-backup.host.pve-1",
            &v(json!({"format": 1,
            "steps": ["b-29-0"]})),
        ),
    );
    let mut go = entry;
    go["go"] = json!(true);
    go["started_s"] = json!(1_767_000_000);
    put(&mut log, output("desired", "vm-backup.step.b-29-0", &v(go)));
    put(
        &mut log,
        output(
            "out",
            "backup/web/b-29-0",
            &v(json!({"format": 1, "vm": "web",
            "backup": "b-29-0", "time": 1_767_000_000})),
        ),
    );
    put(&mut log, output("desired", "vm-backup.step.b-29-0", b""));
    // An older one, written after it; and one pruned.
    put(
        &mut log,
        output(
            "out",
            "backup/web/b-10-0",
            &v(json!({"format": 1, "vm": "web",
            "backup": "b-10-0", "time": 1_766_900_000})),
        ),
    );
    put(
        &mut log,
        output(
            "out",
            "backup/web/b-5-0",
            &v(json!({"format": 1, "vm": "web",
            "backup": "b-5-0", "time": 1_766_800_000})),
        ),
    );
    put(&mut log, output("out", "backup/web/b-5-0", b""));
    // A backup of db under way, a prune of web, and a collection.
    put(
        &mut log,
        output(
            "desired",
            "vm-backup.step.b-40-0",
            &v(json!({"format": 1, "host": "pve-2",
            "what": {"kind": "back_up", "vm": "db", "backup": "b-40-0"},
            "deadline_s": 86400})),
        ),
    );
    put(
        &mut log,
        output(
            "desired",
            "vm-backup.step.p-41",
            &v(json!({"format": 1, "host": "pve-1",
            "what": {"kind": "prune", "vm": "web", "backups": ["b-10-0"]},
            "deadline_s": 3600})),
        ),
    );
    put(
        &mut log,
        output(
            "desired",
            "vm-backup.step.c-42",
            &v(json!({"format": 1, "host": "pve-1",
            "what": {"kind": "collect"}, "deadline_s": 3600})),
        ),
    );
    // A schedule taken away, and one of a later format.
    put(
        &mut log,
        output(
            "out",
            "schedule/old",
            &v(json!({"format": 1, "every_s": 3600,
            "keep": {"last": 1}})),
        ),
    );
    put(&mut log, output("out", "schedule/old", b""));
    // db missed one, and web took one since.
    for vm in ["db", "web"] {
        let missed = json!({"format": 1, "vm": vm, "backup": "b-39-0", "at_s": 1_767_050_000,
            "why": "the bucket did not answer"});
        put(&mut log, output("out", &format!("missed/{vm}"), &v(missed)));
    }
    put(&mut log, output("out", "missed/web", b""));
    put(
        &mut log,
        output(
            "out",
            "schedule/next",
            &v(json!({"format": 2, "cron": "@daily"})),
        ),
    );
    log
}

#[test]
fn backups_schedules_and_steps_are_folded_by_key() {
    let read = run(Backups::read(&records())).unwrap();
    assert!(read.whole);
    assert_eq!((read.from, read.next), (0, 20));
    let web = read.of("web");
    let taken: Vec<(&str, i64)> = web
        .iter()
        .map(|f| {
            let b = f.value.as_ref().unwrap();
            (b.backup.as_str(), b.time)
        })
        .collect();
    // Oldest first, and the pruned one gone.
    assert_eq!(
        taken,
        vec![("b-10-0", 1_766_900_000), ("b-29-0", 1_767_000_000)]
    );
    assert_eq!(web[1].at, 6);
    let schedule = read.schedules["web"].value.as_ref().unwrap();
    assert_eq!(schedule.every_s, 86400);
    assert_eq!(
        schedule.keep,
        Keep {
            last: 2,
            ..Keep::default()
        }
    );
    assert!(!read.schedules.contains_key("old"));
    assert!(
        read.schedules["next"]
            .value
            .as_ref()
            .unwrap_err()
            .contains("format 2")
    );
    // The step that ended is gone; one under way, a prune and a collection
    // are there, and a machine's list is not a step.
    let steps: Vec<&str> = read.steps.keys().map(String::as_str).collect();
    assert_eq!(steps, vec!["b-40-0", "c-42", "p-41"]);
    let db: Vec<&String> = read.steps_of(Some("db")).map(|(id, _)| id).collect();
    assert_eq!(db, vec!["b-40-0"]);
    let none: Vec<&String> = read.steps_of(None).map(|(id, _)| id).collect();
    assert_eq!(none, vec!["c-42"]);
    assert_eq!(read.vms(), vec!["db", "next", "web"]);
    let missed: Vec<&String> = read.missed.keys().collect();
    assert_eq!(missed, vec!["db"]);
    let db = read.missed["db"].value.as_ref().unwrap();
    assert_eq!(
        (db.backup.as_str(), db.at_s, db.why.as_str()),
        ("b-39-0", 1_767_050_000, "the bucket did not answer")
    );
}

#[test]
fn a_steps_go_is_its_start() {
    let entry = json!({"format": 1, "host": "pve-1",
        "what": {"kind": "back_up", "vm": "web", "backup": "b-1-0"}, "deadline_s": 86400});
    let asked = step(entry.to_string().as_bytes()).unwrap();
    assert_eq!(asked.started_s, None);
    assert_eq!(asked.vm(), Some("web"));
    let mut go = entry;
    go["go"] = json!(true);
    go["started_s"] = json!(42);
    assert_eq!(step(go.to_string().as_bytes()).unwrap().started_s, Some(42));
    go.as_object_mut().unwrap().remove("started_s");
    assert!(step(go.to_string().as_bytes()).is_err());
    let odd = json!({"format": 1, "host": "pve-1", "what": {"kind": "defrag"},
        "deadline_s": 1});
    assert!(
        step(odd.to_string().as_bytes())
            .unwrap_err()
            .contains("defrag")
    );
}

#[test]
fn a_record_that_does_not_read_says_why() {
    assert!(backup(b"{").unwrap_err().contains("not JSON"));
    assert!(
        backup(br#"{"format": 1, "vm": "web"}"#)
            .unwrap_err()
            .contains("backup")
    );
    assert!(
        schedule(br#"{"format": 1, "every_s": 1}"#)
            .unwrap_err()
            .contains("keep")
    );
    let negative = br#"{"format": 1, "every_s": 1, "keep": {"last": -1}}"#;
    assert!(schedule(negative).is_err());
}

#[test]
fn keys_that_are_no_vm_or_id_are_passed_over() {
    let mut log = MemLog::default();
    let b = br#"{"format": 1, "vm": "x", "backup": "y", "time": 1}"#;
    log.put(STREAM, 0, output("out", "backup/Web/b-1-0", b));
    log.put(STREAM, 1, output("out", "backup/web", b));
    log.put(STREAM, 2, output("out", "backup/web/b 1", b));
    log.put(STREAM, 3, output("desired", "vm-backup.step.", b));
    log.put(STREAM, 4, output("answers", "backup/web/b-1-0", b));
    let read = run(Backups::read(&log)).unwrap();
    assert!(read.backups.is_empty() && read.steps.is_empty());
}

#[test]
fn no_stream_yet_is_nothing_and_whole() {
    let read = run(Backups::read(&MemLog::default())).unwrap();
    assert!(read.whole && read.vms().is_empty());
}

#[test]
fn a_trimmed_stream_is_said() {
    let mut log = records();
    log.floors.insert(STREAM.to_owned(), 9);
    let read = run(Backups::read(&log)).unwrap();
    assert!(!read.whole);
    assert_eq!(read.from, 9);
    // The schedule was written before what is left, so it is not found.
    assert!(!read.schedules.contains_key("web"));
}
