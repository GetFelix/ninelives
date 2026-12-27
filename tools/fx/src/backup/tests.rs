#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::await_holding_refcell_ref
)]

use std::cell::RefCell;

use felixd_core::output::{self, Addressed, OutputHeader};
use ninelives_reader::path::StreamRef;
use ninelives_reader::testing::{MemLog, run};
use ninelives_reader::walk::{Page, ReadError};
use ninelives_start::writes::{Published, Requests, WriteError};

use super::*;
use crate::typed::{Done, send};

fn env(_: &str) -> Option<String> {
    None
}

fn settings() -> Vec<String> {
    [
        "--brokers",
        "felix.lab:5000",
        "--server-name",
        "felix.lab",
        "--ca-file",
        "/ca.pem",
        "--tenant",
        "t",
        "--namespace",
        "ns",
        "--token-file",
        "/token",
    ]
    .map(str::to_owned)
    .to_vec()
}

fn parsed(words: &[&str]) -> Result<Command, String> {
    let mut args: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    args.extend(settings());
    parse(&args, &env)
}

fn ask(words: &[&str]) -> Ask {
    match parsed(words).unwrap() {
        Command::Typed(given) => given.ask,
        other => panic!("{other:?}"),
    }
}

fn refused(words: &[&str]) -> String {
    match parsed(words) {
        Err(why) => why,
        Ok(other) => panic!("{words:?} gave {other:?}"),
    }
}

/// The request `words` send, as published.
fn sent(words: &[&str]) -> Value {
    let request = ask(words).request().unwrap();
    serde_json::from_slice(&request.encode()).unwrap()
}

#[test]
fn now_is_an_empty_body_keyed_by_the_vm() {
    assert_eq!(
        sent(&["now", "web"]),
        json!({"format": 2, "type": "ninelives:backup/now@1", "key": "web", "body": {}})
    );
    let Command::Typed(given) = parsed(&["now", "web", "--wait-secs", "5", "--json"]).unwrap()
    else {
        panic!()
    };
    assert_eq!((given.wait, given.json), (Duration::from_secs(5), true));
    assert_eq!(given.ask.command(), "backup now");
}

/// `nl_vm_backup::body`'s tests (plugins/vm-backup/src/body/tests.rs on
/// backup/workload) take `{"every_s": 86400, "keep": {"last": 7, "monthly":
/// 6}}`, a count left out being 0, and `{"off": true}`.
#[test]
fn a_schedule_is_the_body_the_controller_reads() {
    let body = sent(&[
        "schedule",
        "web",
        "--every",
        "1d",
        "--keep-last",
        "7",
        "--keep-monthly",
        "6",
    ]);
    assert_eq!(body["type"], "ninelives:backup/schedule@1");
    assert_eq!(body["key"], "web");
    assert_eq!(
        body["body"],
        json!({"every_s": 86400, "keep": {"last": 7, "daily": 0, "weekly": 0, "monthly": 6}})
    );
    assert_eq!(
        sent(&["schedule", "web", "--off"])["body"],
        json!({"off": true})
    );
    for (every, seconds) in [
        ("1h", 3600),
        ("6h", 21_600),
        ("2w", 1_209_600),
        ("366d", MAX_EVERY),
    ] {
        let body = sent(&["schedule", "web", "--every", every, "--keep-daily", "1"]);
        assert_eq!(body["body"]["every_s"], seconds, "{every}");
    }
}

/// The bodies those tests refuse, as fx's flags would say them, are refused
/// before anything is sent: under an hour, nothing kept, a count past 1,000,
/// over a year, no keep, no every, off with a schedule, and a kind of
/// keeping the body doesn't have.
#[test]
fn a_schedule_the_controller_would_refuse_is_refused_here() {
    for words in [
        &["schedule", "web", "--every", "0h", "--keep-last", "1"][..],
        &["schedule", "web", "--every", "1d"],
        &["schedule", "web", "--every", "1d", "--keep-last", "0"],
        &["schedule", "web", "--every", "1d", "--keep-last", "1001"],
        &["schedule", "web", "--every", "400d", "--keep-last", "1"],
        &["schedule", "web", "--every", "53w", "--keep-last", "1"],
        &["schedule", "web", "--keep-last", "1"],
        &["schedule", "web", "--off", "--every", "1d"],
        &["schedule", "web", "--off", "--keep-last", "1"],
        &["schedule", "web", "--every", "1d", "--keep-hourly", "3"],
        &["schedule", "web", "--every", "1d", "--keep-yearly", "3"],
        &["schedule", "web", "--every", "60s", "--keep-last", "1"],
        &["schedule", "web", "--every", "1.5d", "--keep-last", "1"],
        &["schedule", "web", "--every", "01d", "--keep-last", "1"],
        &["schedule", "web", "--every", "1d", "--keep-last", "-1"],
        &[
            "schedule",
            "web",
            "--every",
            "1d",
            "--every",
            "2d",
            "--keep-last",
            "1",
        ],
    ] {
        refused(words);
    }
    assert!(refused(&["schedule", "web", "--every", "1d"]).contains("keeps nothing"));
}

#[test]
fn words_flags_and_names_are_checked() {
    assert!(refused(&["now", "Web"]).contains("not a VM's name"));
    assert!(refused(&["now"]).contains("fx backup now <vm>"));
    assert!(refused(&["now", "web", "--every", "1d"]).contains("not for fx backup now"));
    assert!(refused(&["now", "web", "--off"]).contains("not for fx backup now"));
    assert!(refused(&["list", "web", "--wait-secs", "3"]).contains("not for fx backup list"));
    assert!(refused(&["restore", "web"]).contains("fx backup"));
    assert!(refused(&["now", "web", "--wait-secs", "0"]).contains("1 to 3600"));
    assert!(refused(&["now", "web", "--force"]).contains("unknown flag"));
    assert!(matches!(parsed(&["now", "web", "-h"]), Ok(Command::Help)));
}

#[test]
fn list_takes_one_vm_or_none() {
    let Command::BackupList(list) = parsed(&["list"]).unwrap() else {
        panic!()
    };
    assert_eq!(list.vm, None);
    let Command::BackupList(list) = parsed(&["list", "web", "--json"]).unwrap() else {
        panic!()
    };
    assert_eq!((list.vm.as_deref(), list.json), (Some("web"), true));
}

#[test]
fn every_reads_back_as_written() {
    assert_eq!(every_text(86400), "1d");
    assert_eq!(every_text(1_209_600), "2w");
    assert_eq!(every_text(21_600), "6h");
    assert_eq!(every_text(5400), "5400s");
}

const DECIDED: &str = "wl.admission.out";
const BACKUPS: &str = "wl.vm-backup.out";

/// An output named `name` keyed `key`.
fn out(name: &str, key: &str, value: &Value) -> Vec<u8> {
    let payload = value.to_string().into_bytes();
    let header = OutputHeader {
        input_offset: 0,
        index: 0,
    };
    let addressed = Addressed {
        name,
        key: Some(key.as_bytes()),
        payload: &payload,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

/// What admission does with the next request.
#[derive(Clone, Copy)]
enum Admission {
    Grants,
    /// felixd's `no_grant`: the requester has no `vm.backup` on the VM.
    NoGrant,
}

/// `system` in memory: admission, and the backup controller answering a
/// granted request as `nl_vm_backup::workload` does (on backup/workload):
/// `answers` keyed by the decision's offset, `{"format": 1, "request",
/// "vm", "outcome"}`, `asked` for a backup now of a placed VM and `no_vm`
/// for any other, and for a schedule `scheduled` or `unscheduled` with its
/// `schedule/<vm>` record. VM `web` is placed.
struct System {
    log: RefCell<MemLog>,
    intake: RefCell<Vec<Value>>,
    admission: Admission,
}

impl System {
    fn new(admission: Admission) -> System {
        let mut log = MemLog::default();
        // Earlier work, read past.
        log.put(DECIDED, 0, out("out", "vm/web", &json!({"format": 1})));
        log.put(BACKUPS, 0, out("answers", "0", &json!({"format": 1})));
        System {
            log: RefCell::new(log),
            intake: RefCell::default(),
            admission,
        }
    }
}

impl Log for System {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        self.log.borrow().page(stream, from, end).await
    }

    async fn cache_get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>, ReadError> {
        panic!("no cache is read")
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        self.log.borrow().tail(stream).await
    }

    async fn offset_for_time(&self, _: &StreamRef, _: u64) -> Result<Option<u64>, ReadError> {
        panic!("no time is asked for")
    }
}

impl Requests for System {
    async fn publish_typed(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        let tail = self.intake.borrow().len() as u64;
        if expected != tail {
            return Ok(Published::Refused(tail));
        }
        let request: Value = serde_json::from_slice(&payload).unwrap();
        self.intake.borrow_mut().push(request.clone());
        let mut log = self.log.borrow_mut();
        let next = |log: &MemLog, stream: &str| log.streams.get(stream).map_or(0, Vec::len) as u64;
        let decided = next(&log, DECIDED);
        let vm = request["key"].as_str().unwrap().to_owned();
        if let Admission::NoGrant = self.admission {
            let decision = json!({"format": 1, "request": tail, "id": format!("backup/{vm}"),
                "outcome": "rejected", "reason": "no_grant",
                "detail": "no vm.backup on vm:t/system/web"});
            log.put(DECIDED, decided, out("out", "x", &decision));
            return Ok(Published::Written(tail));
        }
        let decision = json!({"format": 1, "request": tail, "id": format!("backup/{vm}"),
            "outcome": "granted", "type": request["type"], "key": vm, "body": request["body"]});
        log.put(DECIDED, decided, out("out", "x", &decision));
        let body = &request["body"];
        let (outcome, record) = match request["type"].as_str().unwrap() {
            "ninelives:backup/now@1" if vm == "web" => ("asked", None),
            "ninelives:backup/now@1" => ("no_vm", None),
            _ if body.get("off").is_some() => ("unscheduled", Some(Vec::new())),
            _ => {
                let record = json!({"format": 1, "every_s": body["every_s"], "keep": body["keep"]});
                ("scheduled", Some(record.to_string().into_bytes()))
            }
        };
        let answer = json!({"format": 1, "request": tail, "vm": vm, "outcome": outcome});
        let at = next(&log, BACKUPS);
        log.put(BACKUPS, at, out("answers", &decided.to_string(), &answer));
        if let Some(record) = record {
            let header = OutputHeader {
                input_offset: decided,
                index: 1,
            };
            let key = format!("schedule/{vm}");
            let addressed = Addressed {
                name: "out",
                key: Some(key.as_bytes()),
                payload: &record,
            };
            let bytes = output::encode_addressed(header, 2, addressed).unwrap();
            log.put(BACKUPS, at + 1, bytes);
        }
        Ok(Published::Written(tail))
    }
}

fn send_to(system: &System, words: &[&str]) -> Done {
    let wait = Duration::from_millis(300);
    run(send(system, system, &ask(words), wait)).unwrap()
}

#[test]
fn a_backup_now_is_sent_and_answered() {
    let system = System::new(Admission::Grants);
    let done = send_to(&system, &["now", "web"]);
    assert_eq!(done.code(), 0);
    assert_eq!(
        system.intake.borrow()[0],
        json!({"format": 2, "type": "ninelives:backup/now@1", "key": "web", "body": {}})
    );
    assert_eq!(
        crate::typed::text(&done),
        "backup now web: ninelives:backup/now@1\n\
         request sys.intake:0 in system\n\
         granted by wl.admission.out:1\n\
         vm-backup (wl.vm-backup.out:1): asked, its machine backs it up as soon as no \
         collection of the repository runs; fx backup list web shows the step, and the backup \
         once taken\n"
    );
    let json: Value = serde_json::from_str(&crate::typed::json(&done)).unwrap();
    assert_eq!(
        (&json["controller"], &json["outcome"], &json["answered_at"]),
        (&json!("vm-backup"), &json!("asked"), &json!(1))
    );
}

#[test]
fn the_controllers_no_is_printed_and_exits_1() {
    let system = System::new(Admission::Grants);
    let done = send_to(&system, &["now", "db"]);
    assert_eq!(done.code(), 1);
    let text = crate::typed::text(&done);
    assert!(
        text.contains("refused by vm-backup (wl.vm-backup.out:1): no_vm: the VM is on no machine"),
        "{text}"
    );
    let json: Value = serde_json::from_str(&crate::typed::json(&done)).unwrap();
    assert_eq!(
        (&json["outcome"], &json["by"], &json["word"]),
        (&json!("refused"), &json!("vm-backup"), &json!("no_vm"))
    );
    assert_eq!(json["answer"]["outcome"], "no_vm");
}

#[test]
fn admissions_refusal_is_printed_and_exits_1() {
    let system = System::new(Admission::NoGrant);
    let done = send_to(
        &system,
        &["schedule", "web", "--every", "1d", "--keep-last", "7"],
    );
    assert_eq!(done.code(), 1);
    let text = crate::typed::text(&done);
    assert!(
        text.contains("refused by wl.admission.out:1: no_grant: no vm.backup on vm:t/system/web"),
        "{text}"
    );
    // Nothing reached the controller.
    assert_eq!(system.log.borrow().streams[BACKUPS].len(), 1);
}

/// A schedule sent goes back through the controller's record of it, and
/// `fx backup list` reads the same schedule as was given; `--off` takes it
/// away.
#[test]
fn a_schedule_round_trips_through_the_controllers_record() {
    let system = System::new(Admission::Grants);
    let words = [
        "schedule",
        "web",
        "--every",
        "6h",
        "--keep-last",
        "4",
        "--keep-weekly",
        "2",
    ];
    let Ask::BackupSchedule { schedule, .. } = ask(&words) else {
        panic!()
    };
    let done = send_to(&system, &words);
    assert_eq!(done.code(), 0);
    assert!(crate::typed::text(&done).contains("scheduled, backed up on its machine"));
    let found = run(read(&system)).unwrap();
    let kept = found.schedules["web"].value.as_ref().unwrap();
    assert_eq!(
        schedule,
        Scheduled::Every {
            every_s: kept.every_s,
            keep: kept.keep
        }
    );
    let list = List {
        vm: Some("web".to_owned()),
        json: false,
        conn: Box::new(conn_for_tests()),
    };
    assert_eq!(
        text(&found, &list),
        "backups, from the backup controller's records on wl.vm-backup.out in system, offsets \
         0 to 3\n\
         web  every 6h, keeps last 4, weekly 2 (wl.vm-backup.out:2), 0 backups\n"
    );
    let done = send_to(&system, &["schedule", "web", "--off"]);
    assert!(crate::typed::text(&done).contains("unscheduled, no more backups by schedule"));
    let found = run(read(&system)).unwrap();
    assert!(found.schedules.is_empty());
}

fn conn_for_tests() -> Conn {
    let given: Vec<(&str, String)> = settings()
        .chunks(2)
        .map(|pair| {
            let flag = Connection::ALL
                .iter()
                .map(|s| s.flag())
                .find(|f| *f == pair[0])
                .unwrap();
            (flag, pair[1].clone())
        })
        .collect();
    *crate::config::conn(&given, &env).unwrap()
}

fn list(vm: Option<&str>, json: bool) -> List {
    List {
        vm: vm.map(str::to_owned),
        json,
        conn: Box::new(conn_for_tests()),
    }
}

/// The controller's records as `nl_vm_backup::workload` writes them: a
/// schedule, two backups taken, a backup under way that started, a prune,
/// and a collection.
fn records() -> MemLog {
    let mut log = MemLog::default();
    let mut put = |key: &str, name: &str, value: Value| {
        let at = log.streams.get(BACKUPS).map_or(0, Vec::len) as u64;
        log.put(BACKUPS, at, out(name, key, &value));
    };
    put(
        "schedule/web",
        "out",
        json!({"format": 1, "every_s": 86400, "keep": {"last": 7, "daily": 0, "weekly": 4,
            "monthly": 0}}),
    );
    put(
        "backup/web/b-1d-0",
        "out",
        json!({"format": 1, "vm": "web", "backup": "b-1d-0", "time": 1_798_588_800}),
    );
    put(
        "backup/web/b-9-0",
        "out",
        json!({"format": 1, "vm": "web", "backup": "b-9-0", "time": 1_798_502_400}),
    );
    put(
        "vm-backup.step.b-2a-0",
        "desired",
        json!({"format": 1, "host": "pve-2", "what": {"kind": "back_up", "vm": "db",
            "backup": "b-2a-0"}, "deadline_s": 86400, "go": true, "started_s": 1_798_675_200}),
    );
    put(
        "vm-backup.step.p-2b",
        "desired",
        json!({"format": 1, "host": "pve-1", "what": {"kind": "prune", "vm": "web",
            "backups": ["b-9-0"]}, "deadline_s": 3600}),
    );
    put(
        "vm-backup.step.c-2c",
        "desired",
        json!({"format": 1, "host": "pve-1", "what": {"kind": "collect"},
            "deadline_s": 3600}),
    );
    log
}

#[test]
fn list_shows_each_vms_schedule_backups_and_steps() {
    let found = run(read(&records())).unwrap();
    assert_eq!(
        text(&found, &list(None, false)),
        "backups, from the backup controller's records on wl.vm-backup.out in system, offsets \
         0 to 6\n\
         db  no schedule, 0 backups\n\
         \x20 under way: b-2a-0  backup b-2a-0 on pve-2, started 2026-12-31T00:00:00.000000Z, within \
         1d (wl.vm-backup.out:3)\n\
         web  every 1d, keeps last 7, weekly 4 (wl.vm-backup.out:0), 2 backups\n\
         \x20 b-9-0  2026-12-29T00:00:00.000000Z (wl.vm-backup.out:2)\n\
         \x20 b-1d-0  2026-12-30T00:00:00.000000Z (wl.vm-backup.out:1)\n\
         \x20 under way: p-2b  prune of b-9-0 on pve-1, asked, not started yet, within 1h \
         (wl.vm-backup.out:4)\n\
         the repository: c-2c  collection of what no backup names on pve-1, asked, not \
         started yet, within 1h (wl.vm-backup.out:5)\n"
    );
    // One VM's: its own, and nothing of the repository's.
    let one = text(&found, &list(Some("db"), false));
    assert!(one.contains("db  no schedule") && !one.contains("web") && !one.contains("c-2c"));
    let none = text(&found, &list(Some("cache"), false));
    assert!(none.ends_with("cache  no schedule, 0 backups\n"), "{none}");
}

#[test]
fn list_as_json() {
    let found = run(read(&records())).unwrap();
    let all: Value = serde_json::from_str(&json(&found, &list(None, true))).unwrap();
    assert_eq!(
        (&all["namespace"], &all["whole"]),
        (&json!("system"), &json!(true))
    );
    let web = &all["vms"][1];
    assert_eq!(web["vm"], "web");
    assert_eq!(
        web["schedule"],
        json!({"every_s": 86400, "keep": {"last": 7, "daily": 0, "weekly": 4, "monthly": 0},
            "offset": 0})
    );
    assert_eq!(
        web["backups"],
        json!([{"backup": "b-9-0", "time": 1_798_502_400, "offset": 2},
            {"backup": "b-1d-0", "time": 1_798_588_800, "offset": 1}])
    );
    assert_eq!(web["steps"][0]["what"]["kind"], "prune");
    assert_eq!(all["vms"][0]["steps"][0]["started_s"], 1_798_675_200);
    assert_eq!(all["repository"][0]["step"], "c-2c");
    let db: Value = serde_json::from_str(&json(&found, &list(Some("db"), true))).unwrap();
    assert_eq!(db["repository"], json!([]));
}

#[test]
fn what_the_log_says_is_escaped() {
    let mut log = records();
    log.put(
        BACKUPS,
        6,
        out(
            "desired",
            "vm-backup.step.b-3-0",
            &json!({"format": 1,
            "host": "pve\u{1b}[2J", "what": {"kind": "back_up", "vm": "web",
            "backup": "b-3-0"}, "deadline_s": 86400}),
        ),
    );
    log.put(BACKUPS, 7, out("out", "schedule/db", &json!({"format": 9})));
    log.put(
        BACKUPS,
        8,
        out(
            "out",
            "missed/db",
            &json!({"format": 1, "vm": "db", "backup": "b-2-0", "at_s": 1_798_588_800,
                "why": "no\u{1b}[2J room"}),
        ),
    );
    let found = run(read(&log)).unwrap();
    let text = text(&found, &list(None, false));
    assert!(!text.contains('\u{1b}'), "{text}");
    assert!(text.contains("schedule unreadable: format 9"));
    let missed = "  the last one, b-2-0, was not taken at 2026-12-30T00:00:00.000000Z: no";
    assert!(text.contains(missed), "{text}");
    let db: Value = serde_json::from_str(&json(&found, &list(Some("db"), true))).unwrap();
    assert_eq!(db["vms"][0]["missed"]["backup"], "b-2-0");
    assert!(!json(&found, &list(None, true)).contains('\u{1b}'));
}
