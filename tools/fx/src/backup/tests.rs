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

#[test]
fn restore_flags_and_arguments_are_parsed() {
    let Command::BackupRestore(r) =
        parsed(&["restore", "web", "b-1d-0", "--as", "web-new", "--dry-run"]).unwrap()
    else {
        panic!()
    };
    assert_eq!(r.vm, "web");
    assert_eq!(r.backup, "b-1d-0");
    assert_eq!(r.target.as_deref(), Some("web-new"));
    assert!(r.dry_run);
    assert!(r.start);

    let Command::BackupRestore(r2) = parsed(&[
        "restore",
        "web",
        "b-1d-0",
        "--to",
        "web-copy",
        "--machine",
        "worker-2",
        "--size",
        "32GiB",
        "--no-start",
        "--json",
    ])
    .unwrap() else {
        panic!()
    };
    assert_eq!(r2.target.as_deref(), Some("web-copy"));
    assert_eq!(r2.machine.as_deref(), Some("worker-2"));
    assert_eq!(r2.size_gib, Some(32));
    assert!(!r2.start);
    assert!(r2.json);

    // Same-VM restore omits --as / --to.
    let Command::BackupRestore(same) = parsed(&["restore", "web", "b-1d-0"]).unwrap() else {
        panic!()
    };
    assert_eq!(same.target, None);

    assert!(refused(&["restore", "web", "b-1d-0", "--as", "a", "--to", "b"]).contains("not both"));
    assert!(refused(&["restore", "web", ".."]).contains("not a backup id"));
    assert!(refused(&["restore", "web", "b-1d-0", "--off"]).contains("not for fx backup restore"));
    assert!(refused(&["now", "web", "--dry-run"]).contains("not for fx backup now"));
    assert!(refused(&["list", "web", "--no-start"]).contains("not for fx backup list"));
}

#[test]
fn restore_plan_preview_for_same_vm_new_vm_and_deleted_vm() {
    let mut log = records();
    let vm_body = json!({
        "vcpus": 2,
        "memory_mib": 2048,
        "disks": [{"volume": "web-os", "boot": true}],
        "nics": [{"network": "office", "address": "10.20.0.10"}],
        "cloud_init": {"user": "ops", "host_name": "web"}
    });
    log.put(
        DECIDED,
        0,
        out(
            "out",
            "",
            &json!({
                "format": 1,
                "request": 10,
                "outcome": "granted",
                "type": "ninelives:vm/create@1",
                "key": "web",
                "body": vm_body
            }),
        ),
    );
    log.put(
        "wl.vm-placement.out",
        0,
        out(
            "out",
            "volume/web-os",
            &json!({
                "format": 1,
                "id": "v0-d0",
                "length": 20_u64 << 30,
                "copies": 1,
                "owner": "p:op",
                "host": "worker-1",
                "vm": "web",
                "made": 0
            }),
        ),
    );
    log.put(
        "wl.vm-placement.out",
        1,
        out(
            "out",
            "vm/web",
            &json!({"format": 1, "host": "worker-1", "owner": "p:op", "made": 0}),
        ),
    );

    // 1. Restore to a new VM (--dry-run preview).
    let Command::BackupRestore(ask_new) = parsed(&[
        "restore",
        "web",
        "b-1d-0",
        "--as",
        "web-restored",
        "--dry-run",
    ])
    .unwrap() else {
        panic!()
    };
    let plan_new = run(plan_from_log(&log, &ask_new)).unwrap();
    assert!(!plan_new.same_vm);
    assert_eq!(plan_new.steps.len(), 2);
    assert_eq!(plan_new.steps[0].request.kind, "ninelives:volume/create@1");
    assert_eq!(plan_new.steps[1].request.kind, "ninelives:vm/create@1");
    let preview = restore_preview_text(&plan_new, true);
    assert!(preview.contains("web backup b-1d-0"), "{preview}");
    assert!(preview.contains("web-restored [new VM]"), "{preview}");
    assert!(preview.contains("dry run: nothing was sent"), "{preview}");
    let preview_json: Value = serde_json::from_str(&restore_json(&plan_new, true, None)).unwrap();
    assert_eq!(preview_json["dry_run"], true);
    assert_eq!(preview_json["same_vm"], false);
    assert_eq!(preview_json["target_vm"], "web-restored");

    // 2. Restore in-place to same VM (creates volume, stops, deletes keeping old volumes, recreates).
    let Command::BackupRestore(ask_same) =
        parsed(&["restore", "web", "b-1d-0", "--dry-run"]).unwrap()
    else {
        panic!()
    };
    let plan_same = run(plan_from_log(&log, &ask_same)).unwrap();
    assert!(plan_same.same_vm);
    assert_eq!(plan_same.steps.len(), 4);
    assert_eq!(plan_same.steps[0].request.kind, "ninelives:volume/create@1");
    assert_eq!(plan_same.steps[1].request.kind, "ninelives:vm/stop@1");
    assert_eq!(plan_same.steps[2].request.kind, "ninelives:vm/delete@1");
    assert_eq!(plan_same.steps[2].request.body, json!({"volumes": "keep"}));
    assert_eq!(plan_same.steps[3].request.kind, "ninelives:vm/create@1");

    // 3. Unknown backup id gives clear error listing available backups.
    let Command::BackupRestore(ask_missing) =
        parsed(&["restore", "web", "b-missing", "--dry-run"]).unwrap()
    else {
        panic!()
    };
    let err = run(plan_from_log(&log, &ask_missing)).unwrap_err();
    assert!(err.contains("b-1d-0") && err.contains("b-9-0"), "{err}");

    // 4. Deleted VM still restores cleanly by recovering its last accepted spec.
    log.put(
        DECIDED,
        1,
        out(
            "out",
            "",
            &json!({
                "format": 1,
                "request": 11,
                "outcome": "granted",
                "type": "ninelives:vm/delete@1",
                "key": "web",
                "body": {"volumes": "keep"}
            }),
        ),
    );
    let plan_deleted = run(plan_from_log(&log, &ask_same)).unwrap();
    assert!(plan_deleted.same_vm);
    // Already deleted, so no stop/delete steps needed — only volume create + vm create.
    assert_eq!(plan_deleted.steps.len(), 2);
}

/// Issue #336 end-to-end verification: a scheduled backup runs on `nl_vm_backup`,
/// prunes older backups according to retention policy (`keep-last: 2`,
/// `keep-daily: 1`), and restores a surviving backup to a new VM through
/// `plan_restore` + `nl_vm_placement::placement::Placement`.
#[test]
fn e2e_scheduled_backup_prunes_by_retention_and_restores_to_new_vm() {
    use nl_vm_backup::Policy;
    use nl_vm_backup::controller::{
        Controller as BackupController, Ended, Input as BackupInput, Output as BackupOutput,
        Record as BackupRecord, Schedule as BackupSchedule, What as BackupWhat,
    };
    use nl_vm_placement::body;

    const DAY: i64 = 86_400;
    const T0: i64 = 1_800_000_000;

    // 1. Run scheduled backups for VM `web` across 4 days with retention keep_last=2, keep_daily=1.
    let mut backup_ctrl = BackupController::new();
    let mut off = 0u64;
    let mut step = |at_s: i64, input: BackupInput| -> Vec<BackupOutput> {
        off += 1;
        backup_ctrl.step(BackupRecord {
            at_s,
            offset: off,
            input,
        })
    };
    step(
        T0,
        BackupInput::Schedule {
            vm: "web".to_owned(),
            schedule: Some(BackupSchedule {
                every_s: DAY,
                keep: Policy {
                    last: 2,
                    daily: 1,
                    weekly: 0,
                    monthly: 0,
                },
            }),
        },
    );
    let mut recorded: Vec<(String, i64)> = Vec::new();
    let mut pruned: Vec<String> = Vec::new();

    let mut run_due = |at_s: i64, input: BackupInput| {
        let outs = step(at_s, input);
        for o in outs {
            if let BackupOutput::Ask {
                step: step_id,
                what: BackupWhat::BackUp { .. },
                ..
            } = o
            {
                step(
                    at_s + 10,
                    BackupInput::Started {
                        step: step_id.clone(),
                    },
                );
                let after = step(
                    at_s + 60,
                    BackupInput::Ended {
                        step: step_id.clone(),
                        ended: Ended::BackedUp,
                    },
                );
                for a in after {
                    match a {
                        BackupOutput::Recorded { backup, time, .. } => {
                            recorded.push((backup, time));
                        }
                        BackupOutput::Ask {
                            step: prune_step,
                            what: BackupWhat::Prune { backups, .. },
                            ..
                        } => {
                            step(
                                at_s + 70,
                                BackupInput::Started {
                                    step: prune_step.clone(),
                                },
                            );
                            let pruned_out = step(
                                at_s + 80,
                                BackupInput::Ended {
                                    step: prune_step,
                                    ended: Ended::Pruned,
                                },
                            );
                            for p in pruned_out {
                                if let BackupOutput::Pruned { backups: gone, .. } = p {
                                    pruned.extend(gone);
                                }
                            }
                            assert!(!backups.is_empty());
                        }
                        _ => {}
                    }
                }
            }
        }
    };

    run_due(
        T0,
        BackupInput::Placed {
            vm: "web".to_owned(),
            host: Some("worker-1".to_owned()),
        },
    );
    for day in 1..=3 {
        let now = T0 + day * DAY + 120;
        run_due(now, BackupInput::Tick);
    }

    assert_eq!(
        recorded.len(),
        4,
        "expected 4 scheduled backups across 4 days"
    );
    assert_eq!(
        pruned.len(),
        2,
        "keep_last=2, keep_daily=1 must prune the oldest 2"
    );
    let surviving: Vec<(String, i64)> = recorded
        .into_iter()
        .filter(|(id, _)| !pruned.contains(id))
        .collect();
    assert_eq!(surviving.len(), 2);

    // 2. Materialize the surviving backups, VM description, and volumes in MemLog
    //    and plan a restore of the newest surviving backup to a brand new VM `web-restored`.
    let mut log = MemLog::default();
    for (idx, (id, ts)) in surviving.iter().enumerate() {
        log.put(
            BACKUPS,
            idx as u64,
            out(
                "out",
                &format!("backup/web/{id}"),
                &json!({"format": 1, "vm": "web", "backup": id, "time": ts}),
            ),
        );
    }
    let vm_body = json!({
        "vcpus": 2,
        "memory_mib": 1024,
        "disks": [{"volume": "web-os", "boot": true}],
        "nics": [{"network": "office", "address": "10.20.0.10"}],
        "cloud_init": {"user": "ops", "host_name": "web"}
    });
    log.put(
        DECIDED,
        0,
        out(
            "out",
            "",
            &json!({
                "format": 1,
                "request": 1,
                "outcome": "granted",
                "type": "ninelives:vm/create@1",
                "key": "web",
                "body": vm_body
            }),
        ),
    );
    log.put(
        "wl.vm-placement.out",
        0,
        out(
            "out",
            "volume/web-os",
            &json!({
                "format": 1,
                "id": "v0-d0",
                "length": 10_u64 << 30,
                "copies": 1,
                "owner": "p:op",
                "host": "worker-1",
                "vm": "web",
                "made": 0
            }),
        ),
    );
    log.put(
        "wl.vm-placement.out",
        1,
        out(
            "out",
            "vm/web",
            &json!({"format": 1, "host": "worker-1", "owner": "p:op", "made": 0}),
        ),
    );

    let (chosen_id, chosen_time) = surviving.last().unwrap();
    let Command::BackupRestore(ask) = parsed(&[
        "restore",
        "web",
        chosen_id,
        "--as",
        "web-restored",
        "--machine",
        "worker-2",
    ])
    .unwrap() else {
        panic!()
    };
    let plan = run(plan_from_log(&log, &ask)).unwrap();
    assert_eq!(plan.backup_id, *chosen_id);
    assert_eq!(plan.backup_time_s, *chosen_time);
    assert_eq!(plan.target_vm, "web-restored");
    assert_eq!(plan.steps.len(), 2);

    // 3. Validate every planned request body directly with `nl_vm_placement::body`
    //    (the exact schema parser shared by admission and vm-placement).
    let vol_req = &plan.steps[0].request;
    let vol_ask = body::volume(&vol_req.body).unwrap();
    assert_eq!(vol_ask.size_gib, 10);
    let b = vol_ask.backup.unwrap();
    assert_eq!(
        (b.vm.as_str(), b.id.as_str(), b.disk),
        ("web", chosen_id.as_str(), 0)
    );

    let vm_req = &plan.steps[1].request;
    let vm_ask = body::vm(&vm_req.body).unwrap();
    assert_eq!(vm_ask.vcpus, 2);
    assert_eq!(vm_ask.memory_mib, 1024);
    assert_eq!(vm_ask.disks.len(), 1);
    assert_eq!(
        vm_ask.disks[0].volume.as_deref(),
        Some(vol_req.key.as_str())
    );
    assert!(
        vm_ask.nics[0].address.is_none(),
        "new VM must not reuse source fixed IP"
    );
    assert_eq!(vm_ask.machine.as_deref(), Some("worker-2"));

    // Pruned backup id is no longer restorable from the cluster log.
    let Command::BackupRestore(ask_pruned) =
        parsed(&["restore", "web", &pruned[0], "--as", "web-old"]).unwrap()
    else {
        panic!()
    };
    assert!(run(plan_from_log(&log, &ask_pruned)).is_err());
}
