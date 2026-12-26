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
use ninelives_start::typed::Answer;
use ninelives_start::writes::{Published, WriteError};

use super::*;

const DECIDED: &str = "wl.admission.out";
const PLACEMENT: &str = "wl.vm-placement.out";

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

fn parsed(of: &str, words: &[&str]) -> Result<Given, String> {
    let mut args: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    args.extend(settings());
    match parse(of, &args, &env)? {
        Command::Typed(given) => Ok(*given),
        other => panic!("{other:?}"),
    }
}

fn ask(of: &str, words: &[&str]) -> Ask {
    parsed(of, words).unwrap().ask
}

fn body(of: &str, words: &[&str]) -> Value {
    ask(of, words).request().unwrap().body
}

#[test]
fn volume_requests_carry_the_bodies_vm_placement_reads() {
    let create = ask("volume", &["create", "pgdata", "--size", "100GiB"]);
    let request = create.request().unwrap();
    assert_eq!(request.kind, "ninelives:volume/create@1");
    assert_eq!((request.key.as_str(), request.seen), ("pgdata", None));
    assert_eq!(request.body, json!({"size_gib": 100}));
    assert_eq!(
        body(
            "volume",
            &[
                "create",
                "pg",
                "--size",
                "8G",
                "--image",
                "lib/debian-13",
                "--machine",
                "node-2",
                "--label",
                "ssd",
                "--label",
                "fast"
            ]
        ),
        json!({"size_gib": 8, "image": "lib/debian-13",
            "on": {"machine": "node-2", "labels": ["ssd", "fast"]}})
    );
    assert_eq!(
        body("volume", &["create", "pg", "--size", "1", "--label", "ssd"]),
        json!({"size_gib": 1, "on": {"labels": ["ssd"]}})
    );
    let grow = ask("volume", &["grow", "pgdata", "--size", "200"])
        .request()
        .unwrap();
    assert_eq!(
        (grow.kind.as_str(), grow.body),
        ("ninelives:volume/grow@1", json!({"size_gib": 200}))
    );
    let delete = ask("volume", &["delete", "pgdata"]).request().unwrap();
    assert_eq!(
        (delete.kind.as_str(), delete.body),
        ("ninelives:volume/delete@1", json!({}))
    );
}

#[test]
fn network_requests_carry_the_bodies_the_address_controller_reads() {
    let request = ask(
        "network",
        &[
            "create",
            "office",
            "--lan",
            "--subnet",
            "192.168.1.0/24",
            "--pool",
            "192.168.1.200-192.168.1.239",
            "--gateway",
            "192.168.1.1",
            "--dns",
            "192.168.1.1",
        ],
    )
    .request()
    .unwrap();
    assert_eq!(request.kind, "ninelives:network/create@1");
    assert_eq!(
        request.body,
        json!({"kind": "lan", "subnet": "192.168.1.0/24",
            "pool": ["192.168.1.200", "192.168.1.239"], "gateway": "192.168.1.1",
            "dns": ["192.168.1.1"]})
    );
    assert_eq!(
        body(
            "network",
            &[
                "create",
                "lab",
                "--subnet",
                "10.20.0.0/24",
                "--pool",
                "10.20.0.10-10.20.0.99",
                "--vlan",
                "3001"
            ]
        ),
        json!({"kind": "private", "subnet": "10.20.0.0/24",
            "pool": ["10.20.0.10", "10.20.0.99"], "vlan": 3001})
    );
    let delete = ask("network", &["delete", "lab"]).request().unwrap();
    assert_eq!(
        (delete.kind.as_str(), delete.body),
        ("ninelives:network/delete@1", json!({}))
    );
}

#[test]
fn attach_and_detach_are_changes_of_the_vm() {
    let attach = ask("volume", &["attach", "pgdata", "db", "--serial", "pg"]);
    assert_eq!(
        attach,
        Ask::Vm {
            vm: "db".to_owned(),
            change: Change::AttachVolume {
                volume: "pgdata".to_owned(),
                serial: Some("pg".to_owned()),
            },
        }
    );
    assert!(attach.request().is_none());
    assert_eq!(attach.command(), "volume attach");
    assert_eq!(
        ask("network", &["detach", "office", "db"]),
        Ask::Vm {
            vm: "db".to_owned(),
            change: Change::DetachNetwork("office".to_owned()),
        }
    );
    let given = parsed(
        "volume",
        &["detach", "pgdata", "db", "--wait-secs", "5", "--json"],
    );
    let given = given.unwrap();
    assert_eq!((given.wait, given.json), (Duration::from_secs(5), true));
    assert_eq!(given.conn.namespace, "ns");
}

#[test]
fn what_nobody_would_take_is_refused_before_connecting() {
    let refused = [
        ("volume", vec!["create", "pg"]),
        ("volume", vec!["create", "pg", "--size", "0"]),
        ("volume", vec!["create", "pg", "--size", "65537"]),
        ("volume", vec!["create", "pg", "--size", "1TiB"]),
        ("volume", vec!["create", "pg", "--size", "010"]),
        ("volume", vec!["create", "PG", "--size", "1"]),
        (
            "volume",
            vec!["create", "pg", "--size", "1", "--image", "debian"],
        ),
        ("volume", vec!["create", "pg", "--size", "1", "--size", "2"]),
        ("volume", vec!["delete", "pg", "--size", "1"]),
        ("volume", vec!["delete", "pg", "--label", "ssd"]),
        ("volume", vec!["attach", "pg"]),
        ("volume", vec!["attach", "pg", "DB"]),
        ("volume", vec!["attach", "pg", "db", "--serial", "a_b"]),
        ("volume", vec!["make", "pg"]),
        ("volume", vec!["create", "pg", "--size", "1", "--lan"]),
        ("network", vec!["create", "lab"]),
        (
            "network",
            vec![
                "create",
                "-lab",
                "--subnet",
                "10.0.0.0/24",
                "--pool",
                "10.0.0.1-10.0.0.2",
            ],
        ),
        (
            "network",
            vec![
                "create",
                "lab",
                "--subnet",
                "10.0.0.0/31",
                "--pool",
                "10.0.0.1-10.0.0.2",
            ],
        ),
        (
            "network",
            vec![
                "create",
                "lab",
                "--subnet",
                "10.0.0.0/024",
                "--pool",
                "10.0.0.1-10.0.0.2",
            ],
        ),
        (
            "network",
            vec![
                "create",
                "lab",
                "--subnet",
                "10.0.0.0/24",
                "--pool",
                "10.0.0.1",
            ],
        ),
        (
            "network",
            vec![
                "create",
                "lab",
                "--lan",
                "--private",
                "--subnet",
                "10.0.0.0/24",
                "--pool",
                "10.0.0.1-10.0.0.2",
            ],
        ),
        (
            "network",
            vec![
                "create",
                "lab",
                "--lan",
                "--vlan",
                "3",
                "--subnet",
                "10.0.0.0/24",
                "--pool",
                "10.0.0.1-10.0.0.2",
            ],
        ),
        (
            "network",
            vec![
                "create",
                "lab",
                "--vlan",
                "4095",
                "--subnet",
                "10.0.0.0/24",
                "--pool",
                "10.0.0.1-10.0.0.2",
            ],
        ),
        (
            "network",
            vec![
                "create",
                "lab",
                "--subnet",
                "10.0.0.0/24",
                "--pool",
                "10.0.0.1-10.0.0.2",
                "--dns",
                "1.1.1.1",
                "--dns",
                "1.1.1.2",
                "--dns",
                "1.1.1.3",
                "--dns",
                "1.1.1.4",
            ],
        ),
        ("network", vec!["delete", "lab", "--lan"]),
        ("network", vec!["attach", "lab", "db", "--serial", "x"]),
        ("network", vec!["delete", "lab", "--wait-secs", "0"]),
    ];
    for (of, words) in refused {
        assert!(parsed(of, &words).is_err(), "{of} {words:?}");
    }
    assert!(matches!(
        parse("volume", &["--help".to_owned()], &env),
        Ok(Command::Help)
    ));
    // The settings are required, as for every command that connects.
    let bare: Vec<String> = ["delete", "pg"].map(str::to_owned).to_vec();
    assert!(parse("volume", &bare, &env).is_err());
}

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

/// `system` in memory, with VM `db` made at decision 0 with a new boot disk
/// and `pgdata`, and admission and `vm-placement` answering each request:
/// admission grants it at the next offset of `wl.admission.out`, and the
/// controller answers `answer` at the next of its stream, from 2.
struct System {
    log: RefCell<MemLog>,
    intake: RefCell<Vec<Value>>,
    /// The controller's answer to the next request, or none for `null`.
    answer: RefCell<Value>,
}

impl System {
    fn new(answer: Value) -> System {
        let mut log = MemLog::default();
        let db = json!({"vcpus": 2, "memory_mib": 2048,
            "disks": [{"size_gib": 20, "boot": true}, {"volume": "pgdata"}]});
        let made = json!({"format": 1, "request": 0, "id": "vm/db", "outcome": "granted",
            "type": "ninelives:vm/create@1", "key": "db", "body": db});
        log.put(DECIDED, 0, out("out", "vm/db", &made));
        let volume = |id: &str| {
            json!({"format": 1, "id": id, "length": 1, "owner": "ann",
            "made": 0, "vm": "db"})
        };
        log.put(
            PLACEMENT,
            0,
            out("out", "volume/db-disk0", &volume("v0-d0")),
        );
        log.put(PLACEMENT, 1, out("out", "volume/pgdata", &volume("v5")));
        let placed = json!({"format": 1, "request": 0, "vm": "db", "outcome": "placed",
            "host": "pve-1"});
        log.put(PLACEMENT, 2, out("answers", "0", &placed));
        System {
            log: RefCell::new(log),
            intake: RefCell::new(vec![json!({})]),
            answer: RefCell::new(answer),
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
        let decision = json!({"format": 1, "request": tail, "id": "x", "outcome": "granted",
            "type": request["type"], "key": request["key"], "body": request["body"]});
        let next = |log: &MemLog, stream: &str| log.streams.get(stream).map_or(0, Vec::len) as u64;
        let decided = next(&log, DECIDED);
        log.put(DECIDED, decided, out("out", "x", &decision));
        let answers = if request["type"].as_str().unwrap().contains("network/") {
            "wl.ipam.out"
        } else {
            PLACEMENT
        };
        let mut answer = self.answer.borrow().clone();
        if !answer.is_null() {
            answer["request"] = json!(tail);
            let at = next(&log, answers).max(2);
            log.put(answers, at, out("answers", &decided.to_string(), &answer));
        }
        Ok(Published::Written(tail))
    }
}

fn send_with(answer: Value, ask: &Ask) -> (Done, Vec<Value>) {
    let system = System::new(answer);
    let done = run(send(&system, &system, ask, Duration::from_secs(5))).unwrap();
    (done, system.intake.into_inner())
}

#[test]
fn attaching_sends_the_description_whole_and_shows_the_answer() {
    let attach = ask("volume", &["attach", "logs", "db"]);
    let changed = json!({"format": 1, "vm": "db", "outcome": "changed"});
    let (done, sent) = send_with(changed, &attach);
    assert_eq!(
        sent[1],
        json!({"format": 2, "type": "ninelives:vm/reconfigure@1", "key": "db", "if": 0,
            "body": {"vcpus": 2, "memory_mib": 2048, "disks": [
                {"volume": "db-disk0", "boot": true}, {"volume": "pgdata"},
                {"volume": "logs"}]}})
    );
    assert_eq!(done.code(), 0);
    assert_eq!(
        text(&done),
        "volume attach db: ninelives:vm/reconfigure@1 if 0\n\
         request sys.intake:1 in system\n\
         granted by wl.admission.out:1\n\
         vm-placement (wl.vm-placement.out:3): changed, from db's next start\n"
    );
}

/// Sends `words` of `fx volume` to `system`, with `answer` to come.
fn volume(system: &System, answer: Value, words: &[&str]) -> Result<Done, Stopped> {
    *system.answer.borrow_mut() = answer;
    let wait = Duration::from_millis(300);
    run(send(system, system, &ask("volume", words), wait))
}

fn refused() -> Value {
    json!({"format": 1, "vm": "db", "outcome": "refused", "word": "attached",
        "reason": "logs is attached to web"})
}

fn changed() -> Value {
    json!({"format": 1, "vm": "db", "outcome": "changed"})
}

/// The disks of the last request sent, by volume.
fn disks_sent(system: &System) -> Vec<String> {
    let intake = system.intake.borrow();
    let last = intake.last().unwrap();
    let disks = last["body"]["disks"].as_array().unwrap();
    disks
        .iter()
        .map(|d| d["volume"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_refused_attach_is_not_what_the_vm_has() {
    let system = System::new(json!({}));
    let done = volume(&system, refused(), &["attach", "logs", "db"]).unwrap();
    assert_eq!(done.code(), 1);
    // Attaching something else does not send logs along.
    let done = volume(&system, changed(), &["attach", "tmp", "db"]).unwrap();
    assert_eq!(done.code(), 0);
    assert_eq!(disks_sent(&system), ["db-disk0", "pgdata", "tmp"]);
    // Its `if` is the refused grant's request, the latest granted.
    assert_eq!(system.intake.borrow()[2]["if"], 1);
    // logs again is sent, once it is free, and not said to be attached.
    let done = volume(&system, changed(), &["attach", "logs", "db"]).unwrap();
    assert_eq!(done.code(), 0);
    assert_eq!(disks_sent(&system), ["db-disk0", "pgdata", "tmp", "logs"]);
    assert_eq!(system.intake.borrow()[3]["if"], 2);
}

#[test]
fn a_refused_detach_is_not_carried_out_by_the_next_attach() {
    let system = System::new(json!({}));
    let done = volume(&system, refused(), &["detach", "pgdata", "db"]).unwrap();
    assert_eq!(done.code(), 1);
    volume(&system, changed(), &["attach", "logs", "db"]).unwrap();
    assert_eq!(disks_sent(&system), ["db-disk0", "pgdata", "logs"]);
}

#[test]
fn a_grant_with_no_answer_yet_sends_nothing() {
    let system = System::new(json!({}));
    let done = volume(&system, Value::Null, &["attach", "logs", "db"]).unwrap();
    assert_eq!(done.code(), 1);
    let Err(Stopped::Unasked(why)) = volume(&system, changed(), &["attach", "tmp", "db"]) else {
        panic!()
    };
    let why = format!("{why}");
    assert!(
        why.contains("has not answered") && why.contains("wl.admission.out:1"),
        "{why}"
    );
    assert!(why.contains("nothing was sent"), "{why}");
    assert_eq!(system.intake.borrow().len(), 2);
}

#[test]
fn a_change_that_cant_be_made_sends_nothing() {
    let system = System::new(json!({}));
    for (of, words) in [
        ("volume", ["attach", "pgdata", "db"]),
        ("volume", ["detach", "db-disk0", "db"]),
        ("volume", ["detach", "pgdata", "web"]),
        ("network", ["detach", "office", "db"]),
    ] {
        let ask = ask(of, &words);
        let Err(Stopped::Unasked(why)) = run(send(&system, &system, &ask, Duration::from_secs(5)))
        else {
            panic!("{words:?}")
        };
        assert!(format!("{why}").contains("nothing was sent"), "{why}");
    }
    assert_eq!(system.intake.borrow().len(), 1);
}

#[test]
fn a_refusal_shows_its_word_and_reason_and_exits_1() {
    let refused = json!({"format": 1, "volume": "pgdata", "outcome": "refused",
        "word": "attached", "reason": "pgdata is attached to db"});
    let (done, _) = send_with(refused, &ask("volume", &["delete", "pgdata"]));
    assert_eq!(done.code(), 1);
    assert!(
        text(&done).ends_with(
            "refused by vm-placement (wl.vm-placement.out:3): attached: pgdata is attached to db\n"
        ),
        "{}",
        text(&done)
    );
    let shown: Value = serde_json::from_str(&json(&done)).unwrap();
    assert_eq!(shown["outcome"], "refused");
    assert_eq!(shown["by"], "vm-placement");
    assert_eq!(shown["word"], "attached");
    assert_eq!(shown["request"]["type"], "ninelives:volume/delete@1");
    assert_eq!(
        (shown["intake"].clone(), shown["decision"].clone()),
        (json!(1), json!(1))
    );
}

#[test]
fn a_network_is_answered_by_the_address_controller() {
    let written = json!({"format": 1, "network": "lab", "outcome": "written"});
    let create = ask(
        "network",
        &[
            "create",
            "lab",
            "--subnet",
            "10.20.0.0/24",
            "--pool",
            "10.20.0.10-10.20.0.99",
        ],
    );
    let (done, _) = send_with(written, &create);
    assert_eq!(done.code(), 0);
    assert!(
        text(&done).ends_with("ipam (wl.ipam.out:2): written\n"),
        "{}",
        text(&done)
    );
}

fn done(settled: Settled) -> Done {
    Done {
        command: "volume create",
        request: ask("volume", &["create", "pg", "--size", "1"])
            .request()
            .unwrap(),
        sent: Sent {
            request: 4,
            controller: "vm-placement",
            settled,
        },
        wait: Duration::from_secs(60),
    }
}

#[test]
fn admissions_refusal_and_a_silent_controller_are_said() {
    let refused = done(Settled::Refused {
        decision: 9,
        reason: "refused".to_owned(),
        word: Some("changed_since".to_owned()),
        detail: "db was changed\nsince".to_owned(),
    });
    assert_eq!(refused.code(), 1);
    assert!(
        text(&refused)
            .ends_with("refused by wl.admission.out:9: changed_since: db was changed\\x0asince\n")
    );
    let no_grant = done(Settled::Refused {
        decision: 9,
        reason: "no_grant".to_owned(),
        word: None,
        detail: "no volume.create".to_owned(),
    });
    assert!(text(&no_grant).ends_with(": no_grant: no volume.create\n"));
    let silent = done(Settled::Granted {
        decision: 9,
        answer: None,
    });
    assert_eq!(silent.code(), 1);
    assert!(text(&silent).contains(
        "vm-placement has not answered on wl.vm-placement.out within 60 seconds: is it running?"
    ));
    let shown: Value = serde_json::from_str(&json(&silent)).unwrap();
    assert_eq!(
        (shown["outcome"].as_str(), shown["answer"].is_null()),
        (Some("granted"), true)
    );
}

#[test]
fn an_answer_says_where_and_what_was_passed_over_escaped() {
    let answer = |json: Value| Answer {
        at: 7,
        outcome: json["outcome"].as_str().unwrap().to_owned(),
        word: None,
        reason: None,
        json,
    };
    let made = done(Settled::Granted {
        decision: 9,
        answer: Some(answer(json!({"format": 1, "outcome": "made"}))),
    });
    assert!(text(&made).ends_with(
        "vm-placement (wl.vm-placement.out:7): made, on no machine yet: the first VM that uses \
         it decides\n"
    ));
    let placed = done(Settled::Granted {
        decision: 9,
        answer: Some(answer(
            json!({"format": 1, "outcome": "made", "host": "node\u{1b}2",
            "passed": [{"host": "node-1", "reason": "has 4 GiB left"}]}),
        )),
    });
    let shown = text(&placed);
    assert!(shown.contains("made, on node\\x1b2\n"), "{shown}");
    assert!(
        shown.ends_with("  passed over node-1: has 4 GiB left\n"),
        "{shown}"
    );
    let json: Value = serde_json::from_str(&json(&placed)).unwrap();
    assert_eq!(json["answer"]["host"], "node\\x1b2");
}
