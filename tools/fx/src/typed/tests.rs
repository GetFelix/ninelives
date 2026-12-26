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

fn refused(of: &str, words: &[&str]) -> String {
    parsed(of, words).unwrap_err()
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
    // One copy is what a volume has, so it isn't said.
    let copies = |n| body("volume", &["create", "pg", "--size", "1", "--copies", n]);
    assert_eq!(copies("1"), json!({"size_gib": 1}));
    assert_eq!(copies("2"), json!({"size_gib": 1, "copies": 2}));
    assert_eq!(
        body(
            "volume",
            &["create", "pg", "--size", "1", "--storage", "nas"]
        ),
        json!({"size_gib": 1, "storage": {"name": "nas"}})
    );
    assert_eq!(
        body(
            "volume",
            &[
                "create",
                "pg",
                "--size",
                "1",
                "--storage",
                "san",
                "--lun",
                "3"
            ]
        ),
        json!({"size_gib": 1, "storage": {"name": "san", "lun": 3}})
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
fn a_volume_of_a_backup_names_the_vm_the_backup_and_the_disk() {
    let of = |given: &str| {
        let words = ["create", "back", "--size", "20", "--from-backup", given];
        let body = body("volume", &words);
        nl_vm_placement::body::volume(&body).unwrap();
        body
    };
    assert_eq!(
        of("db/20261226T0300Z-7"),
        json!({"size_gib": 20, "backup": {"vm": "db", "id": "20261226T0300Z-7", "disk": 0}})
    );
    assert_eq!(of("db/b_1.2/7")["backup"]["disk"], 7);
    for bad in ["db", "db/", "DB/b", "db/b/8", "db/b/x", "db/b/1/2", "db/.."] {
        let said = refused(
            "volume",
            &["create", "v", "--size", "1", "--from-backup", bad],
        );
        assert!(said.contains("fx backup list"), "{bad}: {said}");
    }
    let two = [
        "create",
        "v",
        "--size",
        "1",
        "--from-backup",
        "db/b",
        "--from",
        "a/b",
    ];
    assert!(refused("volume", &two).contains("give one of"));
}

#[test]
fn snapshot_requests_carry_the_bodies_vm_placement_reads() {
    // volumes-and-networks.md's table, as vm-placement's body::snapshot and
    // admission's rules read them: the volume is the key, the snapshot the
    // body's name.
    for (word, kind) in [
        ("snapshot", "ninelives:volume/snapshot@1"),
        ("rollback", "ninelives:volume/rollback@1"),
        ("delete-snapshot", "ninelives:volume/delete-snapshot@1"),
    ] {
        let request = ask("volume", &[word, "pgdata", "monday"])
            .request()
            .unwrap();
        assert_eq!(request.kind, kind);
        assert_eq!((request.key.as_str(), request.seen), ("pgdata", None));
        assert_eq!(request.body, json!({"name": "monday"}));
    }
    assert_eq!(
        ask("volume", &["rollback", "pgdata", "monday"]).command(),
        "volume rollback"
    );
    // A volume from a snapshot names it in place of an image.
    assert_eq!(
        body(
            "volume",
            &[
                "create",
                "pg-copy",
                "--size",
                "100",
                "--from",
                "pgdata/monday"
            ]
        ),
        json!({"size_gib": 100, "from": "pgdata/monday"})
    );
    for words in [
        vec!["create", "c", "--size", "1", "--from", "pgdata"],
        vec!["create", "c", "--size", "1", "--from", "pgdata/Monday"],
        vec![
            "create",
            "c",
            "--size",
            "1",
            "--from",
            "a/b",
            "--image",
            "lib/debian",
        ],
        vec!["grow", "c", "--size", "2", "--from", "a/b"],
        vec!["snapshot", "pgdata"],
        vec!["snapshot", "pgdata", "Monday"],
        vec!["rollback", "pgdata", "monday", "--size", "1"],
        vec!["snapshots", "pgdata", "--wait-secs", "5"],
        vec!["snapshots", "pgdata", "monday"],
        vec!["snapshots"],
    ] {
        assert!(parsed("volume", &words).is_err(), "{words:?}");
    }
}

#[test]
fn snapshots_reads_and_sends_nothing() {
    let mut args: Vec<String> = ["snapshots", "pgdata", "--json"]
        .map(str::to_owned)
        .to_vec();
    args.extend(settings());
    let Command::VolumeSnapshots(asked) = parse("volume", &args, &env).unwrap() else {
        panic!("a read")
    };
    assert_eq!((asked.volume.as_str(), asked.json), ("pgdata", true));
}

/// pgdata's record as `VolumeOut::write` writes it, with two snapshots, the
/// second still being taken, and a roll back to the first under way.
const SNAPPED: &str = r#"{"format":1,"host":"pve-2","id":"v5","length":107374182400,"made":5,"owner":"ann","restoring":"monday","snapshots":[{"length":107374182400,"made":40,"name":"monday"},{"length":107374182400,"made":52,"name":"tuesday","state":"taking"}],"vm":"db"}"#;

#[test]
fn a_volumes_snapshots_are_read_from_its_record() {
    let mut log = MemLog::default();
    let value: Value = serde_json::from_str(SNAPPED).unwrap();
    log.put(PLACEMENT, 0, out("out", "volume/pgdata", &value));
    let (volume, at) = run(snapshots(&log, "pgdata")).unwrap();
    assert_eq!(at, 0);
    assert_eq!(
        snapshots_text("pgdata", &volume, at),
        "pgdata: 2 snapshots, the oldest first, by wl.vm-placement.out:0 in system\n\
         monday  100 GiB  made by decision 40\n\
         tuesday  100 GiB  made by decision 52  taking\n\
         being put back to monday\n"
    );
    let shown: Value = serde_json::from_str(&snapshots_json("pgdata", &volume, at)).unwrap();
    assert_eq!(shown["snapshots"][1]["state"], "taking");
    assert_eq!(shown["restoring"], "monday");
    assert_eq!(
        (shown["offset"].clone(), shown["complete"].clone()),
        (json!(0), json!(true))
    );
    assert!(
        run(snapshots(&log, "nothing"))
            .unwrap_err()
            .contains("no record")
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
    // A card that asks for a fixed address, as vm-placement's body reads one.
    assert_eq!(
        ask(
            "network",
            &["attach", "office", "db", "--address", "10.20.0.40"]
        ),
        Ask::Vm {
            vm: "db".to_owned(),
            change: Change::AttachNetwork {
                network: "office".to_owned(),
                address: Some(Ipv4Addr::new(10, 20, 0, 40)),
            },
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
        (
            "volume",
            vec!["create", "pg", "--size", "1", "--copies", "3"],
        ),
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
        // The forms vm-placement's body tests refuse as a card's address.
        (
            "network",
            vec!["attach", "lab", "db", "--address", "10.20.0"],
        ),
        (
            "network",
            vec!["attach", "lab", "db", "--address", "10.20.0.40/24"],
        ),
        ("network", vec!["attach", "lab", "db", "--address", ""]),
        (
            "network",
            vec!["attach", "lab", "db", "--address", "fd00::1"],
        ),
        (
            "network",
            vec!["attach", "lab", "db", "--address", "010.20.0.40"],
        ),
        (
            "network",
            vec!["detach", "lab", "db", "--address", "10.20.0.40"],
        ),
        (
            "volume",
            vec!["attach", "pg", "db", "--address", "10.20.0.40"],
        ),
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
/// and `pgdata`, and admission and `vm-placement` answering each request.
struct System {
    log: RefCell<MemLog>,
    intake: RefCell<Vec<Value>>,
    /// The controller's answer to every request but the next.
    answer: Value,
    /// Its answer to the next.
    next: RefCell<Option<Value>>,
    /// Whether the library has every image, uploaded.
    images: bool,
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
        System {
            log: RefCell::new(log),
            intake: RefCell::new(vec![json!({})]),
            answer,
            next: RefCell::default(),
            images: false,
        }
    }
}

impl Log for System {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        self.log.borrow().page(stream, from, end).await
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        assert_eq!((cache, key), ("views", "images/out/image/public/debian-13"));
        let record = json!({"format": 1, "id": "ab".repeat(32), "kind": "disk", "length": 1,
            "bytes": 1, "owner": "ann", "made": 0, "state": "uploaded"});
        let entry = felixd_core::views::Entry {
            at: 0,
            value: felixd_core::views::Value::Payload(record.to_string().into_bytes()),
        };
        Ok(self.images.then(|| entry.encode()))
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
        log.put(DECIDED, tail, out("out", "x", &decision));
        let answers = match request["type"].as_str().unwrap() {
            network if network.contains("network/") => "wl.ipam.out",
            "ninelives:volume/use-copy@1" => "wl.volume-copies.out",
            _ => PLACEMENT,
        };
        let mut answer = self.next.take().unwrap_or(self.answer.clone());
        answer["request"] = json!(tail);
        let key = tail.to_string();
        log.put(answers, 1 + tail, out("answers", &key, &answer));
        Ok(Published::Written(tail))
    }
}

fn send_with(answer: Value, ask: &Ask) -> (Done, Vec<Value>) {
    let system = System::new(answer);
    let done = run(send(&system, &system, ask, Duration::from_secs(5))).unwrap();
    (done, system.intake.into_inner())
}

#[test]
fn a_disk_from_an_image_waits_until_the_controller_has_heard_of_it() {
    let asks = [
        ask(
            "volume",
            &[
                "create",
                "a",
                "--size",
                "1GiB",
                "--image",
                "public/debian-13",
            ],
        ),
        Ask::VmCreate {
            name: "a".to_owned(),
            body: json!({"vcpus": 1, "memory_mib": 512,
                "disks": [{"size_gib": 1, "image": "public/debian-13"}, {"volume": "b"}]}),
        },
    ];
    for ask in asks {
        for (images, word, sent) in [
            (true, "no_image", 2),
            (true, "image_not_ready", 2),
            // It is no matter of time.
            (true, "no_room", 1),
            (false, "no_image", 1),
        ] {
            let mut system = System::new(json!({"format": 1, "outcome": "made"}));
            let not_yet = json!({"format": 1, "outcome": "refused", "word": word, "reason": "r"});
            system.next.replace(Some(not_yet));
            system.images = images;
            let done = run(send(&system, &system, &ask, Duration::from_secs(5))).unwrap();
            assert_eq!(done.code(), u8::from(sent == 1), "{word}");
            assert_eq!(system.intake.borrow().len(), 1 + sent, "{word}");
        }
    }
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
         vm-placement (wl.vm-placement.out:2): changed, from db's next start\n"
    );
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
            "refused by vm-placement (wl.vm-placement.out:2): attached: pgdata is attached to db\n"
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
    let mut boxed = made;
    boxed.request.body = json!({"size_gib": 1, "storage": {"name": "nas"}});
    assert!(text(&boxed).contains("made, on the storage box: the first VM"));
    boxed.request.kind = "ninelives:storage/add@1".to_owned();
    boxed.request.body = json!({"kind": "nfs"});
    assert!(text(&boxed).contains("NFS has no sign-in"));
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
    // A card that asks for a fixed address: the answer doesn't wait for it,
    // so it says where to look.
    let mut fixed = done(Settled::Granted {
        decision: 9,
        answer: Some(answer(
            json!({"format": 1, "outcome": "placed", "host": "node-1"}),
        )),
    });
    fixed.request.body = json!({"nics": [{"network": "office", "address": "10.20.0.40"},
        {"network": "lab"}]});
    let shown = text(&fixed);
    assert!(
        shown.ends_with(
            "  10.20.0.40 on office is the address controller's to give: fx ls \
             /net/office/leases says whether the card has it, or why not\n"
        ),
        "{shown}"
    );
    assert_eq!(shown.matches(" is the address controller's").count(), 1);
}

/// `system` in memory with network `lab`, made by the request at 0, as the
/// address controller's record `record` has it.
fn with_network(record: &Value) -> System {
    let mut log = MemLog::default();
    let made = json!({"format": 1, "request": 0, "id": "network/lab", "outcome": "granted",
        "type": "ninelives:network/create@1", "key": "lab", "body": {}});
    log.put(DECIDED, 0, out("out", "network/lab", &made));
    log.put("wl.ipam.out", 0, out("out", "network/lab", record));
    System {
        log: RefCell::new(log),
        intake: RefCell::new(vec![json!({})]),
        answer: json!({"format": 1, "network": "lab", "outcome": "written"}),
        next: RefCell::default(),
        images: false,
    }
}

/// A record as the address controller writes it (plugins/ipam's
/// `network_value`, and reader/src/networks/tests.rs): the pool it hands out
/// ends one before the responder, the last address asked for.
fn lab() -> Value {
    json!({"format": 1, "kind": "private", "vlan": 4100, "subnet": "10.20.0.0/24",
        "gateway": "10.20.0.1", "dns": ["10.20.0.1"], "pool": ["10.20.0.10", "10.20.0.98"],
        "responder": "10.20.0.99", "cause": {"stream": "wl.admission.out", "offset": 0}})
}

fn changed(record: &Value, words: &[&str]) -> Result<Value, String> {
    let system = with_network(record);
    let mut all = vec!["change", "lab"];
    all.extend(words);
    match run(send(
        &system,
        &system,
        &ask("network", &all),
        Duration::from_secs(5),
    )) {
        Ok(done) => {
            assert_eq!(done.code(), 0);
            Ok(system.intake.into_inner().remove(1))
        }
        Err(Stopped::Unasked(why)) => Err(format!("{why}")),
        Err(other) => panic!("{other:?}"),
    }
}

#[test]
fn a_network_change_sends_it_whole_from_its_record() {
    let sent = changed(&lab(), &["--dns", "1.1.1.1", "--dns", "9.9.9.9"]).unwrap();
    // The pool goes back as asked, to the responder; the VLAN, a tunnel's
    // here, is the controller's to keep, so it isn't named.
    assert_eq!(
        sent,
        json!({"format": 2, "type": "ninelives:network/change@1", "key": "lab", "if": 0,
            "body": {"subnet": "10.20.0.0/24", "pool": ["10.20.0.10", "10.20.0.99"],
                "gateway": "10.20.0.1", "dns": ["1.1.1.1", "9.9.9.9"]}})
    );
    let sent = changed(&lab(), &["--no-gateway", "--no-dns", "--vlan", "30"]).unwrap();
    assert_eq!(
        sent["body"],
        json!({"subnet": "10.20.0.0/24", "pool": ["10.20.0.10", "10.20.0.99"], "vlan": 30})
    );
    let sent = changed(
        &lab(),
        &[
            "--subnet",
            "10.30.0.0/24",
            "--pool",
            "10.30.0.10-10.30.0.99",
            "--gateway",
            "10.30.0.1",
            "--dns",
            "10.30.0.1",
        ],
    )
    .unwrap();
    assert_eq!(
        sent["body"],
        json!({"subnet": "10.30.0.0/24", "pool": ["10.30.0.10", "10.30.0.99"],
            "gateway": "10.30.0.1", "dns": ["10.30.0.1"]})
    );
}

#[test]
fn a_network_change_that_cant_be_made_sends_nothing() {
    let same = changed(&lab(), &["--gateway", "10.20.0.1"]).unwrap_err();
    assert!(same.contains("is so already"), "{same}");
    let mut lan = lab();
    lan["kind"] = json!("lan");
    lan["vlan"] = json!(0);
    let why = changed(&lan, &["--vlan", "3"]).unwrap_err();
    assert!(why.contains("no VLAN"), "{why}");
    let mut copy = lab();
    copy["copy"] = json!("shop-2");
    assert!(changed(&copy, &["--no-dns"]).unwrap_err().contains("copy"));
    let mut old = lab();
    old.as_object_mut().unwrap().remove("responder");
    let why = changed(&old, &["--no-dns"]).unwrap_err();
    assert!(why.contains("--pool"), "{why}");
    // With the pool given, the record's responder isn't needed.
    assert!(changed(&old, &["--pool", "10.20.0.10-10.20.0.50"]).is_ok());
    let none = System::new(json!({}));
    let ask = ask("network", &["change", "lab", "--no-dns"]);
    let Err(Stopped::Unasked(why)) = run(send(&none, &none, &ask, Duration::from_secs(5))) else {
        panic!()
    };
    assert!(format!("{why}").contains("has no network lab"), "{why}");
}

#[test]
fn network_change_flags_are_checked() {
    for words in [
        vec!["change", "lab"],
        vec!["change", "lab", "--gateway", "10.0.0.1", "--no-gateway"],
        vec!["change", "lab", "--dns", "10.0.0.1", "--no-dns"],
        vec!["change", "lab", "--lan", "--no-dns"],
        vec!["change", "lab", "--vlan", "0"],
        vec!["change", "lab", "--subnet", "10.0.0.0/7"],
        vec![
            "create",
            "lab",
            "--no-dns",
            "--subnet",
            "10.0.0.0/24",
            "--pool",
            "10.0.0.1-10.0.0.9",
        ],
        vec!["delete", "lab", "--dns", "1.1.1.1"],
    ] {
        assert!(parsed("network", &words).is_err(), "{words:?}");
    }
    let Ask::NetworkChange { name, change } = ask("network", &["change", "lab", "--no-gateway"])
    else {
        panic!()
    };
    assert_eq!(name, "lab");
    assert_eq!(
        change,
        NetworkChange {
            gateway: Some(None),
            ..NetworkChange::default()
        }
    );
}

#[test]
fn a_vm_is_made_and_its_machine_said() {
    let create = Ask::VmCreate {
        name: "web".to_owned(),
        body: json!({"vcpus": 1, "memory_mib": 512, "disks": [{"size_gib": 8, "boot": true}]}),
    };
    let placed = json!({"format": 1, "vm": "web", "outcome": "placed", "host": "node-2"});
    let (done, sent) = send_with(placed, &create);
    assert_eq!(done.code(), 0);
    assert_eq!(sent[1]["type"], "ninelives:vm/create@1");
    assert!(sent[1].get("if").is_none());
    assert!(
        text(&done).ends_with(
            "vm-placement (wl.vm-placement.out:2): placed, on node-2: its new volumes are made \
             there, and then it starts\n"
        ),
        "{}",
        text(&done)
    );
    let changed = json!({"format": 1, "vm": "db", "outcome": "changed"});
    let (done, sent) = send_with(
        changed.clone(),
        &Ask::VmStart {
            name: "db".to_owned(),
        },
    );
    assert_eq!(sent[1]["body"], json!({}));
    assert!(text(&done).ends_with("changed, its machine starts it\n"));
    let stop = |forced, within_s| Ask::VmStop {
        name: "db".to_owned(),
        forced,
        within_s,
    };
    let (done, sent) = send_with(changed.clone(), &stop(false, None));
    assert_eq!(sent[1]["body"], json!({"how": "clean"}));
    assert!(text(&done).ends_with("its machine powers it down, and ends it if it doesn't go\n"));
    let (done, sent) = send_with(changed.clone(), &stop(false, Some(30)));
    assert_eq!(sent[1]["body"], json!({"how": "clean", "within_s": 30}));
    assert!(text(&done).ends_with("and ends it if it hasn't gone in 30 s\n"));
    let (done, sent) = send_with(changed, &stop(true, None));
    assert_eq!(sent[1]["body"], json!({"how": "forced"}));
    assert!(text(&done).ends_with("its machine ends it at once\n"));
}

#[test]
fn a_copy_is_taken_only_with_the_word_that_the_other_machine_is_off() {
    fn words<'a>(more: &[&'a str]) -> Vec<&'a str> {
        [&["use-copy", "pg"][..], more].concat()
    }
    let whole = words(&["--machine", "node-2", "--machine-off"]);
    assert_eq!(
        body("volume", &whole),
        json!({"machine": "node-2", "confirmed_off": true})
    );
    let without = parsed("volume", &words(&["--machine", "node-2"])).unwrap_err();
    assert!(without.contains("--machine-off"), "{without}");
    assert!(
        parsed("volume", &words(&["--machine-off"]))
            .unwrap_err()
            .contains("--machine <id>")
    );
    assert!(
        parsed("volume", &["grow", "pg", "--size", "2", "--machine-off"])
            .unwrap_err()
            .contains("use-copy")
    );
    // volume-copies has the record, so it answers.
    let accepted = json!({"format": 1, "volume": "v1", "from": "node-2", "outcome": "accepted"});
    let ask = Ask::VolumeUseCopy {
        name: "pg".to_owned(),
        machine: "node-2".to_owned(),
    };
    let (done, sent) = send_with(accepted, &ask);
    assert_eq!(sent[1]["type"], "ninelives:volume/use-copy@1");
    assert_eq!((done.sent.controller, done.code()), ("volume-copies", 0));
    assert!(
        text(&done).ends_with("accepted, pg is the copy on node-2 now, without what it lacked\n"),
        "{}",
        text(&done)
    );
}

#[test]
fn a_machine_is_forgotten_only_with_the_word_that_it_is_off() {
    let whole = ask("node", &["forget", "worker-1", "--machine-off"]);
    let without = parsed("node", &["forget", "worker-1"]).unwrap_err();
    assert!(without.contains("--machine-off"), "{without}");
    assert!(parsed("node", &["forget", "worker.1", "--machine-off"]).is_err());
    assert!(parsed("node", &["forget", "--machine-off"]).is_err());
    let forgotten = json!({"format": 1, "machine": "worker-1", "outcome": "forgotten",
        "vms": ["db", "web"], "volumes": []});
    let (done, sent) = send_with(forgotten, &whole);
    assert_eq!(
        sent[1],
        json!({"format": 2, "type": "ninelives:node/forget@1", "key": "worker-1", "body": {}})
    );
    assert!(
        text(&done).ends_with("forgotten, and with it the VMs db, web and the volumes none\n"),
        "{}",
        text(&done)
    );
}

#[test]
fn a_machines_labels_are_set_and_what_it_is_placed_by_said() {
    let ask = Ask::MachineLabels {
        name: "core-2".to_owned(),
        labels: [("gpu".to_owned(), Some(true)), ("ssd".to_owned(), None)].into(),
    };
    let said = json!({"format": 1, "machine": "core-2", "outcome": "changed",
        "labels": ["gpu", "ssd"]});
    let (done, sent) = send_with(said, &ask);
    assert_eq!(done.code(), 0);
    assert_eq!(
        (&sent[1]["type"], &sent[1]["key"], &sent[1]["body"]),
        (
            &json!("ninelives:machine/labels@1"),
            &json!("core-2"),
            &json!({"labels": {"gpu": true, "ssd": null}})
        )
    );
    assert!(
        text(&done).ends_with(
            "changed: what is placed from now on goes by gpu, ssd; what is there stays\n"
        ),
        "{}",
        text(&done)
    );
    let refused = json!({"format": 1, "machine": "core-2", "outcome": "refused",
        "word": "no_machine", "reason": "no such machine"});
    let (done, _) = send_with(refused, &ask);
    assert_eq!(done.code(), 1);
    assert!(text(&done).contains("no_machine: no such machine"));
}

#[test]
fn a_reconfigure_names_the_latest_grant_unless_given_one() {
    let changed = json!({"format": 1, "vm": "db", "outcome": "changed"});
    let size = Ask::Vm {
        vm: "db".to_owned(),
        change: Change::Size {
            vcpus: Some(4),
            memory_mib: None,
        },
    };
    let (done, sent) = send_with(changed.clone(), &size);
    assert_eq!(done.command, "vm reconfigure");
    assert_eq!(
        sent[1],
        json!({"format": 2, "type": "ninelives:vm/reconfigure@1", "key": "db", "if": 0,
            "body": {"vcpus": 4, "memory_mib": 2048, "disks": [
                {"volume": "db-disk0", "boot": true}, {"volume": "pgdata"}]}})
    );
    let body =
        json!({"vcpus": 1, "memory_mib": 512, "disks": [{"volume": "pgdata", "boot": true}]});
    let whole = |seen| Ask::VmWhole {
        vm: "db".to_owned(),
        body: body.clone(),
        seen,
    };
    let (_, sent) = send_with(changed.clone(), &whole(None));
    assert_eq!(
        (sent[1]["if"].clone(), sent[1]["body"].clone()),
        (json!(0), body.clone())
    );
    let (_, sent) = send_with(changed, &whole(Some(9)));
    assert_eq!(sent[1]["if"], 9);
    // A VM that isn't there has nothing to change.
    let system = System::new(json!({}));
    let other = Ask::VmWhole {
        vm: "web".to_owned(),
        body,
        seen: None,
    };
    assert!(run(send(&system, &system, &other, Duration::from_secs(5))).is_err());
}

#[test]
fn a_snapshot_and_a_roll_back_say_what_comes_next() {
    let taking = json!({"format": 1, "volume": "pgdata", "outcome": "taking"});
    let snapshot = Ask::VolumeSnapshot {
        volume: "pgdata".to_owned(),
        name: "monday".to_owned(),
    };
    let (done, sent) = send_with(taking, &snapshot);
    assert_eq!(
        sent[1],
        json!({"format": 2, "type": "ninelives:volume/snapshot@1", "key": "pgdata",
            "body": {"name": "monday"}})
    );
    assert_eq!(done.code(), 0);
    assert!(
        text(&done).ends_with(
            "vm-placement (wl.vm-placement.out:2): taking, its machine takes it while no VM has \
             pgdata open; fx volume snapshots pgdata says once it is taken\n"
        ),
        "{}",
        text(&done)
    );
    let restoring = json!({"format": 1, "volume": "pgdata", "outcome": "restoring"});
    let back = Ask::VolumeRollback {
        volume: "pgdata".to_owned(),
        name: "monday".to_owned(),
    };
    let (done, _) = send_with(restoring, &back);
    assert!(text(&done).contains("restoring, its machine puts pgdata back to it"));
    // The VM has to be off: vm-placement's refusal is shown with its word.
    let running = json!({"format": 1, "volume": "pgdata", "outcome": "refused",
        "word": "running", "reason": "its VM db is running; stop it first"});
    let (done, _) = send_with(running, &back);
    assert_eq!(done.code(), 1);
    assert!(text(&done).contains("refused by vm-placement (wl.vm-placement.out:2): running: "));
}

#[test]
fn pinning_a_vm_sends_its_description_whole_with_its_machine() {
    let changed = json!({"format": 1, "vm": "db", "outcome": "changed"});
    let pin = Ask::Vm {
        vm: "db".to_owned(),
        change: Change::Place {
            machine: Some("pve-1".to_owned()),
            spread: Some("db".to_owned()),
        },
    };
    let (done, sent) = send_with(changed, &pin);
    assert_eq!(done.command, "vm reconfigure");
    assert_eq!(
        sent[1],
        json!({"format": 2, "type": "ninelives:vm/reconfigure@1", "key": "db", "if": 0,
            "body": {"vcpus": 2, "memory_mib": 2048, "disks": [
                {"volume": "db-disk0", "boot": true}, {"volume": "pgdata"}],
                "machine": "pve-1", "spread": "db"}})
    );
}

#[test]
fn describe_names_every_disk_by_its_volume() {
    let system = System::new(json!({}));
    let (body, decision, seen) = run(describe(&system, "db")).unwrap();
    assert_eq!((decision, seen), (0, 0));
    assert_eq!(
        body,
        json!({"vcpus": 2, "memory_mib": 2048, "disks": [
            {"volume": "db-disk0", "boot": true}, {"volume": "pgdata"}]})
    );
    assert!(
        run(describe(&system, "web"))
            .unwrap_err()
            .contains("no VM web")
    );
}
