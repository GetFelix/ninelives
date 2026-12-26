#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::await_holding_refcell_ref
)]

use std::cell::{Cell, RefCell};

use felixd_core::output::{self, Addressed, OutputHeader};
use ninelives_reader::path::StreamRef;
use ninelives_reader::testing::drivers;
use ninelives_reader::testing::{MemLog, run};
use ninelives_reader::walk::Page;
use serde_json::{Value, json};

use super::*;
use crate::writes::{Published, WriteError};

const DECIDED: &str = "wl.admission.out";
const PLACEMENT: &str = "wl.vm-placement.out";
const KEY: &str = "vm-qemu.vm.db";

/// What goes otherwise than it should, and at which request.
#[derive(Clone, Copy, PartialEq)]
enum Trouble {
    None,
    /// Admission says no to the request of this type.
    Rejected(&'static str),
    /// `vm-placement` says no to it.
    Refused(&'static str),
    /// `vm-placement` says nothing to it.
    Silent(&'static str),
    /// The answer to its publish is lost.
    Lost(&'static str),
    /// The VM's machine takes the stop, and the VM never goes off.
    Runs,
    /// The VM had ended by itself, and its machine says nothing of the stop.
    Crashed,
    /// Somebody else's change of the VM lands just before the stop.
    Raced,
    /// The machine never has the disk ready, or says why it can't.
    NoDisk(Option<&'static str>),
    /// Somebody changes the VM once it is off.
    Changed,
    /// Somebody starts the VM while its disk is made ready.
    Started,
}

/// `system` and the machines in memory: VM `db`, running on `node-a` with one
/// disk, and the free volume `logs`.
struct World {
    log: RefCell<MemLog>,
    intake: RefCell<Vec<Value>>,
    trouble: Trouble,
    /// Looks at the VM's entry since the last request.
    looks: Cell<u32>,
}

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

fn next(log: &MemLog, stream: &str) -> u64 {
    let records = log.streams.get(stream);
    records.map_or(0, |s| s.iter().map(|r| r.offset + 1).max().unwrap_or(0))
}

fn put(log: &mut MemLog, stream: &str, payload: Vec<u8>) -> u64 {
    let at = next(log, stream);
    log.put(stream, at, payload);
    at
}

fn volume(id: &str, vm: Option<&str>, refused: Option<&str>) -> Value {
    json!({"format": 1, "id": id, "length": 1, "owner": "ann", "made": 0,
        "host": "node-a", "vm": vm, "refused": refused})
}

fn entry(on: bool, disks: &[&str]) -> Vec<u8> {
    let disks: Vec<Value> = disks.iter().map(|d| json!({"volume": d})).collect();
    json!({"format": 1, "power": if on { "on" } else { "off" },
        "spec": {"vcpus": 1, "memory_mib": 512, "vars": "x", "disks": disks}})
    .to_string()
    .into_bytes()
}

impl World {
    fn new(trouble: Trouble) -> World {
        let mut log = MemLog::default();
        let db = json!({"vcpus": 1, "memory_mib": 512, "disks": [{"size_gib": 8, "boot": true}]});
        let made = json!({"format": 1, "request": 0, "outcome": "granted",
            "type": "ninelives:vm/create@1", "key": "db", "body": db});
        put(&mut log, DECIDED, out("out", "vm/db", &made));
        for (key, value) in [
            ("volume/db-disk0", volume("v0-d0", Some("db"), None)),
            ("volume/logs", volume("v9", None, None)),
            (
                "vm/db",
                json!({"format": 1, "host": "node-a", "owner": "ann", "made": 0}),
            ),
        ] {
            put(&mut log, PLACEMENT, out("out", key, &value));
        }
        let world = World {
            log: RefCell::new(log),
            intake: RefCell::new(vec![json!({})]),
            trouble,
            looks: Cell::new(0),
        };
        world.enter(true, &["v0-d0"]);
        world.observe("running");
        world
    }

    fn at(&self) -> u64 {
        next(&self.log.borrow(), PLACEMENT)
    }

    /// Writes the VM's entry, as a step of `vm-placement` does.
    fn enter(&self, on: bool, disks: &[&str]) {
        let value = entry(on, disks);
        let mut log = self.log.borrow_mut();
        let at = put(&mut log, PLACEMENT, drivers::desired_out(0, KEY, &value));
        drivers::put_view(&mut log, KEY, drivers::view_entry(at, &value));
    }

    /// Its machine says `state`, of the entry as it is.
    fn observe(&self, state: &str) {
        let at = self.at() - 1;
        let value = drivers::observed(&drivers::vm_status(state), at, 1, "node-a");
        let key = ("observed".to_owned(), KEY.to_owned());
        self.log.borrow_mut().caches.insert(key, value);
    }

    /// Admission's decision about a request at `offset`.
    fn decide(&self, offset: u64, request: &Value, granted: bool) -> u64 {
        let mut decision = json!({"format": 1, "request": offset, "outcome": "rejected",
            "reason": "no_grant", "detail": "no vm.stop on vm:db"});
        if granted {
            decision = json!({"format": 1, "request": offset, "outcome": "granted",
                "type": request["type"], "key": request["key"], "body": request["body"]});
        }
        let mut log = self.log.borrow_mut();
        put(&mut log, DECIDED, out("out", "vm/db", &decision))
    }

    /// What `vm-placement` and the VM's machine do between two looks: at the
    /// third after a stop it is off, at the third after an attach it has the
    /// disk.
    fn go_on(&self) {
        let looks = self.looks.get() + 1;
        self.looks.set(looks);
        let last = self.intake.borrow().last().cloned().unwrap();
        match (last["type"].as_str(), looks) {
            (Some("ninelives:vm/stop@1"), 1) => {
                if self.trouble == Trouble::Crashed {
                    self.observe("stopped");
                }
                self.enter(false, &["v0-d0"]);
            }
            (Some("ninelives:vm/stop@1"), 3) if self.trouble == Trouble::Crashed => {}
            (Some("ninelives:vm/stop@1"), 3) if self.trouble == Trouble::Runs => {
                self.observe("stopping");
            }
            (Some("ninelives:vm/stop@1"), 3) => {
                self.observe("stopped");
                if self.trouble == Trouble::Changed {
                    let other = json!({"type": "ninelives:vm/stop@1", "key": "db", "body": {}});
                    self.intake.borrow_mut().push(json!({}));
                    self.decide(2, &other, true);
                }
            }
            (Some("ninelives:vm/reconfigure@1"), 3) => match self.trouble {
                Trouble::NoDisk(None) => {}
                Trouble::NoDisk(why) => {
                    let mut log = self.log.borrow_mut();
                    let said = out("out", "volume/logs", &volume("v9", Some("db"), why));
                    put(&mut log, PLACEMENT, said);
                }
                Trouble::Started => self.enter(true, &["v0-d0"]),
                _ => self.enter(false, &["v0-d0", "v9"]),
            },
            _ => {}
        }
    }

    /// The types of the requests that were sent.
    fn sent(&self) -> Vec<String> {
        let intake = self.intake.borrow();
        let kinds = intake.iter().filter_map(|r| r["type"].as_str());
        kinds
            .map(|k| k.trim_start_matches("ninelives:vm/").to_owned())
            .collect()
    }
}

impl Log for World {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        self.log.borrow().page(stream, from, end).await
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        if cache == "views" {
            self.go_on();
        }
        self.log.borrow().cache_get(cache, key).await
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        self.log.borrow().tail(stream).await
    }

    async fn offset_for_time(&self, _: &StreamRef, _: u64) -> Result<Option<u64>, ReadError> {
        panic!("no time is asked for")
    }
}

impl Requests for World {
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
        if self.trouble == Trouble::Raced && tail == 1 {
            let body = json!({"vcpus": 2, "memory_mib": 512,
                "disks": [{"volume": "db-disk0", "boot": true}]});
            let other = json!({"type": "ninelives:vm/reconfigure@1", "key": "db", "body": body});
            self.intake.borrow_mut().push(json!({}));
            self.decide(tail, &other, true);
            return Ok(Published::Refused(tail + 1));
        }
        self.intake.borrow_mut().push(request.clone());
        self.looks.set(0);
        let kind = request["type"].as_str().unwrap().to_owned();
        let is = |due: &str| kind == format!("ninelives:vm/{due}@1");
        if matches!(self.trouble, Trouble::Lost(due) if is(due)) {
            return Err(WriteError::Unknown("no answer within 5 seconds".to_owned()));
        }
        let rejected = matches!(self.trouble, Trouble::Rejected(due) if is(due));
        let decision = self.decide(tail, &request, !rejected);
        if rejected || matches!(self.trouble, Trouble::Silent(due) if is(due)) {
            return Ok(Published::Written(tail));
        }
        let mut answer = json!({"format": 1, "request": tail, "outcome": "changed"});
        if matches!(self.trouble, Trouble::Refused(due) if is(due)) {
            answer = json!({"format": 1, "request": tail, "outcome": "refused",
                "word": "no_room_on", "reason": "its volumes are on node-a, which is full"});
        }
        let mut log = self.log.borrow_mut();
        put(
            &mut log,
            PLACEMENT,
            out("answers", &decision.to_string(), &answer),
        );
        Ok(Published::Written(tail))
    }
}

fn waits() -> Waits {
    Waits {
        answer: Duration::from_secs(5),
        off: Duration::from_secs(60),
        disk: Duration::from_secs(60),
    }
}

/// Shows the attach, then lets `between` happen, then runs the steps.
fn went(
    trouble: Trouble,
    between: impl FnOnce(&World),
) -> (World, Vec<Step>, Result<(), Halted>, Request) {
    let world = World::new(trouble);
    let change = Change::AttachVolume {
        volume: "logs".to_owned(),
        serial: None,
    };
    let shown = run(crate::vm::changed(&world, "db", &change)).unwrap();
    between(&world);
    let asked = Restart {
        vm: "db".to_owned(),
        volume: "logs".to_owned(),
        serial: None,
        shown: shown.clone(),
    };
    let mut told = Vec::new();
    let ended = run(attach(
        &world,
        &world,
        &world,
        &asked,
        waits(),
        |step, _| {
            told.push(step);
        },
    ));
    (world, told, ended, shown)
}

fn why(ended: Result<(), Halted>) -> (Step, String) {
    match ended.unwrap_err() {
        Halted::Seen(step, why) => (step, why),
        other => panic!("{other:?}"),
    }
}

const ALL: [&str; 3] = ["stop@1", "reconfigure@1", "start@1"];

#[test]
fn each_step_waits_for_the_one_before_it_and_is_sent_once() {
    let (world, told, ended, shown) = went(Trouble::None, |_| {});
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(world.sent(), ALL);
    use Step::{Attach, Disk, Look, Off, Start, Stop};
    assert_eq!(told, [Look, Stop, Off, Attach, Disk, Start]);
    // The attach is the one that was shown, on the stop alone.
    let intake = world.intake.borrow();
    assert_eq!(shown.seen, Some(0));
    assert_eq!(
        (&intake[2]["body"], &intake[2]["if"]),
        (&shown.body, &json!(1))
    );
    assert_eq!(intake[1]["body"], json!({"how": "clean"}));
    assert_eq!(intake[3]["body"], json!({}));
}

#[test]
fn a_step_that_is_refused_or_not_answered_is_the_last() {
    for (kind, step, sent) in [
        ("stop", Step::Stop, 1),
        ("reconfigure", Step::Attach, 2),
        ("start", Step::Start, 3),
    ] {
        for trouble in [
            Trouble::Rejected(kind),
            Trouble::Refused(kind),
            Trouble::Silent(kind),
        ] {
            let (world, told, ended, _) = went(trouble, |_| {});
            assert!(
                matches!(ended, Err(Halted::Settled(at)) if at == step),
                "{kind}: {ended:?}"
            );
            assert_eq!(world.sent(), ALL[..sent], "{kind}");
            // What came of it was told before.
            assert_eq!(told.last(), Some(&step), "{kind}");
        }
        let (world, _, ended, _) = went(Trouble::Lost(kind), |_| {});
        let Err(Halted::Stopped(at, Stopped::MayHaveAsked { asked_at, .. })) = ended else {
            panic!("{kind}: {ended:?}")
        };
        assert_eq!((at, asked_at), (step, sent as u64), "{kind}");
        assert_eq!(world.sent(), ALL[..sent], "{kind} is not sent again");
    }
}

#[test]
fn a_vm_that_does_not_go_off_is_not_changed() {
    for trouble in [Trouble::Runs, Trouble::Crashed] {
        let (world, _, ended, _) = went(trouble, |_| {});
        let (step, why) = why(ended);
        assert_eq!(step, Step::Off);
        assert!(why.starts_with("after 60 seconds"), "{why}");
        assert_eq!(world.sent(), ["stop@1"]);
    }
}

#[test]
fn a_change_by_somebody_else_is_not_written_over() {
    for trouble in [Trouble::Changed, Trouble::Raced] {
        let (world, _, ended, _) = went(trouble, |_| {});
        let (step, why) = why(ended);
        assert_eq!(step, Step::Attach);
        assert!(why.contains("somebody else"), "{why}");
        assert_eq!(world.sent(), ["stop@1"]);
    }
}

#[test]
fn it_is_not_started_before_it_has_the_disk() {
    let (world, _, ended, _) = went(Trouble::NoDisk(None), |_| {});
    let (step, late) = why(ended);
    assert_eq!(step, Step::Disk);
    assert!(late.starts_with("after 60 seconds"), "{late}");
    assert_eq!(world.sent(), ALL[..2]);

    let (world, _, ended, _) = went(Trouble::NoDisk(Some("too little room")), |_| {});
    assert_eq!(
        why(ended),
        (Step::Disk, "its machine says: too little room".to_owned())
    );
    assert_eq!(world.sent(), ALL[..2]);

    // What the volume was refused before the attach is not about it.
    let (_, _, ended, _) = went(Trouble::None, |world| {
        let mut log = world.log.borrow_mut();
        let old = volume("v9", None, Some("too little room"));
        put(&mut log, PLACEMENT, out("out", "volume/logs", &old));
    });
    assert!(ended.is_ok(), "{ended:?}");

    let (world, _, ended, _) = went(Trouble::Started, |_| {});
    let (step, other) = why(ended);
    assert_eq!(step, Step::Disk);
    assert!(other.contains("somebody else started db"), "{other}");
    assert_eq!(world.sent(), ALL[..2]);
}

/// A refusal after the stop would leave the VM off for nothing.
#[test]
fn what_can_be_known_before_the_stop_ends_it_before_the_stop() {
    let logs = |value: Value| {
        move |world: &World| {
            let mut log = world.log.borrow_mut();
            put(&mut log, PLACEMENT, out("out", "volume/logs", &value));
        }
    };
    let mut elsewhere = volume("v9", None, None);
    elsewhere["host"] = json!("node-b");
    let mut going = volume("v9", None, None);
    going["deleting"] = json!(true);
    for (value, due) in [
        (volume("v9", Some("web"), None), "attached to web"),
        (elsewhere, "on node-b and db on node-a"),
        (going, "being deleted"),
    ] {
        let (world, told, ended, _) = went(Trouble::None, logs(value));
        let (step, why) = why(ended);
        assert_eq!(step, Step::Look);
        assert!(why.contains(due), "{why}");
        assert_eq!((world.sent().len(), told.len()), (0, 0), "{due}");
    }
    // Somebody asked for something about the VM since it was shown.
    let (world, _, ended, _) = went(Trouble::None, |world| {
        let other = json!({"type": "ninelives:vm/start@1", "key": "db", "body": {}});
        world.intake.borrow_mut().push(json!({}));
        world.decide(1, &other, true);
    });
    assert!(why(ended).1.contains("changed since"));
    assert_eq!(world.sent().len(), 0);
    let (world, _, ended, _) = went(Trouble::None, |world| world.enter(false, &["v0-d0"]));
    assert!(why(ended).1.contains("off already"));
    assert_eq!(world.sent().len(), 0);
    // How the VM runs can't be read, so when it is off couldn't be seen.
    let (world, _, ended, _) = went(Trouble::None, |world| {
        world.log.borrow_mut().refused.push("observed".to_owned());
    });
    assert!(why(ended).1.contains("cache.read on observed"));
    assert_eq!(world.sent().len(), 0);
}
