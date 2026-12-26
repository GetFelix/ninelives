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
    Unheard,
    /// The VM had crashed. Its driver says so of the stop too, as nothing is
    /// left to do.
    Crashed,
    /// Somebody else's request about the VM lands just before the one of this
    /// type.
    Raced(&'static str),
    /// The machine never has the disk ready, or says why it can't.
    NoDisk(Option<&'static str>),
    /// Somebody changes the VM once it is off.
    Changed,
    /// Somebody starts the VM while its disk is made ready.
    Started,
    /// Somebody stops the VM while its disk is made ready.
    Stopped,
    /// The machine refuses something of the volume just before the attach, and
    /// has the disk ready after it, or never.
    Refusing(bool),
}

/// `system` and the machines in memory: VM `db`, running on `node-a` with one
/// disk, and the free volume `logs`.
struct World {
    log: RefCell<MemLog>,
    intake: RefCell<Vec<Value>>,
    trouble: Trouble,
    /// Looks at the VM's entry since the last request.
    looks: Cell<u32>,
    /// The latest granted request about the VM.
    held: Cell<u64>,
    /// What the machine refuses of `logs`, as `vm-placement` keeps it.
    refuses: Cell<Option<&'static str>>,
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

/// The description that `db` was made with.
fn db() -> Value {
    json!({"vcpus": 1, "memory_mib": 512, "disks": [{"size_gib": 8, "boot": true}]})
}

impl World {
    fn new(trouble: Trouble, db: &Value) -> World {
        let mut log = MemLog::default();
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
            held: Cell::new(0),
            refuses: Cell::new(None),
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

    /// Somebody else's request of `kind` about the VM, granted.
    fn other(&self, kind: &str, body: Value) {
        let at = self.intake.borrow().len() as u64;
        self.intake.borrow_mut().push(json!({}));
        let kind = format!("ninelives:vm/{kind}@1");
        self.decide(at, &json!({"type": kind, "key": "db", "body": body}), None);
    }

    /// Writes the record of `logs`, as each step that changes it does, with
    /// what its machine refused before still in it.
    fn record(&self, vm: Option<&str>) {
        let value = volume("v9", vm, self.refuses.get());
        let mut log = self.log.borrow_mut();
        put(&mut log, PLACEMENT, out("out", "volume/logs", &value));
    }

    /// Admission's decision about a request at `offset`, with its reason and
    /// word if it is a no.
    fn decide(&self, offset: u64, request: &Value, no: Option<(&str, &str)>) -> u64 {
        let mut decision = json!({"format": 1, "request": offset, "outcome": "rejected",
            "reason": no.map(|n| n.0), "word": no.map(|n| n.1), "detail": "no"});
        if no.is_none() {
            self.held.set(offset);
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
                if self.trouble == Trouble::Unheard {
                    self.observe("stopped");
                }
                self.enter(false, &["v0-d0"]);
            }
            (Some("ninelives:vm/stop@1"), 3) if self.trouble == Trouble::Unheard => {}
            (Some("ninelives:vm/stop@1"), 3) if self.trouble == Trouble::Runs => {
                self.observe("stopping");
            }
            (Some("ninelives:vm/stop@1"), 3) => {
                self.observe(match self.trouble {
                    Trouble::Crashed => "crashed",
                    _ => "stopped",
                });
                if self.trouble == Trouble::Changed {
                    self.other("stop", json!({}));
                }
                if matches!(self.trouble, Trouble::Refusing(_)) {
                    self.refuses.set(Some("in use"));
                    self.record(None);
                }
            }
            (Some("ninelives:vm/reconfigure@1"), 3) => match self.trouble {
                Trouble::NoDisk(None) | Trouble::Refusing(false) => {}
                Trouble::NoDisk(why) => {
                    self.refuses.set(why);
                    self.record(Some("db"));
                }
                Trouble::Started => self.enter(true, &["v0-d0"]),
                _ => {
                    if self.trouble == Trouble::Stopped {
                        self.other("stop", json!({"how": "clean"}));
                    }
                    self.enter(false, &["v0-d0", "v9"]);
                }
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
        let kind = request["type"].as_str().unwrap().to_owned();
        let is = |due: &str| kind == format!("ninelives:vm/{due}@1");
        // The first is what made the VM.
        let raced = self.intake.borrow().iter().skip(1).any(|r| *r == json!({}));
        if matches!(self.trouble, Trouble::Raced(due) if is(due)) && !raced {
            self.other("start", json!({}));
            return Ok(Published::Refused(tail + 1));
        }
        self.intake.borrow_mut().push(request.clone());
        self.looks.set(0);
        if matches!(self.trouble, Trouble::Lost(due) if is(due)) {
            return Err(WriteError::Unknown("no answer within 5 seconds".to_owned()));
        }
        let mut no = matches!(self.trouble, Trouble::Rejected(due) if is(due))
            .then_some(("no_grant", "no_grant"));
        if request["if"]
            .as_u64()
            .is_some_and(|seen| self.held.get() > seen)
        {
            no = Some(("refused", "changed_since"));
        }
        let decision = self.decide(tail, &request, no);
        if no.is_some() || matches!(self.trouble, Trouble::Silent(due) if is(due)) {
            return Ok(Published::Written(tail));
        }
        let mut answer = json!({"format": 1, "request": tail, "outcome": "changed"});
        if matches!(self.trouble, Trouble::Refused(due) if is(due)) {
            answer = json!({"format": 1, "request": tail, "outcome": "refused",
                "word": "no_room_on", "reason": "its volumes are on node-a, which is full"});
        }
        put(
            &mut self.log.borrow_mut(),
            PLACEMENT,
            out("answers", &decision.to_string(), &answer),
        );
        // After its answer, in the same step.
        if is("reconfigure") && answer["outcome"] == "changed" {
            self.record(Some("db"));
        }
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
    went_as(World::new(trouble, &db()), None, between)
}

fn went_as(
    world: World,
    serial: Option<&str>,
    between: impl FnOnce(&World),
) -> (World, Vec<Step>, Result<(), Halted>, Request) {
    let serial = serial.map(str::to_owned);
    let change = Change::AttachVolume {
        volume: "logs".to_owned(),
        serial: serial.clone(),
    };
    let shown = run(crate::vm::changed(&world, "db", &change)).unwrap();
    between(&world);
    let asked = Restart {
        vm: "db".to_owned(),
        volume: "logs".to_owned(),
        serial,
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
    // Each is asked for on the one before it alone, and the attach is the one
    // that was shown.
    let intake = world.intake.borrow();
    assert_eq!(shown.seen, Some(0));
    let ifs: Vec<_> = intake.iter().skip(1).map(|r| r["if"].as_u64()).collect();
    assert_eq!(ifs, [Some(0), Some(1), Some(2)]);
    assert_eq!(intake[2]["body"], shown.body);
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
    for (trouble, last) in [
        (Trouble::Runs, "still says that it is stopping"),
        (Trouble::Unheard, "said nothing of the stop"),
    ] {
        let (world, _, ended, _) = went(trouble, |_| {});
        let (step, why) = why(ended);
        assert_eq!(step, Step::Off);
        assert!(why.starts_with("after 60 seconds"), "{why}");
        assert!(why.contains(last), "{why}");
        assert_eq!(world.sent(), ["stop@1"]);
    }
}

#[test]
fn a_vm_that_crashed_is_off() {
    let (world, _, ended, _) = went(Trouble::Crashed, |_| {});
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(world.sent(), ALL);
}

/// Admission's word for a request that was refused, at the last step.
fn refused_at(trouble: Trouble) -> (World, Step, Option<String>) {
    let world = World::new(trouble, &db());
    let word = RefCell::new(None);
    let shown = run(crate::vm::changed(
        &world,
        "db",
        &Change::AttachVolume {
            volume: "logs".to_owned(),
            serial: None,
        },
    ))
    .unwrap();
    let asked = Restart {
        vm: "db".to_owned(),
        volume: "logs".to_owned(),
        serial: None,
        shown,
    };
    let ended = run(attach(
        &world,
        &world,
        &world,
        &asked,
        waits(),
        |_, sent| {
            if let Some(Settled::Refused { word: its, .. }) = sent.map(|s| &s.settled) {
                word.replace(its.clone());
            }
        },
    ));
    let Err(Halted::Settled(step)) = ended else {
        panic!("{ended:?}")
    };
    (world, step, word.into_inner())
}

#[test]
fn a_change_by_somebody_else_is_not_written_over() {
    let (world, _, ended, _) = went(Trouble::Changed, |_| {});
    let (step, why) = why(ended);
    assert_eq!(step, Step::Attach);
    assert!(why.contains("somebody else"), "{why}");
    assert_eq!(world.sent(), ["stop@1"]);

    for (kind, step, sent) in [
        ("stop", Step::Stop, 1),
        ("reconfigure", Step::Attach, 2),
        ("start", Step::Start, 3),
    ] {
        let (world, at, word) = refused_at(Trouble::Raced(kind));
        assert_eq!(
            (at, word.as_deref()),
            (step, Some("changed_since")),
            "{kind}"
        );
        assert_eq!(world.sent(), ALL[..sent]);
    }
}

/// Admission granted somebody's third disk when the form was opened, and
/// `vm-placement` refused it after that: the request shown would bring it back.
#[test]
fn a_change_shown_before_a_refusal_is_not_what_is_sent() {
    let world = World::new(Trouble::None, &db());
    let photos = out("out", "volume/photos", &volume("v7", None, None));
    put(&mut world.log.borrow_mut(), PLACEMENT, photos);
    let disks = json!([{"volume": "db-disk0", "boot": true}, {"volume": "photos"}]);
    world.other(
        "reconfigure",
        json!({"vcpus": 1, "memory_mib": 512, "disks": disks}),
    );
    let change = Change::AttachVolume {
        volume: "logs".to_owned(),
        serial: None,
    };
    let shown = run(crate::vm::changed(&world, "db", &change)).unwrap();
    assert!(shown.body.to_string().contains("photos"));
    assert_eq!(run(crate::vm::still(&world, "db", &change, &shown)), Ok(()));

    let decision = next(&world.log.borrow(), DECIDED) - 1;
    let no = json!({"format": 1, "request": 1, "outcome": "refused", "word": "attached",
        "reason": "photos is attached to web"});
    let answer = out("answers", &decision.to_string(), &no);
    put(&mut world.log.borrow_mut(), PLACEMENT, answer);
    let now = run(crate::vm::changed(&world, "db", &change)).unwrap();
    assert_eq!(now.seen, shown.seen, "its `if` can't tell");
    let why = run(crate::vm::still(&world, "db", &change, &shown)).unwrap_err();
    assert!(why.contains("changed since"), "{why}");
}

/// Somebody who stops it while its disk is made ready means it to stay off.
#[test]
fn a_vm_that_somebody_else_stopped_is_not_started() {
    let (_, at, word) = refused_at(Trouble::Stopped);
    assert_eq!((at, word.as_deref()), (Step::Start, Some("changed_since")));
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

    // What was refused before the attach is still in the record that is
    // written after it, and says nothing of it.
    let (_, _, ended, _) = went(Trouble::Refusing(true), |_| {});
    assert!(ended.is_ok(), "{ended:?}");
    let (_, _, ended, _) = went(Trouble::Refusing(false), |_| {});
    let (step, late) = why(ended);
    assert_eq!(step, Step::Disk);
    assert!(late.starts_with("after 60 seconds"), "{late}");
    assert!(late.contains("still says: in use"), "{late}");

    let (world, _, ended, _) = went(Trouble::Started, |_| {});
    assert!(
        matches!(ended, Err(Halted::Started(Step::Disk))),
        "{ended:?}"
    );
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
    let mut theirs = volume("v9", None, None);
    theirs["owner"] = json!("bob");
    for (value, due) in [
        (volume("v9", Some("web"), None), "attached to web"),
        (elsewhere, "on node-b and db on node-a"),
        (going, "being deleted"),
        (theirs, "logs is bob's and db is ann's"),
        (
            volume("v9", None, Some("too little room")),
            "too little room",
        ),
    ] {
        let (world, told, ended, _) = went(Trouble::None, logs(value));
        let (step, why) = why(ended);
        assert_eq!(step, Step::Look);
        assert!(why.contains(due), "{why}");
        assert_eq!((world.sent().len(), told.len()), (0, 0), "{due}");
    }
    // Its entry waits until each of its disks is ready, not only the new one.
    let (world, _, ended, _) = went(Trouble::None, |world| {
        let mut log = world.log.borrow_mut();
        let boot = volume("v0-d0", Some("db"), Some("no room to grow"));
        put(&mut log, PLACEMENT, out("out", "volume/db-disk0", &boot));
    });
    assert!(
        why(ended)
            .1
            .contains("something of db-disk0: no room to grow")
    );
    assert_eq!(world.sent().len(), 0);
    // Somebody asked for something about the VM since it was shown.
    let (world, _, ended, _) = went(Trouble::None, |world| world.other("start", json!({})));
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

/// `vm-placement` refuses these of a description, whatever the cluster does.
#[test]
fn a_disk_that_the_vm_cannot_take_ends_it_before_the_stop() {
    let ended = |db: &Value, serial| {
        let (world, _, ended, _) = went_as(World::new(Trouble::None, db), serial, |_| {});
        (world.sent().len(), ended)
    };
    let refused = |db: &Value, serial| {
        let (sent, ended) = ended(db, serial);
        let (step, why) = why(ended);
        assert_eq!((sent, step), (0, Step::Look), "{why}");
        why
    };
    let with = |n: usize, seed: bool| {
        let mut db = db();
        for i in 1..n {
            let disk = json!({"volume": format!("extra-{i}")});
            db["disks"].as_array_mut().unwrap().push(disk);
        }
        if seed {
            db["cloud_init"] = json!({"user": "ann", "ssh_keys": ["ssh-ed25519 AAAA ann"]});
        }
        db
    };
    // Eight with the new one, or seven and the seed.
    assert!(ended(&with(7, false), None).1.is_ok());
    assert!(refused(&with(8, false), None).contains("1 to 8 disks"));
    assert!(ended(&with(6, true), None).1.is_ok());
    assert!(refused(&with(7, true), None).contains("counting the cloud-init seed"));
    // Its boot disk goes by its volume's name, and the seed by its own.
    let why = refused(&with(1, false), Some("db-disk0"));
    assert!(
        why.contains("db sees db-disk0 by the serial db-disk0"),
        "{why}"
    );
    assert!(ended(&with(1, false), Some("cidata")).1.is_ok());
    assert!(refused(&with(1, true), Some("cidata")).contains("cidata"));
}

/// The volume's file is locked until the VM that had it lets go.
#[test]
fn a_volume_that_another_vm_still_has_open_ends_it_before_the_stop() {
    let left = |state: Option<&'static str>, attached: Value, owner: &'static str| {
        went(Trouble::None, move |world| {
            let mut log = world.log.borrow_mut();
            let mut put = |key: &str, status: &str| {
                let key = ("observed".to_owned(), key.to_owned());
                let value = drivers::observed(status, 1, 1, "node-a");
                log.caches.insert(key, value);
            };
            let status = json!({"state": "present", "length": 1, "owner": owner,
                "attached": attached, "hosts": ["node-a"]});
            put("storage-local.volume.v9", &status.to_string());
            if let Some(state) = state {
                put("vm-qemu.vm.web", &drivers::vm_status(state));
            }
        })
    };
    for state in ["running", "stopping", "starting", "fenced"] {
        let (world, _, ended, _) = left(Some(state), json!(4), "web");
        let (step, why) = why(ended);
        assert_eq!(step, Step::Look);
        assert!(why.contains("web still has logs open"), "{why}");
        assert_eq!(world.sent().len(), 0);
    }
    // storage-local's own mark stays after its VM stopped. The file is free.
    for state in [Some("stopped"), Some("crashed"), None] {
        let (_, _, ended, _) = left(state, json!(4), "web");
        assert!(ended.is_ok(), "{state:?}: {ended:?}");
    }
    let (_, _, ended, _) = left(Some("running"), json!(null), "web");
    assert!(ended.is_ok(), "{ended:?}");
    let (_, _, ended, _) = left(None, json!(4), "db");
    assert!(ended.is_ok(), "{ended:?}");
}
