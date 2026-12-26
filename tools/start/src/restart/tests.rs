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
use ninelives_reader::testing::{MemLog, run};
use ninelives_reader::walk::{Page, ReadError};
use serde_json::{Value, json};

use super::*;
use crate::vm::Change;
use crate::writes::{Published, WriteError};

const DECIDED: &str = "wl.admission.out";
const PLACEMENT: &str = "wl.vm-placement.out";

/// What goes otherwise than it should, and at which request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Trouble {
    None,
    /// Admission says no to the request of this type.
    Rejected(&'static str),
    /// `vm-placement` says no to it.
    Refused(&'static str),
    /// `vm-placement` says nothing to it.
    Silent(&'static str),
    /// `vm-placement` answers in a word of a later release.
    Other(&'static str),
    /// The answer to its publish is lost.
    Lost(&'static str),
    /// Admission never decides it.
    Undecided(&'static str),
    /// Somebody else's request about the VM lands just before it.
    Raced(&'static str),
}

/// `system` in memory: VM `db`, which runs with one disk, and the free volume
/// `logs`.
struct World {
    log: RefCell<MemLog>,
    intake: RefCell<Vec<Value>>,
    trouble: Trouble,
    /// The latest granted request about the VM.
    held: Cell<u64>,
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

fn volume(id: &str, vm: Option<&str>) -> Value {
    json!({"format": 1, "id": id, "length": 1, "owner": "ann", "made": 0,
        "host": "node-a", "vm": vm})
}

fn attach_of(volume: &str) -> Change {
    Change::AttachVolume {
        volume: volume.to_owned(),
        serial: None,
    }
}

impl World {
    fn new(trouble: Trouble) -> World {
        let world = World {
            log: RefCell::new(MemLog::default()),
            intake: RefCell::new(vec![json!({})]),
            trouble,
            held: Cell::new(0),
        };
        let db = json!({"type": "ninelives:vm/create@1", "key": "db", "body":
            {"vcpus": 1, "memory_mib": 512, "disks": [{"size_gib": 8, "boot": true}]}});
        world.decide(0, &db, None);
        world.say("out", "volume/db-disk0", &volume("v0-d0", Some("db")));
        world.say("out", "volume/logs", &volume("v9", None));
        world
    }

    fn put(&self, stream: &str, payload: Vec<u8>) -> u64 {
        let mut log = self.log.borrow_mut();
        let records = log.streams.get(stream);
        let at = records.map_or(0, |s| s.iter().map(|r| r.offset + 1).max().unwrap_or(0));
        log.put(stream, at, payload);
        at
    }

    /// An output of `vm-placement`.
    fn say(&self, name: &str, key: &str, value: &Value) {
        self.put(PLACEMENT, out(name, key, value));
    }

    /// Somebody else's request of `kind` about the VM, granted by the decision
    /// at the offset it returns.
    fn other(&self, kind: &str, body: Value) -> u64 {
        let at = self.intake.borrow().len() as u64;
        self.intake.borrow_mut().push(json!({}));
        let kind = format!("ninelives:vm/{kind}@1");
        self.decide(at, &json!({"type": kind, "key": "db", "body": body}), None)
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
        self.put(DECIDED, out("out", "vm/db", &decision))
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
            self.other("stop", json!({"how": "clean"}));
            return Ok(Published::Refused(tail + 1));
        }
        self.intake.borrow_mut().push(request.clone());
        match self.trouble {
            Trouble::Lost(due) if is(due) => {
                return Err(WriteError::Unknown("no answer within 5 seconds".to_owned()));
            }
            Trouble::Undecided(due) if is(due) => return Ok(Published::Written(tail)),
            _ => {}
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
        match self.trouble {
            Trouble::Refused(due) if is(due) => {
                answer["outcome"] = json!("refused");
                answer["word"] = json!("attached");
                answer["reason"] = json!("logs is attached to web");
            }
            Trouble::Other(due) if is(due) => answer["outcome"] = json!("queued"),
            _ => {}
        }
        self.say("answers", &decision.to_string(), &answer);
        Ok(Published::Written(tail))
    }
}

type Told = Vec<(Step, Result<Sent, Stopped>)>;

/// Shows the attach, and sends it with its restart.
fn went(trouble: Trouble) -> (World, Told, Request) {
    let world = World::new(trouble);
    let shown = run(crate::vm::changed(&world, "db", &attach_of("logs"))).unwrap();
    let mut told = Vec::new();
    let wait = Duration::from_secs(5);
    run(attach(&world, &world, &shown, wait, |step, sent| {
        told.push((step, sent));
    }));
    (world, told, shown)
}

/// Admission's word for the request that was sent last.
fn word(told: &Told) -> Option<&str> {
    match &told.last()?.1.as_ref().ok()?.settled {
        Settled::Refused { word, .. } => word.as_deref(),
        Settled::Granted { .. } => None,
    }
}

const BOTH: [&str; 2] = ["reconfigure@1", "restart@1"];

#[test]
fn the_restart_follows_the_attach_and_names_it() {
    let (world, told, shown) = went(Trouble::None);
    assert_eq!(world.sent(), BOTH);
    let steps: Vec<Step> = told.iter().map(|(step, _)| *step).collect();
    assert_eq!(steps, [Step::Attach, Step::Restart]);
    assert!(told.iter().all(|(_, sent)| changed(sent.as_ref().unwrap())));
    let intake = world.intake.borrow();
    assert_eq!(intake[1]["body"], shown.body);
    assert_eq!((shown.seen, intake[1]["if"].as_u64()), (Some(0), Some(0)));
    assert_eq!(intake[2]["if"].as_u64(), Some(1), "the attach's request");
    assert_eq!(intake[2]["key"], "db");
    assert_eq!(intake[2]["body"], json!({"how": "clean"}));
}

/// Then nothing has stopped the VM.
#[test]
fn an_attach_that_is_not_known_to_be_done_is_followed_by_nothing() {
    let kind = "reconfigure";
    for trouble in [
        Trouble::Rejected(kind),
        Trouble::Refused(kind),
        Trouble::Silent(kind),
        Trouble::Other(kind),
        Trouble::Undecided(kind),
        Trouble::Lost(kind),
        Trouble::Raced(kind),
    ] {
        let (world, told, _) = went(trouble);
        assert_eq!(world.sent(), BOTH[..1], "{trouble:?}");
        assert_eq!(told.len(), 1, "{trouble:?}");
        assert_eq!(told[0].0, Step::Attach);
    }
}

#[test]
fn what_came_of_the_restart_is_told_and_it_is_not_sent_again() {
    let kind = "restart";
    for trouble in [
        Trouble::Rejected(kind),
        Trouble::Refused(kind),
        Trouble::Silent(kind),
        Trouble::Undecided(kind),
        Trouble::Lost(kind),
        Trouble::Raced(kind),
    ] {
        let (world, told, _) = went(trouble);
        assert_eq!(world.sent(), BOTH, "{trouble:?}");
        assert_eq!(told.len(), 2, "{trouble:?}");
        assert!(changed(told[0].1.as_ref().unwrap()), "{trouble:?}");
        let (step, sent) = &told[1];
        assert_eq!(*step, Step::Restart);
        let as_due = match (trouble, sent) {
            (Trouble::Lost(_), Err(Stopped::MayHaveAsked { asked_at: 2, .. }))
            | (Trouble::Undecided(_), Err(Stopped::Unsettled { request: 2, .. })) => true,
            (Trouble::Lost(_) | Trouble::Undecided(_), _) => false,
            (_, sent) => sent.as_ref().is_ok_and(|sent| !changed(sent)),
        };
        assert!(as_due, "{trouble:?}: {sent:?}");
    }
}

/// Somebody who stops the VM after the attach means it to stay off.
#[test]
fn a_request_of_somebody_else_in_between_is_not_undone() {
    for kind in ["reconfigure", "restart"] {
        let (_, told, _) = went(Trouble::Raced(kind));
        assert_eq!(word(&told), Some("changed_since"), "{kind}");
    }
}

/// Admission granted somebody's third disk when the form was opened, and
/// `vm-placement` refused it after that: the request shown would bring it back.
#[test]
fn a_change_shown_before_a_refusal_is_not_what_is_sent() {
    let world = World::new(Trouble::None);
    world.say("out", "volume/photos", &volume("v7", None));
    let disks = json!([{"volume": "db-disk0", "boot": true}, {"volume": "photos"}]);
    let decision = world.other(
        "reconfigure",
        json!({"vcpus": 1, "memory_mib": 512, "disks": disks}),
    );
    let change = attach_of("logs");
    let shown = run(crate::vm::changed(&world, "db", &change)).unwrap();
    assert!(shown.body.to_string().contains("photos"));
    assert_eq!(run(crate::vm::still(&world, "db", &change, &shown)), Ok(()));

    let no = json!({"format": 1, "request": 1, "outcome": "refused", "word": "attached",
        "reason": "photos is attached to web"});
    world.say("answers", &decision.to_string(), &no);
    let now = run(crate::vm::changed(&world, "db", &change)).unwrap();
    assert_eq!(now.seen, shown.seen, "its `if` can't tell");
    let why = run(crate::vm::still(&world, "db", &change, &shown)).unwrap_err();
    assert!(why.contains("changed since"), "{why}");
}
