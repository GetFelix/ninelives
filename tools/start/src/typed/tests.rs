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
use serde_json::json;

use super::*;
use crate::writes::{Published, WriteError};

const DECIDED: &str = "wl.admission.out";
const PLACEMENT: &str = "wl.vm-placement.out";
const IPAM: &str = "wl.ipam.out";
const BACKUPS: &str = "wl.vm-backup.out";

/// What admission does with the next request.
#[derive(Clone)]
enum Admission {
    /// Grants it, with the type, key and body as asked.
    Grants,
    /// Rejects it with this reason and, for `refused`, this word.
    Rejects(&'static str, Option<&'static str>),
    Idle,
}

/// What the controller does once a request is granted.
#[derive(Clone)]
enum Controller {
    /// Answers with this outcome, and this word and reason for a refusal.
    Answers(&'static str, Option<(&'static str, &'static str)>),
    Idle,
}

/// The controllers' namespace in memory: the intake that is written,
/// admission and a controller deciding what lands there.
struct Control {
    log: RefCell<MemLog>,
    intake: RefCell<Vec<Vec<u8>>>,
    admission: Admission,
    controller: Controller,
    /// Records someone else's request lands just before the next write.
    others: Cell<u32>,
    /// The next publish at the tail lands, and its answer is lost.
    lose: Cell<bool>,
}

/// An output named `name` keyed `key`, of the step at `input`.
fn out(input: u64, name: &str, key: &str, value: &serde_json::Value) -> Vec<u8> {
    let payload = value.to_string().into_bytes();
    let header = OutputHeader {
        input_offset: input,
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
    log.streams
        .get(stream)
        .map_or(0, |s| s.iter().map(|r| r.offset + 1).max().unwrap_or(0))
}

impl Control {
    fn new(admission: Admission, controller: Controller) -> Control {
        let mut log = MemLog::default();
        // Earlier work on both streams, which is read past.
        log.put(DECIDED, 0, out(0, "out", "vm/old", &json!({"format": 1})));
        log.put(PLACEMENT, 0, out(0, "answers", "0", &json!({"format": 1})));
        log.put(IPAM, 0, out(0, "answers", "0", &json!({"format": 1})));
        log.put(BACKUPS, 0, out(0, "answers", "0", &json!({"format": 1})));
        Control {
            log: RefCell::new(log),
            intake: RefCell::default(),
            admission,
            controller,
            others: Cell::new(0),
            lose: Cell::new(false),
        }
    }

    /// Lands `payload` on the intake and has admission and the controller
    /// decide it.
    fn land(&self, payload: &[u8], admission: &Admission) -> u64 {
        let offset = self.intake.borrow().len() as u64;
        self.intake.borrow_mut().push(payload.to_vec());
        let request: serde_json::Value = serde_json::from_slice(payload).unwrap();
        let kind = request["type"].as_str().unwrap().to_owned();
        let key = request["key"].as_str().unwrap().to_owned();
        let resource = kind.split(':').nth(1).unwrap().split('/').next().unwrap();
        let id = format!("{resource}/{key}");
        let decision = match admission {
            Admission::Grants => json!({
                "format": 1, "request": offset, "id": id, "requester": "ann",
                "outcome": "granted", "type": kind, "key": key, "body": request["body"],
            }),
            Admission::Rejects(reason, word) => {
                let mut d = json!({
                    "format": 1, "request": offset, "id": id, "requester": "ann",
                    "outcome": "rejected", "reason": reason, "detail": "for people",
                });
                if let Some(word) = word {
                    d["word"] = json!(word);
                }
                d
            }
            Admission::Idle => return offset,
        };
        let mut log = self.log.borrow_mut();
        let at = next(&log, DECIDED);
        log.put(DECIDED, at, out(offset, "out", &id, &decision));
        if !matches!(admission, Admission::Grants) {
            return offset;
        }
        // An item's decision after the request's own names the same request.
        let item = json!({"format": 1, "request": offset, "id": "vm/item",
            "outcome": "rejected", "reason": "refused", "word": "exists", "detail": ""});
        log.put(DECIDED, at + 1, out(offset, "out", "vm/item", &item));
        let Controller::Answers(outcome, refused) = &self.controller else {
            return offset;
        };
        let stream = match controller(&kind) {
            Some("ipam") => IPAM,
            Some("vm-backup") => BACKUPS,
            _ => PLACEMENT,
        };
        let mut answer = json!({"format": 1, "request": offset, "outcome": outcome});
        if let Some((word, reason)) = refused {
            answer["word"] = json!(word);
            answer["reason"] = json!(reason);
        }
        let then = next(&log, stream);
        // Another request's answer, another output and then this one.
        log.put(
            stream,
            then,
            out(at, "answers", "999", &json!({"format": 1})),
        );
        log.put(stream, then + 1, out(at, "out", &at.to_string(), &answer));
        log.put(
            stream,
            then + 2,
            out(at, "answers", &at.to_string(), &answer),
        );
        offset
    }
}

impl Log for Control {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        assert_ne!(stream.name, names::INTAKE, "a requester may not read it");
        self.log.borrow().page(stream, from, end).await
    }

    async fn cache_get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>, ReadError> {
        panic!("a typed request reads no cache")
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        assert_ne!(stream.name, names::INTAKE, "a requester may not read it");
        self.log.borrow().tail(stream).await
    }

    async fn offset_for_time(&self, _: &StreamRef, _: u64) -> Result<Option<u64>, ReadError> {
        panic!("a typed request asks for no time")
    }
}

impl Requests for Control {
    async fn publish_typed(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        if self.others.get() > 0 {
            self.others.set(self.others.get() - 1);
            let other = br#"{"format":2,"type":"ninelives:vm/start@1","key":"x","body":{}}"#;
            self.land(other, &Admission::Grants);
        }
        let tail = self.intake.borrow().len() as u64;
        if expected != tail {
            return Ok(Published::Refused(tail));
        }
        let offset = self.land(&payload, &self.admission.clone());
        if self.lose.get() {
            return Err(WriteError::Unknown(
                "no answer within 30 seconds".to_owned(),
            ));
        }
        Ok(Published::Written(offset))
    }
}

fn create() -> Request {
    Request {
        kind: "ninelives:volume/create@1".to_owned(),
        key: "pgdata".to_owned(),
        seen: None,
        body: json!({"size_gib": 100}),
    }
}

fn wait() -> Duration {
    Duration::from_secs(5)
}

#[test]
fn a_request_is_felixds_typed_form() {
    let mut request = create();
    let encoded: serde_json::Value = serde_json::from_slice(&request.encode()).unwrap();
    assert_eq!(
        encoded,
        json!({"format": 2, "type": "ninelives:volume/create@1", "key": "pgdata",
            "body": {"size_gib": 100}})
    );
    request.seen = Some(41);
    let encoded: serde_json::Value = serde_json::from_slice(&request.encode()).unwrap();
    assert_eq!(encoded["if"], 41);
    assert_eq!(json_of(&request)["if"], 41);
}

#[test]
fn each_type_has_the_controller_that_carries_it_out() {
    assert_eq!(
        controller("ninelives:volume/create@1"),
        Some("vm-placement")
    );
    assert_eq!(
        controller("ninelives:vm/reconfigure@1"),
        Some("vm-placement")
    );
    assert_eq!(controller("ninelives:storage/add@1"), Some("vm-placement"));
    assert_eq!(controller("ninelives:network/delete@1"), Some("ipam"));
    assert_eq!(
        controller("ninelives:machine/labels@1"),
        Some("vm-placement")
    );
    assert_eq!(
        controller("ninelives:volume/use-copy@1"),
        Some("volume-copies")
    );
    assert_eq!(controller("ninelives:node/forget@1"), Some("vm-placement"));
    assert_eq!(controller("ninelives:backup/now@1"), Some("vm-backup"));
    assert_eq!(controller("ninelives:backup/schedule@1"), Some("vm-backup"));
    for none in [
        "ninelives:node/reboot@1",
        "ninelives:app/start@1",
        "volume/create@1",
        "",
    ] {
        assert_eq!(controller(none), None, "{none}");
    }
}

#[test]
fn a_granted_request_waits_for_its_controllers_answer() {
    let control = Control::new(Admission::Grants, Controller::Answers("made", None));
    let sent = run(send(&control, &control, &create(), wait())).unwrap();
    assert_eq!(sent.request, 0);
    assert_eq!(sent.controller, "vm-placement");
    let Settled::Granted {
        decision,
        answer: Some(answer),
    } = sent.settled
    else {
        panic!("{:?}", sent.settled)
    };
    assert_eq!(decision, 1);
    // The record keyed by the decision under `answers`, past another's.
    assert_eq!((answer.at, answer.outcome.as_str()), (3, "made"));
    assert_eq!(answer.json["request"], 0);
    let published: serde_json::Value = serde_json::from_slice(&control.intake.borrow()[0]).unwrap();
    assert_eq!(published["format"], 2);
}

#[test]
fn a_controllers_refusal_comes_back_with_its_word() {
    let refused = Some(("attached", "pgdata is attached to db"));
    let control = Control::new(Admission::Grants, Controller::Answers("refused", refused));
    let mut request = create();
    request.kind = "ninelives:volume/delete@1".to_owned();
    let sent = run(send(&control, &control, &request, wait())).unwrap();
    let Settled::Granted {
        answer: Some(answer),
        ..
    } = sent.settled
    else {
        panic!()
    };
    assert_eq!(answer.outcome, "refused");
    assert_eq!(answer.word.as_deref(), Some("attached"));
    assert_eq!(answer.reason.as_deref(), Some("pgdata is attached to db"));
}

#[test]
fn a_network_is_answered_by_the_address_controller() {
    let control = Control::new(Admission::Grants, Controller::Answers("written", None));
    let request = Request {
        kind: "ninelives:network/create@1".to_owned(),
        key: "office".to_owned(),
        seen: None,
        body: json!({"kind": "private"}),
    };
    let sent = run(send(&control, &control, &request, wait())).unwrap();
    assert_eq!(sent.controller, "ipam");
    let Settled::Granted {
        answer: Some(answer),
        ..
    } = sent.settled
    else {
        panic!()
    };
    assert_eq!(answer.outcome, "written");
}

#[test]
fn admissions_refusal_is_its_reason_word_and_detail() {
    let control = Control::new(
        Admission::Rejects("refused", Some("changed_since")),
        Controller::Idle,
    );
    let sent = run(send(&control, &control, &create(), wait())).unwrap();
    assert_eq!(
        sent.settled,
        Settled::Refused {
            decision: 1,
            reason: "refused".to_owned(),
            word: Some("changed_since".to_owned()),
            detail: "for people".to_owned(),
        }
    );
    let control = Control::new(Admission::Rejects("no_grant", None), Controller::Idle);
    let sent = run(send(&control, &control, &create(), wait())).unwrap();
    let Settled::Refused { reason, word, .. } = sent.settled else {
        panic!()
    };
    assert_eq!((reason.as_str(), word), ("no_grant", None));
}

#[test]
fn a_controller_that_does_not_answer_leaves_the_grant() {
    let control = Control::new(Admission::Grants, Controller::Idle);
    let sent = run(send(&control, &control, &create(), wait())).unwrap();
    assert_eq!(
        sent.settled,
        Settled::Granted {
            decision: 1,
            answer: None
        }
    );
}

#[test]
fn a_controller_with_no_stream_yet_is_waited_for() {
    let control = Control::new(Admission::Grants, Controller::Answers("made", None));
    control.log.borrow_mut().streams.remove(PLACEMENT);
    let sent = run(send(&control, &control, &create(), wait())).unwrap();
    let Settled::Granted {
        answer: Some(answer),
        ..
    } = sent.settled
    else {
        panic!("{:?}", sent.settled)
    };
    assert_eq!(answer.at, 2);
    // And one that never comes.
    let control = Control::new(Admission::Grants, Controller::Idle);
    control.log.borrow_mut().streams.remove(PLACEMENT);
    let sent = run(send(&control, &control, &create(), wait())).unwrap();
    assert!(matches!(
        sent.settled,
        Settled::Granted { answer: None, .. }
    ));
}

#[test]
fn an_undecided_request_is_unsettled_at_its_offset() {
    let control = Control::new(Admission::Idle, Controller::Idle);
    let Err(Stopped::Unsettled { request, why }) = run(send(&control, &control, &create(), wait()))
    else {
        panic!()
    };
    assert_eq!(request, 0);
    assert!(format!("{why:#}").contains("typed requests"), "{why:#}");
}

#[test]
fn another_request_first_moves_the_tail_and_is_not_taken_for_this_one() {
    let control = Control::new(Admission::Grants, Controller::Answers("made", None));
    control.others.set(1);
    let sent = run(send(&control, &control, &create(), wait())).unwrap();
    assert_eq!(sent.request, 1);
    let Settled::Granted {
        decision,
        answer: Some(answer),
    } = sent.settled
    else {
        panic!()
    };
    // The other's decision and item are at 1 and 2.
    assert_eq!(decision, 3);
    assert_eq!(answer.json["request"], 1);
}

#[test]
fn a_lost_answer_to_the_publish_may_have_asked() {
    let control = Control::new(Admission::Grants, Controller::Idle);
    control.lose.set(true);
    let Err(Stopped::MayHaveAsked { asked_at, .. }) =
        run(send(&control, &control, &create(), wait()))
    else {
        panic!()
    };
    assert_eq!(asked_at, 0);
}

#[test]
fn a_type_no_controller_carries_out_is_not_sent() {
    let control = Control::new(Admission::Grants, Controller::Idle);
    let mut request = create();
    request.kind = "ninelives:node/reboot@1".to_owned();
    let Err(Stopped::Unasked(why)) = run(send(&control, &control, &request, wait())) else {
        panic!()
    };
    assert!(format!("{why}").contains("no controller"));
    assert!(control.intake.borrow().is_empty());
}

/// A backup now, as `fx backup now db` sends it: `{}` keyed by the VM
/// (`nl_vm_backup::body::now`, on backup/workload).
fn backup_now() -> Request {
    Request {
        kind: "ninelives:backup/now@1".to_owned(),
        key: "db".to_owned(),
        seen: None,
        body: json!({}),
    }
}

#[test]
fn a_backup_is_answered_by_the_backup_controller() {
    let control = Control::new(Admission::Grants, Controller::Answers("asked", None));
    let sent = run(send(&control, &control, &backup_now(), wait())).unwrap();
    assert_eq!(sent.controller, "vm-backup");
    let Settled::Granted {
        answer: Some(answer),
        ..
    } = sent.settled
    else {
        panic!("{:?}", sent.settled)
    };
    assert_eq!(answer.outcome, "asked");
    assert_eq!((answer.word, answer.reason), (None, None));
    // Read from the backup controller's own stream, past another's answer.
    assert_eq!(answer.at, 3);
}

#[test]
fn the_backup_controllers_no_is_a_refusal_with_its_outcome_as_the_word() {
    for word in ["no_vm", "too_many", "invalid"] {
        let control = Control::new(Admission::Grants, Controller::Answers(word, None));
        let sent = run(send(&control, &control, &backup_now(), wait())).unwrap();
        let Settled::Granted {
            answer: Some(answer),
            ..
        } = sent.settled
        else {
            panic!()
        };
        assert_eq!(answer.outcome, "refused", "{word}");
        assert_eq!(answer.word.as_deref(), Some(word));
        assert!(answer.reason.is_some_and(|r| !r.is_empty()));
        // What it wrote is kept whole.
        assert_eq!(answer.json["outcome"], word);
    }
}

#[test]
fn another_controllers_outcome_of_the_same_word_is_left_as_it_is() {
    let control = Control::new(Admission::Grants, Controller::Answers("invalid", None));
    let sent = run(send(&control, &control, &create(), wait())).unwrap();
    let Settled::Granted {
        answer: Some(answer),
        ..
    } = sent.settled
    else {
        panic!()
    };
    assert_eq!((answer.outcome.as_str(), answer.word), ("invalid", None));
}

/// An app's request: admission decides it, and nobody answers it on a stream
/// of its own, so nothing past the decision is waited for.
#[test]
fn a_request_nobody_answers_is_settled_by_its_decision() {
    let control = Control::new(Admission::Grants, Controller::Idle);
    let request = Request {
        kind: "ninelives:app/stop@1".to_owned(),
        key: "shop".to_owned(),
        seen: None,
        body: json!({}),
    };
    // `send` has no controller to wait for, and sends nothing.
    assert!(matches!(
        run(send(&control, &control, &request, wait())),
        Err(Stopped::Unasked(_))
    ));
    assert!(control.intake.borrow().is_empty());
    let (at, settled) = run(decide(&control, &control, &request, wait())).unwrap();
    assert_eq!(at, 0);
    // The first decision that names the request, not its items' after it.
    assert_eq!(
        settled,
        Settled::Granted {
            decision: 1,
            answer: None
        }
    );
    let control = Control::new(
        Admission::Rejects("refused", Some("not_running")),
        Controller::Idle,
    );
    let (_, settled) = run(decide(&control, &control, &request, wait())).unwrap();
    assert!(
        matches!(settled, Settled::Refused { ref word, .. } if word.as_deref() == Some("not_running"))
    );
    // Nothing decided in time.
    let control = Control::new(Admission::Idle, Controller::Idle);
    let stopped = run(decide(&control, &control, &request, wait())).unwrap_err();
    assert!(
        matches!(stopped, Stopped::Unsettled { request: 0, .. }),
        "{stopped:?}"
    );
}
