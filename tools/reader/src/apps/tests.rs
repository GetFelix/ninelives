//! Apps folded from admission's decisions, on fixtures in the shape the
//! reader takes until admission writes typed decisions (#504).

use felixd_core::output::{self, Addressed, OutputHeader};
use serde_json::json;

use super::*;
use crate::testing::{MemLog, run};

const OUT: &str = "wl.admission.out";

fn decision(request: u64, kind: &str, key: &str, outcome: &str, body: Value) -> Vec<u8> {
    let payload = json!({
        "format": 1, "request": request, "type": kind, "key": key,
        "requester": "alice", "outcome": outcome, "body": body,
    });
    let bytes = serde_json::to_vec(&payload).unwrap();
    let header = OutputHeader {
        input_offset: request,
        index: 0,
    };
    output::encode_addressed(header, 1, Addressed::unnamed(&bytes)).unwrap()
}

fn receipts(version: &str, extra: bool) -> Value {
    let mut items = vec![
        json!({"workload": {"format": 1, "id": "receipts-reader", "spec": {}}}),
        json!({"type": VM_CREATE, "key": "receipts-db", "body": {}}),
        // Not of the app's own: admission refuses it, so it is not shown.
        json!({"workload": {"format": 1, "id": "orders-x", "spec": {}}}),
    ];
    if extra {
        items.push(json!({"workload": {"format": 1, "id": "receipts-ocr", "spec": {}}}));
    }
    json!({"entry": "getfelix/receipts", "version": version, "manifest": "sha256:00", "items": items})
}

fn rec(offset: u64, payload: Vec<u8>) -> Rec {
    Rec {
        offset,
        payload,
        publisher: None,
        timestamp_micros: 0,
    }
}

#[test]
fn a_granted_app_decision_is_read_and_anything_else_passed_over() {
    let start = rec(
        4,
        decision(9, START, "receipts", "granted", receipts("1.0.0", false)),
    );
    let found = decided(&start).unwrap();
    assert_eq!((found.offset, found.kind.as_str()), (4, START));
    assert_eq!(found.key, "receipts");
    let refused = decision(9, START, "receipts", "rejected", json!({}));
    assert_eq!(decided(&rec(5, refused)), None);
    // `accepted` is felixd's word for a workload spec, never a typed request.
    let spec_word = decision(9, START, "receipts", "accepted", receipts("1.0.0", false));
    assert_eq!(decided(&rec(5, spec_word)), None);
    let vm = decision(9, VM_CREATE, "db", "granted", json!({}));
    assert_eq!(decided(&rec(6, vm)), None);
    // felixd's own decision about a workload spec has no type.
    let spec = br#"{"format":1,"request":3,"id":"a","outcome":"accepted"}"#;
    let header = OutputHeader::default();
    let plain = output::encode_addressed(header, 1, Addressed::unnamed(spec)).unwrap();
    assert_eq!(decided(&rec(7, plain)), None);
    assert_eq!(decided(&rec(8, b"not a record".to_vec())), None);
}

fn decided_at(offset: u64, kind: &str, key: &str, body: Value) -> Decided {
    Decided {
        offset,
        kind: kind.to_owned(),
        key: key.to_owned(),
        body,
    }
}

#[test]
fn a_start_makes_an_app_of_its_own_items_an_update_replaces_them_and_a_stop_marks_it() {
    let apps = fold([
        decided_at(1, START, "receipts", receipts("1.0.0", false)),
        decided_at(2, UPDATE, "nothing", receipts("1.0.0", false)),
        decided_at(3, UPDATE, "receipts", receipts("1.1.0", true)),
        decided_at(4, STOP, "receipts", json!({})),
        decided_at(5, START, "Bad_Name", receipts("1.0.0", false)),
    ]);
    assert_eq!(apps.keys().collect::<Vec<_>>(), ["receipts"]);
    let app = &apps["receipts"];
    assert_eq!(app.entry, "getfelix/receipts");
    assert_eq!((app.version.as_str(), app.set_at), ("1.1.0", 3));
    assert_eq!(app.stopped_at, Some(4));
    let items: Vec<(&str, String)> = app
        .items
        .iter()
        .map(|(name, target)| (name.as_str(), target.path()))
        .collect();
    assert_eq!(
        items,
        [
            ("db", "/vm/receipts-db".to_owned()),
            ("ocr", "/proc/receipts-ocr".to_owned()),
            ("reader", "/proc/receipts-reader".to_owned()),
        ]
    );
}

#[test]
fn a_start_after_a_stop_runs_it_again() {
    let apps = fold([
        decided_at(1, START, "receipts", receipts("1.0.0", false)),
        decided_at(2, STOP, "receipts", json!({})),
        decided_at(3, START, "receipts", receipts("1.0.0", false)),
    ]);
    assert_eq!(apps["receipts"].stopped_at, None);
    assert_eq!(apps["receipts"].set_at, 3);
}

#[test]
fn a_read_folds_the_stream_and_says_whether_it_read_all_of_it() {
    let mut log = MemLog::default();
    log.put(
        OUT,
        0,
        decision(1, START, "receipts", "granted", receipts("1.0.0", false)),
    );
    log.put(
        OUT,
        1,
        decision(2, START, "web", "granted", json!({"items": []})),
    );
    log.put(OUT, 2, decision(3, STOP, "web", "granted", json!({})));
    let apps = run(read(&log)).unwrap();
    assert_eq!(apps.apps.keys().collect::<Vec<_>>(), ["receipts", "web"]);
    assert_eq!(apps.apps["web"].stopped_at, Some(2));
    assert_eq!((apps.from, apps.tail, apps.whole), (0, 3, true));
    // Trimmed below 1: receipts' start is gone, and the read says so.
    log.floors.insert(OUT.to_owned(), 1);
    let apps = run(read(&log)).unwrap();
    assert_eq!(apps.apps.keys().collect::<Vec<_>>(), ["web"]);
    assert_eq!((apps.from, apps.whole), (1, false));
}

#[test]
fn no_stream_is_no_app() {
    let apps = run(read(&MemLog::default())).unwrap();
    assert!(apps.apps.is_empty() && apps.whole);
}
