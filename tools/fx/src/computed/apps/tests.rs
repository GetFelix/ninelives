//! `/app` against admission's output stream in memory, with decisions in the
//! shape the reader takes until admission writes typed ones (#504).

#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{self, Addressed, OutputHeader};
use ninelives_reader::testing::{MemLog, run};
use serde_json::{Value, json};

use super::*;
use crate::computed::tests::names_of;
use crate::computed::{Found, at_text, text};

const OUT: &str = "wl.admission.out";

fn decision(request: u64, kind: &str, key: &str, body: Value) -> Vec<u8> {
    let payload = json!({
        "format": 1, "request": request, "type": kind, "key": key,
        "requester": "alice", "outcome": "granted", "body": body,
    });
    let bytes = serde_json::to_vec(&payload).unwrap();
    let header = OutputHeader {
        input_offset: request,
        index: 0,
    };
    output::encode_addressed(header, 1, Addressed::unnamed(&bytes)).unwrap()
}

fn receipts(version: &str) -> Value {
    json!({"entry": "getfelix/receipts", "version": version, "manifest": "sha256:00", "items": [
        {"workload": {"format": 1, "id": "receipts-reader", "spec": {}}},
        {"type": "ninelives:vm/create@1", "key": "receipts-db", "body": {}},
    ]})
}

/// receipts started at 0 and updated at 2; web started at 1 and stopped at 3.
fn admission() -> MemLog {
    let mut log = MemLog::default();
    log.put(
        OUT,
        0,
        decision(10, apps::START, "receipts", receipts("1.0.0")),
    );
    log.put(
        OUT,
        1,
        decision(11, apps::START, "web", json!({"items": []})),
    );
    log.put(
        OUT,
        2,
        decision(12, apps::UPDATE, "receipts", receipts("1.1.0")),
    );
    log.put(OUT, 3, decision(13, apps::STOP, "web", json!({})));
    log
}

fn path(text: &str) -> Path {
    parse(text).unwrap().unwrap()
}

#[test]
fn paths_under_app_are_parsed() {
    assert_eq!(path("/app").app, None);
    assert_eq!(path("/app/receipts/").app.as_deref(), Some("receipts"));
    assert_eq!(path("/app/receipts/spec").below, Some(Below::Spec));
    assert_eq!(
        path("/app/receipts/db/state").below,
        Some(Below::Program {
            name: "db".to_owned(),
            rest: "state".to_owned()
        })
    );
    for bad in ["/app/Receipts", "/app/receipts/spec/x", "/app/receipts/a b"] {
        assert!(parse(bad).unwrap().is_err(), "{bad:?}");
    }
    assert!(parse("/apps").is_none());
}

#[test]
fn ls_lists_apps_and_an_apps_spec_and_programs() {
    let log = admission();
    let top = run(ls(&log, &path("/app"))).unwrap();
    assert_eq!(
        text(&top),
        "/app/  computed: apps\n\
         receipts/  getfelix/receipts 1.1.0, 2 programs\n\
         web/  0 programs, stopped at wl.admission.out@3\n\
         /app: 2 from admission's accepted app decisions, wl.admission.out@0..4\n"
    );
    let receipts = run(ls(&log, &path("/app/receipts"))).unwrap();
    assert_eq!(names_of(&receipts), ["spec", "db", "reader"]);
    let shown = text(&receipts);
    assert!(
        shown.contains(
            "spec  record wl.admission.out@2  (the accepted decision that set what it holds)\n"
        ),
        "{shown}"
    );
    assert!(shown.contains("db  -> /vm/receipts-db\n"), "{shown}");
    assert!(
        shown.contains("reader  -> /proc/receipts-reader\n"),
        "{shown}"
    );
    let error = run(ls(&log, &path("/app/none"))).unwrap_err();
    assert!(error.contains("no app none"), "{error}");
}

#[test]
fn a_program_is_the_path_it_points_at() {
    let log = admission();
    let followed = |text: &str| run(followed(&log, &path(text)));
    assert_eq!(
        followed("/app/receipts/reader"),
        Some(Ok("/proc/receipts-reader".to_owned()))
    );
    assert_eq!(
        followed("/app/receipts/db/state"),
        Some(Ok("/vm/receipts-db/state".to_owned()))
    );
    assert!(matches!(followed("/app/receipts/ocr"), Some(Err(_))));
    assert_eq!(followed("/app/receipts/spec"), None);
    assert_eq!(followed("/app/receipts"), None);
}

#[test]
fn cat_shows_the_decision_at_why_walks_from_it_and_at_goes_back() {
    let log = admission();
    let catted = run(cat(&log, &path("/app/receipts/spec"))).unwrap();
    let cat::Shown::Records { records, .. } = &catted.shown else {
        panic!("its record");
    };
    assert_eq!(records[0].offset, 2);
    assert!(run(cat(&log, &path("/app/receipts"))).is_err());
    let (_, from) = run(why_from(&log, &path("/app/receipts"))).unwrap();
    assert_eq!((from.stream.name.as_str(), from.offset), (OUT, 2));
    // Before the update, the start set it; before the start, it did not exist.
    let then = run(at(&log, &path("/app/receipts"), Target::Offset(1))).unwrap();
    assert!(matches!(then.found, Found::Record { offset: 0, .. }));
    assert!(
        at_text(&then).contains("fx why /proc/admission@0 --namespace system says"),
        "{}",
        at_text(&then)
    );
    let never = run(at(&log, &path("/app/web"), Target::Offset(0))).unwrap();
    assert_eq!(never.found, Found::Never);
    // The stop is the last decision about web.
    let stopped = run(at(&log, &path("/app/web/spec"), Target::Offset(3))).unwrap();
    assert!(matches!(stopped.found, Found::Record { offset: 3, .. }));
}

#[test]
fn no_decisions_is_no_apps() {
    let listing = run(ls(&MemLog::default(), &path("/app/"))).unwrap();
    assert!(listing.items.is_empty());
}
