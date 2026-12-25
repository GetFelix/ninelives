//! `/lib` against an in-memory `system` namespace holding the library
//! program's view and its output stream.

#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{self, Addressed, OutputHeader};
use felixd_core::views::{Entry as ViewEntry, Value as ViewValue};
use ninelives_reader::testing::{MemLog, run};
use serde_json::Value;

use super::*;
use crate::computed::tests::names_of;
use crate::computed::{Found, at_text, text};

const OUT: &str = "wl.library.out";

fn alert(version: &str, state: &str) -> String {
    format!(
        r#"{{"id":"getfelix/threshold-alert","version":"{version}","name":"Threshold alert","state":"{state}"}}"#
    )
}

fn entry_out(step: u64, key: &str, json: &str) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: step,
        index: 0,
    };
    let addressed = Addressed {
        name: "entry",
        key: Some(key.as_bytes()),
        payload: json.as_bytes(),
    };
    output::encode_addressed(header, 1, addressed).unwrap()
}

fn view(log: &mut MemLog, key: &str, at: u64, value: ViewValue) {
    let entry = ViewEntry { at, value }.encode();
    log.caches
        .insert(("views".to_owned(), key.to_owned()), entry);
}

/// threshold-alert 1.0.0 offered at 0, 1.1.0 at 1, withdrawn at 2; acme's
/// big entry at 3 is too large for the cache.
fn system() -> MemLog {
    let mut log = MemLog::default();
    let key = "getfelix/threshold-alert";
    log.put(OUT, 0, entry_out(5, key, &alert("1.0.0", "offered")));
    log.put(OUT, 1, entry_out(6, key, &alert("1.1.0", "offered")));
    log.put(OUT, 2, entry_out(7, key, &alert("1.1.0", "withdrawn")));
    log.put(OUT, 3, entry_out(8, "acme/big", r#"{"version":"2.0.0"}"#));
    let now = alert("1.1.0", "withdrawn").into_bytes();
    view(
        &mut log,
        "library/entry/getfelix/threshold-alert",
        2,
        ViewValue::Payload(now),
    );
    let old = alert("1.0.0", "offered").into_bytes();
    view(
        &mut log,
        "library/entry/getfelix/threshold-alert@1.0.0",
        0,
        ViewValue::Payload(old),
    );
    view(&mut log, "library/entry/acme/big", 3, ViewValue::Elsewhere);
    log
}

fn path(text: &str) -> Path {
    parse(text).unwrap().unwrap()
}

#[test]
fn paths_under_lib_are_parsed() {
    assert_eq!(path("/lib").publisher, None);
    assert_eq!(path("/lib/").publisher, None);
    assert_eq!(
        path("/lib/getfelix/").publisher.as_deref(),
        Some("getfelix")
    );
    let entry = path("/lib/getfelix/threshold-alert");
    assert_eq!(entry.entry.as_deref(), Some("threshold-alert"));
    for bad in [
        "/lib/Get",
        "/lib/getfelix/a b",
        "/lib/getfelix/threshold-alert/state",
        "/lib/getfelix/x@1.0.0",
    ] {
        assert!(parse(bad).unwrap().is_err(), "{bad:?}");
    }
    assert!(parse("/library").is_none());
    assert!(parse("/vm/x").is_none());
}

#[test]
fn ls_lists_publishers_then_their_entries_from_the_view() {
    let log = system();
    let top = run(ls(&log, &path("/lib"))).unwrap();
    assert_eq!(names_of(&top), ["acme", "getfelix"]);
    let listing = run(ls(&log, &path("/lib/getfelix"))).unwrap();
    assert_eq!(
        text(&listing),
        "/lib/getfelix/  computed: getfelix's library entries\n\
         threshold-alert  Threshold alert 1.1.0, withdrawn\n\
         /lib/getfelix: 1 entries from views keys library/entry/getfelix/* in system, the \
         library program's view in system\n"
    );
    let big = run(ls(&log, &path("/lib/acme/big"))).unwrap();
    assert_eq!(
        text(&big),
        "/lib/acme/big  too large for the cache: wl.library.out@3\n\
         /lib: computed from views key library/entry/acme/big in system\n"
    );
    assert!(run(ls(&log, &path("/lib/getfelix/none"))).is_err());
    // A publisher with nothing offered is an empty directory.
    let nobody = run(ls(&log, &path("/lib/nobody/"))).unwrap();
    assert!(nobody.items.is_empty());
}

#[test]
fn cat_shows_the_entry_from_the_view_or_from_its_record() {
    let log = system();
    let catted = run(cat(&log, &path("/lib/getfelix/threshold-alert"))).unwrap();
    let cat::Shown::Value { key, value, .. } = &catted.shown else {
        panic!("a value");
    };
    assert_eq!(key, "library/entry/getfelix/threshold-alert");
    assert_eq!(value.kept, alert("1.1.0", "withdrawn").into_bytes());
    let big = run(cat(&log, &path("/lib/acme/big"))).unwrap();
    let cat::Shown::Records { records, .. } = &big.shown else {
        panic!("its record");
    };
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].offset, 3);
    assert!(run(cat(&log, &path("/lib/getfelix"))).is_err());
}

#[test]
fn at_shows_an_entry_as_it_was_and_why_walks_from_its_record() {
    let log = system();
    let then = run(at(
        &log,
        &path("/lib/getfelix/threshold-alert"),
        Target::Offset(1),
    ))
    .unwrap();
    assert!(matches!(then.found, Found::Record { offset: 1, .. }));
    assert_eq!(then.namespace, Some("system"));
    assert!(at_text(&then).contains("--namespace system"));
    let never = run(at(&log, &path("/lib/acme/big"), Target::Offset(2))).unwrap();
    assert_eq!(never.found, Found::Never);
    let (lead, from) = run(why_from(&log, &path("/lib/getfelix/threshold-alert"))).unwrap();
    assert_eq!((from.stream.name.as_str(), from.offset), (OUT, 2));
    assert!(lead.contains("folded from"), "{lead}");
}

#[test]
fn json_names_entries_as_entries() {
    let log = system();
    let listing = run(ls(&log, &path("/lib/getfelix/"))).unwrap();
    let j: Value = serde_json::from_str(&crate::computed::json(&listing)).unwrap();
    assert_eq!(j["entries"][0]["kind"], "entry");
    assert_eq!(j["entries"][0]["path"], "/lib/getfelix/threshold-alert");
}
