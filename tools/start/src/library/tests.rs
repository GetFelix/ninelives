#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use felixd_core::output::{Addressed, OutputHeader};
use felixd_core::views::{Entry as ViewEntry, Value as ViewValue};
use ninelives_reader::testing::{MemLog, run};
use nl_library::manifest;
use nl_library::view::State;
use serde_json::json;

use super::*;

const ALERT: &str = include_str!("../../../../library/entries/getfelix/threshold-alert.toml");

fn value(text: &str) -> Vec<u8> {
    let entry = manifest::read(text.as_bytes()).unwrap();
    let mut value = view::json(&entry, &State::Offered, "2026-12-26T00:00:00Z");
    let sha256 = felixd_core::module::hash(text.as_bytes());
    value["manifest"] = json!({"sha256": sha256, "text": text});
    value.to_string().into_bytes()
}

fn put(log: &mut MemLog, id: &str, at: u64, value: ViewValue) {
    let (publisher, name) = id.split_once('/').unwrap();
    let key = library::view_key(publisher, name);
    let entry = ViewEntry { at, value }.encode();
    log.caches.insert(("views".to_owned(), key), entry);
}

fn output(key: &str, payload: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: 2,
        index: 0,
    };
    output::encode_addressed(
        header,
        1,
        Addressed {
            name: library::OUTPUT,
            key: Some(key.as_bytes()),
            payload,
        },
    )
    .unwrap()
}

#[test]
fn an_entry_too_large_for_the_cache_is_read_from_its_output() {
    let mut log = MemLog::default();
    put(
        &mut log,
        "getfelix/threshold-alert",
        5,
        ViewValue::Elsewhere,
    );
    log.put(
        &library::stream(),
        5,
        output("getfelix/threshold-alert", &value(ALERT)),
    );
    // One that points at another entry's output.
    put(&mut log, "acme/other", 5, ViewValue::Elsewhere);
    let all = run(list(&log)).unwrap();
    let ids: Vec<&str> = all.iter().map(|l| l.id.as_str()).collect();
    assert_eq!(ids, ["acme/other", "getfelix/threshold-alert"]);
    assert!(all[0].read.as_ref().unwrap_err().contains("not its output"));
    let shown = all[1].read.as_ref().unwrap();
    assert_eq!(shown.manifest, felixd_core::module::hash(ALERT.as_bytes()));
    let one = run(find(&log, "getfelix", "threshold-alert")).unwrap();
    assert_eq!(one.as_ref(), Some(&all[1]));
    assert_eq!(run(find(&log, "getfelix", "none")).unwrap(), None);
}

#[test]
fn an_entry_under_another_name_is_not_taken_for_it() {
    let mut log = MemLog::default();
    put(&mut log, "acme/alert", 5, ViewValue::Payload(value(ALERT)));
    let found = run(find(&log, "acme", "alert")).unwrap().unwrap();
    let why = found.read.unwrap_err();
    assert!(why.contains("getfelix/threshold-alert's"), "{why}");
}

/// The alert at `version`.
fn at_version(version: &str) -> String {
    let shipped = manifest::read(ALERT.as_bytes()).unwrap().version;
    ALERT.replace(
        &format!("version = \"{shipped}\""),
        &format!("version = \"{version}\""),
    )
}

#[test]
fn a_version_is_the_newest_or_the_one_kept_under_its_number() {
    let mut log = MemLog::default();
    let id = "getfelix/threshold-alert";
    put(
        &mut log,
        id,
        3,
        ViewValue::Payload(value(&at_version("1.2.0"))),
    );
    put(
        &mut log,
        "getfelix/threshold-alert@1.1.0",
        2,
        ViewValue::Payload(value(&at_version("1.1.0"))),
    );
    // One too large for the cache, read from the output under its own key.
    put(
        &mut log,
        "getfelix/threshold-alert@1.0.0",
        1,
        ViewValue::Elsewhere,
    );
    let key = "getfelix/threshold-alert@1.0.0";
    log.put(
        &library::stream(),
        1,
        output(key, &value(&at_version("1.0.0"))),
    );
    // And a key whose value is another version.
    put(
        &mut log,
        "getfelix/threshold-alert@0.9.0",
        0,
        ViewValue::Payload(value(&at_version("1.0.0"))),
    );
    let version = |v: &str| {
        let found = run(find_version(&log, "getfelix", "threshold-alert", v)).unwrap();
        found.map(|listed| {
            assert_eq!(listed.id, id);
            listed.read.map(|shown| shown.entry.version.to_string())
        })
    };
    assert_eq!(version("1.2.0"), Some(Ok("1.2.0".to_owned())));
    assert_eq!(version("1.1.0"), Some(Ok("1.1.0".to_owned())));
    assert_eq!(version("1.0.0"), Some(Ok("1.0.0".to_owned())));
    assert_eq!(
        version("0.9.0"),
        Some(Err("it is version 1.0.0, under 0.9.0's key".to_owned()))
    );
    assert_eq!(version("2.0.0"), None);
    let none = run(find_version(&log, "getfelix", "only-changes", "1.0.0")).unwrap();
    assert_eq!(none, None);
}
