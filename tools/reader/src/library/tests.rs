//! The library's view in an in-memory `system` namespace.

use super::*;
use crate::testing::{MemLog, run};

fn put(log: &mut MemLog, key: &str, value: Vec<u8>) {
    log.caches
        .insert(("views".to_owned(), key.to_owned()), value);
}

fn payload(at: u64, json: &str) -> Vec<u8> {
    ViewEntry {
        at,
        value: ViewValue::Payload(json.as_bytes().to_vec()),
    }
    .encode()
}

const ALERT: &str = r#"{"id":"getfelix/threshold-alert","version":"1.1.0","name":"Threshold alert","state":"offered"}"#;

/// getfelix offers threshold-alert at two versions and an old entry it
/// withdrew; acme offers one too large for the cache. Beside them: getfelix's
/// index, the view's cursor, another workload's view, a deleted key, one
/// that does not decode and a name that is no path segment.
fn system() -> MemLog {
    let mut log = MemLog::default();
    put(
        &mut log,
        "library/entry/getfelix/threshold-alert",
        payload(12, ALERT),
    );
    put(
        &mut log,
        "library/entry/getfelix/threshold-alert@1.0.0",
        payload(4, "{}"),
    );
    put(
        &mut log,
        "library/entry/getfelix/threshold-alert@1.1.0",
        payload(12, ALERT),
    );
    put(
        &mut log,
        "library/entry/getfelix/old",
        payload(3, r#"{"version":"1.0.0","name":"Old","state":"withdrawn"}"#),
    );
    let elsewhere = ViewEntry {
        at: 20,
        value: ViewValue::Elsewhere,
    };
    put(&mut log, "library/entry/acme/big", elsewhere.encode());
    put(&mut log, "library/entry/index/getfelix", payload(11, "{}"));
    put(&mut log, "library/entry", vec![1, 0, 0, 0, 0, 0, 0, 0, 21]);
    put(&mut log, "names/entry/root:/svc/a", payload(1, "{}"));
    let deleted = ViewEntry {
        at: 9,
        value: ViewValue::Deleted,
    };
    put(&mut log, "library/entry/acme/gone", deleted.encode());
    put(&mut log, "library/entry/acme/broken", vec![9]);
    put(&mut log, "library/entry/acme/Bad_Name", payload(2, "{}"));
    log
}

#[test]
fn the_catalog_is_the_newest_version_of_each_entry_by_publisher() {
    let catalog = run(catalog(&system())).unwrap();
    let names: Vec<(&str, Vec<&str>)> = catalog
        .publishers
        .iter()
        .map(|(p, e)| (p.as_str(), e.keys().map(String::as_str).collect()))
        .collect();
    assert_eq!(
        names,
        [
            ("acme", vec!["big"]),
            ("getfelix", vec!["old", "threshold-alert"])
        ]
    );
    let alert = &catalog.publishers["getfelix"]["threshold-alert"];
    assert_eq!(alert.at, 12);
    assert_eq!(alert.versions, 2);
    let summary = alert.summary().unwrap();
    assert_eq!(
        (summary.version.as_str(), summary.state.as_str()),
        ("1.1.0", "offered")
    );
    // Too large for the cache: read from the output record at its offset.
    let big = &catalog.publishers["acme"]["big"];
    assert_eq!((big.at, big.json.as_deref()), (20, None));
    assert_eq!(big.summary(), None);
    // The deleted key, the one that does not decode and the bad name.
    assert_eq!(catalog.unnamed, 3);
}

#[test]
fn one_entry_is_one_key_and_none_when_it_is_not_there() {
    let log = system();
    let alert = run(one(&log, "getfelix", "threshold-alert"))
        .unwrap()
        .unwrap();
    assert_eq!(alert.json.as_deref(), Some(ALERT.as_bytes()));
    assert_eq!(run(one(&log, "getfelix", "nothing")).unwrap(), None);
    assert_eq!(run(one(&log, "acme", "gone")).unwrap(), None);
}

#[test]
fn keys_and_streams_are_the_library_designs() {
    assert_eq!(
        view_key("getfelix", "threshold-alert"),
        "library/entry/getfelix/threshold-alert"
    );
    assert_eq!(output_key("getfelix", "x"), "getfelix/x");
    assert_eq!(stream(), "wl.library.out");
    assert_eq!(NAMESPACE, "system");
}

#[test]
fn an_empty_view_is_an_empty_catalog() {
    let catalog = run(catalog(&MemLog::default())).unwrap();
    assert_eq!(catalog, Catalog::default());
}
