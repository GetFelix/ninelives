//! `fx cat` against an in-memory log: a name for each kind of target, fx's
//! own paths with no name service, what is missing, and the output for
//! people and for programs, escaped.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use felixd_core::output::{Addressed, OutputHeader};
use ninelives_reader::testing::{MemLog, claim, output, run};
use nl_names::Entry;

use super::*;
use ninelives_reader::testing::names::{entry_out, running};

const ALICE: &str = "p:alice";

fn alice() -> Viewer {
    Viewer::of(Some(ALICE.to_owned()))
}

fn nobody() -> Viewer {
    Viewer::of(None)
}

/// Appends request `request`'s `entry` output at `offset`, binding `key` to
/// `target`.
fn bind(log: &mut MemLog, offset: u64, request: u64, key: &str, target: Target) {
    let entry = Entry {
        target,
        bound_by: "p:operator".to_owned(),
        request,
    };
    log.put(
        "wl.names.out",
        offset,
        entry_out(request, key, &entry.encode().unwrap()),
    );
}

fn stream(name: &str) -> Target {
    Target::Stream {
        stream: name.to_owned(),
    }
}

/// A log where `names` binds a stream, a workload and a cache entry, and
/// alice's view shadows one root name; each target holds what it names.
fn served() -> MemLog {
    let mut log = running();
    bind(&mut log, 0, 0, "root:/svc/orders", stream("orders"));
    bind(
        &mut log,
        1,
        1,
        "root:/svc/stats",
        Target::Workload {
            workload: "stats".to_owned(),
        },
    );
    bind(
        &mut log,
        2,
        2,
        "root:/svc/eur",
        Target::Cache {
            cache: "prices".to_owned(),
            key: "eur".to_owned(),
        },
    );
    bind(&mut log, 3, 3, "u:p_3aalice:/svc/orders", stream("mine"));
    bind(&mut log, 4, 4, "root:/svc/gone", stream("gone"));
    for (offset, payload) in [b"first".as_slice(), b"second", b"third"]
        .iter()
        .enumerate()
    {
        log.put("orders", offset as u64, payload.to_vec());
    }
    log.put("mine", 0, b"alice's".to_vec());
    log.put("wl.stats.out", 0, claim(1, Some(0), "node-a"));
    log.put("wl.stats.out", 1, output(1, 0, b"count 1"));
    let header = OutputHeader {
        input_offset: 1,
        index: 0,
    };
    let keyed = Addressed {
        name: "total",
        key: Some(b"eur"),
        payload: b"42",
    };
    log.put(
        "wl.stats.out",
        2,
        output::encode_addressed(header, 1, keyed).unwrap(),
    );
    log.caches
        .insert(("prices".to_owned(), "eur".to_owned()), b"1.08".to_vec());
    log
}

fn cat_of(log: &MemLog, viewer: Viewer, path: &str, last: u64) -> Result<Catted, String> {
    run(cat(log, viewer, path, last))
}

fn payloads(c: &Catted) -> Vec<String> {
    let Shown::Records { records, .. } = &c.shown else {
        panic!("records")
    };
    records
        .iter()
        .map(|l| match &l.what {
            What::Payload(p) => String::from_utf8(p.kept.clone()).unwrap(),
            What::Output { payload, name, .. } => {
                format!(
                    "{name}={}",
                    String::from_utf8(payload.kept.clone()).unwrap()
                )
            }
            What::Felixd { kind, .. } => (*kind).to_owned(),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn a_name_for_a_stream_shows_its_last_records() {
    let log = served();
    let c = cat_of(&log, nobody(), "/svc/orders", 10).unwrap();
    assert_eq!(payloads(&c), ["first", "second", "third"]);
    let Through::Name { bound, .. } = &c.through else {
        panic!("a name")
    };
    assert_eq!(bound.seen, tree::Seen::Root);
    // --last keeps the latest.
    let c = cat_of(&log, nobody(), "/svc/orders", 2).unwrap();
    assert_eq!(payloads(&c), ["second", "third"]);
    let Shown::Records { from, tail, .. } = c.shown else {
        panic!("records")
    };
    assert_eq!((from, tail), (1, 3));
}

#[test]
fn a_principals_own_name_shadows_the_roots() {
    let log = served();
    let c = cat_of(&log, alice(), "/svc/orders", 10).unwrap();
    assert_eq!(payloads(&c), ["alice's"]);
    let Through::Name { bound, .. } = &c.through else {
        panic!("a name")
    };
    assert!(bound.shadows_root);
    assert!(
        text(&c).contains("own view, bound to stream mine"),
        "{}",
        text(&c)
    );
}

#[test]
fn a_name_for_a_workload_shows_its_outputs_decoded() {
    let log = served();
    let c = cat_of(&log, nobody(), "/svc/stats", 10).unwrap();
    assert_eq!(payloads(&c), ["claim", "out=count 1", "total=42"]);
    let Shown::Records {
        stream, workload, ..
    } = &c.shown
    else {
        panic!("records")
    };
    assert_eq!(
        (stream.name.as_str(), workload.as_deref()),
        ("wl.stats.out", Some("stats"))
    );
}

#[test]
fn a_name_for_a_cache_entry_shows_its_value() {
    let log = served();
    let c = cat_of(&log, nobody(), "/svc/eur", 10).unwrap();
    let Shown::Value { cache, key, value } = &c.shown else {
        panic!("a value")
    };
    assert_eq!((cache.as_str(), key.as_str()), ("prices", "eur"));
    assert_eq!((value.kept.as_slice(), value.len), (b"1.08".as_slice(), 4));
    assert_eq!(
        text(&c),
        "/svc/eur  cache prices key eur  (root view, bound to cache prices key eur by p:operator \
         at sys.names.in@2)\n4 bytes: \"1.08\"\n"
    );
}

#[test]
fn fx_paths_need_no_name_service() {
    let mut log = served();
    log.cache.remove(tree::WORKLOAD);
    let c = cat_of(&log, nobody(), "/stream/orders", 1).unwrap();
    assert_eq!(c.through, Through::BuiltIn);
    assert_eq!(payloads(&c), ["third"]);
    let c = cat_of(&log, nobody(), "/proc/stats", 1).unwrap();
    assert_eq!(payloads(&c), ["total=42"]);
    // A name needs it.
    let error = cat_of(&log, nobody(), "/svc/orders", 1).unwrap_err();
    assert!(error.contains("isn't running"), "{error}");
}

#[test]
fn what_is_missing_is_said() {
    let log = served();
    let error = cat_of(&log, nobody(), "/svc/gone", 10).unwrap_err();
    assert!(error.starts_with("Felix knows no stream gone"), "{error}");
    let error = cat_of(&log, nobody(), "/svc/nothing", 10).unwrap_err();
    assert_eq!(error, "/svc/nothing is not bound in the root view");
    let error = cat_of(&log, alice(), "/svc/nothing", 10).unwrap_err();
    assert_eq!(
        error,
        "/svc/nothing is not bound in your view or the root view"
    );
    let mut log = served();
    log.caches.clear();
    let error = cat_of(&log, nobody(), "/svc/eur", 10).unwrap_err();
    assert!(
        error.starts_with("cache prices holds no key eur"),
        "{error}"
    );
    for dir in ["/", "/svc/", "/proc", "/sys/"] {
        let error = cat_of(&log, nobody(), dir, 10).unwrap_err();
        assert!(error.contains("directory"), "{dir}: {error}");
    }
    let error = cat_of(&log, nobody(), "/vm/a", 10).unwrap_err();
    assert!(error.contains("not built yet"), "{error}");
}

#[test]
fn an_empty_stream_says_where_it_ends() {
    let mut log = served();
    log.streams.insert("orders".to_owned(), Vec::new());
    let c = cat_of(&log, nobody(), "/svc/orders", 10).unwrap();
    assert!(
        text(&c).ends_with("no records: orders ends at offset 0\n"),
        "{}",
        text(&c)
    );
}

#[test]
fn trimmed_records_are_left_out() {
    let mut log = served();
    log.floors.insert("orders".to_owned(), 2);
    let c = cat_of(&log, nobody(), "/svc/orders", 10).unwrap();
    assert_eq!(payloads(&c), ["third"]);
    let Shown::Records { from, .. } = c.shown else {
        panic!("records")
    };
    assert_eq!(from, 2);
}

#[test]
fn what_cat_shows_is_escaped() {
    let mut log = served();
    log.put("orders", 3, b"\x1b[31mred\\".to_vec());
    log.caches
        .insert(("prices".to_owned(), "eur".to_owned()), b"\x07".repeat(100));
    let c = cat_of(&log, nobody(), "/svc/orders", 1).unwrap();
    let shown = text(&c);
    assert!(
        shown.contains("@3  9 bytes: \"\\x1b[31mred\\x5c\"\n"),
        "{shown}"
    );
    assert!(shown.contains("published by \"orders-writer\""), "{shown}");
    assert!(
        shown.ends_with(
            "1 record of orders, offsets 3 to 3, which ends at 4; fx why /stream/orders@<offset> \
             says where one came from\n"
        ),
        "{shown}"
    );
    assert!(shown.chars().all(|c| c == '\n' || (' '..='~').contains(&c)));
    let value: Value = serde_json::from_str(&json(&c)).unwrap();
    assert_eq!(value["stream"], "orders");
    assert_eq!(value["records"][0]["payload"]["text"], "\\x1b[31mred\\x5c");
    assert_eq!(value["records"][0]["payload"]["len"], 9);
    assert_eq!(value["through"]["kind"], "name");
    assert_eq!(value["through"]["target"], json!({"stream": "orders"}));
    // A value is cut in text and shown in JSON, with its length.
    let c = cat_of(&log, nobody(), "/svc/eur", 1).unwrap();
    assert!(text(&c).contains("100 bytes: \""), "{}", text(&c));
    assert!(text(&c).contains("and 36 bytes more"), "{}", text(&c));
    let value: Value = serde_json::from_str(&json(&c)).unwrap();
    assert_eq!(value["value"]["len"], 100);
    assert_eq!(value["value"]["hex"], "07".repeat(100));
    let c = cat_of(&log, nobody(), "/svc/stats", 10).unwrap();
    let value: Value = serde_json::from_str(&json(&c)).unwrap();
    assert_eq!(value["workload"], "stats");
    assert_eq!(value["records"][0]["kind"], "claim");
    assert_eq!(value["records"][2]["kind"], "output");
    assert_eq!(value["records"][2]["name"], "total");
    assert_eq!(value["records"][2]["key"]["text"], "eur");
    assert!(text(&c).ends_with(
        "3 records of wl.stats.out, offsets 0 to 2, which ends at 3; fx why /proc/stats@<offset> \
         says where one came from\n"
    ));
}
